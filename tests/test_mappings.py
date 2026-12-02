from __future__ import annotations

import base64
import errno
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from openkapsel.client import proxy_options, run_once
from openkapsel.network.proxy import (
    ProxyConfig,
    TLSOverTLSStream,
    connect_proxy_tunnel,
)
from openkapsel.client_runtime.client_files import ClientFiles
from openkapsel.client_runtime.client_tasks import ClientTasks
from openkapsel.mapping.mapping_manager import MappingManager
from openkapsel.mapping.mapping_store import MappingStore
from openkapsel.mapping.mapping_transport import MappingSessionDisconnected, ProviderSession
from openkapsel.mapping.mapping_transfers import FileTransferManager


class _FakeMappingSession:
    def __init__(self, *, generation="fake", capabilities=None, result=None, error=None):
        self.generation = generation
        self.capabilities = capabilities or {}
        self.result = result
        self.error = error
        self.closed = False
        self.ready = True
        self.calls = 0

    def call(self, operation, arguments):
        self.calls += 1
        if self.error is not None:
            raise self.error
        return self.result


@unittest.skipIf(os.name == "nt", "POSIX descriptor tests; see test_client_windows")
class MappingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.export = self.root / "export"
        self.export.mkdir()
        self.files = ClientFiles(self.export, writable=True)

    def tearDown(self):
        self.files.close()
        self.temp.cleanup()

    def test_registry_credential_rotation_and_workspace_binding(self):
        store = MappingStore(self.root / "state" / "mappings.sqlite3")
        row, key = store.create("project", "laptop", writable=True)
        self.assertEqual(store.authenticate(row["id"], key)["workspace"], "project")
        self.assertNotIn("secret_hash", store.list()[0])
        _, replacement = store.update(row["id"], rotate=True)
        with self.assertRaises(PermissionError):
            store.authenticate(row["id"], key)
        store.authenticate(row["id"], replacement)
        store.update(row["id"], enabled=False)
        with self.assertRaises(PermissionError):
            store.authenticate(row["id"], replacement)

    def test_mapping_reference_name_id_and_collision_guards(self):
        store = MappingStore(self.root / "state" / "mapping-refs.sqlite3")
        first, _ = store.create("project", "laptop")
        self.assertEqual(first["id"], store.resolve("project", "laptop")["id"])
        self.assertEqual(first["id"], store.resolve("project", first["id"])["id"])
        with self.assertRaises(KeyError):
            store.resolve("other", "laptop")

        with self.assertRaises(ValueError):
            store.create("project", first["id"])
        other, _ = store.create("project", "desktop")
        with self.assertRaises(ValueError):
            store.update(other["id"], name=first["id"])
        # References are workspace-scoped, so an ID-shaped name in another
        # workspace is unambiguous there.
        cross_workspace, _ = store.create("other", first["id"])
        self.assertEqual(
            cross_workspace["id"],
            store.resolve("other", first["id"])["id"],
        )
        with self.assertRaises(ValueError):
            store.update(first["id"], workspace="other")

        reserved_name = "A" * 24
        store.create("project", reserved_name)
        with patch(
            "openkapsel.mapping.mapping_store.token_urlsafe_alnum",
            side_effect=["secret", reserved_name, "B" * 24],
        ):
            generated, _ = store.create("project", "generated")
        self.assertEqual("B" * 24, generated["id"])

        # A pre-upgrade database can theoretically contain an ambiguous
        # name-vs-id pair. Resolve must reject it rather than silently choosing.
        with store.db() as db:
            db.execute(
                "INSERT INTO mappings(id,workspace,name,comment,secret_hash,writable,allow_exec,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (
                    "C" * 24,
                    "project",
                    first["id"],
                    "",
                    store.digest("legacy"),
                    0,
                    0,
                    time.time(),
                ),
            )
        with self.assertRaises(ValueError):
            store.resolve("project", first["id"])

    def test_containment_and_no_symlink_following(self):
        outside = self.root / "outside"
        outside.write_text("private")
        (self.export / "link").symlink_to(outside)
        for path in ("../outside", "/etc/passwd", "a\x00b", "C:\\secret", ".openkapsel/context/data"):
            with self.subTest(path=path), self.assertRaises(OSError):
                self.files.dispatch("stat", {"path": path})
        with self.assertRaises(OSError):
            self.files.dispatch("open", {"path": "link"})
        self.assertEqual(self.files.dispatch("list", {})["names"], [])

    def test_directory_replacement_cannot_escape(self):
        (self.export / "sub").mkdir()
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "private").write_text("secret")
        with self.files.paths.parent(self.export / "sub" / "new") as anchored:
            (self.export / "sub").rename(self.export / "old")
            (self.export / "sub").symlink_to(outside, target_is_directory=True)
            fd = anchored.open(os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, b"safe")
            os.close(fd)
        self.assertFalse((outside / "new").exists())
        self.assertEqual((self.export / "old" / "new").read_text(), "safe")

    def test_read_write_rename_and_readonly(self):
        handle = self.files.dispatch("create", {"path": "a", "mode": "rw"})
        self.files.dispatch("write", {"handle": handle, "data": base64.b64encode(b"hello").decode()})
        self.assertEqual(base64.b64decode(self.files.dispatch("read", {"handle": handle, "size": 10})), b"hello")
        self.files.dispatch("close", {"handle": handle})
        self.files.dispatch("rename", {"path": "a", "destination": "b"})
        self.files.writable = False
        for operation, args in (("unlink", {"path": "b"}), ("open", {"path": "b", "mode": "w"}),
                                ("open", {"path": "b", "mode": "r", "truncate": True})):
            with self.subTest(operation=operation), self.assertRaises(OSError):
                self.files.dispatch(operation, args)
        self.assertEqual((self.export / "b").read_text(), "hello")

    def test_recycle_lives_on_client_and_can_be_restored(self):
        (self.export / "sample").write_text("recover me")
        record = self.files.dispatch("recycle", {"path": "sample"})
        self.assertFalse((self.export / "sample").exists())
        result = self.files.dispatch("recycle_list", {})
        self.assertEqual(result["total"], 1)
        self.assertTrue((self.export / ".openkapsel" / "recycle").is_dir())
        self.files.dispatch("recycle_restore", {"recycle_id": record["recycle_id"]})
        self.assertEqual((self.export / "sample").read_text(), "recover me")
        record = self.files.dispatch("recycle", {"path": "sample"})
        self.assertTrue(self.files.dispatch("recycle_purge", {"recycle_id": record["recycle_id"]})["purged"])
        self.assertEqual(self.files.dispatch("recycle_list", {})["total"], 0)

    def test_proxy_schemes_build_preconnected_target_tunnel(self):
        self.assertEqual({"http_no_proxy": ["*"]}, proxy_options(None))
        cases = (
            ("socks4", "socks4", False),
            ("socks4a", "socks4", True),
            ("socks5", "socks5", False),
            ("socks5h", "socks5", True),
            ("http", "http", False),
            ("https", "https", False),
        )
        for scheme, expected_type, remote_dns in cases:
            with self.subTest(scheme=scheme):
                tunnel = object()
                wrapped = object()
                with patch(
                    "openkapsel.client.connect_proxy_tunnel", return_value=tunnel
                ) as connect, patch(
                    "openkapsel.client.wrap_tls_stream", return_value=wrapped
                ) as wrap_tls:
                    options = proxy_options(
                        f"{scheme}://user:secret@proxy.example:21080",
                        target_url="wss://server.example/mapping",
                        timeout=17,
                    )
                proxy = connect.call_args.args[0]
                self.assertEqual(expected_type, proxy.type)
                self.assertEqual(remote_dns, proxy.remote_dns)
                self.assertEqual(("server.example", 443), connect.call_args.args[1:])
                self.assertEqual(17.0, connect.call_args.kwargs["timeout"])
                wrap_tls.assert_called_once_with(
                    tunnel, server_hostname="server.example", timeout=17.0
                )
                self.assertIs(options["socket"], wrapped)
                self.assertEqual(0, options["redirect_limit"])
                self.assertNotIn("secret", repr(proxy))
                self.assertNotIn("secret", repr(options))
        with self.assertRaises(ValueError):
            proxy_options("ftp://127.0.0.1:1")

    def test_https_proxy_tunnel_handles_outer_tls_and_connect(self):
        class FakeSocket:
            def __init__(self, response=b""):
                self.response = bytearray(response)
                self.sent = bytearray()
                self.timeout = None
                self.closed = False

            def settimeout(self, value):
                self.timeout = value

            def gettimeout(self):
                return self.timeout

            def sendall(self, data):
                self.sent.extend(data)

            def recv(self, size):
                if not self.response:
                    return b""
                data = bytes(self.response[:size])
                del self.response[:size]
                return data

            def close(self):
                self.closed = True

        raw = FakeSocket()
        outer = FakeSocket(b"HTTP/1.1 200 Connection established\r\n\r\n")
        proxy_context = Mock()
        proxy_context.wrap_socket.return_value = outer
        proxy = ProxyConfig(
            type="https", host="proxy.internal", port=8443,
            username="proxy-user", password="proxy-secret",
            ca_file="/tmp/proxy-ca.pem", tls_server_name="proxy.example",
        )
        with patch(
            "openkapsel.network.proxy.socket.create_connection", return_value=raw
        ) as create_connection, patch(
            "openkapsel.network.proxy.ssl.create_default_context",
            return_value=proxy_context,
        ) as create_ctx:
            result = connect_proxy_tunnel(
                proxy, "server.example", 8443, timeout=23
            )
        self.assertIs(result, outer)
        create_connection.assert_called_once_with(("proxy.internal", 8443), timeout=23)
        create_ctx.assert_called_once_with(cafile="/tmp/proxy-ca.pem")
        proxy_context.wrap_socket.assert_called_once_with(
            raw, server_hostname="proxy.example"
        )
        request = bytes(outer.sent).decode("ascii")
        self.assertIn("CONNECT server.example:8443 HTTP/1.1\r\n", request)
        expected_auth = base64.b64encode(b"proxy-user:proxy-secret").decode("ascii")
        self.assertIn("Proxy-Authorization: Basic " + expected_auth, request)

    def test_tls_over_tls_stream_drives_memory_bio_handshake_and_io(self):
        class OuterSocket:
            def __init__(self):
                self.timeout = None
                self.incoming = bytearray(b"server-handshake")
                self.sent = bytearray()

            def settimeout(self, value):
                self.timeout = value

            def gettimeout(self):
                return self.timeout

            def recv(self, size):
                data = bytes(self.incoming[:size])
                del self.incoming[:size]
                return data

            def sendall(self, data):
                self.sent.extend(data)

            def fileno(self):
                return 10

            def shutdown(self, how):
                self.shutdown_how = how

            def close(self):
                self.closed = True

            def getpeername(self):
                return ("proxy.example", 443)

            def getsockname(self):
                return ("127.0.0.1", 50000)

        class FakeSSLObject:
            def __init__(self, incoming, outgoing):
                self.incoming = incoming
                self.outgoing = outgoing
                self.handshakes = 0

            def do_handshake(self):
                self.handshakes += 1
                if self.handshakes == 1:
                    self.outgoing.write(b"client-handshake")
                    raise ssl.SSLWantReadError(ssl.SSL_ERROR_WANT_READ, "want read")
                self.asserted_handshake = self.incoming.read() == b"server-handshake"

            def write(self, data):
                data = bytes(data)
                self.outgoing.write(b"tls:" + data)
                return len(data)

            def read(self, size):
                return b"plain-data"[:size]

        class FakeContext:
            def wrap_bio(self, *, incoming, outgoing, server_hostname):
                self.server_hostname = server_hostname
                self.sslobj = FakeSSLObject(incoming, outgoing)
                return self.sslobj

        outer = OuterSocket()
        context = FakeContext()
        stream = TLSOverTLSStream(outer, context, "server.example", 19)
        self.assertEqual("server.example", context.server_hostname)
        self.assertTrue(context.sslobj.asserted_handshake)
        self.assertEqual(b"client-handshake", bytes(outer.sent))
        self.assertEqual(19, stream.gettimeout())
        self.assertEqual(3, stream.send(b"abc"))
        self.assertEqual(b"client-handshaketls:abc", bytes(outer.sent))
        self.assertEqual(b"plain", stream.recv(5))

    def test_shell_private_scan_does_not_walk_remote_exports(self):
        from openkapsel.execution.shell_execution import sandbox_hidden_paths
        remote = self.export / "remote"
        remote.mkdir()
        (remote / "project").mkdir()
        (remote / "project" / ".openkapsel").mkdir()
        # Fail loudly if either the pattern scanner or the later Shell
        # traversal enters the remote export. A mere absence in the result
        # cannot prove the remote filesystem was not scanned.
        real_scandir = os.scandir
        def guarded_scandir(path):
            candidate = Path(path)
            if candidate == remote or remote in candidate.parents:
                raise AssertionError("remote Mapping export must not be scanned")
            return real_scandir(path)
        with patch("os.scandir", side_effect=guarded_scandir):
            hidden = sandbox_hidden_paths(self.export, mapping_roots=(remote,))
        self.assertEqual(hidden, (self.export / ".openkapsel",))
        self.assertTrue((self.export / ".openkapsel").is_dir())

    def test_execution_requires_explicit_policy_and_no_sandbox_fallback(self):
        tasks = ClientTasks(self.files)
        with self.assertRaises(OSError):
            tasks.dispatch("task_start", {"task_id": "a" * 24, "argv": [sys.executable, "-V"]})
        with patch("shutil.which", return_value=None), self.assertRaises(ValueError):
            ClientTasks(self.files, enabled=True)

    def test_native_task_output_is_bounded_and_retrievable(self):
        tasks = ClientTasks(self.files, enabled=True, sandbox=False)
        args = {"task_id": "a" * 24, "argv": [sys.executable, "-c", "print('from-client')"], "cwd": "."}
        try:
            first = tasks.dispatch("task_start", args)
            self.assertEqual(first["location"], "client")
            self.assertEqual(tasks.dispatch("task_start", args)["task_id"], first["task_id"])
            for _ in range(100):
                result = tasks.dispatch("task_get", {"task_id": first["task_id"]})
                if result["finished_at"]:
                    break
                time.sleep(.02)
            self.assertEqual(result["exit_code"], 0)
            self.assertIn(b"from-client", base64.b64decode(result["output"]))
        finally:
            tasks.close()

    def test_offline_and_stale_handles_fail_closed(self):
        workspace = self.root / "workspaces"
        workspace.mkdir()
        (workspace / "project").mkdir()
        manager = MappingManager(workspace, self.root / "state")
        row, _ = manager.store.create("project", "laptop")
        with patch("openkapsel.mapping.mapping_manager.time.sleep") as sleep:
            with self.assertRaises(OSError) as error:
                manager.call(row["id"], "stat", {"path": "."})
        self.assertEqual(error.exception.errno, errno.EHOSTDOWN)
        sleep.assert_called_once_with(5.0)
        class Session:
            generation = "new"
            closed = False
            ready = True
        manager.sessions[row["id"]] = Session()
        with self.assertRaises(OSError) as error:
            manager.call(row["id"], "read", {"handle": "old:1", "size": 1})
        self.assertEqual(error.exception.errno, errno.ESTALE)

    def test_readonly_generic_rpc_retries_after_transport_disconnect(self):
        workspace = self.root / "workspaces"
        (workspace / "project").mkdir(parents=True)
        manager = MappingManager(workspace, self.root / "state")
        row, _ = manager.store.create("project", "laptop")
        capabilities = {"rpc": {"vendor": {
            "state": "available",
            "version": 1,
            "operations": ["inspect"],
            "operation_specs": {"inspect": {"write": False, "execution": "sync"}},
        }}}
        first = _FakeMappingSession(
            capabilities=capabilities,
            error=MappingSessionDisconnected(
                errno.EHOSTDOWN,
                "mapping client disconnected",
                request_sent=True,
            ),
        )
        second = _FakeMappingSession(
            generation="reconnected",
            capabilities=capabilities,
            result={"status": 200, "body": {"ok": True}},
        )
        manager.sessions[row["id"]] = first

        def reconnect(delay):
            self.assertEqual(5.0, delay)
            manager.sessions[row["id"]] = second

        with patch("openkapsel.mapping.mapping_manager.time.sleep", side_effect=reconnect) as sleep:
            result = manager.call(row["id"], "rpc", {
                "family": "vendor",
                "operation": "inspect",
                "args": {},
            })
        self.assertEqual({"status": 200, "body": {"ok": True}}, result)
        self.assertEqual(1, first.calls)
        self.assertEqual(1, second.calls)
        sleep.assert_called_once_with(5.0)

    def test_mapping_rpc_disconnect_retries_only_once(self):
        workspace = self.root / "workspaces"
        (workspace / "project").mkdir(parents=True)
        manager = MappingManager(workspace, self.root / "state")
        row, _ = manager.store.create("project", "laptop")
        first = _FakeMappingSession(
            error=MappingSessionDisconnected(
                errno.EHOSTDOWN,
                "first disconnect",
                request_sent=True,
            ),
        )
        second = _FakeMappingSession(
            generation="reconnected",
            error=MappingSessionDisconnected(
                errno.EHOSTDOWN,
                "second disconnect",
                request_sent=True,
            ),
        )
        manager.sessions[row["id"]] = first

        def reconnect(delay):
            self.assertEqual(5.0, delay)
            manager.sessions[row["id"]] = second

        with patch("openkapsel.mapping.mapping_manager.time.sleep", side_effect=reconnect) as sleep:
            with self.assertRaises(MappingSessionDisconnected):
                manager.call(row["id"], "api_fs_stat", {"query": {"path": ["."]}})
        self.assertEqual(1, first.calls)
        self.assertEqual(1, second.calls)
        sleep.assert_called_once_with(5.0)

    def test_mapping_rpc_does_not_retry_client_errors_or_writes(self):
        workspace = self.root / "workspaces"
        (workspace / "project").mkdir(parents=True)
        manager = MappingManager(workspace, self.root / "state")
        row, _ = manager.store.create("project", "laptop", writable=True)

        client_error = _FakeMappingSession(
            error=OSError(errno.EHOSTDOWN, "client backend is unavailable"),
        )
        manager.sessions[row["id"]] = client_error
        with patch("openkapsel.mapping.mapping_manager.time.sleep") as sleep:
            with self.assertRaises(OSError) as raised:
                manager.call(row["id"], "api_fs_stat", {"query": {"path": ["."]}})
        self.assertEqual(errno.EHOSTDOWN, raised.exception.errno)
        self.assertEqual(1, client_error.calls)
        sleep.assert_not_called()

        write_disconnect = _FakeMappingSession(
            error=MappingSessionDisconnected(
                errno.EHOSTDOWN,
                "mapping client disconnected",
                request_sent=True,
            ),
        )
        manager.sessions[row["id"]] = write_disconnect
        with patch("openkapsel.mapping.mapping_manager.time.sleep") as sleep:
            with self.assertRaises(MappingSessionDisconnected):
                manager.call(row["id"], "api_fs_mutate", {"body": {"items": []}})
        self.assertEqual(1, write_disconnect.calls)
        sleep.assert_not_called()

    def test_preoffline_write_waits_once_then_sends_once(self):
        workspace = self.root / "workspaces"
        (workspace / "project").mkdir(parents=True)
        manager = MappingManager(workspace, self.root / "state")
        row, _ = manager.store.create("project", "laptop", writable=True)
        reconnected = _FakeMappingSession(
            generation="reconnected",
            result={"status": 200, "body": {"updated": True}},
        )

        def reconnect(delay):
            self.assertEqual(5.0, delay)
            manager.sessions[row["id"]] = reconnected

        with patch("openkapsel.mapping.mapping_manager.time.sleep", side_effect=reconnect) as sleep:
            result = manager.call(
                row["id"],
                "api_fs_mutate",
                {"body": {"items": [{"op": "file.create", "path": "a", "content": "x"}]}},
            )
        self.assertEqual({"status": 200, "body": {"updated": True}}, result)
        self.assertEqual(1, reconnected.calls)
        sleep.assert_called_once_with(5.0)

    def test_rename_preserves_identity_rejects_collisions_and_rolls_back(self):
        workspace = self.root / "workspaces"
        (workspace / "project").mkdir(parents=True)
        manager = MappingManager(workspace, self.root / "state")
        row, key = manager.store.create("project", "before", writable=True)
        original = workspace / "project" / "before"
        original.mkdir()
        with patch.object(manager, "mount"), patch.object(manager, "unmount"):
            changed = manager.rename(row["id"], "after")
            self.assertEqual(changed["id"], row["id"])
            self.assertEqual(manager.store.authenticate(row["id"], key)["name"], "after")
            self.assertFalse(original.exists())
            occupied = workspace / "project" / "occupied"
            occupied.mkdir()
            (occupied / "keep").write_text("unchanged")
            with self.assertRaises(FileExistsError):
                manager.rename(row["id"], "occupied")
            self.assertEqual((occupied / "keep").read_text(), "unchanged")
            with self.assertRaises(ValueError):
                manager.rename(row["id"], "../escape")
        with patch.object(manager, "unmount"), patch.object(manager.store, "update", side_effect=OSError("state update failed")):
            with self.assertRaises(OSError):
                manager.rename(row["id"], "failed")
        self.assertEqual(manager.store.authenticate(row["id"], key)["name"], "after")
        self.assertTrue((workspace / "project" / "after").is_dir())
        self.assertFalse((workspace / "project" / "failed").exists())

    def test_relocate_preserves_identity_credential_and_rolls_back(self):
        workspace = self.root / "workspaces"
        (workspace / "one").mkdir(parents=True)
        (workspace / "two").mkdir()
        manager = MappingManager(workspace, self.root / "state")
        row, key = manager.store.create("one", "laptop", writable=True)
        old_path = workspace / "one" / "laptop"
        old_path.mkdir()
        with patch.object(manager, "unmount"):
            changed = manager.relocate(row["id"], "two", "laptop")
        self.assertEqual(row["id"], changed["id"])
        self.assertEqual("two", changed["workspace"])
        self.assertEqual("laptop", changed["name"])
        self.assertEqual("two", manager.store.authenticate(row["id"], key)["workspace"])
        self.assertFalse(old_path.exists())
        self.assertTrue((workspace / "two" / "laptop").is_dir())

        blocker, _ = manager.store.create("one", row["id"])
        with patch.object(manager, "unmount"):
            with self.assertRaises(ValueError):
                manager.relocate(row["id"], "one", "laptop")
        self.assertFalse((workspace / "one" / "laptop").exists())
        manager.store.delete(blocker["id"])

        occupied = workspace / "one" / "occupied"
        occupied.mkdir()
        with self.assertRaises(FileExistsError):
            manager.relocate(row["id"], "one", "occupied")
        with self.assertRaises(ValueError):
            manager.relocate(row["id"], "missing", "laptop")

        with patch.object(manager, "unmount"), patch.object(manager.store, "update", side_effect=OSError("state update failed")):
            with self.assertRaises(OSError):
                manager.relocate(row["id"], "one", "rollback")
        current = manager.store.authenticate(row["id"], key)
        self.assertEqual("two", current["workspace"])
        self.assertEqual("laptop", current["name"])
        self.assertTrue((workspace / "two" / "laptop").is_dir())
        self.assertFalse((workspace / "one" / "rollback").exists())

    def test_task_deadline_covers_descendants_after_leader_exit(self):
        tasks = ClientTasks(self.files, enabled=True, sandbox=False, max_tasks=1)
        try:
            result = tasks.dispatch("task_start", {"task_id": "descendant-test", "timeout_seconds": .5,
                "argv": [sys.executable, "-c", "import os,time; pid=os.fork(); time.sleep(30) if pid == 0 else None"]})
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                result = tasks.dispatch("task_get", {"task_id": result["task_id"]})
                if result["finished_at"]:
                    break
                time.sleep(.02)
            self.assertIsNotNone(result["finished_at"])
            self.assertFalse(result["running"])
        finally:
            tasks.close()

    def test_host_helper_only_launches_fixed_unprivileged_worker(self):
        from openkapsel.mapping.mapping_host import HostMappingMounts
        from openkapsel.workspace.workspace_images import WorkspaceImageError
        root = self.root / "workspace"
        root.mkdir()
        parent = root / "project space"
        parent.mkdir()
        (parent / "laptop").mkdir()
        broker = self.root / "mapping-run"
        broker.mkdir()
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(str(broker / "broker.sock"))
        helper = HostMappingMounts(root, os.getuid(), os.getgid())
        request = {"action": "mapping_mount", "id": "a" * 24, "workspace": parent.name, "name": "laptop"}
        try:
            with patch.object(helper, "mounted", side_effect=[False, True]), patch.object(helper, "run") as run:
                self.assertTrue(helper.dispatch(request)["mounted"])
                argv = run.call_args.args[0]
                self.assertEqual(argv[argv.index("--uid") + 1], str(os.getuid()))
                self.assertIn("openkapsel.mapping.mapping_fuse", argv)
                self.assertNotIn("--working-directory", argv)
                self.assertIn("--property=WorkingDirectory=" + str(Path(__file__).resolve().parents[1]), argv)
                self.assertEqual(argv[-1], str(parent / "laptop"))
            for field, value in (("workspace", "../outside"), ("workspace", "/root"),
                                 ("id", "--evil"), ("name", "../outside"), ("action", "arbitrary")):
                with self.subTest(field=field, value=value), patch.object(helper, "run") as run:
                    with self.assertRaises(WorkspaceImageError):
                        helper.dispatch(dict(request, **{field: value}))
                    run.assert_not_called()
            # If a crashed worker leaves an orphan FUSE mount, detach it as
            # the mapping owner rather than issuing a privileged root umount.
            with patch.object(helper, "mounted", side_effect=[True, True, False]), \
                    patch.object(helper, "_fusermount", return_value="/usr/bin/fusermount3"), \
                    patch.object(helper, "run") as run:
                self.assertFalse(helper.dispatch(dict(request, action="mapping_unmount"))["mounted"])
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args_list[0].args[0], ["systemctl", "stop", "openkapsel-mapping-" + "a" * 24 + ".service"])
                fallback = run.call_args_list[1].args[0]
                self.assertEqual(fallback[:4], ["systemd-run", "--quiet", "--wait", "--collect"])
                self.assertEqual(fallback[fallback.index("--uid") + 1], str(os.getuid()))
                self.assertEqual(fallback[fallback.index("--gid") + 1], str(os.getgid()))
                self.assertIn("--property=PrivateMounts=no", fallback)
                self.assertEqual(fallback[-3:], ["/usr/bin/fusermount3", "-uz", str(parent / "laptop")])
                self.assertNotIn("umount", fallback)
            with patch.object(helper, "mounted", side_effect=[True, True, True]), \
                    patch.object(helper, "_fusermount", return_value="/usr/bin/fusermount3"), \
                    patch.object(helper, "run"):
                with self.assertRaisesRegex(WorkspaceImageError, "owner unmount could not detach"):
                    helper.dispatch(dict(request, action="mapping_unmount"))
        finally:
            sock.close()


class MappingTransportTests(unittest.TestCase):
    def test_real_websocket_client_roundtrip(self):
        self._roundtrip(False)
        self._roundtrip(True)

    def _roundtrip(self, writable):
        try:
            import websocket
        except ImportError:
            self.skipTest("install client extras for transport integration tests")
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "hello.txt").write_text("hello")
            connected = threading.Event()
            sessions = []
            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    session = ProviderSession(self)
                    sessions.append(session)
                    session.run(connected.set)
                def log_message(self, *args):
                    pass
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            client = threading.Thread(target=run_once, args=({"url": f"ws://127.0.0.1:{server.server_port}/provider",
                                                              "token": "testing", "root": directory,
                                                              "writable": writable, "allow_exec": writable},), daemon=True)
            client.start()
            try:
                self.assertTrue(connected.wait(5))
                result = sessions[0].call("stat", {"path": "hello.txt"})
                self.assertEqual(result["st_size"], 5)
                result = sessions[0].call("list", {"path": "."})
                self.assertEqual(result["names"], ["hello.txt"])
                with self.assertRaises(OSError) as error:
                    sessions[0].call("task_get", {"task_id": "bad"})
                self.assertEqual(errno.EINVAL, error.exception.errno)
                self.assertEqual("invalid task id", error.exception.strerror)
                self.assertNotIn("file_api", sessions[0].capabilities)
                self.assertNotIn("git_api", sessions[0].capabilities)
                self.assertEqual(sessions[0].capabilities["rpc"]["file"]["state"], "available")
                self.assertEqual(sessions[0].capabilities["rpc"]["git"]["state"], "available")
                self.assertEqual(sessions[0].capabilities["rpc"]["archive"]["state"], "available")
                self.assertFalse(sessions[0].capabilities["rpc"]["archive"]["read_only"])
                self.assertIn("archive", sessions[0].capabilities["rpc"]["archive"]["description"].lower())
                archive_specs = sessions[0].capabilities["rpc"]["archive"]["operation_specs"]
                self.assertEqual(
                    ["path", "member"],
                    archive_specs["read"]["input_schema"]["required"],
                )
                self.assertFalse(archive_specs["read"]["write"])
                self.assertEqual("sync", archive_specs["read"]["execution"])
                self.assertTrue(archive_specs["create"]["write"])
                self.assertEqual("task", archive_specs["create"]["execution"])
                result = sessions[0].call("api_fs_stat", {"query": {"path": ["hello.txt"], "fields": ["sha256,size"]}, "display_root": "/workspace/client"})
                self.assertEqual(result["status"], 200)
                self.assertEqual(result["body"]["size"], 5)
                self.assertEqual(result["body"]["path"], "/workspace/client/hello.txt")
                self.assertEqual(len(result["body"]["sha256"]), 64)
                result = sessions[0].call("api_fs_read_files", {"body": {"paths": ["missing"]}})
                self.assertEqual(result["status"], 207)
                self.assertEqual(result["body"]["items"][0]["status"], 404)
                import shutil
                if shutil.which("git"):
                    from tests.test_git_operations import make_repo
                    repo = Path(directory) / "repo"
                    repo.mkdir()
                    make_repo(repo)
                    result = sessions[0].call("rpc", {
                        "family": "git",
                        "operation": "log",
                        "args": {"cwd": "repo", "options": {"limit": 1}},
                    })
                    self.assertEqual(200, result["status"], result)
                    result = result["body"]
                    self.assertFalse(result["running"], result)
                    self.assertEqual(0, result["exit_code"], result)
                    self.assertIn("Initial fixture", result["output"])
                if not writable:
                    with self.assertRaises(OSError):
                        sessions[0].call("api_fs_mutate", {"body": {"items": [
                            {"op": "file.create", "path": "no-write", "content": "no"},
                        ]}})
                    self.assertFalse((Path(directory) / "no-write").exists())
            finally:
                for session in sessions:
                    session.close()
                client.join(5)
                server.shutdown()
                server.server_close()
                thread.join(5)


@unittest.skipIf(os.name == "nt", "server-side transfers require Linux/POSIX")
class FileTransferTests(unittest.TestCase):
    def test_copy_move_and_no_overwrite(self):
        from openkapsel.files.recycle import RecycleBin
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory).resolve() / "project"
            scope.mkdir()
            source = scope / "source"
            source.mkdir()
            (source / "file").write_bytes(b"a" * 400000)
            mappings = MappingManager(scope.parent, scope.parent / "state")
            transfers = FileTransferManager(scope.parent / "transfers", mappings, RecycleBin, threading.BoundedSemaphore(2))
            try:
                result = transfers.start(source, scope / "copy", scope)
                job = transfers.get(result["id"], scope)
                job["thread"].join(5)
                self.assertEqual(job["state"], "completed", job["error"])
                self.assertEqual((scope / "copy" / "file").read_bytes(), b"a" * 400000)
                moved = transfers.start(source, scope / "moved", scope, move=True)
                job = transfers.get(moved["id"], scope)
                job["thread"].join(5)
                self.assertEqual(job["state"], "completed", job["error"])
                self.assertFalse(source.exists())
                self.assertEqual(RecycleBin(scope).list_items(0, 10)[1], 1)
                conflict = transfers.start(scope / "moved", scope / "copy", scope)
                job = transfers.get(conflict["id"], scope)
                job["thread"].join(5)
                self.assertEqual(job["state"], "interrupted")
                self.assertEqual((scope / "copy" / "file").read_bytes(), b"a" * 400000)
            finally:
                transfers.close()

    def test_resume_after_cancel_and_detect_changed_source(self):
        from openkapsel.files.recycle import RecycleBin
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory).resolve() / "project"
            scope.mkdir()
            (scope / "source").write_bytes(b"x" * 300000)
            mappings = MappingManager(scope.parent, scope.parent / "state")
            transfers = FileTransferManager(scope.parent / "transfers", mappings, RecycleBin, threading.BoundedSemaphore(2))
            original = transfers._copy_file
            def interrupt(job, *args):
                job["cancel"].set()
                return original(job, *args)
            with patch.object(transfers, "_copy_file", side_effect=interrupt):
                result = transfers.start(scope / "source", scope / "copy", scope)
                job = transfers.get(result["id"], scope)
                job["thread"].join(5)
            self.assertEqual(job["state"], "cancelled")
            transfers.resume(job)
            job["thread"].join(5)
            self.assertEqual(job["state"], "completed", job["error"])
            self.assertEqual((scope / "copy").read_bytes(), b"x" * 300000)
            transfers.close()

    def test_path_is_mounted_reads_mountinfo_without_ismount_stat(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_mountinfo = Path(directory) / "mountinfo"
            target = Path("/var/lib/openkapsel/workspace/demo/my map")
            fake_mountinfo.write_text(
                r"42 1 0:55 / /var/lib/openkapsel/workspace/demo/my\040map rw - fuse.openkapsel openkapsel-x rw" + "\n",
                encoding="utf-8",
            )
            real_path = Path
            def fake_path_factory(arg):
                if arg == "/proc/self/mountinfo":
                    return fake_mountinfo
                return real_path(arg)
            with patch("openkapsel.mapping.mapping_manager.Path", side_effect=fake_path_factory),                  patch("openkapsel.mapping.mapping_manager.os.path.ismount", side_effect=AssertionError("must not stat FUSE")):
                self.assertTrue(MappingManager._path_is_mounted(target))
                self.assertFalse(MappingManager._path_is_mounted(Path("/var/lib/openkapsel/workspace/demo/other")))

    def test_validated_path_grants_skips_mapping_roots(self):
        from types import SimpleNamespace
        from openkapsel.auth.tokens import PathGrant
        from openkapsel.execution.shell_execution import validated_path_grants
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory).resolve() / "project"
            scope.mkdir()
            (scope / "secret.txt").write_text("SECRET=1\n", encoding="utf-8")
            mapped = scope / "remote"
            mapped.mkdir()
            (mapped / "secret.txt").write_text("REMOTE=1\n", encoding="utf-8")
            fake = SimpleNamespace(
                can_write=True,
                allowed_paths=(PathGrant("*/secret.txt", access="ro"),),
            )
            grants = validated_path_grants(fake, scope, mapping_roots=(mapped,))
            paths = {g.path for g in grants}
            self.assertIn(str(scope / "secret.txt"), paths)
            self.assertNotIn(str(mapped / "secret.txt"), paths)

    def test_resolve_shell_cwd_uses_mapping_rpc_and_fails_fast_offline(self):
        import errno as _errno
        import stat as _stat
        from types import SimpleNamespace
        from openkapsel.errors import ApiError
        from openkapsel.execution.shell_execution import resolve_shell_cwd
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            scope = root / "project"
            scope.mkdir()
            mappings = MappingManager(root, root / "state")
            row, _ = mappings.store.create("project", "laptop", writable=True)
            fake_record = SimpleNamespace(can_write=True, allowed_paths=())

            from openkapsel.execution.shell_execution import SHELL_CWD_STAT_TIMEOUT_SECONDS
            calls = []
            def ok_call(mid, op, args, *, retry=True, timeout_seconds=None):
                calls.append((mid, op, args, retry, timeout_seconds))
                return {"st_mode": _stat.S_IFDIR | 0o755}

            with patch.object(mappings, "call", side_effect=ok_call):
                resolved = resolve_shell_cwd(scope, fake_record, "laptop/sub", mappings=mappings)
            self.assertEqual(scope / "laptop" / "sub", resolved)
            self.assertEqual(
                [(row["id"], "stat", {"path": "sub"}, False, SHELL_CWD_STAT_TIMEOUT_SECONDS)],
                calls,
            )

            with patch.object(mappings, "call", side_effect=OSError(_errno.EHOSTDOWN, "mapping client is offline")):
                with self.assertRaises(ApiError) as ctx:
                    resolve_shell_cwd(scope, fake_record, "laptop/sub", mappings=mappings)
            self.assertEqual(503, ctx.exception.status)
            self.assertEqual("mapping_unavailable", ctx.exception.code)

    def test_fuse_remote_filesystem_handle_allocation_is_thread_safe(self):
        from openkapsel.mapping.mapping_fuse import RemoteFilesystem
        fs = RemoteFilesystem("/tmp/unused.sock", "a" * 24)
        allocated = []
        lock = threading.Lock()
        with patch.object(fs, "rpc", side_effect=lambda op, **kw: f"remote-{kw.get('path')}"):
            def worker(idx):
                fh = fs.open(f"/f{idx}", os.O_RDONLY)
                with lock:
                    allocated.append(fh)
            threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(5)
        self.assertEqual(20, len(set(allocated)))

    def test_accept_replaces_stale_session_and_rejects_live_session(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "project").mkdir()
            mappings = MappingManager(root, root / "state")
            row, secret = mappings.store.create("project", "laptop", writable=True)
            handler = SimpleNamespace(headers={"Authorization": "Bearer " + secret})

            class FakeSession:
                def __init__(self, alive):
                    self.closed = False
                    self.alive = alive
                    self.ran = False
                    self.probed = False
                def probe_alive(self, timeout=2.0):
                    self.probed = True
                    return self.alive
                def close(self):
                    self.closed = True
                def run(self, on_seen):
                    self.ran = True

            # Case 1: genuinely live existing session -> reject duplicate
            live = FakeSession(alive=True)
            mappings.sessions[row["id"]] = live
            with self.assertRaisesRegex(ValueError, "active provider"):
                mappings.accept(handler, row)
            self.assertTrue(live.probed)
            self.assertFalse(live.closed)

            # Case 2: stale / half-open existing session -> close and replace
            stale = FakeSession(alive=False)
            mappings.sessions[row["id"]] = stale
            mappings._full_approvals[row["id"]] = (stale, time.monotonic() + 60)
            replacement = FakeSession(alive=True)
            with patch("openkapsel.mapping.mapping_manager.ProviderSession", return_value=replacement):
                mappings.accept(handler, row)
            self.assertTrue(stale.probed)
            self.assertTrue(stale.closed)
            self.assertTrue(replacement.ran)
            self.assertNotIn(row["id"], mappings._full_approvals)

    def test_provider_session_per_call_timeout_and_probe_timeout(self):
        import errno as _errno
        from openkapsel.mapping.mapping_transport import ProviderSession

        class DummyWS:
            def send(self, event):
                return b"frame"

        class DummySocket:
            def sendall(self, data):
                pass
            def shutdown(self, how):
                pass

        session = ProviderSession.__new__(ProviderSession)
        session.socket = DummySocket()
        session.ws = DummyWS()
        session.lock = threading.RLock()
        session.pending = {}
        session._pong_waiters = {}
        session.slots = threading.BoundedSemaphore(4)
        session.closed = False
        session.ready = True
        session.rpc_timeout_seconds = 90.0

        start = time.monotonic()
        with self.assertRaises(OSError) as ctx:
            session.call("stat", {"path": "."}, timeout_seconds=0.15)
        elapsed = time.monotonic() - start
        self.assertEqual(_errno.ETIMEDOUT, ctx.exception.errno)
        self.assertLess(elapsed, 2.0)

        start = time.monotonic()
        alive = session.probe_alive(timeout=0.15)
        elapsed = time.monotonic() - start
        self.assertFalse(alive)
        self.assertLess(elapsed, 2.0)
        self.assertEqual({}, session._pong_waiters)
