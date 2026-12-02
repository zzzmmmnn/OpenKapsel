from __future__ import annotations

import base64
import contextlib
import dataclasses
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import socket
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from openkapsel.api.mcp import PUBLIC_SERVER_VERSION
from openkapsel.auth.security import (
    hash_password,
    password_hash_needs_upgrade,
    verify_password,
)
from openkapsel.execution.cgroups import TokenCgroupManager
from openkapsel.server import (
    AdminLoginLimiter,
    ApiError,
    ServerConfig,
    TaskRegistry,
    WorkspaceRequestHandler,
    create_server,
)
from openkapsel.auth.tokens import PathGrant, TokenStore
from openkapsel.contract import (
    mutation_item_example,
    mutation_item_schema,
    mutation_operation_contracts,
    path_schema,
    text_encoding_schema,
)
from openkapsel.execution.tasks import BoundedOutput, _injected_file_descriptor
from openkapsel.files.uploads import UploadRegistry
from openkapsel.workspace.workspace_images import WorkspaceImage


def discovery_operation(
    payload: dict,
    family_name: str,
    operation_name: str,
) -> dict:
    defaults = payload.get("endpoint_defaults", {})
    family = payload["endpoints"][family_name]
    operation = family["operations"][operation_name]
    resolved = {
        "available": defaults.get("available", True),
        "required_capability": defaults.get("required_capability", "token"),
    }
    for source in (family, operation):
        for key in ("available", "required_capability"):
            if key in source:
                resolved[key] = source[key]
    resolved.update(operation)
    return resolved


class WorkspaceServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name) / "workspace"
        self.root.mkdir()
        (self.root / "project").mkdir()
        (self.root / "project" / "hello.txt").write_text("hello world\nsecond line\n", encoding="utf-8")
        self.config_path = Path(self.temp.name) / "config.json"
        admin_hash = hash_password("correct-horse-battery")
        self.config_path.write_text(
            json.dumps(
                {
                    "admin": {
                        "username": "admin",
                        "password_hash": admin_hash,
                    }
                }
            ),
            encoding="utf-8",
        )
        self.config_path.chmod(0o600)
        self.fake_bwrap = Path(self.temp.name) / "fake-bwrap"
        self.fake_bwrap.write_text(
            "#!/bin/sh\n"
            "sandbox_cwd=/\n"
            "while [ \"$#\" -gt 0 ]; do\n"
            "  case \"$1\" in\n"
            "    --bind|--ro-bind) shift 3 ;;\n"
            "    --dev|--proc|--tmpfs|--cap-drop|--dir) shift 2 ;;\n"
            "    --symlink|--file) shift 3 ;;\n"
            "    --setenv) export \"$2=$3\"; shift 3 ;;\n"
            "    --chdir) sandbox_cwd=$2; shift 2 ;;\n"
            "    --) shift; break ;;\n"
            "    *) shift ;;\n"
            "  esac\n"
            "done\n"
            "cd \"$sandbox_cwd\" || exit $?\n"
            "exec \"$@\"\n",
            encoding="utf-8",
        )
        self.fake_bwrap.chmod(0o700)
        self.fake_rootlesskit = Path(self.temp.name) / "fake-rootlesskit"
        self.fake_rootlesskit.write_text(
            "#!/bin/sh\n"
            "while [ \"$#\" -gt 0 ]; do\n"
            "  case \"$1\" in\n"
            "    --) shift; break ;;\n"
            "    --*) shift ;;\n"
            "    *) break ;;\n"
            "  esac\n"
            "done\n"
            "exec \"$@\"\n",
            encoding="utf-8",
        )
        self.fake_rootlesskit.chmod(0o700)
        config = ServerConfig(
            root=self.root,
            token="test-token",
            name="Test Workspace",
            max_task_output_bytes=1024 * 1024,
            token_data_file=Path(self.temp.name) / "tokens.json",
            admin_username="admin",
            admin_password_hash=admin_hash,
            public_base_url="https://ws.example.test",
            preview_base_url="https://preview.ws.example.test",
            url_base_path="/kapsel",
            config_file=self.config_path,
            bubblewrap_path=self.fake_bwrap,
            rootlesskit_path=self.fake_rootlesskit,
            max_concurrent_shell_tasks=3,
            max_concurrent_shell_tasks_per_token=2,
            max_sse_streams=2,
            max_sse_streams_per_token=1,
            max_sse_duration_seconds=0.2,
            mcp_binary_chunk_bytes=128 * 1024,
        )
        self.server = create_server("127.0.0.1", 0, config)
        self.server.tokens.update("test-token", can_preview=True)
        self._test_plan_ids: dict[str, int] = {}
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def request(self, method: str, path: str, body: dict | None = None):
        encoded = None
        headers = {}
        if body is not None:
            encoded = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        status, raw, _ = self.raw_request(method, path, encoded, headers)
        return status, json.loads(raw.decode("utf-8"))

    def _ensure_test_plan(self, token: str) -> int:
        existing = self._test_plan_ids.get(token)
        if existing is not None:
            return existing
        record = self.server.tokens.get(token)
        plan_id = self.server.context_for(
            (self.server.config.root / record.path_prefix).resolve()
        ).add(
            "plan",
            "Test operation root plan",
            taskname="test-task",
            actor_id=record.actor_id,
        )
        self._test_plan_ids[token] = plan_id
        return plan_id

    def _new_test_conversation(self, record, label: str = "test conversation") -> dict:
        store = self.server.context_for(
            (self.server.config.root / record.path_prefix).resolve()
        )
        return store.create_conversation(
            store.conversation_query()[2],
            [
                {"role": "user", "content": f"User starts {label}."},
                {"role": "ai", "content": f"AI acknowledges {label}."},
            ],
        )

    @staticmethod
    def _conversation_plan_fields(conversation: dict, content: str) -> dict:
        return {
            "conversation_id": conversation["conversation_id"],
            "writer_nonce": conversation["writer_nonce"],
            "conversation_entries": [{"role": "ai", "content": content}],
        }

    def raw_request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        *,
        authorize: bool = True,
    ):
        request_headers = dict(headers or {})
        route_path = path.split("?", 1)[0]
        if authorize and "Authorization" not in request_headers and path.startswith("/kapsel/mcp-connect/"):
            cid = path.split("/")[3]
            request_headers["Authorization"] = "Bearer " + self.server.static_mcp.get(cid)["secret"]
        if (
            method in {"POST", "PUT", "PATCH", "DELETE"}
            and (
                route_path.startswith("/kapsel/w/")
                or (route_path.startswith("/kapsel/mcp-connect/") and "/transfer/" in route_path)
            )
            and not route_path.endswith("/mcp")
            and "/context" not in route_path
        ):
            record = None
            if route_path.startswith("/kapsel/w/"):
                read_token = route_path.split("/", 4)[3]
                try:
                    record = self.server.tokens.get(read_token)
                except KeyError:
                    pass
            else:
                connection = self.server.static_mcp.get(route_path.split("/")[3])
                record = self.server.tokens.get_by_app_id(connection["app_id"])
            if record is not None:
                request_headers.setdefault(
                    "OpenKapsel-Plan-Id",
                    str(self._ensure_test_plan(record.token)),
                )
            request_headers.setdefault("OpenKapsel-Taskname", "test-task")
            request_headers.setdefault("OpenKapsel-Message", "test operation")
        if authorize and "Authorization" not in request_headers and path.startswith("/kapsel/w/"):
            read_token = path.split("?", 1)[0].split("/", 4)[3]
            try:
                record = self.server.tokens.get(read_token)
            except KeyError:
                pass
            else:
                request_headers["Authorization"] = f"Bearer {record.control_token}"
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        payload = response.read()
        status = response.status
        response_headers = dict(response.getheaders())
        connection.close()
        return status, payload, response_headers

    def endpoint(self, suffix: str = "") -> str:
        return f"/kapsel/w/test-token{suffix}"

    def signed_envelope_path(
        self,
        req: str,
        http_method: str,
        *,
        nonce: str,
        query: list[tuple[str, str]] | None = None,
        body: dict | None = None,
        timestamp: int | None = None,
        token: str = "test-token",
    ) -> str:
        pairs: list[tuple[str, str]] = [
            ("req", req),
            ("timestamp", str(int(time.time()) if timestamp is None else timestamp)),
            ("nonce", nonce),
        ]
        pairs.extend(query or [])
        if body is not None:
            pairs.append(
                (
                    "body",
                    json.dumps(body, ensure_ascii=False, separators=(",", ":")),
                )
            )
        pairs.append(("http_method", http_method))
        signed_query = urlencode(pairs)
        control_token = self.server.tokens.get(token).control_token
        signature = base64.urlsafe_b64encode(
            hmac.digest(
                control_token.encode("utf-8"),
                signed_query.encode("utf-8"),
                "sha256",
            )
        ).rstrip(b"=").decode("ascii")
        return f"/kapsel/w/{token}?{signed_query}&signature={signature}"

    def native_signed_path(
        self, method: str, req: str, body: bytes = b"", *, nonce: str,
        query: list[tuple[str, str]] | None = None, token: str = "test-token",
        legacy_body_hash: bool = False,
    ) -> str:
        pairs = [("req", req), ("timestamp", str(int(time.time()))), ("nonce", nonce)]
        pairs.extend(query or [])
        raw_query = urlencode(pairs)
        signed_bytes = method.encode("ascii") + b"/" + raw_query.encode("ascii")
        if legacy_body_hash:
            signed_bytes += b"\n" + hashlib.sha256(body).hexdigest().encode("ascii")
        key = self.server.tokens.get(token).control_token.encode("utf-8")
        signature = base64.urlsafe_b64encode(hmac.digest(key, signed_bytes, "sha256")).rstrip(b"=").decode("ascii")
        return f"/kapsel/w/{token}?{raw_query}&signature={signature}"

    def test_conversation_request_id_replays_via_rest_and_mcp(self) -> None:
        body = {
            "conversation_id": 0,
            "request_id": "conversation-replay-001",
            "entries": [
                {"role": "user", "content": "User asks to retry"},
                {"role": "ai", "content": "AI accepts the request"},
            ],
        }
        status, first = self.request("POST", self.endpoint("/conversation"), body)
        self.assertEqual(201, status, first)
        self.assertFalse(first["replayed"])
        status, again = self.request("POST", self.endpoint("/conversation"), body)
        self.assertEqual(200, status, again)
        self.assertTrue(again["replayed"])
        self.assertEqual(first["writer_nonce"], again["writer_nonce"])
        changed = {**body, "entries": [{"role": "user", "content": "changed"}, body["entries"][1]]}
        status, rejected = self.request("POST", self.endpoint("/conversation"), changed)
        self.assertEqual(409, status, rejected)
        self.assertEqual("context_request_conflict", rejected["error"]["code"])
        _, mcp_retry, _ = self.mcp_request(
            "test-token", 9701, "tools/call",
            {"name": "conversation_create", "arguments": body},
        )
        result = mcp_retry["result"]
        self.assertFalse(result["isError"], result)
        self.assertTrue(result["structuredContent"]["replayed"])
        self.assertEqual(first["writer_nonce"], result["structuredContent"]["writer_nonce"])

    def test_native_signed_post_binds_method_and_rejects_replay(self) -> None:
        entries = [
            {"role": "user", "content": "first"},
            {"role": "ai", "content": "second"},
        ]
        data = json.dumps({"conversation_id": 0, "entries": entries, "request_id": "post-retry"}).encode()
        url = self.native_signed_path("POST", "conversation", data, nonce="Na12Pb34")
        status, raw, headers = self.raw_request(
            "POST", url, data, {"Content-Type": "application/json"}, authorize=False
        )
        self.assertEqual(201, status, raw)
        created = json.loads(raw)
        self.assertFalse(created["replayed"])
        self.assertEqual("no-store", headers.get("Cache-Control"))
        replay_status, raw, _ = self.raw_request("POST", url, data, {"Content-Type": "application/json"}, authorize=False)
        self.assertEqual(409, replay_status, raw)
        self.assertEqual("signed_envelope_replay", json.loads(raw)["error"]["code"])
        retry_url = self.native_signed_path("POST", "conversation", data, nonce="Na12Pb35")
        retry_status, raw, _ = self.raw_request("POST", retry_url, data, {"Content-Type": "application/json"}, authorize=False)
        self.assertEqual(200, retry_status, raw)
        self.assertEqual(created["writer_nonce"], json.loads(raw)["writer_nonce"])
        # The legacy format that appends the body SHA256 is still accepted and still binds the body.
        legacy_url = self.native_signed_path("POST", "conversation", data, nonce="Na12Pb39", legacy_body_hash=True)
        legacy_status, raw, _ = self.raw_request("POST", legacy_url, data, {"Content-Type": "application/json"}, authorize=False)
        self.assertEqual(200, legacy_status, raw)
        altered = data.replace(b"first", b"other")
        legacy_url = self.native_signed_path("POST", "conversation", data, nonce="Na12Pb36", legacy_body_hash=True)
        tamper_status, raw, _ = self.raw_request("POST", legacy_url, altered, {"Content-Type": "application/json"}, authorize=False)
        self.assertEqual(401, tamper_status, raw)
        self.assertEqual("invalid_signed_signature", json.loads(raw)["error"]["code"])
        method_status, raw, _ = self.raw_request("DELETE", self.native_signed_path("POST", "conversation", data, nonce="Na12Pb37"), authorize=False)
        self.assertEqual(401, method_status, raw)
        self.assertEqual("invalid_signed_signature", json.loads(raw)["error"]["code"])
        expired_url = self.native_signed_path("POST", "conversation", data, nonce="Na12Pb38")
        wrong_method = expired_url.replace("&signature=", "&http_method=POST&signature=")
        bad_status, raw, _ = self.raw_request("POST", wrong_method, data, {"Content-Type": "application/json"}, authorize=False)
        self.assertEqual(400, bad_status, raw)

    def test_unsigned_native_req_routes_with_bearer_control(self) -> None:
        data = {
            "conversation_id": 0,
            "entries": [
                {"role": "user", "content": "plain query routed post"},
                {"role": "ai", "content": "plain query routed response"},
            ],
        }
        status, raw, _ = self.raw_request(
            "POST", self.endpoint("?req=conversation"), json.dumps(data).encode(),
            {"Content-Type": "application/json"}, authorize=True,
        )
        self.assertEqual(201, status, raw)
        forbidden, raw, _ = self.raw_request(
            "POST", self.endpoint("?req=conversation"), json.dumps(data).encode(),
            {"Content-Type": "application/json"}, authorize=False,
        )
        self.assertEqual(401, forbidden, raw)

    def test_native_signed_delete_and_large_post_body(self) -> None:
        # DELETE signs its real JSON body without an http_method query field.
        plan_id = self._ensure_test_plan("test-token")
        delete_body = b"{}"
        delete_url = self.native_signed_path("DELETE", "env", delete_body, nonce="De12Le34")
        headers = {"OpenKapsel-Plan-Id": str(plan_id), "OpenKapsel-Taskname": "native-signed", "OpenKapsel-Message": "clear test environment", "Content-Type": "application/json"}
        status, raw, _ = self.raw_request("DELETE", delete_url, delete_body, headers=headers, authorize=False)
        self.assertEqual(200, status, raw)
        conversation = self._new_test_conversation(self.server.tokens.get("test-token"), "big-post")
        item = {"op": "file.create", "path": "native-large.txt", "content": "z" * 80000}
        data = json.dumps({"items": [item], "plan_id": plan_id, "taskname": "native-signed", "message": "large HTTP body"}).encode()
        url = self.native_signed_path("POST", "fs/write/mutate", data, nonce="Po12St34")
        status, raw, _ = self.raw_request("POST", url, data, {"Content-Type": "application/json"}, authorize=False)
        self.assertEqual(200, status, raw)
        self.assertEqual("z" * 80000, (self.root / "native-large.txt").read_text())

    def test_native_signed_put_reads_verified_binary_body(self) -> None:
        plan_id = self._ensure_test_plan("test-token")
        body = b"\x00\xff\x10\x20" * 16000
        url = self.native_signed_path("PUT", "fs/content", body, nonce="Pu12Ta34", query=[("path", "native-signed-binary.bin")])
        headers = {
            "Content-Type": "application/octet-stream",
            "OpenKapsel-Plan-Id": str(plan_id),
            "OpenKapsel-Taskname": "binary-signed",
            "OpenKapsel-Message": "test signed binary body",
        }
        status, raw, _ = self.raw_request("PUT", url, body, headers, authorize=False)
        self.assertEqual(201, status, raw)
        self.assertEqual(body, (self.root / "native-signed-binary.bin").read_bytes())

    def test_each_entrance_sets_the_principal_exactly_once(self) -> None:
        from unittest import mock
        from openkapsel.server import WorkspaceRequestHandler

        original = WorkspaceRequestHandler._set_principal
        calls: list[tuple[str, bool]] = []

        def recording(handler, *args, **kwargs):
            calls.append((kwargs["method"], kwargs["control"]))
            return original(handler, *args, **kwargs)

        self.server.tokens.update("test-token", can_preview=True)
        plan_id = self._ensure_test_plan("test-token")
        body = b"principal-once"
        native_put = self.native_signed_path(
            "PUT", "fs/content", body, nonce="Once0002", query=[("path", "principal-once.bin")]
        )
        list_path = "/kapsel/w/test-token/fs/query/list?path=."
        cases = [
            ("url_token", False, lambda: self.raw_request("GET", list_path, authorize=False)),
            ("bearer_control", True, lambda: self.raw_request("GET", list_path)),
            ("signed_get", True, lambda: self.raw_request(
                "GET",
                self.signed_envelope_path("fs/query/list", "GET", nonce="Once0001", query=[("path", ".")]),
                authorize=False,
            )),
            ("signed_native", True, lambda: self.raw_request(
                "PUT", native_put, body,
                {
                    "Content-Type": "application/octet-stream",
                    "OpenKapsel-Plan-Id": str(plan_id),
                    "OpenKapsel-Taskname": "principal-once",
                    "OpenKapsel-Message": "principal set once",
                },
                authorize=False,
            )),
            ("preview", False, lambda: self.raw_preview_request("GET", "/")),
        ]
        with mock.patch.object(WorkspaceRequestHandler, "_set_principal", recording):
            for expected_method, expected_control, send in cases:
                calls.clear()
                status, raw, _ = send()
                with self.subTest(method=expected_method):
                    self.assertLess(status, 500, raw[:200])
                    self.assertEqual([(expected_method, expected_control)], calls)
            calls.clear()
            status, _, _ = self.raw_request(
                "GET", list_path, headers={"Authorization": "Bearer wrong-control-token"}, authorize=False
            )
            self.assertIn(status, {401, 403})
            self.assertEqual([], calls)
            calls.clear()
            _, response, _ = self.mcp_request("test-token", 9811, "tools/list", {})
            self.assertIn("result", response)
            self.assertTrue(calls)
            self.assertEqual({("static_mcp", True)}, set(calls))

    def test_native_signed_resumable_upload_streams_binary_chunks(self) -> None:
        # Only the legacy body-hash format buffers the body, so it alone is
        # capped at max_request_body_bytes; the current format streams.
        original_config = self.server.config
        self.server.config = dataclasses.replace(original_config, max_body_bytes=4000)
        self.addCleanup(setattr, self.server, "config", original_config)
        content = b"\x00\xff" * 3000
        create = json.dumps({"path": "project/native-chunked.bin", "size": len(content)}).encode()
        url = self.native_signed_path("POST", "upload/create", create, nonce="Up12Cr34")
        status, raw, _ = self.raw_request("POST", url, create, {"Content-Type": "application/json"}, authorize=False)
        self.assertEqual(201, status, raw)
        upload_id = json.loads(raw)["upload_id"]
        chunk_headers = {"Content-Type": "application/octet-stream"}
        offset = 0
        for index, chunk in enumerate((content[:5000], content[5000:])):
            url = self.native_signed_path("PATCH", f"upload/chunk/{upload_id}", chunk, nonce=f"Chunk00{index}")
            status, raw, _ = self.raw_request(
                "PATCH", url, chunk, {**chunk_headers, "Upload-Offset": str(offset)}, authorize=False
            )
            self.assertEqual(200, status, raw)
            offset += len(chunk)
        commit_url = self.native_signed_path("POST", f"upload/commit/{upload_id}", nonce="Up12Cm34")
        status, raw, _ = self.raw_request("POST", commit_url, b"", authorize=False)
        self.assertEqual(201, status, raw)
        self.assertEqual(content, (self.root / "project" / "native-chunked.bin").read_bytes())

        oversized = b"\x00" * 4001
        url = self.native_signed_path(
            "PATCH", f"upload/chunk/{upload_id}", oversized, nonce="Ov12Er34", legacy_body_hash=True
        )
        status, raw, _ = self.raw_request(
            "PATCH", url, oversized, {**chunk_headers, "Upload-Offset": "0"}, authorize=False
        )
        self.assertEqual(413, status, raw)
        self.assertEqual("body_too_large", json.loads(raw)["error"]["code"])

    def test_hmac_helper_accepts_target_up_to_128k_in_handler(self) -> None:
        from openkapsel.server_runtime.dispatch import RequestDispatchMixin, RESTRICTED_HTTP_HMAC_MAX_TARGET_BYTES
        self.assertEqual(131072, RESTRICTED_HTTP_HMAC_MAX_TARGET_BYTES)
        class Capture:
            def _send_json(self, status, data):
                self.result = status, data
        capture = Capture()
        RequestDispatchMixin._handle_restricted_http_hmac(capture, {"key": ["k"], "target": ["x" * 131072]})
        self.assertEqual(200, capture.result[0])
        with self.assertRaises(ApiError) as error:
            RequestDispatchMixin._handle_restricted_http_hmac(capture, {"key": ["k"], "target": ["x" * 131073]})
        self.assertEqual("restricted_http_hmac_target_too_large", error.exception.code)
        # A 40 KiB target also passes through the actual HTTP helper endpoint.
        short_url = self.endpoint("/restricted_http/hmac?" + urlencode({"key": "k", "target": "x" * 40000}))
        status, raw, _ = self.raw_request("GET", short_url, authorize=False)
        self.assertEqual(200, status, raw)

    def test_workspace_root_req_alias_routes_read_only_get(self) -> None:
        path = self.endpoint(
            "?" + urlencode({"req": "fs/query/list", "path": "project"})
        )
        status, raw, _ = self.raw_request("GET", path, authorize=False)
        self.assertEqual(HTTPStatus.OK, status, raw)
        payload = json.loads(raw.decode("utf-8"))
        self.assertIn("entries", payload)

        control_path = self.endpoint("?" + urlencode({"req": "memory"}))
        control_status, control_raw, _ = self.raw_request(
            "GET", control_path, authorize=False
        )
        self.assertEqual(HTTPStatus.UNAUTHORIZED, control_status, control_raw)
        control_payload = json.loads(control_raw.decode("utf-8"))
        self.assertEqual("control_token_required", control_payload["error"]["code"])

        discovery_status, discovery = self.request("GET", self.endpoint())
        self.assertEqual(HTTPStatus.OK, discovery_status)
        self.assertNotIn("transport", discovery["sections"])
        transport_ref = discovery["sections"]["restricted_http"]
        self.assertEqual("./discovery/restricted_http", transport_ref["url"])
        self.assertTrue(transport_ref["summary"].startswith("Only if your HTTP client cannot"))
        self.assertNotIn("signed_get_envelope", transport_ref)

        transport_status, transport_doc = self.request(
            "GET", self.endpoint("/discovery/restricted_http")
        )
        self.assertEqual(HTTPStatus.OK, transport_status)
        transport = transport_doc["restricted_http"]
        # The former section name keeps serving the same document.
        legacy_status, legacy_doc = self.request(
            "GET", self.endpoint("/discovery/transport")
        )
        self.assertEqual(HTTPStatus.OK, legacy_status)
        self.assertEqual(transport, legacy_doc["restricted_http"])
        self.assertTrue(transport["query_route"]["available"])
        signed = transport["signed_get_envelope"]
        self.assertEqual(
            ["req", "timestamp", "nonce", "http_method", "signature"],
            signed["required_parameters"],
        )
        self.assertEqual(300, signed["timestamp_window_seconds"])
        self.assertEqual("penultimate query parameter", signed["http_method_position"])
        self.assertEqual("final query parameter", signed["signature_position"])

        full_status, full_doc = self.request(
            "GET", self.endpoint("/discovery/full")
        )
        self.assertEqual(HTTPStatus.OK, full_status)
        full_transport = full_doc["restricted_http"]
        self.assertEqual("./restricted_http", full_transport["discovery_url"])
        self.assertIn("ordinary_rest", full_transport["selection"])
        self.assertIn("query_route", full_transport["selection"])
        self.assertIn("signed_get_envelope", full_transport["selection"])
        self.assertIn("native_signed_envelope", full_transport["selection"])
        self.assertIn("native_signed_envelope", full_transport)
        self.assertEqual("response_mode=envelope", full_transport["response_envelope"]["query_parameter"])
        self.assertEqual(200, full_transport["response_envelope"]["wire_http_status"])
        self.assertEqual(131072, full_transport["hmac_helper"]["max_target_bytes"])
        self.assertEqual(transport, full_transport)

    def test_response_envelope_exposes_json_errors_with_original_status(self) -> None:
        # A constrained GET client without Authorization can still see the 401 body.
        path = self.endpoint("?req=memory&response_mode=envelope")
        status, raw, headers = self.raw_request("GET", path, authorize=False)
        self.assertEqual(200, status, raw)
        payload = json.loads(raw)
        self.assertEqual(False, payload["ok"])
        self.assertEqual(401, payload["status"])
        self.assertEqual("control_token_required", payload["error"]["code"])
        self.assertEqual("no-store", headers.get("Cache-Control"))
        self.assertEqual("close", headers.get("Connection"))

        ordinary_status, ordinary_raw, _ = self.raw_request(
            "GET", self.endpoint("?req=memory"), authorize=False
        )
        self.assertEqual(401, ordinary_status, ordinary_raw)
        self.assertIn("error", json.loads(ordinary_raw))

        # If an endpoint returns an error and HTML is requested, the envelope
        # remains JSON so an HTTP-only client can read it.
        status, raw, headers = self.raw_request(
            "GET", self.endpoint("/route-does-not-exist?response_mode=envelope"),
            headers={"Accept": "text/html"},
            authorize=False,
        )
        self.assertEqual(200, status, raw)
        self.assertEqual(404, json.loads(raw)["status"])
        self.assertTrue(headers.get("Content-Type", "").startswith("application/json"))

    def test_response_envelope_signed_errors_and_signature_protection(self) -> None:
        path = self.signed_envelope_path(
            "missing/signed/route", "GET", nonce="Rm12No34",
            query=[("response_mode", "envelope")],
        )
        status, raw, _ = self.raw_request("GET", path, authorize=False)
        self.assertEqual(200, status, raw)
        payload = json.loads(raw)
        self.assertFalse(payload["ok"])
        self.assertEqual(404, payload["status"])
        self.assertEqual("not_found", payload["error"]["code"])

        tampered = self.signed_envelope_path(
            "memory", "GET", nonce="Rm12No35",
            query=[("response_mode", "envelope")],
        ).replace("response_mode=envelope", "response_mode=other")
        # Client cannot change the signed response preference without
        # invalidating the signature (invalid value itself is also rejected).
        status, raw, _ = self.raw_request("GET", tampered, authorize=False)
        self.assertEqual(400, status, raw)
        self.assertEqual("invalid_response_mode", json.loads(raw)["error"]["code"])

        incorrect = self.signed_envelope_path(
            "memory", "GET", nonce="Rm12No36",
            query=[("response_mode", "envelope")],
        )
        prefix, signature = incorrect.rsplit("=", 1)
        incorrect = prefix + "=" + ("A" if signature[-1] != "A" else "B") + signature[1:-1]
        status, raw, _ = self.raw_request("GET", incorrect, authorize=False)
        self.assertEqual(200, status, raw)
        self.assertEqual(401, json.loads(raw)["status"])
        self.assertEqual("invalid_signed_signature", json.loads(raw)["error"]["code"])

    def test_response_envelope_signed_native_post(self) -> None:
        data = b'{"ignored":true}'
        path = self.native_signed_path(
            "POST", "route/does/not/exist", data, nonce="Di12Ap34",
            query=[("response_mode", "envelope")],
        )
        status, raw, _ = self.raw_request(
            "POST", path, data, {"Content-Type": "application/json"},
            authorize=False,
        )
        self.assertEqual(200, status, raw)
        wrapped = json.loads(raw)
        self.assertFalse(wrapped["ok"])
        self.assertEqual(404, wrapped["status"])
        self.assertEqual("not_found", wrapped["error"]["code"])

        bad_path = self.native_signed_path(
            "POST", "conversation", data, nonce="Di12Ap35",
            query=[("response_mode", "envelope")], legacy_body_hash=True,
        )
        status, raw, _ = self.raw_request(
            "POST", bad_path, b'{"ignored":false}',
            {"Content-Type": "application/json"}, authorize=False,
        )
        self.assertEqual(200, status, raw)
        wrapped = json.loads(raw)
        self.assertFalse(wrapped["ok"])
        self.assertEqual(401, wrapped["status"])
        self.assertEqual("invalid_signed_signature", wrapped["error"]["code"])

    def test_response_envelope_preserves_success_result_and_status(self) -> None:
        initial = {
            "conversation_id": 0,
            "entries": [
                {"role": "user", "content": "User requests response envelope"},
                {"role": "ai", "content": "AI creates conversation"},
            ],
        }
        status, raw, _ = self.raw_request(
            "POST", self.endpoint("/conversation?response_mode=envelope"),
            json.dumps(initial).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(200, status, raw)
        payload = json.loads(raw)
        self.assertTrue(payload["ok"])
        self.assertEqual(201, payload["status"])
        self.assertEqual(0, payload["result"]["conversation_id"])
        self.assertRegex(payload["result"]["writer_nonce"], r"^@[A-Za-z0-9]{4}@$" )

        initial["conversation_id"] = 1
        ordinary_status, ordinary = self.request("POST", self.endpoint("/conversation"), initial)
        self.assertEqual(201, ordinary_status, ordinary)
        self.assertEqual(1, ordinary["conversation_id"])

        # Errors triggered by the server must retain a real internal status in
        # the body and not expose a stack trace.
        with patch.object(WorkspaceRequestHandler, "_handle_fs_list", side_effect=RuntimeError("secret trace")):
            with self.assertLogs("openkapsel", level="ERROR"):
                status, raw, _ = self.raw_request(
                    "GET", self.endpoint("/fs/query/list?response_mode=envelope")
                )
        self.assertEqual(200, status, raw)
        payload = json.loads(raw)
        self.assertFalse(payload["ok"])
        self.assertEqual(500, payload["status"])
        self.assertEqual("internal_error", payload["error"]["code"])
        self.assertNotIn("secret trace", raw.decode("utf-8"))

    def test_error_timestamp_bootstraps_clockless_signed_get(self) -> None:
        before = int(time.time())
        status, raw, headers = self.raw_request(
            "GET", self.endpoint("?req=memory&response_mode=envelope"), authorize=False
        )
        after = int(time.time())
        self.assertEqual(200, status, raw)
        data = json.loads(raw)
        self.assertFalse(data["ok"])
        self.assertEqual(401, data["status"])
        self.assertEqual("control_token_required", data["error"]["code"])
        self.assertIs(type(data["timestamp"]), int)
        self.assertLessEqual(before, data["timestamp"])
        self.assertLessEqual(data["timestamp"], after)
        self.assertEqual("no-store", headers.get("Cache-Control"))

        # A fake timestamp of zero must yield the *current* server timestamp,
        # never echo back the stale client-supplied value.
        stale = self.signed_envelope_path(
            "memory", "GET", nonce="Ts12Aa34", timestamp=0,
            query=[("response_mode", "envelope")],
        )
        status, raw, _ = self.raw_request("GET", stale, authorize=False)
        self.assertEqual(200, status, raw)
        error = json.loads(raw)
        self.assertFalse(error["ok"])
        self.assertEqual(401, error["status"])
        self.assertEqual("signed_envelope_expired", error["error"]["code"])
        self.assertGreaterEqual(error["timestamp"], before)
        self.assertNotEqual(0, error["timestamp"])

        # A fresh signed request can be built using the retrieved clock value.
        fresh = self.signed_envelope_path(
            "memory", "GET", nonce="Ts12Aa35", timestamp=error["timestamp"],
        )
        status, raw, _ = self.raw_request("GET", fresh, authorize=False)
        self.assertEqual(200, status, raw)
        self.assertNotIn("timestamp", json.loads(raw))

    def test_error_timestamp_default_json_and_internal_failure(self) -> None:
        before = int(time.time())
        status, raw, _ = self.raw_request(
            "GET", self.endpoint("/does-not-exist"), authorize=False
        )
        payload = json.loads(raw)
        self.assertEqual(404, status)
        self.assertEqual("not_found", payload["error"]["code"])
        self.assertGreaterEqual(payload["timestamp"], before)
        self.assertLessEqual(payload["timestamp"], int(time.time()))

        with patch.object(WorkspaceRequestHandler, "_handle_fs_list", side_effect=RuntimeError("hidden trace")):
            with self.assertLogs("openkapsel", level="ERROR"):
                status, raw, _ = self.raw_request(
                    "GET", self.endpoint("/fs/query/list?response_mode=envelope")
                )
        payload = json.loads(raw)
        self.assertEqual(200, status)
        self.assertEqual(500, payload["status"])
        self.assertEqual("internal_error", payload["error"]["code"])
        self.assertLessEqual(before, payload["timestamp"])
        self.assertNotIn("hidden trace", raw.decode())

    def test_error_timestamp_in_mcp_tool_errors(self) -> None:
        status, reply, _ = self.mcp_request(
            "test-token", 8020, "tools/call", {
                "name": "conversation_create",
                "arguments": {
                    "conversation_id": 999,
                    "entries": [
                        {"role": "user", "content": "invalid sequence"},
                        {"role": "ai", "content": "bad creation attempt"},
                    ],
                },
            },
        )
        self.assertEqual(200, status)
        result = reply["result"]
        self.assertTrue(result["isError"])
        error = result["structuredContent"]["error"]
        self.assertEqual("invalid_conversation", error["code"])
        self.assertIs(type(error["timestamp"]), int)
        self.assertLessEqual(abs(error["timestamp"] - int(time.time())), 2)
        self.assertEqual(error, json.loads(result["content"][0]["text"]))

    def test_error_timestamp_in_mcp_json_rpc_protocol_errors(self) -> None:
        status, result, _ = self.mcp_request(
            "test-token", 8000, "nonexistent-method"
        )
        self.assertEqual(200, status)
        self.assertEqual(-32601, result["error"]["code"])
        self.assertIs(type(result["error"]["data"]["timestamp"]), int)
        self.assertLessEqual(abs(result["error"]["data"]["timestamp"] - int(time.time())), 2)
        self.assertEqual({"jsonrpc", "id", "error"}, set(result))

    def test_restricted_http_hmac_supports_path_and_req_route_without_authorization(self) -> None:
        key = "helper-secret"
        target = "req=memory&timestamp=1700000000&nonce=Ab12Cd34&http_method=GET"
        expected = base64.urlsafe_b64encode(
            hmac.digest(key.encode("utf-8"), target.encode("utf-8"), "sha256")
        ).rstrip(b"=").decode("ascii")
        cases = [
            self.endpoint(f"/{route}?" + urlencode({"key": key, "target": target}))
            for route in ("restricted_http/hmac", "transport/hmac")
        ] + [
            self.endpoint("?" + urlencode({"req": route, "key": key, "target": target}))
            for route in ("restricted_http/hmac", "transport/hmac")
        ]
        for path in cases:
            with self.subTest(path=path):
                with self.assertLogs("openkapsel", level="INFO") as captured:
                    status, raw, headers = self.raw_request("GET", path, authorize=False)
                self.assertEqual(HTTPStatus.OK, status, raw)
                payload = json.loads(raw.decode("utf-8"))
                self.assertEqual("HMAC-SHA256", payload["algorithm"])
                self.assertEqual("base64url-nopad", payload["encoding"])
                self.assertEqual(expected, payload["result"])
                self.assertEqual("no-store", headers.get("Cache-Control"))
                self.assertEqual("no-referrer", headers.get("Referrer-Policy"))
                logged = "\n".join(captured.output)
                self.assertNotIn(key, logged)
                self.assertNotIn(urlencode({"target": target}), logged)

    def test_restricted_http_hmac_validates_parameters_and_limits(self) -> None:
        duplicate = self.endpoint(
            "/restricted_http/hmac?" + urlencode([("key", "a"), ("key", "b"), ("target", "c")])
        )
        status, raw, _ = self.raw_request("GET", duplicate, authorize=False)
        self.assertEqual(HTTPStatus.BAD_REQUEST, status, raw)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual("invalid_restricted_http_hmac", payload["error"]["code"])

        oversized = self.endpoint(
            "/restricted_http/hmac?" + urlencode({"key": "x" * 4097, "target": "c"})
        )
        status, raw, _ = self.raw_request("GET", oversized, authorize=False)
        self.assertEqual(HTTPStatus.BAD_REQUEST, status, raw)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual("restricted_http_hmac_key_too_large", payload["error"]["code"])

    def test_signed_get_envelope_authorizes_control_get_and_rejects_replay(self) -> None:
        path = self.signed_envelope_path(
            "memory",
            "GET",
            nonce="Ab12Cd34",
        )
        status, raw, headers = self.raw_request("GET", path, authorize=False)
        self.assertEqual(HTTPStatus.OK, status, raw)
        self.assertEqual("no-store", headers.get("Cache-Control"))

        replay_status, replay_raw, _ = self.raw_request("GET", path, authorize=False)
        self.assertEqual(HTTPStatus.CONFLICT, replay_status, replay_raw)
        replay = json.loads(replay_raw.decode("utf-8"))
        self.assertEqual("signed_envelope_replay", replay["error"]["code"])

    def test_signed_get_envelope_dispatches_json_body_with_effective_method(self) -> None:
        conversation = self._new_test_conversation(
            self.server.tokens.get("test-token"),
            "signed-envelope plan",
        )
        path = self.signed_envelope_path(
            "context",
            "POST",
            nonce="Ef56Gh78",
            body={
                "type": "plan",
                "todos": [],
                "taskname": "signed-envelope",
                "content": "Create a plan through the GET transport envelope.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the signed-envelope Plan.",
                ),
            },
        )
        status, raw, _ = self.raw_request("GET", path, authorize=False)
        self.assertEqual(HTTPStatus.CREATED, status, raw)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual("plan", payload["type"])
        self.assertEqual("signed-envelope", payload["taskname"])

        expired = self.signed_envelope_path(
            "memory",
            "GET",
            nonce="Ij90Kl12",
            timestamp=int(time.time()) - 301,
        )
        expired_status, expired_raw, _ = self.raw_request(
            "GET", expired, authorize=False
        )
        self.assertEqual(HTTPStatus.UNAUTHORIZED, expired_status, expired_raw)
        expired_payload = json.loads(expired_raw.decode("utf-8"))
        self.assertEqual("signed_envelope_expired", expired_payload["error"]["code"])

    def test_signed_get_envelope_rejects_bad_signature_and_bad_field_order(self) -> None:
        path = self.signed_envelope_path(
            "memory",
            "GET",
            nonce="Mn34Op56",
        )
        prefix, signature = path.rsplit("=", 1)
        replacement = "A" if signature[-1] != "A" else "B"
        bad_signature = prefix + "=" + signature[:-1] + replacement
        status, raw, _ = self.raw_request("GET", bad_signature, authorize=False)
        self.assertEqual(HTTPStatus.UNAUTHORIZED, status, raw)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual("invalid_signed_signature", payload["error"]["code"])

        signed_query, signature = path.rsplit("&signature=", 1)
        bad_order = signed_query + "&extra=1&signature=" + signature
        order_status, order_raw, _ = self.raw_request(
            "GET", bad_order, authorize=False
        )
        self.assertEqual(HTTPStatus.BAD_REQUEST, order_status, order_raw)
        order_payload = json.loads(order_raw.decode("utf-8"))
        self.assertEqual("invalid_signed_envelope", order_payload["error"]["code"])

    def test_signed_get_envelope_body_is_not_accepted_by_bodyless_endpoint(self) -> None:
        path = self.signed_envelope_path(
            "memory",
            "GET",
            nonce="Qr78St90",
            body={"ignored": True},
        )
        status, raw, _ = self.raw_request("GET", path, authorize=False)
        self.assertEqual(HTTPStatus.BAD_REQUEST, status, raw)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual("signed_envelope_body_not_allowed", payload["error"]["code"])

    def test_signed_get_envelope_requires_physical_get(self) -> None:
        path = self.signed_envelope_path(
            "memory",
            "GET",
            nonce="Uv12Wx34",
        )
        status, raw, _ = self.raw_request("POST", path, authorize=False)
        self.assertEqual(HTTPStatus.BAD_REQUEST, status, raw)
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual("signed_envelope_get_required", payload["error"]["code"])

    def file_etag(self, path: str, *, token: str = "test-token") -> str:
        query = urlencode({"path": path, "fields": "etag"})
        status, payload = self.request("GET", f"/kapsel/w/{token}/fs/query/stat?{query}")
        self.assertEqual(200, status, payload)
        return payload["etag"]

    def mutate(self, items, *, token: str = "test-token", **context):
        return self.request(
            "POST",
            f"/kapsel/w/{token}/fs/write/mutate",
            {"items": items, **context},
        )

    def read_one(
        self,
        path: str,
        *,
        token: str = "test-token",
        offset: int = 0,
        limit: int | None = None,
        encoding: str | None = None,
        query: str = "",
    ):
        body = {"paths": [path], "offset": offset}
        if limit is not None:
            body["limit"] = limit
        if encoding is not None:
            body["encoding"] = encoding
        suffix = "/fs/read/files" + (f"?{query}" if query else "")
        status, payload = self.request("POST", f"/kapsel/w/{token}{suffix}", body)
        item = payload.get("items", [{}])[0] if isinstance(payload, dict) else {}
        return status, payload, item

    def preview_endpoint(self, suffix: str = "", token: str = "test-token") -> str:
        preview_token = self.server.tokens.get(token).preview_token
        return f"/{preview_token}{suffix}"

    def raw_preview_request(
        self,
        method: str,
        suffix: str = "",
        *,
        token: str = "test-token",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ):
        preview_headers = {"Host": "preview.ws.example.test"}
        preview_headers.update(headers or {})
        return self.raw_request(
            method,
            self.preview_endpoint(suffix, token),
            body,
            preview_headers,
        )

    def preview_request(self, method: str, suffix: str = "", *, token: str = "test-token"):
        status, raw, _ = self.raw_preview_request(method, suffix, token=token)
        return status, json.loads(raw.decode("utf-8"))

    def test_schedule_rest_and_mcp_use_separate_permission(self) -> None:
        denied_status, denied = self.request("GET", self.endpoint("/schedule"))
        self.assertEqual(HTTPStatus.FORBIDDEN, denied_status)
        self.assertEqual("schedule_permission_denied", denied["error"]["code"])

        self.server.tokens.update("test-token", can_schedule=True)
        discovery_status, schedule_discovery = self.request(
            "GET", self.endpoint("/discovery/schedules")
        )
        self.assertEqual(HTTPStatus.OK, discovery_status)
        schedule_update_fields = set(
            discovery_operation(schedule_discovery, "schedule", "update")["body_fields"]
        )
        self.assertIn("overlap_policy", schedule_update_fields)
        self.assertIn("misfire_policy", schedule_update_fields)

        plan_id = self._ensure_test_plan("test-token")
        create_status, created = self.request(
            "POST",
            self.endpoint("/schedule"),
            {
                "name": "test schedule",
                "schedule": {"type": "interval", "minutes": 3, "timezone": "UTC"},
                "command": "printf scheduled",
                "cwd": ".",
                "plan_id": plan_id,
                "taskname": "scheduler",
                "message": "Create test schedule",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, create_status)
        schedule_id = created["schedule_id"]
        self.assertEqual(3, created["schedule"]["minutes"])

        run_status, run = self.request(
            "POST", self.endpoint(f"/schedule/execute/{schedule_id}"), {}
        )
        self.assertEqual(HTTPStatus.ACCEPTED, run_status)
        self.assertIsNotNone(run["task_id"])
        deadline = time.monotonic() + 3
        while run["status"] in {"claimed", "running"} and time.monotonic() < deadline:
            time.sleep(0.02)
            item_status, run = self.request(
                "GET", self.endpoint(f"/schedule/run/{run['run_id']}")
            )
            self.assertEqual(HTTPStatus.OK, item_status)
        self.assertEqual("succeeded", run["status"])

        list_status, runs = self.request(
            "GET", self.endpoint(f"/schedule/run/list/{schedule_id}")
        )
        self.assertEqual(HTTPStatus.OK, list_status)
        self.assertEqual(1, runs["count"])

        tools = self.mcp_request("test-token", 90, "tools/list")[1]["result"]["tools"]
        names = {tool["name"] for tool in tools}
        self.assertIn("capability_call", names)
        self.assertTrue({"schedule_read", "schedule_write", "schedule_control"}.isdisjoint(names))
        self.assertTrue(
            {
                "list_schedules",
                "get_schedule",
                "create_schedule",
                "update_schedule",
                "run_schedule_now",
                "pause_schedule",
                "resume_schedule",
                "list_schedule_runs",
                "get_schedule_run",
            }.isdisjoint(names)
        )

    def test_schedule_lifecycle_can_outlive_closed_plan(self) -> None:
        record = self.server.tokens.update("test-token", can_schedule=True)
        plan_id = self._ensure_test_plan("test-token")
        create_status, created = self.request(
            "POST",
            self.endpoint("/schedule"),
            {
                "name": "continue after Plan closes",
                "schedule": {"type": "interval", "minutes": 3, "timezone": "UTC"},
                "command": "printf should-run",
                "cwd": ".",
                "plan_id": plan_id,
                "taskname": "scheduler",
                "message": "Create recurring schedule before closing Plan",
            },
        )
        self.assertEqual(HTTPStatus.CREATED, create_status)
        schedule_id = created["schedule_id"]

        scope = (self.server.config.root / record.path_prefix).resolve()
        context = self.server.context_for(scope)
        current = context.query(entry_id=plan_id)[0][0]
        context.update_plan(
            plan_id,
            expected_revision=current["revision"],
            taskname="scheduler",
            plan_status="completed",
            debrief={
                "items": [],
                "outcome": "no_change",
                "memory_actions": [],
                "memory_feedback": [],
                "memory_conflicts": [],
            },
            conversation_id=None,
            writer_nonce=None,
            conversation_entries=None,
            require_conversation=False,
        )

        claim = self.server.scheduler.run_now(scope, record.app_id, schedule_id)
        store = self.server.schedules_for(scope)
        deadline = time.monotonic() + 3
        run = store.get_run(record.app_id, claim.run.run_id)
        while run.status in {"claimed", "running"} and time.monotonic() < deadline:
            time.sleep(0.02)
            run = store.get_run(record.app_id, claim.run.run_id)
        self.assertEqual("succeeded", run.status)
        self.assertIsNotNone(run.task_id)
        self.assertIsNone(run.error)

        operations, total = context.query(
            entry_type="operation",
            plan_id=plan_id,
            limit=200,
        )
        self.assertEqual(2, total)  # schedule.create plus schedule.run
        self.assertTrue(any(item.get("operation") == "schedule.run" for item in operations))

        end_status, stopped = self.request(
            "POST",
            self.endpoint(f"/schedule/end/{schedule_id}"),
            {
                "status": "stopped",
                "plan_id": plan_id,
                "taskname": "scheduler",
                "message": "Stop recurring schedule after Plan completion",
            },
        )
        self.assertEqual(HTTPStatus.OK, end_status)
        self.assertEqual("stopped", stopped["status"])
        self.assertIsNone(stopped["next_run_at"])

        resume_status, resumed = self.request(
            "POST",
            self.endpoint(f"/schedule/resume/{schedule_id}"),
            {
                "plan_id": plan_id,
                "taskname": "scheduler",
                "message": "Restart recurring schedule after Plan completion",
            },
        )
        self.assertEqual(HTTPStatus.OK, resume_status)
        self.assertEqual("active", resumed["status"])
        self.assertIsNotNone(resumed["next_run_at"])

        def mcp_control(request_id: int, operation: str, **extra) -> dict:
            status, payload, _ = self.mcp_request(
                "test-token",
                request_id,
                "tools/call",
                {
                    "name": "schedule_control",
                    "arguments": {
                        "operation": operation,
                        "schedule_id": schedule_id,
                        "plan_id": plan_id,
                        "taskname": "scheduler",
                        "message": f"{operation} recurring schedule after Plan completion",
                        **extra,
                    },
                },
            )
            self.assertEqual(HTTPStatus.OK, status)
            self.assertFalse(payload["result"]["isError"])
            return payload["result"]["structuredContent"]

        mcp_stopped = mcp_control(8910, "end", status="stopped")
        self.assertEqual("stopped", mcp_stopped["status"])
        mcp_resumed = mcp_control(8911, "resume")
        self.assertEqual("active", mcp_resumed["status"])
        mcp_completed = mcp_control(8912, "end", status="completed")
        self.assertEqual("completed", mcp_completed["status"])

        get_status, retained = self.request("GET", self.endpoint(f"/schedule/{schedule_id}"))
        self.assertEqual(HTTPStatus.OK, get_status)
        self.assertEqual("completed", retained["status"])
        history_status, history = self.request(
            "GET", self.endpoint(f"/schedule/run/list/{schedule_id}")
        )
        self.assertEqual(HTTPStatus.OK, history_status)
        self.assertGreaterEqual(history["count"], 1)
        self.assertIn(claim.run.run_id, {item["run_id"] for item in history["runs"]})

    def test_grouped_schedule_mcp_tools_dispatch(self) -> None:
        self.server.tokens.update("test-token", can_schedule=True)

        def call(request_id: int, name: str, arguments: dict) -> dict:
            status, payload, _ = self.mcp_request(
                "test-token",
                request_id,
                "tools/call",
                {"name": name, "arguments": arguments},
            )
            self.assertEqual(HTTPStatus.OK, status)
            self.assertNotIn("error", payload)
            return payload["result"]["structuredContent"]

        created = call(
            91,
            "schedule_write",
            {
                "operation": "create",
                "name": "grouped MCP schedule",
                "schedule": {"type": "interval", "minutes": 3, "timezone": "UTC"},
                "command": "printf grouped-schedule",
                "cwd": ".",
            },
        )
        schedule_id = created["schedule_id"]
        self.assertEqual("active", created["status"])

        listed = call(92, "schedule_read", {"operation": "list"})
        self.assertIn(schedule_id, {item["schedule_id"] for item in listed["schedules"]})

        fetched = call(
            93,
            "schedule_read",
            {"operation": "get", "schedule_id": schedule_id},
        )
        self.assertEqual(schedule_id, fetched["schedule_id"])

        updated = call(
            94,
            "schedule_write",
            {
                "operation": "update",
                "schedule_id": schedule_id,
                "expected_revision": fetched["revision"],
                "name": "updated grouped MCP schedule",
            },
        )
        self.assertEqual("updated grouped MCP schedule", updated["name"])

        paused = call(
            95,
            "schedule_control",
            {"operation": "pause", "schedule_id": schedule_id},
        )
        self.assertEqual("paused", paused["status"])
        resumed = call(
            96,
            "schedule_control",
            {"operation": "resume", "schedule_id": schedule_id},
        )
        self.assertEqual("active", resumed["status"])

        run = call(
            97,
            "schedule_control",
            {"operation": "execute", "schedule_id": schedule_id},
        )
        run_id = run["run_id"]
        deadline = time.monotonic() + 3
        request_id = 98
        while run["status"] in {"claimed", "running"} and time.monotonic() < deadline:
            time.sleep(0.02)
            run = call(
                request_id,
                "schedule_read",
                {"operation": "run_get", "run_id": run_id},
            )
            request_id += 1
        self.assertEqual("succeeded", run["status"])

        runs = call(
            request_id,
            "schedule_read",
            {"operation": "run_list", "schedule_id": schedule_id, "limit": 10},
        )
        request_id += 1
        self.assertIn(run_id, {item["run_id"] for item in runs["runs"]})

        ended = call(
            request_id,
            "schedule_control",
            {"operation": "end", "schedule_id": schedule_id, "status": "completed"},
        )
        request_id += 1
        self.assertEqual("completed", ended["status"])
        retained = call(
            request_id,
            "schedule_read",
            {"operation": "get", "schedule_id": schedule_id},
        )
        request_id += 1
        self.assertEqual("completed", retained["status"])
        retained_runs = call(
            request_id,
            "schedule_read",
            {"operation": "run_list", "schedule_id": schedule_id, "limit": 10},
        )
        self.assertIn(run_id, {item["run_id"] for item in retained_runs["runs"]})

    def mcp_endpoint(self, token):
        record = self.server.tokens.get(token)
        connections = self.server.static_mcp.list()
        conn = next((c for c in connections if c["app_id"] == record.app_id), None)
        if conn is None:
            conn = self.server.static_mcp.create(record.app_id, record.path_prefix, "Test MCP")
        return "/kapsel/mcp-connect/" + conn["id"] + "/mcp"

    def mcp_request(
        self,
        token: str,
        request_id: int,
        method: str,
        params: dict | None = None,
        extra_headers: dict[str, str] | None = None,
    ):
        body = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            params = dict(params)
            if method == "tools/call" and isinstance(params.get("arguments"), dict):
                name = params.get("name")
                modifying_tools = {
                    "fs_write",
                    "fs_edit_text",
                    "fs_mutate",
                    "fs_replace_large",
                    "fs_mkdir",
                    "fs_move",
                    "fs_copy",
                    "fs_delete",
                    "recycle_restore",
                    "upload_create",
                    "upload_chunk",
                    "upload_commit",
                    "upload_cancel",
                    "shell_exec",
                    "task_stdin",
                    "task_interrupt",
                    "task_kill",
                    "schedule_write",
                    "schedule_control",
                }
                if name in modifying_tools:
                    arguments = dict(params["arguments"])
                    arguments.setdefault("plan_id", self._ensure_test_plan(token))
                    arguments.setdefault("taskname", "test-task")
                    arguments.setdefault("message", "test MCP operation")
                    params["arguments"] = arguments
                fixed_aux = {
                    **{f"upload_{op}": ("upload", op) for op in ("create", "chunk", "status", "commit", "cancel")},
                    "fs_download": ("file_transfer", "download"),
                    "fs_read_binary": ("file_transfer", "read_binary"),
                    "fs_read_large": ("file_transfer", "read_large"),
                    "fs_replace_large": ("file_transfer", "replace_large"),
                    "credential_get": ("credential", "get"),
                    "credential_renew": ("credential", "renew"),
                    "web_preview_url": ("web", "preview_url"),
                    "shell_exec": ("shell", "exec"),
                    "sandbox_processes": ("shell", "processes"),
                    "task_get": ("task", "get"),
                    "task_list": ("task", "list"),
                    "task_output": ("task", "output"),
                    "task_stdin": ("task", "stdin"),
                    "task_interrupt": ("task", "interrupt"),
                    "task_kill": ("task", "kill"),
                }
                dynamic = fixed_aux.get(name)
                if name in {"schedule_read", "schedule_write", "schedule_control"}:
                    source = dict(params["arguments"])
                    dynamic = ("schedule", str(source.pop("operation")))
                    params["arguments"] = source
                if dynamic is not None:
                    source = dict(params["arguments"])
                    outer = {
                        key: source.pop(key)
                        for key in ("plan_id", "taskname", "message")
                        if key in source
                    }
                    params = {
                        "name": "capability_call",
                        "arguments": {
                            "family": dynamic[0],
                            "operation": dynamic[1],
                            "args": source,
                            **outer,
                        },
                    }
            body["params"] = params
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        }
        headers.update(extra_headers or {})
        status, raw, response_headers = self.raw_request(
            "POST",
            self.mcp_endpoint(token),
            json.dumps(body).encode("utf-8"),
            headers,
        )
        return status, json.loads(raw.decode("utf-8")), response_headers

    def test_mcp_tools_list_deduplicates_common_plan_guidance(self) -> None:
        from openkapsel.api.mcp import ALL_TOOLS, _compact_public_schema_descriptions
        import copy

        tools = copy.deepcopy(ALL_TOOLS)
        ordinary = []
        for entry in tools:
            rule = entry["inputSchema"]["properties"].get("plan_id")
            if rule and rule.get("description") in {
                "Owning Plan id; modifying operations require this Plan to be in_progress.",
                "Optional owning Plan id for recorded reads.",
            }:
                ordinary.append(entry["name"])
            before = copy.deepcopy(entry["inputSchema"])
            _compact_public_schema_descriptions(entry["inputSchema"])
            self.assertEqual(before.get("required"), entry["inputSchema"].get("required"))
        self.assertGreaterEqual(len(ordinary), 40)
        for entry in tools:
            if entry["name"] in ordinary:
                rule = entry["inputSchema"]["properties"]["plan_id"]
                self.assertEqual("integer", rule["type"])
                self.assertNotIn("description", rule)
        # Special Plan fields (e.g. parent Plan, exact query filter) keep their
        # distinct help text rather than being incorrectly erased.
        special = next(item for item in tools if item["name"] == "context_add")
        self.assertIn("Parent Plan", special["inputSchema"]["properties"]["plan_id"]["description"])

    def test_discovery_is_self_describing_and_bad_token_is_hidden(self) -> None:
        status, main = self.request("GET", self.endpoint("/"))
        self.assertEqual(200, status)
        self.assertEqual("main", main["section"])
        self.assertEqual(
            {"restricted_http", "files", "context", "memory", "paths", "rpc", "network", "shell", "schedules", "web", "authentication", "errors", "full"},
            set(main["sections"]),
        )
        self.assertEqual({"discovery"}, set(main["endpoints"]))
        self.assertEqual(
            {
                "sections": ["context", "memory", "files"],
                "context_covers": ["conversation", "plan"],
                "rule": "Load these sections before workspace mutation; section contracts are authoritative.",
            },
            main["mutation_core"],
        )
        for duplicate in ("restricted_http", "path_rules", "capabilities", "limits", "errors"):
            self.assertNotIn(duplicate, main)
        skill = main["skills"]["openkapsel_rest"]
        self.assertEqual("openkapsel-rest", skill["name"])
        self.assertEqual("none", skill["authentication"])
        self.assertEqual(
            "https://ws.example.test/kapsel/skills/openkapsel-rest/SKILL.md",
            skill["entrypoint_url"],
        )
        self.assertNotIn("test-token", json.dumps(skill))

        status, files = self.request("GET", self.endpoint("/discovery/files"))
        self.assertEqual(200, status)
        self.assertEqual("files", files["section"])
        self.assertIn("fs_query", files["endpoints"])
        self.assertIn("upload", files["endpoints"])
        mutate = discovery_operation(files, "fs_write", "mutate")
        self.assertEqual(mutation_item_schema(), mutate["item_schema"])
        self.assertEqual(mutation_operation_contracts(), mutate["operation_contracts"])
        self.assertEqual(mutation_item_example(), mutate["item_example"])
        self.assertEqual(
            ["expected_etag", "replacements"],
            mutate["operation_contracts"]["text.replace"]["required"],
        )
        self.assertNotIn("context", files["endpoints"])
        self.assertNotIn("restricted_http", files)

        status, authentication = self.request(
            "GET", self.endpoint("/discovery/authentication")
        )
        self.assertEqual(200, status)
        self.assertIn("authentication", authentication)
        self.assertIn("token", authentication)
        self.assertEqual({"credential"}, set(authentication["endpoints"]))
        self.assertNotIn("errors", authentication)

        status, errors = self.request("GET", self.endpoint("/discovery/errors"))
        self.assertEqual(200, status)
        self.assertIn("errors", errors)
        self.assertNotIn("authentication", errors)
        self.assertEqual({}, errors["endpoints"])

        status, missing_section = self.request(
            "GET", self.endpoint("/discovery/unknown")
        )
        self.assertEqual(404, status)
        self.assertEqual(
            "discovery_section_not_found", missing_section["error"]["code"]
        )

        status, payload = self.request("GET", self.endpoint("/discovery/full"))
        self.assertEqual(200, status)
        self.assertEqual("full", payload["section"])
        self.assertLess(len(json.dumps(main)) * 3, len(json.dumps(payload)))
        self.assertNotIn("@xxxx@", json.dumps(payload))
        self.assertEqual(
            "POST",
            discovery_operation(payload, "fs_write", "mutate")["method"],
        )
        section_endpoint_sets = []
        for section_name in ("restricted_http", "files", "context", "memory", "paths", "rpc", "network", "shell", "schedules", "web"):
            section_status, section_payload = self.request(
                "GET", self.endpoint(f"/discovery/{section_name}")
            )
            self.assertEqual(200, section_status, section_name)
            self.assertEqual("main", section_payload["inherits"])
            for inherited in (
                "server_version", "name", "os", "root", "authentication", "token",
                "skills", "endpoint_defaults", "errors",
            ):
                self.assertNotIn(inherited, section_payload, section_name)
            section_endpoint_sets.append(set(section_payload["endpoints"]))
        self.assertEqual(
            set(payload["endpoints"]) - {"discovery", "credential"},
            set().union(*section_endpoint_sets),
        )

        def op(family: str, operation: str) -> dict:
            return discovery_operation(payload, family, operation)
        # Read-only query examples retain their optional Context fields but
        # share one explanation rather than repeating ~3.4 KiB of prose.
        read_context = payload["capabilities"]["context"]["optional_read_context_query"]
        self.assertEqual(["plan_id", "taskname", "message"], read_context["fields"])
        self.assertIn("taskname and message together", read_context["recording"])
        # Section builders may normalize endpoint examples; the shared
        # guidance must still be present in full Discovery.
        self.assertNotIn("<optional owning plan id; used only with taskname", json.dumps(payload))
        discovery_text = json.dumps(payload, sort_keys=True)
        self.assertIn("./mapping/<mapping_name>/rpc/<family>/<operation>", discovery_text)
        self.assertNotIn("./mapping/<mapping_id>/rpc/", discovery_text)
        storage = payload["limits"]["workspace_storage"]
        self.assertEqual("directory", storage["backend"])
        self.assertFalse(storage["hard_quota_enforced"])
        self.assertIsNone(storage["quota_bytes"])
        self.assertEqual("openkapsel/1", payload["protocol"])
        self.assertEqual(str(self.root.resolve()), payload["root"])
        self.assertEqual("POST", op("shell", "exec")["method"])
        self.assertEqual("POST", op("fs_write", "mkdir")["method"])
        self.assertEqual("POST", op("fs_query", "manifest")["method"])
        self.assertEqual("POST", op("fs_write", "move")["method"])
        self.assertEqual("GET", op("recycle", "list")["method"])
        self.assertEqual("POST", op("recycle", "restore")["method"])
        self.assertEqual("DELETE", op("task", "kill")["method"])
        self.assertEqual(
            {"output", "done", "reconnect", "error"},
            set(op("task", "stream")["events"]),
        )
        self.assertIn("normal task termination", op("task", "interrupt")["description"])
        self.assertIn("force-stops", op("task", "kill")["description"])
        self.assertEqual(1000, payload["limits"]["max_batch_file_operations"])
        self.assertEqual(
            {
                "small_max_bytes": 1 * 1024 * 1024,
                "medium_max_bytes": 32 * 1024 * 1024,
                "large_min_bytes": 32 * 1024 * 1024 + 1,
                "ordinary_content_max_bytes": 32 * 1024 * 1024,
                "large_range_max_bytes": 256 * 1024,
            },
            payload["limits"]["file_size_tiers"],
        )
        self.assertEqual("POST", op("fs_write", "mutate")["method"])
        self.assertEqual("POST", op("fs_read", "large")["method"])
        self.assertEqual("POST", op("fs_write", "replace_large")["method"])
        self.assertTrue(op("web", "preview")["available"])
        self.assertEqual(
            "files.read + web_preview",
            op("web", "preview")["required_capability"],
        )
        self.assertTrue(op("task", "kill")["available"])
        self.assertEqual(
            "Bearer control token + shell",
            op("task", "kill")["required_capability"],
        )
        self.assertTrue(
            payload["capabilities"]["web_preview"]["sandboxed_document_origin"]
        )
        self.assertTrue(payload["capabilities"]["web_preview"]["dedicated_origin"])
        self.assertFalse(payload["capabilities"]["web_preview"]["opaque_origin"])
        self.assertTrue(payload["capabilities"]["web_preview"]["allow_same_origin"])
        self.assertFalse(payload["capabilities"]["web_preview"]["cross_origin_readable"])
        self.assertTrue(payload["capabilities"]["web_preview"]["es_modules"])
        database = payload["capabilities"]["web_app_api"]["database"]
        web_app = payload["capabilities"]["web_app_api"]
        self.assertEqual("<app-directory>/api/app.py", web_app["entrypoint"])
        self.assertTrue(web_app["multiple_apps"])
        self.assertIn("first api path component", web_app["routing"])
        self.assertTrue(web_app["pid_namespace"])
        self.assertFalse(web_app["host_proc_visible"])
        self.assertEqual(
            "/opt/openkapsel/venv (read-only)", web_app["runtime_mount"]
        )
        self.assertEqual(
            {
                "fastapi", "sqlalchemy", "python-multipart", "jinja2", "httpx",
                "numpy", "numba", "pandas", "matplotlib", "scipy", "cryptography", "lxml",
                "pillow", "pyyaml", "beautifulsoup4",
            },
            set(web_app["available_libraries"]),
        )
        self.assertIn("network permission", web_app["available_libraries"]["httpx"])
        self.assertEqual("application-defined", web_app["authentication"])
        self.assertFalse(web_app["built_in_users"])
        self.assertFalse(web_app["built_in_sessions"])
        self.assertTrue(web_app["sse"]["enabled"])
        self.assertTrue(web_app["sse"]["incremental_passthrough"])
        self.assertFalse(web_app["sse"]["response_buffered_until_eof"])
        self.assertEqual(2, web_app["sse"]["max_global"])
        self.assertEqual(1, web_app["sse"]["max_per_token"])
        self.assertEqual(0.2, web_app["sse"]["max_duration_seconds"])
        self.assertEqual(30.0, web_app["sse"]["upstream_idle_timeout_seconds"])
        self.assertFalse(web_app["default_documentation_routes"]["public"])
        self.assertEqual(
            ["/docs", "/redoc", "/openapi.json"],
            web_app["default_documentation_routes"]["blocked_paths"],
        )
        self.assertNotIn("anonymous_session_cookie", web_app)
        self.assertNotIn("authenticated_cookie", web_app)
        self.assertTrue(database["enabled"])
        self.assertEqual("openkapsel_runtime.database", database["runtime_module"])
        self.assertEqual("SQLAlchemy", database["library"])
        self.assertIn("parent directory", database["scope"])
        public_database_contract = json.dumps(database, ensure_ascii=False)
        self.assertNotIn("SQLite", public_database_contract)
        self.assertNotIn("sqlite3", public_database_contract)
        self.assertNotIn("PRAGMA", public_database_contract)
        self.assertTrue(database["storage"]["managed_by_runtime"])
        self.assertFalse(database["storage"]["application_paths_exposed"])
        self.assertTrue(database["storage"]["do_not_construct_storage_paths"])
        self.assertFalse(database["storage"]["workspace_file_api_access"])
        self.assertFalse(database["storage"]["static_preview_access"])
        self.assertFalse(database["storage"]["restricted_shell_access"])
        self.assertEqual("^[A-Za-z0-9_-]{1,64}$", database["database_id"]["pattern"])
        self.assertEqual(
            "database.engine(database_id='main')",
            database["python_api"]["engine"]["call"],
        )
        self.assertEqual(
            "with database.session(database_id='main') as session:",
            database["python_api"]["session"]["call"],
        )
        self.assertEqual(
            "commit and close", database["python_api"]["session"]["success"]
        )
        self.assertEqual(
            "rollback and close, then re-raise",
            database["python_api"]["session"]["exception"],
        )
        self.assertFalse(database["portability"]["backend_details_exposed"])
        self.assertIn("do not depend", database["portability"]["recommendation"])
        self.assertNotIn("max_mcp_binary_chunk_bytes", payload["limits"])
        self.assertEqual(200, payload["limits"]["max_context_query_entries"])
        self.assertEqual(100000, payload["limits"]["max_context_entries"])
        self.assertEqual(1000, payload["limits"]["context_trim_oldest_entries"])
        self.assertTrue(payload["capabilities"]["context"]["mutation_message_required"])
        self.assertTrue(payload["capabilities"]["context"]["mutation_taskname_required"])
        self.assertTrue(payload["capabilities"]["context"]["mutation_plan_id_required"])
        self.assertTrue(
            payload["capabilities"]["context"]
            ["plan_creation_returns_unfinished_root_plans"]
        )
        self.assertEqual(
            20,
            payload["capabilities"]["context"]["unfinished_root_plan_hint_limit"],
        )
        self.assertEqual(
            ["memory"],
            payload["capabilities"]["context"]["families"]["long_term"],
        )
        self.assertEqual(
            "capabilities.memory",
            payload["capabilities"]["context"]["memory_capability"],
        )
        conversation_capability = payload["capabilities"]["context"]["conversation"]
        self.assertEqual(40, conversation_capability["summary_prompt_after_user_ai_entries"])
        self.assertEqual(49, conversation_capability["summary_required_after_user_ai_entries"])
        self.assertFalse(conversation_capability["summary_sub_id_fixed"])
        self.assertTrue(conversation_capability["summary_window_starts_at_latest_summary_or_one"])
        self.assertTrue(conversation_capability["append_returns_summary_status"])

        memory_capability = payload["capabilities"]["memory"]
        self.assertTrue(memory_capability["enabled"])
        self.assertEqual("memory", memory_capability["type"])
        self.assertEqual("memory_id", memory_capability["identifier_field"])
        self.assertTrue(memory_capability["tags_required_on_create"])
        self.assertEqual([4, 16], memory_capability["recommended_tag_range"])
        self.assertEqual(200, memory_capability["change_message_max_chars"])
        self.assertTrue(memory_capability["helpful_feedback_affects_relevance"])
        self.assertTrue(memory_capability["plan_completion_context_begin_immediate_before_memory"])
        self.assertTrue(memory_capability["plan_completion_context_dry_run_before_memory"])
        self.assertTrue(memory_capability["plan_completion_context_lock_held_through_memory_and_commit"])
        self.assertTrue(memory_capability["plan_completion_memory_applied_before_context_commit"])
        self.assertTrue(memory_capability["plan_completion_memory_mutations_atomic"])
        self.assertFalse(memory_capability["plan_completion_memory_atomic_with_plan_conversation"])
        self.assertTrue(memory_capability["plan_completion_memory_repairable_via_revisioned_update_or_archive"])
        self.assertTrue(memory_capability["plan_completion_retry_should_reconcile_memory_first"])
        self.assertEqual(
            {"items", "outcome", "memory_actions", "memory_feedback", "memory_conflicts"},
            set(memory_capability["plan_debrief_schema"]["required"]),
        )
        self.assertEqual(["path", "content", "tags"], memory_capability["semantic_fields"])
        self.assertEqual(256, memory_capability["content_max_characters"])
        self.assertEqual(200, memory_capability["max_query_entries"])
        self.assertEqual(200, memory_capability["max_revision_entries"])
        self.assertEqual(2000, memory_capability["related_candidate_entries"])
        self.assertTrue(memory_capability["legacy_long_content_preserved_until_rewritten"])
        self.assertTrue(memory_capability["debrief_path_server_derived"])
        self.assertEqual("server:.", memory_capability["global_path_scope"])
        self.assertEqual(
            {"update", "archive"},
            set(memory_capability["memory_action_enum"]),
        )
        self.assertNotIn("memory_actions_schema", memory_capability)
        action_variants = memory_capability["plan_debrief_schema"]["properties"]["memory_actions"]["items"]["oneOf"]
        variants_by_action = {
            item["properties"]["action"]["const"]: item for item in action_variants
        }
        self.assertEqual({"update", "archive"}, set(variants_by_action))
        self.assertEqual(
            {"action", "memory_id", "expected_revision"},
            set(variants_by_action["update"]["required"]),
        )
        self.assertEqual(4, variants_by_action["update"]["minProperties"])
        self.assertNotIn("anyOf", variants_by_action["update"])
        self.assertEqual(
            {"action", "memory_id", "expected_revision", "content", "tags", "path"},
            set(variants_by_action["update"]["properties"]),
        )
        self.assertIn("debrief", op("context", "plan_update")["body_fields"])
        self.assertEqual(
            "plan_id",
            payload["capabilities"]["context"]["plan_hierarchy"]["relation_field"],
        )
        workflow_text = "\n".join(payload["workflow"])
        self.assertIn("root_plans=true", workflow_text)
        self.assertIn("Every modifying REST operation must provide plan_id", workflow_text)
        self.assertIn("context_plan_tree", workflow_text)
        self.assertIn("Uploads never overwrite", workflow_text)
        upload_fields = op("upload", "create")["body_fields"]
        self.assertNotIn("overwrite", upload_fields)
        self.assertNotIn("expected_etag", upload_fields)
        direct_upload = op("fs_content", "write")
        self.assertNotIn("overwrite", payload["endpoints"]["fs_content"]["path"])
        self.assertNotIn("If-Match", direct_upload.get("header_fields", []))
        self.assertEqual(
            {"in_progress", "completed", "cancelled"},
            set(payload["capabilities"]["context"]["plan_statuses"]),
        )
        self.assertFalse(payload["capabilities"]["context"]["unmessaged_reads_recorded"])
        for endpoint in (
            op("fs_query", "list"),
            op("fs_read", "files"),
            op("fs_query", "stat"),
            op("fs_query", "find"),
            op("fs_query", "grep"),
            op("task", "output"),
        ):
            for field in ("plan_id", "taskname", "message"):
                self.assertIn(field, endpoint["query_fields"])
        self.assertEqual(4, payload["limits"]["max_finished_tasks_per_token"])
        self.assertEqual(60 * 60, payload["limits"]["finished_task_retention_seconds"])
        self.assertEqual("disk", payload["limits"]["finished_task_storage"])
        self.assertEqual(PUBLIC_SERVER_VERSION, payload["server_version"])
        self.assertEqual(
            f"https://preview.ws.example.test/"
            f"{self.server.tokens.get('test-token').preview_token}/"
            "<workspace-relative-path>",
            payload["endpoints"]["web"]["path"],
        )
        self.assertEqual("rejected", payload["path_rules"]["symlink_escape"])
        self.assertIn(".openkapsel", payload["path_rules"]["private_directory"])
        environment = payload["capabilities"]["environment"]
        self.assertTrue(environment["enabled"])
        self.assertFalse(environment["configured"])
        self.assertEqual("workspace app identity", environment["scope"])
        self.assertTrue(environment["applies_to_server_shell"])
        self.assertIn("PATH", environment["reserved_names"])
        self.assertEqual(["OPENKAPSEL_"], environment["reserved_prefixes"])
        self.assertEqual(256, payload["limits"]["max_environment_variables"])
        self.assertEqual(128, payload["limits"]["max_environment_name_characters"])
        self.assertEqual(65536, payload["limits"]["max_environment_value_characters"])
        self.assertEqual(262144, payload["limits"]["max_environment_total_characters"])
        self.assertEqual(131072, payload["limits"]["max_environment_rc_characters"])
        self.assertTrue(payload["capabilities"]["task_control"]["force_kill"])
        self.assertNotIn("mcp", payload["capabilities"])
        self.assertIn("shell_task_token_limit_reached", payload["errors"]["shell_limit_codes"])
        self.assertEqual(
            {
                "available": True,
                "required_capability": "token",
                "inheritance": "operation > family > endpoint_defaults",
            },
            payload["endpoint_defaults"],
        )
        self.assertTrue(
            all(
                "method" in operation
                for family in payload["endpoints"].values()
                for operation in family["operations"].values()
            )
        )
        self.assertEqual(
            {
                "context", "conversation", "credential", "discovery", "environment",
                "fs_content", "fs_query", "fs_read", "fs_write",
                "mapping", "memory", "recycle", "rpc", "schedule",
                "shell", "task", "transfer", "restricted_http", "upload", "web",
            },
            set(payload["endpoints"]),
        )
        self.assertNotIn("git", payload["capabilities"])
        self.assertFalse(payload["capabilities"]["recycle"])
        self.assertTrue(payload["capabilities"]["network"])
        self.assertEqual([], payload["capabilities"]["extra_paths"])
        self.assertTrue(payload["capabilities"]["shell_outside_workspace"])
        self.assertEqual(3, payload["limits"]["max_concurrent_shell_tasks"])
        self.assertEqual(2, payload["limits"]["max_concurrent_shell_tasks_per_token"])
        self.assertEqual(2, payload["limits"]["max_sse_streams"])
        self.assertEqual(1, payload["limits"]["max_sse_streams_per_token"])
        self.assertEqual(0.2, payload["limits"]["max_sse_duration_seconds"])
        self.assertEqual(30.0, payload["limits"]["http_socket_timeout_seconds"])
        self.assertEqual(90.0, payload["limits"]["mapping_rpc_timeout_seconds"])
        self.assertEqual(60.0, payload["limits"]["mapping_provider_idle_timeout_seconds"])
        mapping_capabilities = payload["capabilities"]["mappings"]
        mapping_handshake = mapping_capabilities["handshake"]
        self.assertTrue(mapping_handshake["server_first"])
        self.assertEqual(3, mapping_handshake["handshake_version"])
        self.assertNotIn("file_api", mapping_capabilities)
        self.assertNotIn("git_api", mapping_capabilities)
        mapping_discovery = json.dumps(mapping_capabilities, sort_keys=True)
        for legacy_git_name in (
            "git_status", "git_diff", "git_diff_stat",
            "git_log", "git_show", "git_ls_files",
        ):
            self.assertNotIn(legacy_git_name, mapping_discovery)
        self.assertEqual("1.62.0", mapping_handshake["minimum_client_version"])
        self.assertEqual(30, mapping_handshake["client_hello_timeout_seconds"])
        self.assertEqual(44, len(mapping_handshake["server_fingerprint"]))
        self.assertEqual(
            ["output", "done", "reconnect", "error"],
            op("task", "stream")["events"],
        )
        self.assertEqual(64, payload["limits"]["sandbox_max_processes"])
        self.assertEqual(256 * 1024 * 1024, payload["limits"]["sandbox_memory_bytes"])
        self.assertEqual(100, payload["limits"]["sandbox_cpu_percent"])
        workflow = " ".join(payload["workflow"])
        self.assertIn("skills.openkapsel_rest", workflow)
        self.assertIn(".openkapsel.env", workflow)
        self.assertNotIn("MCP clients", workflow)
        self.assertIn("fs_mkdir", workflow)
        self.assertIn("fs_move", workflow)
        self.assertIn("recycle_list", workflow)
        self.assertIn("recycle_restore", workflow)
        self.assertIn("task_kill", workflow)
        self.assertIn("web_preview endpoint", workflow)
        self.assertIn("openkapsel_runtime.database", workflow)
        self.assertIn("portable SQLAlchemy APIs", workflow)
        self.assertIn("never accesses database storage directly", workflow)
        self.assertIn("OpenKapsel does not add an authentication layer", workflow)

        status, payload = self.request("GET", "/kapsel/w/wrong-token/")
        self.assertEqual(404, status)
        self.assertEqual("not_found", payload["error"]["code"])

    def test_public_rest_skill_manifest_files_and_dynamic_archive(self) -> None:
        status, raw_manifest, _ = self.raw_request(
            "GET", "/kapsel/skills/openkapsel-rest", authorize=False
        )
        self.assertEqual(200, status)
        manifest = json.loads(raw_manifest.decode("utf-8"))
        self.assertEqual("openkapsel-rest", manifest["name"])
        self.assertEqual("none", manifest["authentication"])
        self.assertNotIn("administration", manifest["description"].lower())
        self.assertIn("except MCP and administration", manifest["scope"])
        self.assertEqual(
            "https://ws.example.test/kapsel/skills/openkapsel-rest/archive.zip"
            f"?sha256={manifest['archive_sha256']}",
            manifest["archive_url"],
        )
        serialized = json.dumps(manifest, ensure_ascii=False)
        record = self.server.tokens.get("test-token")
        self.assertNotIn(record.token, serialized)
        self.assertNotIn(record.control_token, serialized)
        self.assertNotIn(record.preview_token, serialized)

        expected_names = set()
        for item in manifest["files"]:
            file_status, content, headers = self.raw_request(
                "GET",
                item["url"].removeprefix("https://ws.example.test"),
                authorize=False,
            )
            self.assertEqual(200, file_status, item["path"])
            self.assertEqual(item["bytes"], len(content))
            self.assertEqual(item["sha256"], hashlib.sha256(content).hexdigest())
            self.assertIn("ETag", headers)
            expected_names.add(f"openkapsel-rest/{item['path']}")

        archive_status, archive, archive_headers = self.raw_request(
            "GET", "/kapsel/skills/openkapsel-rest/archive.zip", authorize=False
        )
        self.assertEqual(200, archive_status)
        self.assertEqual("application/zip", archive_headers["Content-Type"])
        self.assertEqual(manifest["archive_bytes"], len(archive))
        self.assertEqual(manifest["archive_sha256"], hashlib.sha256(archive).hexdigest())
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            self.assertEqual(expected_names, set(bundle.namelist()))
            self.assertTrue(bundle.read("openkapsel-rest/SKILL.md").startswith(b"---\n"))
            self.assertIn(
                "openkapsel-rest/scripts/openkapsel_upload_tree.py", bundle.namelist()
            )
            self.assertNotIn(
                "openkapsel-rest/references/administration.md", bundle.namelist()
            )
            endpoint_reference = bundle.read("openkapsel-rest/references/endpoint-index.md")
            self.assertNotIn(b"/admin", endpoint_reference)
            self.assertIn(
                b"/mapping/<mapping_name>/rpc/<family>/<operation>",
                endpoint_reference,
            )
            self.assertNotIn(
                b"/mapping/<mapping_id>/rpc/",
                endpoint_reference,
            )
            self.assertIn(b"/fs/query/find", endpoint_reference)
            self.assertIn(b"/fs/query/grep", endpoint_reference)
            self.assertNotIn(b"/fs/query/search", endpoint_reference)
            files_reference = bundle.read("openkapsel-rest/references/files.md")
            self.assertIn(b"`text.insert_before`", files_reference)
            self.assertIn(b"`text.insert_after`", files_reference)
            self.assertIn(b"`fs_grep`", files_reference)
            self.assertIn(b"/fs/query/find", files_reference)
            self.assertIn(b"/fs/query/grep", files_reference)
            self.assertIn(b"timeout_seconds=5", files_reference)
            schedules_reference = bundle.read("openkapsel-rest/references/schedules.md")
            self.assertIn(b"`overlap_policy`", schedules_reference)
            self.assertIn(b"`misfire_policy`", schedules_reference)

        head_status, head_body, head_headers = self.raw_request(
            "HEAD", "/kapsel/skills/openkapsel-rest/archive.zip", authorize=False
        )
        self.assertEqual(200, head_status)
        self.assertEqual(b"", head_body)
        self.assertEqual(str(len(archive)), head_headers["Content-Length"])
        cached_status, cached_body, _ = self.raw_request(
            "GET",
            "/kapsel/skills/openkapsel-rest/archive.zip",
            headers={"If-None-Match": archive_headers["ETag"]},
            authorize=False,
        )
        self.assertEqual(304, cached_status)
        self.assertEqual(b"", cached_body)

        missing_status, missing, _ = self.raw_request(
            "GET", "/kapsel/skills/openkapsel-rest/../config.json", authorize=False
        )
        self.assertEqual(404, missing_status)
        self.assertEqual(
            "skill_file_not_found",
            json.loads(missing.decode("utf-8"))["error"]["code"],
        )
        self.assertFalse(
            (Path(__file__).resolve().parents[1] / "skills/openkapsel-rest/archive.zip").exists()
        )

    def test_read_url_and_bearer_control_token_are_separate(self) -> None:
        record = self.server.tokens.get("test-token")
        status, raw, headers = self.raw_request(
            "GET",
            self.endpoint("/discovery/full"),
            authorize=False,
        )
        self.assertEqual(200, status)
        discovery = json.loads(raw)
        self.assertFalse(discovery["authentication"]["control_authorized"])
        self.assertNotIn("control_token", discovery["authentication"])
        self.assertEqual(
            record.credentials_expires_at,
            discovery["authentication"]["credentials_expires_at"],
        )
        self.assertEqual(record.expires_at, discovery["authentication"]["preview_token_expires_at"])
        self.assertTrue(discovery["authentication"]["preview_token_uses_workspace_lifetime"])
        self.assertNotIn(record.control_token, raw.decode("utf-8"))
        self.assertTrue(discovery["capabilities"]["files"]["read"])
        self.assertFalse(discovery["capabilities"]["files"]["write"])
        self.assertFalse(discovery["capabilities"]["context"]["enabled"])
        self.assertEqual("none", discovery["capabilities"]["shell"])
        self.assertTrue(discovery["capabilities"]["extra_paths_redacted"])
        self.assertNotIn("mcp", discovery["endpoints"])
        context_query = discovery_operation(discovery, "context", "query")
        context_tree = discovery_operation(discovery, "context", "plan_tree")
        fs_mutate = discovery_operation(discovery, "fs_write", "mutate")
        self.assertFalse(context_query["available"])
        self.assertIn("redacted", context_query["details"])
        self.assertFalse(context_tree["available"])
        self.assertIn("redacted", context_tree["details"])
        self.assertNotIn("body_fields", fs_mutate)
        self.assertIn("redacted", fs_mutate["details"])
        self.assertEqual("Authorization", headers["Vary"])

        status, raw, _ = self.raw_request(
            "GET",
            self.endpoint("/discovery/files"),
            authorize=False,
        )
        self.assertEqual(200, status)
        file_discovery = json.loads(raw)
        self.assertTrue(
            discovery_operation(file_discovery, "fs_read", "files")["available"]
        )
        file_mutate = discovery_operation(file_discovery, "fs_write", "mutate")
        self.assertFalse(file_mutate["available"])
        self.assertIn("redacted", file_mutate["details"])

        read_body = json.dumps({"paths": ["project/hello.txt"]}).encode()
        status, raw, _ = self.raw_request(
            "POST",
            self.endpoint("/fs/read/files"),
            read_body,
            {"Content-Type": "application/json"},
            authorize=False,
        )
        self.assertEqual(200, status)
        self.assertIn("hello world", json.loads(raw)["items"][0]["content"])

        status, raw, _ = self.raw_request(
            "POST",
            self.endpoint("/fs/read/files?taskname=anonymous-read&message=record"),
            read_body,
            {"Content-Type": "application/json"},
            authorize=False,
        )
        self.assertEqual(401, status)
        self.assertEqual("control_token_required", json.loads(raw)["error"]["code"])

        body = json.dumps({"items": [{"op": "file.create", "path": "project/no-auth.txt", "content": "blocked"}]}).encode()
        status, raw, headers = self.raw_request(
            "POST",
            self.endpoint("/fs/write/mutate"),
            body,
            {"Content-Type": "application/json"},
            authorize=False,
        )
        self.assertEqual(401, status)
        self.assertEqual("control_token_required", json.loads(raw)["error"]["code"])

        self.assertEqual('Bearer realm="OpenKapsel"', headers["WWW-Authenticate"])
        self.assertFalse((self.root / "project" / "no-auth.txt").exists())

        status, raw, headers = self.raw_request(
            "POST",
            self.endpoint("/fs/read/files"),
            read_body,
            {"Authorization": "Bearer invalid-control-token", "Content-Type": "application/json"},
            authorize=False,
        )
        self.assertEqual(401, status)
        self.assertEqual("invalid_control_token", json.loads(raw)["error"]["code"])
        self.assertIn('error="invalid_token"', headers["WWW-Authenticate"])

        other = self.server.tokens.create(
            name="Other control",
            expires_at=None,
            path_prefix="other-control",
            can_read=True,
            can_write=True,
            shell_mode="none",
        )
        status, raw, _ = self.raw_request(
            "POST",
            self.endpoint("/fs/read/files"),
            read_body,
            {"Authorization": f"Bearer {other.control_token}", "Content-Type": "application/json"},
            authorize=False,
        )
        self.assertEqual(403, status)
        self.assertEqual("token_binding_mismatch", json.loads(raw)["error"]["code"])

        status, raw, _ = self.raw_request(
            "POST",
            self.mcp_endpoint("test-token"),
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode(),
            {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            authorize=False,
        )
        self.assertEqual(401, status)
        self.assertEqual("invalid_token", json.loads(raw)["error"]["code"])

        status, privileged = self.request("GET", self.endpoint("/discovery/full"))
        self.assertEqual(200, status)
        self.assertTrue(privileged["authentication"]["control_authorized"])
        self.assertTrue(privileged["capabilities"]["files"]["write"])
        self.assertNotIn("mcp", privileged["endpoints"])
        self.assertIn(
            "body_fields",
            privileged["endpoints"]["fs_write"]["operations"]["mutate"],
        )
        self.assertNotIn(record.control_token, json.dumps(privileged))

    def test_workspace_credentials_self_renew_only_inside_two_day_window(self) -> None:
        current = self.server.tokens.get("test-token")
        old_read = current.token
        old_control = current.control_token
        old_preview = current.preview_token
        old_actor = current.actor_id

        status, payload = self.request(
            "POST", self.endpoint("/credential/renew")
        )
        self.assertEqual(409, status)
        self.assertEqual("credentials_renewal_not_due", payload["error"]["code"])
        self.assertEqual(old_read, self.server.tokens.get(old_read).token)

        due_at = datetime.now(timezone.utc) + timedelta(hours=47)
        current = self.server.tokens.update(
            old_read,
            credentials_expires_at=due_at.isoformat(),
        )
        status, raw, headers = self.raw_request(
            "POST",
            f"/kapsel/w/{old_read}/credential/renew",
            headers={"Authorization": f"Bearer {current.control_token}"},
            authorize=False,
        )
        self.assertEqual(200, status)
        self.assertEqual("no-store", headers["Cache-Control"])

        renewed = json.loads(raw)
        self.assertNotEqual(old_read, renewed["read_token"])
        self.assertNotEqual(old_control, renewed["control_token"])
        self.assertEqual(
            f"https://ws.example.test/kapsel/w/{renewed['read_token']}/",
            renewed["workspace_url"],
        )
        renewed_record = self.server.tokens.get(renewed["read_token"])
        self.assertEqual(old_preview, renewed_record.preview_token)
        self.assertEqual(renewed["control_token"], renewed_record.control_token)
        self.assertEqual(old_actor, renewed_record.actor_id)
        expiry = datetime.fromisoformat(renewed["credentials_expires_at"])
        remaining = expiry - datetime.now(timezone.utc)
        self.assertGreater(remaining, timedelta(days=2, hours=23, minutes=59))
        self.assertLessEqual(remaining, timedelta(days=3))

        status, _raw, _headers = self.raw_request(
            "GET", f"/kapsel/w/{old_read}/", authorize=False
        )
        self.assertEqual(404, status)
        status, _raw, _headers = self.raw_request(
            "GET",
            f"/kapsel/w/{renewed['read_token']}/",
            headers={"Authorization": f"Bearer {renewed['control_token']}"},
            authorize=False,
        )
        self.assertEqual(200, status)

    def test_per_token_environment_rest_storage_validation_and_context_redaction(self) -> None:
        record = self.server.tokens.get("test-token")
        plan_id = self._ensure_test_plan(record.token)
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"

        status, raw, _ = self.raw_request(
            "GET", endpoint("/env"), authorize=False
        )
        self.assertEqual(401, status)
        self.assertEqual("control_token_required", json.loads(raw)["error"]["code"])

        status, replaced = self.request(
            "PUT",
            endpoint("/env"),
            {
                "variables": {"API_KEY": "very-secret", "APP_MODE": "test"},
                "rc": "export PROJECT_READY=yes\n",
                "plan_id": plan_id,
                "taskname": "environment-test",
                "message": "Configure the test Shell environment",
            },
        )
        self.assertEqual(200, status)
        self.assertEqual(["API_KEY", "APP_MODE"], replaced["variable_names"])
        self.assertNotIn("variables", replaced)
        self.assertNotIn("rc", replaced)
        path = (
            self.root
            / ".openkapsel"
            / "env"
            / f"{record.app_id}.json"
        )
        self.assertTrue(path.is_file())
        self.assertEqual(0o600, path.stat().st_mode & 0o777)

        status, discovery = self.request("GET", endpoint("/discovery/shell"))
        self.assertEqual(200, status)
        self.assertTrue(discovery["capabilities"]["environment"]["configured"])
        self.assertNotIn("very-secret", json.dumps(discovery))
        self.assertIn("environment", discovery["endpoints"])
        self.assertEqual(
            {"get", "replace", "clear"},
            set(discovery["endpoints"]["environment"]["operations"]),
        )

        context_entries, total = self.server.context_for(self.root).query(
            entry_id=replaced["context_id"]
        )
        self.assertEqual(1, total)
        self.assertNotIn("variables", context_entries[0]["request"])
        self.assertNotIn("rc", context_entries[0]["request"])
        self.assertNotIn("very-secret", json.dumps(context_entries[0]))

        status, raw, headers = self.raw_request("GET", endpoint("/env"))
        self.assertEqual(200, status)
        loaded = json.loads(raw)
        self.assertEqual("very-secret", loaded["variables"]["API_KEY"])
        self.assertEqual("export PROJECT_READY=yes\n", loaded["rc"])
        self.assertEqual("no-store", headers["Cache-Control"])

        previous_host_secret = os.environ.get("OPENKAPSEL_HOST_SECRET")
        os.environ["OPENKAPSEL_HOST_SECRET"] = "must-not-leak"
        try:
            status, task = self.request(
                "POST",
                endpoint("/shell/exec"),
                {
                    "command": (
                        "printf '%s|%s|%s|%s' \"$API_KEY\" \"$PROJECT_READY\" "
                        "\"$OPENKAPSEL_HOST_SECRET\" \"$OPENKAPSEL_WORKSPACE\""
                    ),
                    "plan_id": plan_id,
                    "taskname": "environment-test",
                    "message": "Verify Shell environment injection",
                },
            )
            self.assertEqual(202, status)
            finished = self.wait_for_task(task["task_id"])
        finally:
            if previous_host_secret is None:
                os.environ.pop("OPENKAPSEL_HOST_SECRET", None)
            else:
                os.environ["OPENKAPSEL_HOST_SECRET"] = previous_host_secret
        self.assertEqual(0, finished["exit_code"])
        self.assertEqual(
            f"very-secret|yes||{self.root.resolve()}",
            finished["stdout"],
        )

        status, invalid = self.request(
            "PUT",
            endpoint("/env"),
            {
                "variables": {"HTTP_PROXY": "http://bypass.invalid"},
                "rc": "",
                "plan_id": plan_id,
                "taskname": "environment-test",
                "message": "Verify reserved environment validation",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_environment", invalid["error"]["code"])

        status, cleared = self.request(
            "DELETE",
            endpoint("/env"),
            {
                "plan_id": plan_id,
                "taskname": "environment-test",
                "message": "Clear the test Shell environment",
            },
        )
        self.assertEqual(200, status)
        self.assertTrue(cleared["cleared"])
        self.assertFalse(path.exists())
        status, empty = self.request("GET", endpoint("/env"))
        self.assertEqual(200, status)
        self.assertFalse(empty["configured"])

        secondary = self.server.tokens.create(
            name="Environment deletion token",
            expires_at=None,
            path_prefix="environment-delete",
            can_read=True,
            can_write=True,
            shell_mode="none",
        )
        secondary_plan = self._ensure_test_plan(secondary.token)
        secondary_endpoint = f"/kapsel/w/{secondary.token}/env"
        status, _ = self.request(
            "PUT",
            secondary_endpoint,
            {
                "variables": {"DELETE_WITH_TOKEN": "yes"},
                "rc": "",
                "plan_id": secondary_plan,
                "taskname": "environment-test",
                "message": "Create environment slated for token deletion",
            },
        )
        self.assertEqual(200, status)
        secondary_path = (
            self.root
            / "environment-delete"
            / ".openkapsel"
            / "env"
            / f"{secondary.app_id}.json"
        )
        self.assertTrue(secondary_path.is_file())
        self.server.tokens.delete(secondary.token)
        self.assertFalse(secondary_path.exists())

    def test_bodyless_endpoints_drain_unexpected_body_on_keepalive(self) -> None:
        def request_then_discovery(method: str, path: str, expected_status: int) -> None:
            connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                connection.request(
                    method,
                    path,
                    body=b"{}",
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": (
                            "Bearer "
                            + self.server.tokens.get("test-token").control_token
                        ),
                        "OpenKapsel-Plan-Id": str(
                            self._ensure_test_plan("test-token")
                        ),
                        "OpenKapsel-Taskname": "keepalive-test",
                        "OpenKapsel-Message": "test bodyless operation",
                    },
                )
                response = connection.getresponse()
                self.assertEqual(expected_status, response.status)
                response.read()

                connection.request(
                    "GET",
                    self.endpoint("/"),
                    headers={
                        "Authorization": (
                            "Bearer "
                            + self.server.tokens.get("test-token").control_token
                        )
                    },
                )
                response = connection.getresponse()
                self.assertEqual(200, response.status)
                self.assertEqual("openkapsel/1", json.loads(response.read())["protocol"])
            finally:
                connection.close()

        status, upload = self.request(
            "POST",
            self.endpoint("/upload/create"),
            {"path": "project/empty.bin", "size": 0},
        )
        self.assertEqual(201, status)
        request_then_discovery(
            "POST", self.endpoint(f"/upload/commit/{upload['upload_id']}"), 201
        )

        status, upload = self.request(
            "POST",
            self.endpoint("/upload/create"),
            {"path": "project/cancelled.bin", "size": 1},
        )
        self.assertEqual(201, status)
        request_then_discovery(
            "POST", self.endpoint(f"/upload/cancel/{upload['upload_id']}"), 204
        )

        status, task = self.request(
            "POST", self.endpoint("/shell/exec"), {"command": "sleep 30"}
        )
        self.assertEqual(202, status)
        request_then_discovery(
            "POST", self.endpoint(f"/task/interrupt/{task['task_id']}"), 200
        )
        self.wait_for_task(task["task_id"])

        status, task = self.request(
            "POST", self.endpoint("/shell/exec"), {"command": "sleep 30"}
        )
        self.assertEqual(202, status)
        request_then_discovery(
            "DELETE", self.endpoint(f"/task/{task['task_id']}"), 200
        )
        self.wait_for_task(task["task_id"])

    def test_browser_discovery_is_html_and_errors_keep_real_status(self) -> None:
        browser_headers = {"Accept": "text/html,application/xhtml+xml"}
        status, body, headers = self.raw_request(
            "GET",
            self.endpoint("/"),
            headers=browser_headers,
            authorize=False,
        )
        self.assertEqual(200, status)
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        page = body.decode("utf-8")
        self.assertIn("OpenKapsel Discovery", page)
        self.assertIn("openkapsel/1", page)
        self.assertIn("Machine-readable Discovery JSON", page)
        self.assertNotIn(self.server.tokens.get("test-token").control_token, page)
        self.assertIn("control_authorized", page)

        status, body, headers = self.raw_request(
            "GET",
            self.endpoint("/discovery/restricted_http"),
            headers=browser_headers,
            authorize=False,
        )
        self.assertEqual(200, status)
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        transport_page = body.decode("utf-8")
        self.assertIn("signed_get_envelope", transport_page)
        self.assertIn("HMAC-SHA256", transport_page)
        self.assertIn("nonce", transport_page)

        status, body, headers = self.raw_request(
            "GET",
            "/kapsel/w/invalid-browser-token/",
            headers=browser_headers,
        )
        self.assertEqual(404, status)
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        error_page = body.decode("utf-8")
        self.assertIn("HTTP 404", error_page)
        self.assertIn("not_found", error_page)

        status, payload = self.request("GET", self.endpoint("/"))
        self.assertEqual(200, status)
        self.assertEqual("openkapsel/1", payload["protocol"])

    def test_binary_stat_range_and_atomic_direct_upload(self) -> None:
        record = self.server.tokens.create(
            name="Binary upload workspace",
            expires_at=None,
            path_prefix="binary-upload",
            can_read=True,
            can_write=True,
            shell_mode="none",
            allowed_commands=(),
        )
        scope = self.root / "binary-upload"
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"
        content = bytes(range(256)) * 8
        query = urlencode({"path": "blob.bin"})
        digest = hashlib.sha256(content).hexdigest()
        status, raw, headers = self.raw_request(
            "PUT",
            endpoint(f"/fs/content?{query}"),
            content,
            {"Content-Type": "application/octet-stream", "X-Content-SHA256": digest},
        )
        self.assertEqual(201, status)
        written = json.loads(raw)
        self.assertEqual(digest, written["sha256"])
        self.assertEqual(content, (scope / "blob.bin").read_bytes())

        status, stat_payload = self.request("GET", endpoint(f"/fs/query/stat?{query}"))
        self.assertEqual(200, status)
        self.assertEqual(len(content), stat_payload["size"])
        self.assertEqual("application/octet-stream", stat_payload["content_type"])
        etag = stat_payload["etag"]

        status, body, headers = self.raw_request(
            "GET",
            endpoint(f"/fs/content?{query}"),
            headers={"Range": "bytes=100-299"},
        )
        self.assertEqual(206, status)
        self.assertEqual(content[100:300], body)
        self.assertEqual(f"bytes 100-299/{len(content)}", headers["Content-Range"])
        self.assertEqual("bytes", headers["Accept-Ranges"])

        status, body, headers = self.raw_request("HEAD", endpoint(f"/fs/content?{query}"))
        self.assertEqual(200, status)
        self.assertEqual(b"", body)
        self.assertEqual(str(len(content)), headers["Content-Length"])
        self.assertEqual(etag, headers["ETag"])

        status, payload = self.request(
            "PUT",
            endpoint(f"/fs/content?{query}"),
            None,
        )
        self.assertEqual(409, status)
        self.assertEqual("path_exists", payload["error"]["code"])

        replacement = b"replacement\x00binary"
        status, rejected, _ = self.raw_request(
            "PUT",
            endpoint(f"/fs/content?{query}&overwrite=true"),
            replacement,
            {"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(400, status)
        self.assertEqual("overwrite_not_supported", json.loads(rejected)["error"]["code"])
        self.assertEqual(content, (scope / "blob.bin").read_bytes())

        status, recycled = self.request(
            "POST", endpoint("/fs/write/mutate"), {"items": [{
                "op": "path.delete", "path": "blob.bin", "expected_etag": etag,
            }]}
        )
        self.assertEqual(200, status, recycled)
        self.assertTrue(recycled["items"][0]["recycled"])
        status, raw, _ = self.raw_request(
            "PUT",
            endpoint(f"/fs/content?{query}"),
            replacement,
            {"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(201, status)
        self.assertEqual(replacement, (scope / "blob.bin").read_bytes())
        status, recycle = self.request("GET", endpoint("/recycle/list"))
        self.assertEqual(200, status)
        self.assertIn("blob.bin", [item["original_path"] for item in recycle["entries"]])

    def test_resumable_upload_offset_checksum_and_reload(self) -> None:
        content = (b"large-binary\x00" * 1000) + b"done"
        digest = hashlib.sha256(content).hexdigest()
        status, upload = self.request(
            "POST",
            self.endpoint("/upload/create"),
            {
                "path": "project/resumable.bin",
                "size": len(content),
                "sha256": digest,
            },
        )
        self.assertEqual(201, status)
        self.assertEqual(self.server.config.upload_chunk_bytes, upload["recommended_chunk_size"])
        upload_id = upload["upload_id"]
        first = content[:5000]
        status, raw, _ = self.raw_request(
            "PATCH",
            self.endpoint(f"/upload/chunk/{upload_id}"),
            first,
            {"Content-Type": "application/octet-stream", "Upload-Offset": "0"},
        )
        self.assertEqual(200, status)
        self.assertEqual(len(first), json.loads(raw)["offset"])

        status, payload = self.request("GET", self.endpoint(f"/upload/status/{upload_id}"))
        self.assertEqual(200, status)
        self.assertEqual(len(first), payload["offset"])
        status, _, headers = self.raw_request("HEAD", self.endpoint(f"/upload/status/{upload_id}"))
        self.assertEqual(200, status)
        self.assertEqual(str(len(first)), headers["Upload-Offset"])

        self.server.uploads = UploadRegistry(
            self.server.config.upload_state_dir,
            ttl_seconds=self.server.config.upload_ttl_seconds,
            max_file_bytes=self.server.config.max_file_bytes,
            max_incomplete_bytes=self.server.config.max_incomplete_upload_bytes,
            recommended_chunk_size=self.server.config.upload_chunk_bytes,
        )
        status, wrong, _ = self.raw_request(
            "PATCH",
            self.endpoint(f"/upload/chunk/{upload_id}"),
            b"wrong",
            {"Content-Type": "application/octet-stream", "Upload-Offset": "0"},
        )
        self.assertEqual(409, status)
        self.assertEqual(len(first), json.loads(wrong)["error"]["details"]["expected"])

        status, raw, _ = self.raw_request(
            "PATCH",
            self.endpoint(f"/upload/chunk/{upload_id}"),
            content[len(first) :],
            {"Content-Type": "application/octet-stream", "Upload-Offset": str(len(first))},
        )
        self.assertEqual(200, status)
        self.assertTrue(json.loads(raw)["complete"])
        status, committed = self.request("POST", self.endpoint(f"/upload/commit/{upload_id}"), {})
        self.assertEqual(201, status)
        self.assertEqual(digest, committed["sha256"])
        self.assertEqual(content, (self.root / "project" / "resumable.bin").read_bytes())
        status, missing = self.request("GET", self.endpoint(f"/upload/status/{upload_id}"))
        self.assertEqual(404, status)
        self.assertEqual("upload_not_found", missing["error"]["code"])

        status, duplicate = self.request(
            "POST",
            self.endpoint("/upload/create"),
            {"path": "project/resumable.bin", "size": 1},
        )
        self.assertEqual(409, status)
        self.assertEqual("path_exists", duplicate["error"]["code"])
        status, forbidden_overwrite = self.request(
            "POST",
            self.endpoint("/upload/create"),
            {"path": "project/resumable.bin", "size": 1, "overwrite": True},
        )
        self.assertEqual(400, status)
        self.assertEqual("overwrite_not_supported", forbidden_overwrite["error"]["code"])

        status, pending = self.request(
            "POST", self.endpoint("/upload/create"), {"path": "project/race.bin", "size": 4}
        )
        self.assertEqual(201, status)
        status, _, _ = self.raw_request(
            "PATCH",
            self.endpoint(f"/upload/chunk/{pending['upload_id']}"),
            b"new!",
            {"Content-Type": "application/octet-stream", "Upload-Offset": "0"},
        )
        self.assertEqual(200, status)
        (self.root / "project" / "race.bin").write_bytes(b"keep")
        status, conflict = self.request(
            "POST", self.endpoint(f"/upload/commit/{pending['upload_id']}"), {}
        )
        self.assertEqual(409, status)
        self.assertEqual("path_exists", conflict["error"]["code"])
        self.assertEqual(b"keep", (self.root / "project" / "race.bin").read_bytes())

        outside = Path(self.temp.name) / "outside-sensitive.bin"
        outside.write_bytes(b"untouched")
        status, attacked = self.request(
            "POST",
            self.endpoint("/upload/create"),
            {"path": "project/attacked.bin", "size": 4},
        )
        self.assertEqual(201, status)
        attacked_id = attacked["upload_id"]
        attacked_record = self.server.uploads.get(attacked_id, "test-token")
        Path(attacked_record.temp_path).unlink()
        Path(attacked_record.temp_path).symlink_to(outside)
        status, raw, _ = self.raw_request(
            "PATCH",
            self.endpoint(f"/upload/chunk/{attacked_id}"),
            b"evil",
            {"Content-Type": "application/octet-stream", "Upload-Offset": "0"},
        )
        self.assertEqual(409, status)
        self.assertEqual("upload_temp_changed", json.loads(raw)["error"]["code"])
        self.assertEqual(b"untouched", outside.read_bytes())

    def test_skill_batch_upload_filters_resumes_and_overwrites_explicitly(self) -> None:
        scripts = Path(__file__).resolve().parents[1] / "skills" / "openkapsel-rest" / "scripts"
        sys.path.insert(0, str(scripts))
        try:
            import openkapsel_upload
            import openkapsel_upload_tree
        finally:
            sys.path.remove(str(scripts))

        local = Path(self.temp.name) / "bundle"
        (local / "nested").mkdir(parents=True)
        (local / "empty").mkdir()
        (local / "cache").mkdir()
        (local / "small.txt").write_text("small-v1", encoding="utf-8")
        large = b"large-block\x00" * 700_000
        (local / "large.bin").write_bytes(large)
        (local / "nested" / "keep.txt").write_text("keep", encoding="utf-8")
        (local / "ignored.tmp").write_text("ignore", encoding="utf-8")
        (local / "cache" / "ignored.txt").write_text("ignore", encoding="utf-8")

        record = self.server.tokens.create(
            name="Batch upload test",
            expires_at=None,
            path_prefix="batch-upload",
            can_read=True,
            can_write=True,
            shell_mode="none",
        )
        base = f"http://127.0.0.1:{self.port}/kapsel/w/{record.token}"
        state_file = Path(self.temp.name) / "batch-state.json"
        common = [
            str(local),
            "--destination", "imports",
            "--base-url", base,
            "--control-token", record.control_token,
            "--plan-id", str(self._ensure_test_plan(record.token)),
            "--taskname", "batch-upload",
            "--message", "Upload filtered test tree",
            "--exclude", "*.tmp",
            "--exclude", "cache",
            "--force-resumable",
            "--state-file", str(state_file),
            "--retries", "0",
            "--retry-delay", "0",
        ]
        real_api_request = openkapsel_upload.api_request
        patch_calls = 0

        def interrupt_second_chunk(*args, **kwargs):
            nonlocal patch_calls
            if args[0] == "PATCH" and "upload/chunk/" in args[1]:
                patch_calls += 1
                if patch_calls == 2:
                    raise KeyboardInterrupt
            return real_api_request(*args, **kwargs)

        with (
            patch.object(openkapsel_upload, "api_request", side_effect=interrupt_second_chunk),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(130, openkapsel_upload_tree.main(common))
        self.assertTrue(state_file.exists())
        serialized_state = state_file.read_text(encoding="utf-8")
        self.assertNotIn(record.token, serialized_state)
        self.assertNotIn(record.control_token, serialized_state)
        self.assertNotIn(base, serialized_state)
        interrupted = json.loads(serialized_state)
        large_state = interrupted["files"]["imports/bundle/large.bin"]
        self.assertTrue(large_state["upload_id"].startswith("upload_"))
        self.assertGreater(large_state["offset"], 0)
        self.assertLess(large_state["offset"], len(large))

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, openkapsel_upload_tree.main(common))
        summary = json.loads(stdout.getvalue())
        self.assertTrue(summary["complete"])
        self.assertGreaterEqual(summary["resumed"], 1)
        self.assertEqual(2, summary["filtered"])
        self.assertFalse(state_file.exists())
        remote = self.root / "batch-upload" / "imports" / "bundle"
        self.assertEqual(large, (remote / "large.bin").read_bytes())
        self.assertEqual("small-v1", (remote / "small.txt").read_text(encoding="utf-8"))
        self.assertEqual("keep", (remote / "nested" / "keep.txt").read_text(encoding="utf-8"))
        self.assertTrue((remote / "empty").is_dir())
        self.assertFalse((remote / "ignored.tmp").exists())
        self.assertFalse((remote / "cache").exists())

        unchanged_stdout = io.StringIO()
        with contextlib.redirect_stdout(unchanged_stdout), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(0, openkapsel_upload_tree.main(common))
        unchanged_summary = json.loads(unchanged_stdout.getvalue())
        self.assertEqual(0, unchanged_summary["uploaded"])
        self.assertEqual(3, unchanged_summary["already_present"])

        (local / "small.txt").write_text("small-v2", encoding="utf-8")
        replace_state = Path(self.temp.name) / "replace-state.json"
        replace = [
            *common[: common.index("--force-resumable")],
            "--include", "small.txt",
            "--state-file", str(replace_state),
            "--retries", "0",
            "--retry-delay", "0",
        ]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, openkapsel_upload_tree.main(replace))
        self.assertEqual("small-v1", (remote / "small.txt").read_text(encoding="utf-8"))

        overwrite = [*replace, "--overwrite"]
        overwrite_state = Path(self.temp.name) / "overwrite-state.json"
        overwrite[overwrite.index(str(replace_state))] = str(overwrite_state)
        overwrite_stdout = io.StringIO()
        overwrite_stderr = io.StringIO()
        with contextlib.redirect_stdout(overwrite_stdout), contextlib.redirect_stderr(overwrite_stderr):
            overwrite_status = openkapsel_upload_tree.main(overwrite)
        self.assertEqual(
            0,
            overwrite_status,
            overwrite_stderr.getvalue() + overwrite_stdout.getvalue(),
        )
        self.assertEqual("small-v2", (remote / "small.txt").read_text(encoding="utf-8"))
        recycle_entries, _total = self.server.recycle_for(
            self.root / "batch-upload"
        ).list_items(0, 100)
        self.assertIn(
            "imports/bundle/small.txt",
            [entry["original_path"] for entry in recycle_entries],
        )

    def test_skill_upload_retries_transient_status_with_configured_delay(self) -> None:
        scripts = Path(__file__).resolve().parents[1] / "skills" / "openkapsel-rest" / "scripts"
        sys.path.insert(0, str(scripts))
        try:
            import openkapsel_upload
            from openkapsel_http import HttpResult
        finally:
            sys.path.remove(str(scripts))
        sleeps: list[float] = []
        client = openkapsel_upload.UploadClient(
            base_url="https://workspace.invalid/w/read-token",
            control_token="control-token",
            plan_id=1,
            taskname="retry",
            message="Retry a transient request",
            retries=2,
            retry_delay=0.25,
            sleep=sleeps.append,
        )
        responses = [
            HttpResult(503, {}, b"{}"),
            HttpResult(429, {"Retry-After": "0.5"}, b"{}"),
            HttpResult(200, {}, b"{}"),
        ]
        with patch.object(openkapsel_upload, "api_request", side_effect=responses):
            result = client.request("GET", "discovery/files")
        self.assertEqual(200, result.status)
        self.assertEqual([0.25, 0.5], sleeps)

    def test_text_character_cursor_continuation(self) -> None:
        path = self.root / "project" / "unicode.txt"
        content = "áé🙂çø\n" * 100
        path.write_text(content, encoding="utf-8")
        collected = []
        offset = 0
        while True:
            status, _, item = self.read_one(
                "project/unicode.txt",
                offset=offset,
                limit=7,
            )
            self.assertEqual(200, status)
            collected.append(item["content"])
            if not item["truncated"]:
                break
            self.assertGreater(item["next_offset"], offset)
            offset = item["next_offset"]
        self.assertEqual(content, "".join(collected))

    def test_file_manifest_and_batch_recycle_delete(self) -> None:
        record = self.server.tokens.create(
            name="Batch file APIs",
            expires_at=None,
            path_prefix="batch-files",
            can_read=True,
            can_write=True,
            shell_mode="none",
        )
        scope = self.root / "batch-files"
        same_content = b"same content\n"
        (scope / "same.txt").write_bytes(same_content)
        (scope / "conflict.txt").write_text("remote", encoding="utf-8")
        (scope / "exists.txt").write_text("exists", encoding="utf-8")
        (scope / "folder").mkdir()
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"

        manifest_body = {
            "items": [
                {"path": "same.txt", "size": len(same_content), "sha256": hashlib.sha256(same_content).hexdigest()},
                {"path": "conflict.txt", "size": 1},
                {"path": "missing.txt", "size": 0},
                {"path": "exists.txt"},
                {"path": "folder", "size": 0},
            ],
            "include_sha256": True,
        }
        status, raw, _headers = self.raw_request(
            "POST", endpoint("/fs/query/manifest"), json.dumps(manifest_body).encode("utf-8"),
            {"Content-Type": "application/json"}, authorize=False,
        )
        self.assertEqual(200, status)
        manifest = json.loads(raw)
        self.assertEqual(
            ["same", "conflict", "missing", "exists", "conflict"],
            [item["status"] for item in manifest["items"]],
        )
        self.assertEqual(1, manifest["counts"]["same"])
        self.assertEqual(hashlib.sha256(same_content).hexdigest(), manifest["items"][0]["sha256"])

        (scope / "delete-a.txt").write_text("a", encoding="utf-8")
        (scope / "delete-b").mkdir()
        (scope / "delete-b" / "nested.txt").write_text("b", encoding="utf-8")
        a_etag = self.file_etag("delete-a.txt", token=record.token)
        b_etag = self.file_etag("delete-b", token=record.token)
        nested_etag = self.file_etag("delete-b/nested.txt", token=record.token)

        status, rejected_raw, _headers = self.raw_request(
            "POST", endpoint("/fs/write/mutate"),
            json.dumps({"items": [{"op": "path.delete", "path": "delete-a.txt", "expected_etag": a_etag}]}).encode("utf-8"),
            {"Content-Type": "application/json"}, authorize=False,
        )
        self.assertEqual(401, status)
        self.assertEqual("control_token_required", json.loads(rejected_raw)["error"]["code"])

        status, rejected = self.mutate([
            {"op": "path.delete", "path": "delete-a.txt", "expected_etag": a_etag},
            {"op": "path.delete", "path": "missing.txt", "expected_etag": '"missing"'},
        ], token=record.token)
        self.assertEqual(404, status)
        self.assertEqual("path_not_found", rejected["error"]["code"])
        self.assertTrue((scope / "delete-a.txt").exists())

        status, rejected = self.mutate([
            {"op": "path.delete", "path": "delete-b", "expected_etag": b_etag},
            {"op": "path.delete", "path": "delete-b/nested.txt", "expected_etag": nested_etag},
        ], token=record.token)
        self.assertEqual(400, status)
        self.assertEqual("overlapping_paths", rejected["error"]["code"])
        self.assertTrue((scope / "delete-b" / "nested.txt").exists())

        status, deleted = self.mutate([
            {"op": "path.delete", "path": "delete-a.txt", "expected_etag": a_etag},
            {"op": "path.delete", "path": "delete-b", "expected_etag": b_etag},
        ], token=record.token)
        self.assertEqual(200, status)
        self.assertTrue(deleted["committed"])
        self.assertEqual(2, deleted["changed"])
        self.assertTrue(all(item["recycled"] for item in deleted["items"]))
        self.assertFalse((scope / "delete-a.txt").exists())
        self.assertFalse((scope / "delete-b").exists())
        entries, _total = self.server.recycle_for(scope).list_items(0, 100)
        self.assertTrue({"delete-a.txt", "delete-b"}.issubset({entry["original_path"] for entry in entries}))

    def test_selective_metadata_search_and_directory_tree(self) -> None:
        project = self.root / "project"
        nested = project / "src" / "deep"
        nested.mkdir(parents=True)
        (project / "root.txt").write_text("Needle at root\n", encoding="utf-8")
        (project / "src" / "one.py").write_text("print('needle one')\n", encoding="utf-8")
        (nested / "two.py").write_text("NEEDLE two\n", encoding="utf-8")
        (nested / "binary.bin").write_bytes(b"needle\x00binary")

        query = urlencode({"path": "project/root.txt", "fields": "size,modified_at,sha256"})
        status, metadata = self.request("GET", self.endpoint(f"/fs/query/stat?{query}"))
        self.assertEqual(200, status)
        self.assertEqual({"size", "modified_at", "sha256"}, set(metadata["fields"]))
        self.assertEqual(hashlib.sha256(b"Needle at root\n").hexdigest(), metadata["sha256"])
        self.assertNotIn("type", metadata)
        self.assertNotIn("created_at", metadata)

        query = urlencode(
            {
                "path": "project",
                "query": "needle",
                "depth": 1,
                "case_sensitive": "false",
            }
        )
        status, searched = self.request("GET", self.endpoint(f"/fs/query/grep?{query}"))
        self.assertEqual(200, status)
        self.assertEqual(2, searched["match_count"])
        self.assertFalse(any(item["path"].endswith("two.py") for item in searched["matches"]))
        legacy_status, _ = self.request(
            "GET",
            self.endpoint(f"/fs/query/search?{query}"),
        )
        self.assertEqual(404, legacy_status)

        query = urlencode(
            {
                "path": "project",
                "query": "needle\\s+two",
                "depth": 2,
                "regex": "true",
                "case_sensitive": "false",
            }
        )
        status, searched = self.request("GET", self.endpoint(f"/fs/query/grep?{query}"))
        self.assertEqual(200, status)
        self.assertEqual(1, searched["match_count"])
        self.assertGreaterEqual(searched["skipped_binary"], 1)

        query = urlencode({"path": "project", "depth": 2})
        status, tree = self.request("GET", self.endpoint(f"/fs/query/tree?{query}"))
        self.assertEqual(200, status)
        src = next(item for item in tree["tree"]["children"] if item["name"] == "src")
        self.assertIn("children", src)
        deep = next(item for item in src["children"] if item["name"] == "deep")
        self.assertNotIn("children", deep)

    def test_task_listing_interrupt_and_streaming_input_output(self) -> None:
        status, started = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {
                "command": (
                    "python3 -u -c 'import sys; print(\"ready\", flush=True); "
                    "line=sys.stdin.readline(); print(\"got:\"+line.strip(), flush=True)'"
                ),
                "interactive": True,
                "timeout_seconds": 10,
            },
        )
        self.assertEqual(202, status)
        task_id = started["task_id"]
        query = urlencode({"stdout_offset": 0, "stderr_offset": 0, "wait_seconds": 3})
        status, output = self.request("GET", self.endpoint(f"/task/output/{task_id}?{query}"))
        self.assertEqual(200, status)
        self.assertIn("ready", output["stdout"]["data"], output)
        next_stdout = output["stdout"]["next_offset"]

        deadline = time.monotonic() + 3
        while True:
            status, input_result = self.request(
                "POST",
                self.endpoint(f"/task/stdin/{task_id}"),
                {"data": "hello stream\n", "close": True},
            )
            if status == 200:
                break
            self.assertEqual("stdin_closed", input_result["error"]["code"])
            if time.monotonic() >= deadline:
                self.fail("interactive stdin did not become ready")
            time.sleep(0.02)
        query = urlencode(
            {"stdout_offset": next_stdout, "stderr_offset": 0, "wait_seconds": 3}
        )
        status, output = self.request("GET", self.endpoint(f"/task/output/{task_id}?{query}"))
        self.assertEqual(200, status)
        self.assertIn("got:hello stream", output["stdout"]["data"])
        finished = self.wait_for_task(task_id)
        self.assertEqual(0, finished["exit_code"])
        self.assertTrue(finished["interactive"])

        status, listed = self.request("GET", self.endpoint("/task/list?limit=10"))
        self.assertEqual(200, status)
        listed_task = next(item for item in listed["tasks"] if item["task_id"] == task_id)
        self.assertNotIn("stdout", listed_task)
        self.assertNotIn("stderr", listed_task)

        status, sleeping = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "sleep 30", "timeout_seconds": 60},
        )
        self.assertEqual(202, status)
        sleeping_id = sleeping["task_id"]
        status, interrupted = self.request(
            "POST", self.endpoint(f"/task/interrupt/{sleeping_id}"), {}
        )
        self.assertEqual(200, status)
        self.assertTrue(interrupted["interrupted"])
        stopped = self.wait_for_task(sleeping_id)
        self.assertTrue(stopped["interrupted"])
        self.assertFalse(stopped["force_killed"])
        self.assertNotEqual(0, stopped["exit_code"])

        status, killable = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "sleep 30", "timeout_seconds": 60},
        )
        self.assertEqual(202, status)
        status, killed = self.request(
            "DELETE", self.endpoint(f"/task/{killable['task_id']}"), {}
        )
        self.assertEqual(200, status)
        self.assertTrue(killed["interrupted"])
        self.assertTrue(killed["force_killed"])
        forced = self.wait_for_task(killable["task_id"])
        self.assertTrue(forced["force_killed"])
        self.assertNotEqual(0, forced["exit_code"])

        status, sse_task = self.request(
            "POST", self.endpoint("/shell/exec"), {"command": "printf sse-ok"}
        )
        status, body, headers = self.raw_request(
            "GET", self.endpoint(f"/task/stream/{sse_task['task_id']}")
        )
        self.assertEqual(200, status)
        self.assertTrue(headers["Content-Type"].startswith("text/event-stream"))
        stream = body.decode("utf-8")
        self.assertIn("event: output", stream)
        self.assertIn("sse-ok", stream)
        self.assertIn("event: done", stream)

    def test_sse_limits_duplicate_token_streams_and_requests_reconnect(self) -> None:
        status, task = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "sleep 30", "timeout_seconds": 60},
        )
        self.assertEqual(202, status)
        task_id = task["task_id"]
        record = self.server.tokens.get("test-token")
        first = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        first.request(
            "GET",
            self.endpoint(f"/task/stream/{task_id}"),
            headers={"Authorization": f"Bearer {record.control_token}"},
        )
        first_response = first.getresponse()
        self.assertEqual(200, first_response.status)

        status, raw, headers = self.raw_request(
            "GET",
            self.endpoint(f"/task/stream/{task_id}"),
        )
        self.assertEqual(429, status)
        self.assertEqual("1", headers["Retry-After"])
        error = json.loads(raw)["error"]
        self.assertEqual("too_many_streams", error["code"])
        self.assertEqual("token", error["details"]["scope"])

        stream = first_response.read().decode("utf-8")
        first.close()
        self.assertIn("event: reconnect", stream)
        self.assertIn('"reason":"stream_duration_limit"', stream)
        self.assertIn('"stdout_offset":0', stream)

        status, _killed = self.request(
            "DELETE",
            self.endpoint(f"/task/{task_id}"),
            {},
        )
        self.assertEqual(200, status)

    def test_http_connection_limit_rejects_before_starting_another_thread(self) -> None:
        isolated_root = Path(self.temp.name) / "http-limit-workspace"
        isolated_root.mkdir()
        server = create_server(
            "127.0.0.1",
            0,
            ServerConfig(
                root=isolated_root,
                max_http_connections=1,
                http_socket_timeout_seconds=0.2,
            ),
        )
        first_server, first_client = socket.socketpair()
        second_server, second_client = socket.socketpair()
        try:
            server.process_request(first_server, ("local", 1))
            server.process_request(second_server, ("local", 2))
            second_client.settimeout(1)
            response = second_client.recv(4096)
            self.assertTrue(
                response.startswith(b"HTTP/1.1 503 Service Unavailable"),
                response,
            )
            self.assertIn(b"Retry-After: 1\r\n", response)
        finally:
            first_client.close()
            second_client.close()
            server.server_close()

    def test_task_registry_close_terminates_processes_and_rejects_new_tasks(self) -> None:
        config = ServerConfig(
            root=self.root,
            task_history_dir=Path(self.temp.name) / "shutdown-task-history",
            max_concurrent_shell_tasks=2,
            max_concurrent_shell_tasks_per_token=2,
        )
        registry = TaskRegistry(config, TokenCgroupManager(enabled=False))
        task = registry.start(
            "sleep 30",
            self.root,
            30,
            owner_token="shutdown-token",
        )
        deadline = time.monotonic() + 2
        while task.process is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertIsNotNone(task.process)

        registry.close()

        self.assertEqual("finished", task.status)
        self.assertTrue(task.interrupted)
        self.assertIsNotNone(task.process)
        self.assertIsNotNone(task.process.poll())
        with self.assertRaises(ApiError) as context:
            registry.start(
                "true",
                self.root,
                5,
                owner_token="shutdown-token",
            )
        self.assertEqual("shell_registry_closing", context.exception.code)

    def test_injected_file_descriptor_avoids_rootlesskit_fd_three(self) -> None:
        class DescriptorThree:
            @staticmethod
            def fileno() -> int:
                return 3

        with patch("openkapsel.execution.tasks.os.dup", return_value=7) as duplicate:
            descriptor, owned_duplicate = _injected_file_descriptor(DescriptorThree())
        duplicate.assert_called_once_with(3)
        self.assertEqual(7, descriptor)
        self.assertEqual(7, owned_duplicate)

        class DescriptorNine:
            @staticmethod
            def fileno() -> int:
                return 9

        descriptor, owned_duplicate = _injected_file_descriptor(DescriptorNine())
        self.assertEqual(9, descriptor)
        self.assertIsNone(owned_duplicate)

    def test_sandbox_launcher_command_is_redacted_from_task_stderr(self) -> None:
        target = BoundedOutput(1024 * 1024)
        stream = tempfile.TemporaryFile()
        stream.write(
            b"ordinary application error\n"
            b"bwrap --ro-bind /opt/openkapsel/venv /opt/openkapsel/venv "
            b"--unshare-user --unshare-pid --cap-drop ALL /bin/sh\n"
        )
        stream.seek(0)
        TaskRegistry._copy_stream(stream, target, True)
        stderr, _ = target.snapshot()
        self.assertIn("ordinary application error", stderr)
        self.assertIn("sandbox launcher error details redacted", stderr)
        self.assertNotIn("--ro-bind", stderr)
        self.assertNotIn("/opt/openkapsel/venv", stderr)

    def test_shell_task_limits_apply_per_token_and_globally(self) -> None:
        other = self.server.tokens.create(
            name="Other shell workspace",
            expires_at=None,
            path_prefix="other-shell",
            can_read=True,
            can_write=True,
            shell_mode="full",
            allowed_commands=(),
        )
        task_ids: list[tuple[str, str]] = []
        try:
            for _ in range(2):
                status, started = self.request(
                    "POST",
                    self.endpoint("/shell/exec"),
                    {"command": "sleep 30", "timeout_seconds": 60},
                )
                self.assertEqual(202, status)
                task_ids.append(("test-token", started["task_id"]))

            status, rejected = self.request(
                "POST",
                self.endpoint("/shell/exec"),
                {"command": "sleep 30", "timeout_seconds": 60},
            )
            self.assertEqual(429, status)
            self.assertEqual("shell_task_token_limit_reached", rejected["error"]["code"])
            self.assertEqual(
                {"scope": "token", "limit": 2, "running": 2},
                rejected["error"]["details"],
            )

            status, started = self.request(
                "POST",
                f"/kapsel/w/{other.token}/shell/exec",
                {"command": "sleep 30", "timeout_seconds": 60},
            )
            self.assertEqual(202, status)
            task_ids.append((other.token, started["task_id"]))

            status, rejected = self.request(
                "POST",
                f"/kapsel/w/{other.token}/shell/exec",
                {"command": "sleep 30", "timeout_seconds": 60},
            )
            self.assertEqual(429, status)
            self.assertEqual("shell_task_global_limit_reached", rejected["error"]["code"])
            self.assertEqual(
                {"scope": "global", "limit": 3, "running": 3},
                rejected["error"]["details"],
            )

            first_token, first_task = task_ids.pop(0)
            status, _ = self.request(
                "POST",
                f"/kapsel/w/{first_token}/task/interrupt/{first_task}",
                {},
            )
            self.assertEqual(200, status)
            self.wait_for_task(first_task, token=first_token)

            status, started = self.request(
                "POST",
                f"/kapsel/w/{other.token}/shell/exec",
                {"command": "sleep 30", "timeout_seconds": 60},
            )
            self.assertEqual(202, status)
            task_ids.append((other.token, started["task_id"]))
        finally:
            for token, task_id in task_ids:
                self.request(
                    "POST",
                    f"/kapsel/w/{token}/task/interrupt/{task_id}",
                    {},
                )
            for token, task_id in task_ids:
                self.wait_for_task(task_id, token=token)

    def test_restricted_token_exposes_sandbox_process_discovery_and_mcp(self) -> None:
        record = self.server.tokens.update("test-token", shell_mode="restricted")
        status, payload = self.request(
            "GET", f"/kapsel/w/{record.token}/sandbox/processes?offset=0&limit=10"
        )
        self.assertEqual(200, status)
        self.assertFalse(payload["available"])
        self.assertEqual(64, payload["limits"]["max_processes"])
        self.assertEqual(16, payload["limits"]["process_overhead"])
        self.assertEqual(80, payload["limits"]["effective_max_processes"])
        self.assertEqual(256 * 1024 * 1024, payload["limits"]["memory_bytes"])
        self.assertEqual(100, payload["limits"]["cpu_percent"])

        status, tools, _ = self.mcp_request(
            record.token,
            41,
            "tools/list",
            {},
        )
        self.assertEqual(200, status)
        names = {item["name"] for item in tools["result"]["tools"]}
        self.assertIn("capability_call", names)
        self.assertNotIn("sandbox_processes", names)
        status, listed, _ = self.mcp_request(
            record.token,
            42,
            "tools/call",
            {"name": "sandbox_processes", "arguments": {"limit": 10}},
        )
        self.assertEqual(200, status)
        self.assertFalse(listed["result"]["structuredContent"]["available"])

    def test_streamable_http_mcp_full_workspace_loop(self) -> None:
        record = self.server.tokens.create(
            name="MCP workspace",
            expires_at=None,
            path_prefix="mcp-project",
            can_read=True,
            can_write=True,
            shell_mode="full",
            allowed_commands=(),
        )
        token = record.token
        scope = self.root / "mcp-project"
        (scope / "hello.txt").write_text("hello MCP", encoding="utf-8")

        status, initialized, headers = self.mcp_request(
            token,
            1,
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "OpenKapsel tests", "version": "1"},
            },
            {"Origin": "https://ws.example.test"},
        )
        self.assertEqual(200, status)
        self.assertTrue(headers["Content-Type"].startswith("application/json"))
        self.assertEqual("2025-11-25", initialized["result"]["protocolVersion"])
        self.assertEqual({"listChanged": False}, initialized["result"]["capabilities"]["tools"])
        self.assertEqual(PUBLIC_SERVER_VERSION, initialized["result"]["serverInfo"]["version"])
        self.assertNotIn("@xxxx@", json.dumps(initialized))

        notification = json.dumps(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        ).encode("utf-8")
        status, body, _ = self.raw_request(
            "POST",
            self.mcp_endpoint(token),
            notification,
            {
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
        )
        self.assertEqual(202, status)
        self.assertEqual(b"", body)

        status, listed, _ = self.mcp_request(token, 2, "tools/list", {})
        self.assertEqual(200, status)
        self.assertNotIn("@xxxx@", json.dumps(listed))
        names = {item["name"] for item in listed["result"]["tools"]}
        self.assertTrue({"fs_read_binary", "fs_read_large", "fs_download", "fs_replace_large"}.isdisjoint(names))
        _, files_result, _ = self.mcp_request(token, 299, "tools/call", {
            "name": "discovery", "arguments": {"section": "files"},
        })
        file_families = files_result["result"]["structuredContent"]["capabilities"]["mcp"]["operation_families"]
        specs = file_families["file_transfer"]["operation_specs"]
        self.assertEqual({"download", "read_binary", "read_large", "replace_large", "transfer_get", "transfer_control"}, set(specs))
        self.assertEqual(256 * 1024, specs["read_large"]["input_schema"]["properties"]["length"]["maximum"])
        approval = file_families["files"]["operation_specs"]["request_approval"]
        self.assertEqual(
            ["access", "target", "writer_nonce"],
            approval["input_schema"]["required"],
        )
        self.assertEqual(
            {"access", "target", "writer_nonce", "path", "scope_is_directory", "reason"},
            set(approval["input_schema"]["properties"]),
        )
        reason_schema = approval["input_schema"]["properties"]["reason"]
        self.assertEqual("string", reason_schema["type"])
        self.assertEqual(1, reason_schema["minLength"])
        self.assertEqual(500, reason_schema["maxLength"])
        self.assertEqual("boolean", approval["input_schema"]["properties"]["scope_is_directory"]["type"])
        self.assertIs(True, approval["input_schema"]["properties"]["scope_is_directory"]["default"])
        self.assertFalse(approval["input_schema"]["additionalProperties"])
        self.assertTrue(approval["write"])
        self.assertTrue(approval["mutation_context"])
        self.assertFalse(approval["optional_read_context"])

        _, main_result, _ = self.mcp_request(token, 298, "tools/call", {
            "name": "discovery", "arguments": {"section": "main"},
        })
        main_mcp = main_result["result"]["structuredContent"]["capabilities"]["mcp"]
        self.assertIn("files", main_mcp["dynamic_families"])
        self.assertEqual("./discovery/files", main_mcp["operation_specs_discovery"]["files"])
        mutate_tool = next(
            tool for tool in listed["result"]["tools"] if tool["name"] == "fs_mutate"
        )
        self.assertTrue(mutate_tool["annotations"]["destructiveHint"])
        item_schema = mutate_tool["inputSchema"]["properties"]["items"]["items"]
        expected_item_schema = mutation_item_schema()
        shared_descriptions = {
            path_schema()["description"],
            text_encoding_schema()["description"],
        }

        def compact_descriptions(value):
            if isinstance(value, dict):
                if value.get("description") in shared_descriptions:
                    value.pop("description", None)
                for child in value.values():
                    compact_descriptions(child)
            elif isinstance(value, list):
                for child in value:
                    compact_descriptions(child)

        compact_descriptions(expected_item_schema)
        expected_item_schema.pop("x-openkapsel-operation-contracts", None)
        expected_item_schema["description"] = "One transactional mutation item; op and path required. Operation-specific rules: discovery/files."
        expected_item_schema["properties"]["encoding"].pop("enum", None)
        self.assertEqual(expected_item_schema, item_schema)
        self.assertEqual(["op", "path"], item_schema["required"])
        self.assertFalse(item_schema["additionalProperties"])
        item_properties = item_schema["properties"]
        self.assertEqual(
            ["text.replace", "text.insert_before", "text.insert_after", "structured.patch", "file.create", "file.replace", "path.delete"],
            item_properties["op"]["enum"],
        )
        self.assertTrue(
            {"expected_etag", "encoding", "content", "match", "expected_count", "replacements", "start_line", "end_line", "start_text", "end_text", "operations", "format"}.issubset(item_properties)
        )
        self.assertNotIn("x-openkapsel-operation-contracts", item_schema)
        by_name = {tool["name"]: tool for tool in listed["result"]["tools"]}
        for tool_name in ("fs_edit_text", "fs_mutate", "fs_read_files", "fs_write"):
            schema = by_name[tool_name]["inputSchema"]["properties"]
            encoding = schema["items"]["items"]["properties"]["encoding"] if tool_name == "fs_mutate" else schema["encoding"]
            self.assertEqual("utf-8", encoding["default"])
            self.assertNotIn("enum", encoding)
        for tool_name in ("context_add", "context_plan_update", "conversation_create"):
            field = "conversation_entries" if tool_name.startswith("context_") else "entries"
            entry = by_name[tool_name]["inputSchema"]["properties"][field]["items"]
            if entry is not None:
                self.assertNotIn("description", entry["properties"]["content"])
                self.assertEqual(8192, entry["properties"]["content"]["maxLength"])
        append_entry = by_name["conversation_append"]["inputSchema"]["properties"]["entries"]["items"]
        self.assertIn("user/ai max", append_entry["properties"]["content"]["description"])
        debrief_updates = by_name["context_plan_update"]["inputSchema"]["properties"]["debrief"]["properties"]["memory_actions"]["items"]["oneOf"][0]["properties"]
        self.assertNotIn("description", debrief_updates["tags"])
        self.assertNotIn("description", debrief_updates["path"])
        self.assertIn("description", by_name["memory_update"]["inputSchema"]["properties"]["tags"])
        self.assertNotIn("enum", item_properties["encoding"])
        self.assertIn("utf-8", files_result["result"]["structuredContent"]["capabilities"]["files"]["text_encodings"])
        self.assertEqual(
            mutation_operation_contracts(),
            files_result["result"]["structuredContent"]["capabilities"]["mcp"]["fs_mutate"]["operation_contracts"],
        )
        self.assertNotIn("allOf", item_schema)

        edit_tool = next(
            tool for tool in listed["result"]["tools"] if tool["name"] == "fs_edit_text"
        )
        self.assertEqual(
            ["operation", "path", "expected_etag", "plan_id", "taskname", "message"],
            edit_tool["inputSchema"]["required"],
        )
        edit_properties = edit_tool["inputSchema"]["properties"]
        self.assertEqual(
            ["replace", "insert_before", "insert_after"],
            edit_properties["operation"]["enum"],
        )
        operation_description = edit_properties["operation"]["description"]
        self.assertIn("replace requires old + new", operation_description)
        self.assertIn("insert_before and insert_after require match + content", operation_description)
        self.assertIn("operation=replace", edit_properties["old"]["description"])
        self.assertIn("operation=replace", edit_properties["new"]["description"])
        self.assertIn("operation=insert_before or insert_after", edit_properties["match"]["description"])
        self.assertIn("operation=insert_before or insert_after", edit_properties["content"]["description"])
        self.assertTrue(
            {
                "old", "new", "match", "content", "expected_matches",
                "start_line", "end_line", "start_text", "end_text",
            }.issubset(edit_properties)
        )
        for marker in ("start_text", "end_text"):
            description = edit_properties[marker]["description"]
            self.assertIn("inclusive", description)
            self.assertIn("marker text itself is inside the range", description)
        self.assertTrue(edit_tool["annotations"]["destructiveHint"])
        _, invalid_edit, _ = self.mcp_request(
            token,
            210,
            "tools/call",
            {
                "name": "fs_edit_text",
                "arguments": {
                    "operation": "replace",
                    "path": "hello.txt",
                    "expected_etag": "missing-fields",
                },
            },
        )
        self.assertEqual(-32602, invalid_edit["error"]["code"])

        _, oversized_binary_read, _ = self.mcp_request(
            token,
            201,
            "tools/call",
            {
                "name": "fs_read_binary",
                "arguments": {
                    "path": "hello.txt",
                    "length": self.server.config.mcp_binary_chunk_bytes + 1,
                },
            },
        )
        self.assertEqual(-32602, oversized_binary_read["error"]["code"])
        names = {tool["name"] for tool in listed["result"]["tools"]}
        self.assertTrue(
            {
                "discovery",
                "fs_list",
                "fs_read_files",
                "fs_stat",
                "fs_find",
                "fs_grep",
                "fs_tree",
                "fs_write",
                "fs_edit_text",
                "fs_mutate",
                "fs_mkdir",
                "fs_move",
                "fs_copy",
                "fs_delete",
                "recycle_list",
                "recycle_restore",
                "capability_call",
            }.issubset(names)
        )
        self.assertTrue(
            {"replace_text", "insert_before", "insert_after"}.isdisjoint(names)
        )
        self.assertTrue(
            {
                "credential_get", "credential_renew",
                "web_preview_url",
                "schedule_read", "schedule_write", "schedule_control",
                "shell_exec", "sandbox_processes",
                "task_get", "task_list", "task_output", "task_stdin",
                "task_interrupt", "task_kill",
            }.isdisjoint(names)
        )
        self.assertNotIn("search_files", names)
        delete_tool = next(tool for tool in listed["result"]["tools"] if tool["name"] == "fs_delete")
        self.assertTrue(delete_tool["annotations"]["destructiveHint"])

        status, discovery, _ = self.mcp_request(
            token,
            200,
            "tools/call",
            {"name": "discovery", "arguments": {}},
        )
        self.assertEqual(200, status)
        self.assertFalse(discovery["result"]["isError"])
        workspace_payload = discovery["result"]["structuredContent"]
        self.assertNotIn(token, json.dumps(discovery["result"], ensure_ascii=False))
        self.assertEqual("main", workspace_payload["section"])
        self.assertIn("files", workspace_payload["sections"])
        self.assertNotIn("authentication", workspace_payload)
        self.assertNotIn("skills", workspace_payload)
        self.assertNotIn("endpoints", workspace_payload)
        self.assertNotIn("errors", workspace_payload)
        self.assertNotIn("limits", workspace_payload)
        self.assertNotIn("restricted_http", workspace_payload)
        self.assertNotIn("path_rules", workspace_payload)
        status, shell_discovery, _ = self.mcp_request(
            token,
            201,
            "tools/call",
            {"name": "discovery", "arguments": {"section": "shell"}},
        )
        self.assertEqual(200, status)
        shell_payload = shell_discovery["result"]["structuredContent"]
        self.assertEqual(
            {"shell", "task"},
            set(shell_payload["capabilities"]["mcp"]["operation_families"]),
        )
        for omitted in ("authentication", "skills", "errors", "endpoints"):
            self.assertNotIn(omitted, shell_payload)

        _, invalid_section, _ = self.mcp_request(
            token,
            203,
            "tools/call",
            {"name": "discovery", "arguments": {"section": "unknown"}},
        )
        self.assertEqual(-32602, invalid_section["error"]["code"])

        status, discovery, _ = self.mcp_request(
            token,
            202,
            "tools/call",
            {"name": "discovery", "arguments": {"section": "full"}},
        )
        self.assertEqual(200, status)
        self.assertFalse(discovery["result"]["isError"])
        workspace_payload = discovery["result"]["structuredContent"]
        self.assertEqual("full", workspace_payload["section"])
        self.assertNotIn("skills", workspace_payload)
        self.assertNotIn(token, json.dumps(discovery["result"], ensure_ascii=False))
        self.assertEqual(
            "https://preview.ws.example.test/"
            "<PREVIEW_TOKEN>/<workspace-relative-path>",
            workspace_payload["endpoints"]["web"]["path"],
        )
        self.assertEqual(
            "https://preview.ws.example.test/"
            "<PREVIEW_TOKEN>/<app-path>/api/<route>",
            workspace_payload["endpoints"]["web"]["operations"]["api"]["path"],
        )
        for name, endpoint in workspace_payload["endpoints"].items():
            if name in {"web", "mcp"}:
                continue
            self.assertTrue(endpoint["path"].startswith("./"))

        status, called, _ = self.mcp_request(
            token,
            3,
            "tools/call",
            {"name": "fs_list", "arguments": {"path": "."}},
        )
        self.assertEqual(200, status)
        self.assertFalse(called["result"]["isError"])
        self.assertEqual("hello.txt", called["result"]["structuredContent"]["entries"][0]["name"])
        self.assertEqual(
            json.dumps(called["result"]["structuredContent"], ensure_ascii=False, separators=(",", ":")),
            called["result"]["content"][0]["text"],
        )

        status, made_dir, _ = self.mcp_request(
            token,
            39,
            "tools/call",
            {"name": "fs_mkdir", "arguments": {"path": "generated"}},
        )
        self.assertEqual(200, status)
        self.assertFalse(made_dir["result"]["isError"])
        status, written, _ = self.mcp_request(
            token,
            4,
            "tools/call",
            {
                "name": "fs_write",
                "arguments": {"path": "generated/data.txt", "content": "same\ncreated by MCP\nsame"},
            },
        )
        self.assertEqual(200, status)
        self.assertFalse(written["result"]["isError"])
        self.assertEqual("same\ncreated by MCP\nsame", (scope / "generated" / "data.txt").read_text())

        _, generated_stat, _ = self.mcp_request(
            token,
            204,
            "tools/call",
            {"name": "fs_stat", "arguments": {"path": "generated/data.txt", "fields": "etag,size"}},
        )
        generated_etag = generated_stat["result"]["structuredContent"]["etag"]
        status, mutated, _ = self.mcp_request(
            token,
            205,
            "tools/call",
            {
                "name": "fs_mutate",
                "arguments": {
                    "items": [
                        {
                            "op": "text.replace",
                            "path": "generated/data.txt",
                            "expected_etag": generated_etag,
                            "start_line": 1,
                            "end_line": 1,
                            "replacements": [
                                {
                                    "old": "created by MCP",
                                    "new": "updated by MCP",
                                    "expected_count": 1,
                                }
                            ],
                        }
                    ]
                },
            },
        )
        self.assertEqual(200, status)
        self.assertFalse(mutated["result"]["isError"])
        self.assertTrue(mutated["result"]["structuredContent"]["committed"])
        self.assertEqual("same\nupdated by MCP\nsame", (scope / "generated" / "data.txt").read_text())

        updated_etag = mutated["result"]["structuredContent"]["items"][0]["etag"]
        status, line_replaced, _ = self.mcp_request(
            token,
            207,
            "tools/call",
            {
                "name": "fs_edit_text",
                "arguments": {
                    "operation": "replace",
                    "path": "generated/data.txt",
                    "old": "same",
                    "new": "edge",
                    "expected_matches": 1,
                    "expected_etag": updated_etag,
                    "start_text": "updated by MCP\n",
                },
            },
        )
        self.assertEqual(200, status)
        self.assertFalse(line_replaced["result"]["isError"])
        self.assertEqual("same\nupdated by MCP\nedge", (scope / "generated" / "data.txt").read_text())

        insert_etag = line_replaced["result"]["structuredContent"]["items"][0]["etag"]
        status, inserted_before, _ = self.mcp_request(
            token,
            208,
            "tools/call",
            {
                "name": "fs_edit_text",
                "arguments": {
                    "operation": "insert_before",
                    "path": "generated/data.txt",
                    "match": "edge",
                    "content": "<",
                    "expected_matches": 1,
                    "expected_etag": insert_etag,
                },
            },
        )
        self.assertEqual(200, status)
        self.assertFalse(inserted_before["result"]["isError"])
        self.assertEqual(1, inserted_before["result"]["structuredContent"]["items"][0]["insertions"])
        self.assertEqual("same\nupdated by MCP\n<edge", (scope / "generated" / "data.txt").read_text())

        insert_etag = inserted_before["result"]["structuredContent"]["items"][0]["etag"]
        status, inserted_after, _ = self.mcp_request(
            token,
            209,
            "tools/call",
            {
                "name": "fs_edit_text",
                "arguments": {
                    "operation": "insert_after",
                    "path": "generated/data.txt",
                    "match": "edge",
                    "content": ">",
                    "expected_matches": 1,
                    "expected_etag": insert_etag,
                },
            },
        )
        self.assertEqual(200, status)
        self.assertFalse(inserted_after["result"]["isError"])
        self.assertEqual(1, inserted_after["result"]["structuredContent"]["items"][0]["insertions"])
        self.assertEqual("same\nupdated by MCP\n<edge>", (scope / "generated" / "data.txt").read_text())

        _, generated_dir_stat, _ = self.mcp_request(
            token,
            206,
            "tools/call",
            {"name": "fs_stat", "arguments": {"path": "generated", "fields": "etag"}},
        )
        generated_dir_etag = generated_dir_stat["result"]["structuredContent"]["etag"]
        status, deleted, _ = self.mcp_request(
            token,
            5,
            "tools/call",
            {"name": "fs_delete", "arguments": {"path": "generated", "expected_etag": generated_dir_etag}},
        )
        self.assertEqual(200, status)
        self.assertFalse(deleted["result"]["isError"])
        recycle_id = deleted["result"]["structuredContent"]["items"][0]["recycle_id"]
        self.assertFalse((scope / "generated").exists())

        status, recycle_listing, _ = self.mcp_request(
            token,
            6,
            "tools/call",
            {"name": "recycle_list", "arguments": {}},
        )
        self.assertEqual(200, status)
        self.assertEqual(recycle_id, recycle_listing["result"]["structuredContent"]["entries"][0]["recycle_id"])

        status, restored, _ = self.mcp_request(
            token,
            7,
            "tools/call",
            {"name": "recycle_restore", "arguments": {"recycle_id": recycle_id}},
        )
        self.assertEqual(200, status)
        self.assertTrue(restored["result"]["structuredContent"]["restored"])
        self.assertTrue((scope / "generated" / "data.txt").is_file())

        binary = b"\x00MCP-binary\xff" * 100
        binary_digest = hashlib.sha256(binary).hexdigest()
        status, started, _ = self.mcp_request(
            token,
            70,
            "tools/call",
            {
                "name": "upload_create",
                "arguments": {
                    "path": "generated/data.bin",
                    "size": len(binary),
                    "sha256": binary_digest,
                },
            },
        )
        self.assertEqual(200, status)
        started_upload = started["result"]["structuredContent"]
        self.assertEqual(
            self.server.config.mcp_binary_chunk_bytes,
            started_upload["recommended_chunk_size"],
        )
        binary_upload_id = started_upload["upload_id"]
        split = 333
        for request_id, offset, chunk in (
            (71, 0, binary[:split]),
            (72, split, binary[split:]),
        ):
            status, uploaded, _ = self.mcp_request(
                token,
                request_id,
                "tools/call",
                {
                    "name": "upload_chunk",
                    "arguments": {
                        "upload_id": binary_upload_id,
                        "offset": offset,
                        "data_base64": base64.b64encode(chunk).decode("ascii"),
                    },
                },
            )
            self.assertEqual(200, status)
            self.assertFalse(uploaded["result"]["isError"])
            self.assertEqual(
                self.server.config.mcp_binary_chunk_bytes,
                uploaded["result"]["structuredContent"]["recommended_chunk_size"],
            )
        _, upload_status, _ = self.mcp_request(
            token,
            73,
            "tools/call",
            {"name": "upload_status", "arguments": {"upload_id": binary_upload_id}},
        )
        upload_status_content = upload_status["result"]["structuredContent"]
        self.assertTrue(upload_status_content["complete"])
        self.assertEqual(
            self.server.config.mcp_binary_chunk_bytes,
            upload_status_content["recommended_chunk_size"],
        )
        _, finished, _ = self.mcp_request(
            token,
            74,
            "tools/call",
            {"name": "upload_commit", "arguments": {"upload_id": binary_upload_id}},
        )
        self.assertEqual(binary_digest, finished["result"]["structuredContent"]["sha256"])

        _, binary_stat, _ = self.mcp_request(
            token,
            75,
            "tools/call",
            {"name": "fs_stat", "arguments": {"path": "generated/data.bin"}},
        )
        self.assertEqual(len(binary), binary_stat["result"]["structuredContent"]["size"])
        _, binary_read, _ = self.mcp_request(
            token,
            76,
            "tools/call",
            {
                "name": "fs_read_binary",
                "arguments": {"path": "generated/data.bin", "offset": 0, "length": len(binary)},
            },
        )
        binary_payload = binary_read["result"]["structuredContent"]
        self.assertTrue(binary_payload["eof"])
        self.assertEqual(binary, base64.b64decode(binary_payload["data_base64"]))

        large_path = scope / "generated" / "large.bin"
        with large_path.open("wb") as handle:
            handle.write(b"0123456789abcdef")
            handle.truncate(32 * 1024 * 1024 + 1)
        status, large_read, _ = self.mcp_request(
            token,
            206,
            "tools/call",
            {
                "name": "fs_read_large",
                "arguments": {"path": "generated/large.bin", "offset": 4, "length": 6},
            },
        )
        self.assertEqual(200, status)
        large_range = large_read["result"]["structuredContent"]
        self.assertEqual(b"456789", base64.b64decode(large_range["data_base64"]))
        status, large_replaced, _ = self.mcp_request(
            token,
            207,
            "tools/call",
            {
                "name": "fs_replace_large",
                "arguments": {
                    "path": "generated/large.bin",
                    "offset": 4,
                    "length": 6,
                    "data_base64": base64.b64encode(b"ABCDEF").decode("ascii"),
                    "expected_etag": large_range["etag"],
                    "expected_range_sha256": large_range["range_sha256"],
                },
            },
        )
        self.assertEqual(200, status)
        self.assertFalse(large_replaced["result"]["isError"])
        self.assertEqual(32 * 1024 * 1024 + 1, large_path.stat().st_size)
        with large_path.open("rb") as handle:
            self.assertEqual(b"0123ABCDEFabcdef", handle.read(16))

        status, shell, _ = self.mcp_request(
            token,
            8,
            "tools/call",
            {"name": "shell_exec", "arguments": {"command": "printf mcp-ok"}},
        )
        self.assertEqual(200, status)
        task_id = shell["result"]["structuredContent"]["task_id"]
        task_payload = None
        for request_id in range(9, 100):
            _, polled, _ = self.mcp_request(
                token,
                request_id,
                "tools/call",
                {"name": "task_get", "arguments": {"task_id": task_id}},
            )
            task_payload = polled["result"]["structuredContent"]
            if task_payload["status"] == "finished":
                break
            time.sleep(0.02)
        self.assertEqual("finished", task_payload["status"])
        self.assertEqual("mcp-ok", task_payload["stdout"])

        _, task_listing, _ = self.mcp_request(
            token,
            90,
            "tools/call",
            {"name": "task_list", "arguments": {"limit": 10}},
        )
        self.assertTrue(
            any(item["task_id"] == task_id for item in task_listing["result"]["structuredContent"]["tasks"])
        )
        _, incremental, _ = self.mcp_request(
            token,
            91,
            "tools/call",
            {
                "name": "task_output",
                "arguments": {"task_id": task_id, "stdout_offset": 0, "stderr_offset": 0},
            },
        )
        self.assertEqual("mcp-ok", incremental["result"]["structuredContent"]["stdout"]["data"])

        _, long_running, _ = self.mcp_request(
            token,
            95,
            "tools/call",
            {"name": "shell_exec", "arguments": {"command": "sleep 30"}},
        )
        force_task_id = long_running["result"]["structuredContent"]["task_id"]
        _, killed, _ = self.mcp_request(
            token,
            96,
            "tools/call",
            {"name": "task_kill", "arguments": {"task_id": force_task_id}},
        )
        self.assertTrue(killed["result"]["structuredContent"]["force_killed"])
        self.assertTrue(self.wait_for_task(force_task_id, token=token)["force_killed"])

        _, metadata, _ = self.mcp_request(
            token,
            92,
            "tools/call",
            {
                "name": "fs_stat",
                "arguments": {"path": "hello.txt", "fields": "size,sha256"},
            },
        )
        self.assertEqual(
            hashlib.sha256(b"hello MCP").hexdigest(),
            metadata["result"]["structuredContent"]["sha256"],
        )
        _, searched, _ = self.mcp_request(
            token,
            93,
            "tools/call",
            {"name": "fs_grep", "arguments": {"query": "hello", "depth": 2}},
        )
        self.assertGreaterEqual(searched["result"]["structuredContent"]["match_count"], 1)
        _, legacy_searched, _ = self.mcp_request(
            token,
            931,
            "tools/call",
            {"name": "search_files", "arguments": {"query": "hello", "depth": 2}},
        )
        self.assertEqual(-32602, legacy_searched["error"]["code"])
        _, found, _ = self.mcp_request(
            token,
            932,
            "tools/call",
            {"name": "fs_find", "arguments": {"query": "hello"}},
        )
        self.assertIn(
            "hello.txt",
            [Path(item["path"]).name for item in found["result"]["structuredContent"]["results"]],
        )
        self.assertEqual(5.0, found["result"]["structuredContent"]["timeout_seconds"])
        _, tree, _ = self.mcp_request(
            token,
            94,
            "tools/call",
            {"name": "fs_tree", "arguments": {"path": ".", "depth": 2}},
        )
        self.assertEqual("directory", tree["result"]["structuredContent"]["tree"]["type"])

        status, missing, _ = self.mcp_request(
            token,
            101,
            "tools/call",
            {"name": "fs_read_files", "arguments": {"paths": ["missing.txt"]}},
        )
        self.assertEqual(200, status)
        missing_item = missing["result"]["structuredContent"]["items"][0]
        self.assertEqual(404, missing_item["status"])
        self.assertEqual("path_not_found", missing_item["error"]["code"])

        status, unknown, _ = self.mcp_request(
            token,
            102,
            "tools/call",
            {"name": "unknown_tool", "arguments": {}},
        )
        self.assertEqual(200, status)
        self.assertEqual(-32602, unknown["error"]["code"])

        status, body, headers = self.raw_request(
            "GET",
            self.mcp_endpoint(token),
            headers={"Accept": "text/event-stream"},
        )
        self.assertEqual(405, status)
        self.assertEqual("POST", headers["Allow"])
        self.assertEqual(b"", body)

        status, rejected, _ = self.mcp_request(
            token,
            103,
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "bad origin", "version": "1"},
            },
            {"Origin": "https://attacker.example"},
        )
        self.assertEqual(403, status)
        self.assertEqual(-32000, rejected["error"]["code"])

        read_only = self.server.tokens.create(
            name="Read-only MCP workspace",
            expires_at=None,
            path_prefix="mcp-read-only",
            can_read=True,
            can_write=False,
            shell_mode="none",
            allowed_commands=(),
        )
        status, read_tools, _ = self.mcp_request(read_only.token, 104, "tools/list", {})
        self.assertEqual(200, status)
        read_names = {tool["name"] for tool in read_tools["result"]["tools"]}
        self.assertTrue({"discovery", "fs_list", "fs_read_files", "recycle_list"}.issubset(read_names))
        # File write tools remain discoverable so a Token can request a
        # temporary files.write grant. Visibility does not authorize writes.
        self.assertTrue({"fs_write", "fs_delete"}.issubset(read_names))
        self.assertTrue({"recycle_restore", "shell_exec"}.isdisjoint(read_names))
        status, denied, _ = self.mcp_request(
            read_only.token, 105, "tools/call",
            {"name": "fs_write",
             "arguments": {"path": "not-authorized.txt", "content": "denied"}},
        )
        self.assertEqual(200, status)
        self.assertTrue(denied["result"]["isError"])
        self.assertFalse((self.root / "mcp-read-only" / "not-authorized.txt").exists())
        status, read_discovery = self.request(
            "GET", f"/kapsel/w/{read_only.token}/discovery/full"
        )
        self.assertEqual(200, status)
        self.assertTrue(
            discovery_operation(read_discovery, "fs_read", "files")["available"]
        )
        self.assertTrue(
            discovery_operation(read_discovery, "fs_write", "mutate")["available"]
        )  # Available for an explicit approved files.write request only.
        self.assertFalse(
            discovery_operation(read_discovery, "task", "kill")["available"]
        )

    def test_mcp_conditional_writes_preview_and_raw_large_file_transfer(self) -> None:
        record = self.server.tokens.create(
            name="MCP transfer workspace",
            expires_at=None,
            path_prefix="mcp-transfer",
            can_read=True,
            can_write=True,
            can_preview=True,
            shell_mode="none",
            allowed_commands=(),
        )
        token = record.token
        scope = self.root / "mcp-transfer"
        target = scope / "conditional.txt"
        target.write_text("original", encoding="utf-8")
        site = scope / "site"
        site.mkdir()
        (site / "index.html").write_text("<h1>preview</h1>", encoding="utf-8")

        _, listed, _ = self.mcp_request(token, 300, "tools/list", {})
        tools = {tool["name"]: tool for tool in listed["result"]["tools"]}
        self.assertNotIn("fs_download", tools)
        self.assertIn("capability_call", tools)
        self.assertNotIn("web_preview_url", tools)
        self.assertIn("expected_etag", tools["fs_write"]["inputSchema"]["properties"])
        for name in ("upload_create", "upload_chunk", "upload_status", "upload_commit", "upload_cancel"):
            self.assertNotIn(name, tools)
        files_status, files_reply, _ = self.mcp_request(
            token, 299, "tools/call", {"name": "discovery", "arguments": {"section": "files"}},
        )
        self.assertEqual(200, files_status)
        files_doc = files_reply["result"]["structuredContent"]
        upload_ops = files_doc["capabilities"]["mcp"]["operation_families"]["upload"]["operation_specs"]
        self.assertEqual({"create", "chunk", "status", "commit", "cancel"}, set(upload_ops))
        self.assertNotIn("expected_etag", upload_ops["create"]["input_schema"]["properties"])
        self.assertNotIn("overwrite", upload_ops["create"]["input_schema"]["properties"])

        _, metadata, _ = self.mcp_request(
            token,
            301,
            "tools/call",
            {
                "name": "fs_stat",
                "arguments": {"path": "conditional.txt", "fields": "etag,size"},
            },
        )
        etag = metadata["result"]["structuredContent"]["etag"]
        _, rejected, _ = self.mcp_request(
            token,
            302,
            "tools/call",
            {
                "name": "fs_write",
                "arguments": {
                    "path": "conditional.txt",
                    "content": "must not replace",
                    "expected_etag": '"stale"',
                },
            },
        )
        self.assertTrue(rejected["result"]["isError"])
        self.assertEqual(
            "etag_mismatch",
            rejected["result"]["structuredContent"]["error"]["code"],
        )
        self.assertEqual(
            json.dumps(rejected["result"]["structuredContent"]["error"], ensure_ascii=False, separators=(",", ":")),
            rejected["result"]["content"][0]["text"],
        )
        self.assertEqual("original", target.read_text(encoding="utf-8"))

    def test_conversation_rest_and_mcp_query_first_contract(self) -> None:
        record = self.server.tokens.create(
            name="Conversation workspace",
            expires_at=None,
            path_prefix="conversation-workspace",
            can_read=True,
            can_write=True,
            can_preview=True,
            shell_mode="none",
            allowed_commands=(),
        )
        base = f"/kapsel/w/{record.token}"

        status, queried = self.request("GET", base + "/conversation")
        self.assertEqual(200, status)
        self.assertEqual(0, queried["next_conversation_id"])
        self.assertEqual([], queried["conversations"])
        self.assertEqual(1, queried["page"])
        self.assertEqual(0, queried["total_conversations"])
        status, rejected_query = self.request("GET", base + "/conversation?limit=100")
        self.assertEqual(400, status)
        self.assertEqual("invalid_conversation_query", rejected_query["error"]["code"])

        initial_entries = [
            {"role": "user", "content": "User starts a public Conversation API test."},
            {"role": "ai", "content": "AI records the public Conversation API contract."},
        ]
        status, rejected = self.request(
            "POST",
            base + "/conversation",
            {"conversation_id": 1, "entries": initial_entries},
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_conversation", rejected["error"]["code"])
        self.assertIn("Call conversation_query", rejected["error"]["message"])

        status, created = self.request(
            "POST",
            base + "/conversation",
            {"conversation_id": 0, "entries": initial_entries},
        )
        self.assertEqual(201, status)
        self.assertEqual(0, created["conversation_id"])
        self.assertRegex(created["writer_nonce"], r"^@[A-Za-z0-9]{4}@$")
        self.assertIn("8192", created["instructions"])
        writer_nonce = created["writer_nonce"]

        status, queried = self.request(
            "GET",
            base + "/conversation?conversation_id=0",
        )
        self.assertEqual(200, status)
        self.assertEqual(1, queried["next_conversation_id"])
        self.assertEqual(2, queried["total_entries"])
        self.assertEqual(1, len(queried["conversations"]))
        self.assertEqual([1, 2], [item["sub_id"] for item in queried["conversations"][0]["entries"]])
        self.assertTrue(all("writer_nonce" not in item for item in queried["conversations"][0]["entries"]))

        status, rejected = self.request(
            "POST",
            base + "/conversation/0/entries",
            {
                "writer_nonce": "@zzzz@" if writer_nonce != "@zzzz@" else "@yyyy@",
                "entries": [{"role": "ai", "content": "must not append"}],
            },
        )
        self.assertEqual(403, status)
        self.assertEqual("conversation_writer_nonce_mismatch", rejected["error"]["code"])

        status, appended = self.request(
            "POST",
            base + "/conversation/0/entries",
            {
                "writer_nonce": writer_nonce,
                "entries": [{"role": "user", "content": "User adds one more requirement."}],
            },
        )
        self.assertEqual(201, status)
        self.assertEqual(3, appended["entries"][0]["sub_id"])

        _, mcp_query, _ = self.mcp_request(
            record.token,
            8010,
            "tools/call",
            {"name": "conversation_query", "arguments": {}},
        )
        self.assertIn("result", mcp_query, mcp_query)
        self.assertFalse(mcp_query["result"]["isError"])
        self.assertEqual(1, mcp_query["result"]["structuredContent"]["next_conversation_id"])

        _, mcp_create, _ = self.mcp_request(
            record.token,
            8011,
            "tools/call",
            {
                "name": "conversation_create",
                "arguments": {
                    "conversation_id": 1,
                    "entries": [
                        {"role": "user", "content": "User starts the MCP Conversation."},
                        {"role": "ai", "content": "AI creates the MCP Conversation."},
                    ],
                },
            },
        )
        self.assertFalse(mcp_create["result"]["isError"])
        created_mcp = mcp_create["result"]["structuredContent"]
        self.assertEqual(1, created_mcp["conversation_id"])
        self.assertRegex(created_mcp["writer_nonce"], r"^@[A-Za-z0-9]{4}@$")

    def test_plan_completion_dry_run_rejects_conversation_before_memory(self) -> None:
        record = self.server.tokens.create(
            name="Completion dry-run workspace",
            expires_at=None,
            path_prefix="completion-dry-run-workspace",
            can_read=True,
            can_write=True,
            can_preview=True,
            shell_mode="none",
            allowed_commands=(),
        )
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"
        conversation = self._new_test_conversation(record, "completion dry-run")

        status, plan = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "plan",
                "todos": [],
                "taskname": "completion-dry-run",
                "content": "Verify Context dry-run happens before Memory mutation.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the completion dry-run Plan.",
                ),
            },
        )
        self.assertEqual(201, status)

        store = self.server.context_for(
            (self.server.config.root / record.path_prefix).resolve()
        )
        store.append_conversation(
            conversation_id=conversation["conversation_id"],
            writer_nonce=conversation["writer_nonce"],
            entries=[
                {
                    "role": "ai" if sub_id % 2 else "user",
                    "content": f"Fill Conversation slot {sub_id}.",
                }
                for sub_id in range(4, 50)
            ],
        )
        self.assertEqual(
            49,
            store.conversation_query(
                conversation_id=conversation["conversation_id"],
                )[1],
        )

        status, before_memory = self.request("GET", endpoint("/memory"))
        self.assertEqual(200, status)
        self.assertEqual(0, before_memory["total"])

        status, rejected = self.request(
            "PATCH",
            endpoint(f"/context/plans/{plan['id']}"),
            {
                "taskname": "completion-dry-run",
                "expected_revision": plan["revision"],
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI completion must wait for the required aggregate summary.",
                ),
                "debrief": {
                    "items": [
                        {
                            "content": "This Memory must not be created when Context dry-run fails.",
                            "tags": ["completion", "dry-run", "conversation", "atomicity"],
                        }
                    ],
                    "outcome": "partial",
                    "memory_actions": [],
                    "memory_feedback": [],
                    "memory_conflicts": [],
                },
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_context_entry", rejected["error"]["code"])
        self.assertIn("summary is required", rejected["error"]["message"])
        self.assertIn("49 user/ai entries", rejected["error"]["message"])

        status, after_memory = self.request("GET", endpoint("/memory"))
        self.assertEqual(200, status)
        self.assertEqual(0, after_memory["total"])

        current = store.query(entry_id=plan["id"])[0][0]
        self.assertEqual("in_progress", current["status"])
        self.assertEqual(plan["revision"], current["revision"])
        self.assertEqual(
            49,
            store.conversation_query(
                conversation_id=conversation["conversation_id"],
                )[1],
        )

    def test_workspace_context_messages_queries_and_mcp(self) -> None:
        record = self.server.tokens.create(
            name="Context workspace",
            expires_at=None,
            path_prefix="context-workspace",
            can_read=True,
            can_write=True,
            can_preview=True,
            shell_mode="none",
            allowed_commands=(),
        )
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"
        scope = self.root / "context-workspace"

        conversation = self._new_test_conversation(
            record,
            "context integration",
        )

        status, root_plan = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "plan",
                "todos": [],
                "taskname": "context-integration",
                "content": "Complete the context integration test.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the context integration root Plan.",
                ),
            },
        )
        self.assertEqual(201, status)
        self.assertIsNone(root_plan["plan_id"])
        self.assertEqual(0, root_plan["unfinished_root_plans_total"])
        self.assertFalse(root_plan["unfinished_root_plans_truncated"])
        self.assertEqual([], root_plan["unfinished_root_plans"])
        status, sub_plan = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "plan",
                "taskname": "context-integration",
                "plan_id": root_plan["id"],
                "content": "Exercise recorded file operations.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the context integration sub-Plan.",
                ),
            },
        )
        self.assertEqual(201, status)
        self.assertEqual(root_plan["id"], sub_plan["plan_id"])
        self.assertEqual(1, sub_plan["unfinished_root_plans_total"])
        self.assertEqual(
            [root_plan["id"]],
            [item["id"] for item in sub_plan["unfinished_root_plans"]],
        )
        self._test_plan_ids[record.token] = sub_plan["id"]

        status, raw, _ = self.raw_request(
            "GET",
            endpoint("/context?limit=1"),
            authorize=False,
        )
        self.assertEqual(401, status)
        self.assertEqual("control_token_required", json.loads(raw)["error"]["code"])

        missing_plan_body = json.dumps(
            {
                "items": [{"op": "file.create", "path": "missing-plan.txt", "content": "blocked"}],
                "taskname": "context-integration",
                "message": "Attempt a write without a plan",
            }
        ).encode("utf-8")
        status, raw, _ = self.raw_request(
            "POST",
            endpoint("/fs/write/mutate"),
            missing_plan_body,
            {
                "Content-Type": "application/json",
                "OpenKapsel-Plan-Id": "",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual(
            "context_plan_id_required",
            json.loads(raw)["error"]["code"],
        )
        self.assertFalse((scope / "missing-plan.txt").exists())

        status, invalid_plan = self.request(
            "POST",
            endpoint("/fs/write/mutate"),
            {
                "items": [{"op": "file.create", "path": "invalid-plan.txt", "content": "blocked"}],
                "plan_id": 999999,
                "taskname": "context-integration",
                "message": "Attempt a write with an unknown plan",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_context_plan", invalid_plan["error"]["code"])
        self.assertFalse((scope / "invalid-plan.txt").exists())

        missing_taskname_body = json.dumps(
            {
                "items": [{"op": "file.create", "path": "missing-taskname.txt", "content": "blocked"}],
                "message": "Attempt a write without a task group",
            }
        ).encode("utf-8")
        status, raw, _ = self.raw_request(
            "POST",
            endpoint("/fs/write/mutate"),
            missing_taskname_body,
            {
                "Content-Type": "application/json",
                "OpenKapsel-Taskname": "",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual(
            "context_taskname_required",
            json.loads(raw)["error"]["code"],
        )
        self.assertFalse((scope / "missing-taskname.txt").exists())

        missing_body = json.dumps(
            {"items": [{"op": "file.create", "path": "missing-message.txt", "content": "blocked"}]}
        ).encode("utf-8")
        status, raw, _ = self.raw_request(
            "POST",
            endpoint("/fs/write/mutate"),
            missing_body,
            {
                "Content-Type": "application/json",
                "OpenKapsel-Message": "",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual(
            "context_message_required",
            json.loads(raw)["error"]["code"],
        )
        self.assertFalse((scope / "missing-message.txt").exists())

        status, written = self.request(
            "POST",
            endpoint("/fs/write/mutate"),
            {
                "items": [{"op": "file.create", "path": "tracked.txt", "content": "tracked content"}],
                "taskname": "context-integration",
                "message": "Create the tracked context fixture",
            },
        )
        self.assertEqual(200, status)
        operation_id = written["context_id"]
        self.assertTrue(
            (scope / ".openkapsel" / "context" / "context.sqlite3").is_file()
        )

        unicode_taskname = "résumé-integration"
        unicode_message = "Upload the naïve binary fixture"
        status, raw_response, _ = self.raw_request(
            "PUT",
            endpoint("/fs/content?path=raw.bin"),
            b"raw-context-data",
            {
                "Content-Type": "application/octet-stream",
                # http.client only accepts latin-1 header strings. This is the
                # byte-preserving form produced when curl sends a UTF-8 value.
                "OpenKapsel-Taskname": unicode_taskname.encode("utf-8").decode("latin-1"),
                "OpenKapsel-Message": unicode_message.encode("utf-8").decode("latin-1"),
            },
        )
        self.assertEqual(201, status)
        self.assertIn("context_id", json.loads(raw_response))
        status, unicode_result = self.request(
            "GET",
            endpoint("/context?query=binary%20fixture&limit=200"),
        )
        self.assertEqual(1, unicode_result["total"])
        self.assertEqual(unicode_message, unicode_result["entries"][0]["content"])
        self.assertEqual(unicode_taskname, unicode_result["entries"][0]["taskname"])

        status, _ = self.request(
            "POST", endpoint("/fs/read/files"), {"paths": ["tracked.txt"]}
        )
        self.assertEqual(200, status)
        status, initial = self.request(
            "GET",
            endpoint("/context?type=operation&limit=200"),
        )
        self.assertEqual(2, initial["total"])

        status, named_read = self.request(
            "POST",
            endpoint("/fs/read/files?taskname=context-integration&message=Verify%20the%20tracked%20file"),
            {"paths": ["tracked.txt"]},
        )
        self.assertEqual(200, status)
        self.assertIn("context_id", named_read)

        status, failed = self.request(
            "POST",
            endpoint("/fs/write/mutate"),
            {
                "items": [{"op": "path.delete", "path": "does-not-exist", "expected_etag": '"missing"'}],
                "taskname": "context-integration",
                "message": "Remove an obsolete fixture",
            },
        )
        self.assertEqual(404, status)
        status, failed_context = self.request(
            "GET",
            endpoint(f"/context?id={failed['context_id']}"),
        )
        self.assertEqual("failed", failed_context["entries"][0]["status"])
        self.assertIn("path_not_found", failed_context["entries"][0]["result_summary"])

        status, note = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "note",
                "taskname": "context-integration",
                "plan_id": sub_plan["id"],
                "content": "The tracked file is ready.",
            },
        )
        self.assertEqual(201, status)
        self.assertEqual("note", note["type"])
        original_note_id = note["id"]

        status, replacement_note = self.request(
            "PATCH",
            endpoint(f"/context/notes/{original_note_id}"),
            {
                "taskname": "context-integration",
                "plan_id": sub_plan["id"],
                "content": "The tracked file and raw upload are ready.",
            },
        )
        self.assertEqual(201, status)
        self.assertGreater(replacement_note["id"], original_note_id)
        status, removed_note = self.request(
            "GET",
            endpoint(f"/context?id={original_note_id}"),
        )
        self.assertEqual(0, removed_note["total"])

        status, rest_plan = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "plan",
                "taskname": "rest-plan",
                "plan_id": root_plan["id"],
                "content": "Exercise the REST plan update endpoint.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the REST Plan update test Plan.",
                ),
            },
        )
        self.assertEqual(201, status)
        self.assertEqual("in_progress", rest_plan["status"])
        self.assertEqual(1, rest_plan["revision"])
        status, missing_plan_revision = self.request(
            "PATCH",
            endpoint(f"/context/plans/{rest_plan['id']}"),
            {"taskname": "rest-plan", "status": "cancelled"},
        )
        self.assertEqual(428, status)
        self.assertEqual(
            "context_plan_revision_required",
            missing_plan_revision["error"]["code"],
        )

        status, parent_change = self.request(
            "PATCH",
            endpoint(f"/context/plans/{rest_plan['id']}"),
            {
                "taskname": "rest-plan",
                "expected_revision": rest_plan["revision"],
                "plan_id": sub_plan["id"],
                "status": "cancelled",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_context_entry", parent_change["error"]["code"])
        self.assertIn("fixed at Plan creation", parent_change["error"]["message"])

        status, rest_plan_updated = self.request(
            "PATCH",
            endpoint(f"/context/plans/{rest_plan['id']}"),
            {
                "taskname": "rest-plan",
                "expected_revision": rest_plan["revision"],
                "status": "cancelled",
            },
        )
        self.assertEqual(200, status)
        self.assertEqual(rest_plan["id"], rest_plan_updated["id"])
        self.assertEqual("cancelled", rest_plan_updated["status"])
        self.assertEqual(2, rest_plan_updated["revision"])
        self.assertEqual(root_plan["id"], rest_plan_updated["plan_id"])
        status, cancelled = self.request(
            "GET",
            endpoint("/context?type=plan&status=cancelled&taskname=rest-plan"),
        )
        self.assertEqual(1, cancelled["total"])
        status, direct_plan_entries = self.request(
            "GET",
            endpoint(f"/context?plan_id={sub_plan['id']}&type=operation&limit=200"),
        )
        self.assertEqual(200, status)
        self.assertGreaterEqual(direct_plan_entries["total"], 3)
        status, rest_tree = self.request(
            "GET",
            endpoint(f"/context/plans/{root_plan['id']}/tree?max_depth=8&limit=200"),
        )
        self.assertEqual(200, status)
        self.assertEqual(root_plan["id"], rest_tree["root_plan_id"])
        self.assertEqual(root_plan["id"], rest_tree["plans"][0]["id"])
        self.assertIn(
            sub_plan["id"],
            {item["id"] for item in rest_tree["plans"]},
        )
        status, roots = self.request(
            "GET",
            endpoint("/context?type=plan&root_plans=true&status=in_progress&limit=200"),
        )
        self.assertEqual(200, status)
        self.assertIn(root_plan["id"], {item["id"] for item in roots["entries"]})
        self.assertNotIn(sub_plan["id"], {item["id"] for item in roots["entries"]})

        status, exact = self.request("GET", endpoint(f"/context?id={operation_id}"))
        self.assertEqual(200, status)
        self.assertEqual(1, exact["total"])
        self.assertEqual("operation", exact["entries"][0]["type"])
        self.assertEqual("succeeded", exact["entries"][0]["status"])
        self.assertEqual("fs.mutate", exact["entries"][0]["operation"])
        self.assertEqual("context-integration", exact["entries"][0]["taskname"])
        self.assertEqual(sub_plan["id"], exact["entries"][0]["plan_id"])
        actor_id = record.actor_id
        self.assertEqual(actor_id, exact["entries"][0]["actor_id"])
        self.assertNotIn("content", exact["entries"][0]["request"])

        status, by_actor_and_path = self.request(
            "GET",
            endpoint(f"/context?actor_id={actor_id}&path=tracked.txt&limit=200"),
        )
        self.assertEqual(200, status)
        self.assertGreaterEqual(by_actor_and_path["total"], 2)
        self.assertTrue(
            all(item["actor_id"] == actor_id for item in by_actor_and_path["entries"])
        )

        status, searched = self.request(
            "GET", endpoint("/context?query=tracked&limit=200")
        )
        self.assertEqual(200, status)
        self.assertGreaterEqual(searched["total"], 2)
        status, too_many = self.request("GET", endpoint("/context?limit=201"))
        self.assertEqual(400, status)
        self.assertEqual("invalid_request", too_many["error"]["code"])

        status, blocked = self.request(
            "POST",
            endpoint("/fs/read/files"),
            {"paths": [".openkapsel/context/context.sqlite3"]},
        )
        self.assertEqual(207, status)
        self.assertEqual(403, blocked["items"][0]["status"])
        self.assertEqual("reserved_path", blocked["items"][0]["error"]["code"])
        status, listing = self.request("GET", endpoint("/fs/query/list?path=."))
        self.assertNotIn(".openkapsel", {entry["name"] for entry in listing["entries"]})
        status, preview = self.preview_request(
            "GET",
            "/.openkapsel/context/context.sqlite3",
            token=record.token,
        )
        self.assertEqual(404, status)

        status, listed, _ = self.mcp_request(record.token, 801, "tools/list", {})
        self.assertEqual(200, status)
        tools = {tool["name"]: tool for tool in listed["result"]["tools"]}
        self.assertIn("conversation_query", tools)
        self.assertIn("conversation_create", tools)
        self.assertIn("conversation_append", tools)
        self.assertIn("context_query", tools)
        self.assertIn("context_add", tools)
        self.assertIn("context_plan_update", tools)
        self.assertIn("context_note_replace", tools)
        self.assertIn("context_plan_tree", tools)
        self.assertIn(
            "actor_id",
            tools["context_query"]["inputSchema"]["properties"],
        )
        self.assertIn(
            "path",
            tools["context_query"]["inputSchema"]["properties"],
        )
        self.assertTrue(tools["context_plan_update"]["annotations"]["idempotentHint"])
        self.assertTrue(tools["context_note_replace"]["annotations"]["destructiveHint"])
        self.assertIn(
            "taskname",
            tools["fs_write"]["inputSchema"]["required"],
        )
        self.assertIn(
            "message",
            tools["fs_write"]["inputSchema"]["required"],
        )
        self.assertIn(
            "plan_id",
            tools["fs_write"]["inputSchema"]["required"],
        )
        for tool_name, tool in tools.items():
            if tool["annotations"]["readOnlyHint"] or tool_name in {
                "conversation_create",
                "conversation_append",
                "context_add",
                "context_plan_update",
                "capability_call",
                "rpc_call",
            }:
                continue
            self.assertIn(
                "plan_id",
                tool["inputSchema"].get("required", []),
                tool_name,
            )
        self.assertIn("plan_id", tools["rpc_call"]["inputSchema"]["properties"])
        self.assertNotIn("plan_id", tools["rpc_call"]["inputSchema"].get("required", []))
        self.assertNotIn(
            "message",
            tools["fs_read_files"]["inputSchema"].get("required", []),
        )
        self.assertIn("message", tools["fs_read_files"]["inputSchema"]["properties"])

        status, mcp_written, _ = self.mcp_request(
            record.token,
            804,
            "tools/call",
            {
                "name": "fs_write",
                "arguments": {
                    "path": "mcp-context.txt",
                    "content": "created through MCP",
                    "taskname": "context-integration",
                    "message": "Create the MCP context fixture",
                },
            },
        )
        self.assertFalse(mcp_written["result"]["isError"])
        mcp_context_id = mcp_written["result"]["structuredContent"]["context_id"]
        status, mcp_context = self.request(
            "GET",
            endpoint(f"/context?id={mcp_context_id}"),
        )
        self.assertIn("HTTP 200", mcp_context["entries"][0]["result_summary"])
        status, mcp_path_query, _ = self.mcp_request(
            record.token,
            806,
            "tools/call",
            {
                "name": "context_query",
                "arguments": {
                    "actor_id": actor_id,
                    "path": "mcp-context.txt",
                    "limit": 200,
                },
            },
        )
        self.assertFalse(mcp_path_query["result"]["isError"])
        self.assertEqual(1, mcp_path_query["result"]["structuredContent"]["total"])
        status, mcp_tree, _ = self.mcp_request(
            record.token,
            807,
            "tools/call",
            {
                "name": "context_plan_tree",
                "arguments": {"plan_id": root_plan["id"], "limit": 200},
            },
        )
        self.assertFalse(mcp_tree["result"]["isError"])
        self.assertEqual(
            [root_plan["id"], sub_plan["id"]],
            [item["id"] for item in mcp_tree["result"]["structuredContent"]["plans"][:2]],
        )

        status, planned, _ = self.mcp_request(
            record.token,
            802,
            "tools/call",
            {
                "name": "context_add",
                "arguments": {
                    "type": "plan",
                    "taskname": "release-checks",
                    "plan_id": root_plan["id"],
                    "content": "Run the final checks.",
                    **self._conversation_plan_fields(
                        conversation,
                        "AI creates the MCP final-checks Plan.",
                    ),
                },
            },
        )
        self.assertFalse(planned["result"]["isError"])
        plan_id = planned["result"]["structuredContent"]["id"]
        self.assertEqual(1, planned["result"]["structuredContent"]["revision"])
        self.assertEqual(
            "in_progress",
            planned["result"]["structuredContent"]["status"],
        )
        self.assertEqual(
            [root_plan["id"]],
            [
                item["id"]
                for item in planned["result"]["structuredContent"]
                ["unfinished_root_plans"]
            ],
        )
        status, updated_plan, _ = self.mcp_request(
            record.token,
            805,
            "tools/call",
            {
                "name": "context_plan_update",
                "arguments": {
                    "id": plan_id,
                    "expected_revision": planned["result"]["structuredContent"]["revision"],
                    "taskname": "release-checks",
                    "status": "completed",
                    **self._conversation_plan_fields(
                        conversation,
                        "AI records completion of the MCP final-checks Plan.",
                    ),
                    "debrief": {
                        "items": [],
                        "outcome": "succeeded",
                        "memory_actions": [],
                        "memory_feedback": [],
                        "memory_conflicts": [],
                    },
                },
            },
        )
        self.assertFalse(updated_plan["result"]["isError"])
        self.assertEqual(
            "completed",
            updated_plan["result"]["structuredContent"]["status"],
        )
        self.assertEqual(
            2,
            updated_plan["result"]["structuredContent"]["revision"],
        )
        status, queried, _ = self.mcp_request(
            record.token,
            803,
            "tools/call",
            {
                "name": "context_query",
                "arguments": {
                    "query": "final checks",
                    "taskname": "release-checks",
                    "limit": 200,
                },
            },
        )
        self.assertFalse(queried["result"]["isError"])
        self.assertEqual(1, queried["result"]["structuredContent"]["total"])

        # Continue the raw-transfer coverage that shares MCP setup with this
        # section, using a separate workspace from the context assertions.
        record = self.server.tokens.create(
            name="MCP transfer continuation",
            expires_at=None,
            path_prefix="mcp-transfer-continuation",
            can_read=True,
            can_write=True,
            can_preview=True,
            shell_mode="none",
            allowed_commands=(),
        )
        token = record.token
        scope = self.root / "mcp-transfer-continuation"
        target = scope / "conditional.txt"
        target.write_text("original", encoding="utf-8")
        site = scope / "site"
        site.mkdir()
        (site / "index.html").write_text("<h1>preview</h1>", encoding="utf-8")
        _, metadata, _ = self.mcp_request(
            token,
            800,
            "tools/call",
            {
                "name": "fs_stat",
                "arguments": {"path": "conditional.txt", "fields": "etag,size"},
            },
        )
        etag = metadata["result"]["structuredContent"]["etag"]
        _, written, _ = self.mcp_request(
            token,
            303,
            "tools/call",
            {
                "name": "fs_write",
                "arguments": {
                    "path": "conditional.txt",
                    "content": "updated",
                    "expected_etag": etag,
                },
            },
        )
        self.assertFalse(written["result"]["isError"])
        updated_etag = written["result"]["structuredContent"]["items"][0]["etag"]
        self.assertNotEqual(etag, updated_etag)
        self.assertEqual("updated", target.read_text(encoding="utf-8"))

        _, upload_rejected, _ = self.mcp_request(
            token,
            307,
            "tools/call",
            {
                "name": "upload_create",
                "arguments": {
                    "path": "conditional.txt",
                    "size": 1,
                },
            },
        )
        self.assertTrue(upload_rejected["result"]["isError"])
        self.assertEqual(
            "path_exists",
            upload_rejected["result"]["structuredContent"]["error"]["code"],
        )

        _, preview, _ = self.mcp_request(
            token,
            304,
            "tools/call",
            {"name": "web_preview_url", "arguments": {"path": "site"}},
        )
        preview_payload = preview["result"]["structuredContent"]
        self.assertEqual(
            f"https://preview.ws.example.test/{record.preview_token}/site/",
            preview_payload["url"],
        )
        self.assertNotIn(record.control_token, json.dumps(preview_payload))
        status, raw, _ = self.raw_preview_request("GET", "/site/", token=token)
        self.assertEqual(200, status)
        self.assertEqual(b"<h1>preview</h1>", raw)

        _, prepared, _ = self.mcp_request(
            token,
            305,
            "tools/call",
            {"name": "fs_download", "arguments": {"path": "conditional.txt"}},
        )
        download = prepared["result"]["structuredContent"]
        self.assertEqual(
            "https://ws.example.test" + self.mcp_endpoint(token).removesuffix("/mcp") + "/transfer/fs/content?path=conditional.txt",
            download["transfer"]["url"],
        )
        self.assertEqual("reuse_mcp_bearer", download["transfer"]["authorization"])
        self.assertNotIn(record.token, json.dumps(download))
        self.assertNotIn(record.control_token, json.dumps(download))
        transfer_base = self.mcp_endpoint(token).removesuffix("/mcp") + "/transfer"
        status, raw, headers = self.raw_request(
            "GET",
            transfer_base + "/fs/content?path=conditional.txt",
            headers={"Range": "bytes=1-3"},
        )
        self.assertEqual(206, status)
        self.assertEqual(b"pda", raw)
        self.assertEqual("bytes 1-3/7", headers["Content-Range"])

        binary = os.urandom(1024 * 1024 + 123)
        digest = hashlib.sha256(binary).hexdigest()
        _, started, _ = self.mcp_request(
            token,
            306,
            "tools/call",
            {
                "name": "upload_create",
                "arguments": {
                    "path": "large.bin",
                    "size": len(binary),
                    "sha256": digest,
                },
            },
        )
        upload = started["result"]["structuredContent"]
        raw_transfer = upload["raw_transfer"]
        self.assertEqual("reuse_mcp_bearer", raw_transfer["authorization"])
        self.assertEqual(
            self.server.config.upload_chunk_bytes,
            raw_transfer["recommended_chunk_size"],
        )
        upload_path = f"{transfer_base}/upload/chunk/{upload['upload_id']}"
        commit_path = f"{transfer_base}/upload/commit/{upload['upload_id']}"
        status, raw, _ = self.raw_request(
            "PATCH",
            upload_path,
            binary,
            {
                "Content-Type": "application/octet-stream",
                "Upload-Offset": "0",
            },
        )
        self.assertEqual(200, status, raw)
        self.assertEqual(len(binary), json.loads(raw)["offset"])
        status, raw, _ = self.raw_request("POST", commit_path)
        committed = json.loads(raw)
        self.assertEqual(201, status)
        self.assertEqual(digest, committed["sha256"])
        self.assertEqual(binary, (scope / "large.bin").read_bytes())

        status, _, _ = self.raw_request(
            "GET",
            transfer_base + "/fs/content?path=conditional.txt",
            authorize=False,
        )
        self.assertEqual(401, status)
        status, _, _ = self.raw_request(
            "GET",
            "/kapsel/transfer/fs/content?path=conditional.txt",
            headers={"Authorization": f"Bearer {record.control_token}"},
            authorize=False,
        )
        self.assertEqual(404, status)

    def test_recorded_read_files_item_error_finishes_context_operation(self) -> None:
        plan_id = self._ensure_test_plan("test-token")
        query = urlencode(
            {
                "plan_id": plan_id,
                "taskname": "read-files-item-error",
                "message": "Read a missing file",
            }
        )
        status, payload = self.request(
            "POST",
            self.endpoint(f"/fs/read/files?{query}"),
            {"paths": ["missing-read.txt"]},
        )
        self.assertEqual(207, status)
        self.assertEqual(404, payload["items"][0]["status"])
        self.assertEqual("path_not_found", payload["items"][0]["error"]["code"])

        status, context = self.request(
            "GET",
            self.endpoint("/context?taskname=read-files-item-error&limit=10"),
        )
        self.assertEqual(200, status)
        self.assertEqual(1, context["total"])
        operation = context["entries"][0]
        self.assertEqual("fs.read_files", operation["operation"])
        self.assertEqual("succeeded", operation["status"])
        self.assertEqual(plan_id, operation["plan_id"])

    def test_main_responses_hide_runtime_version_and_disable_referrers(self) -> None:
        status, _, headers = self.raw_request(
            "GET",
            self.endpoint("/"),
            authorize=False,
        )
        self.assertEqual(200, status)
        self.assertEqual("no-referrer", headers["Referrer-Policy"])
        self.assertEqual("OpenKapsel", headers["Server"])
        self.assertNotIn("Python", headers["Server"])
        self.assertNotIn("BaseHTTP", headers["Server"])

        status, _, headers = self.raw_request(
            "GET",
            "/kapsel/w/invalid-token/",
            authorize=False,
        )
        self.assertEqual(404, status)
        self.assertEqual("no-referrer", headers["Referrer-Policy"])

    def test_list_and_paginated_read(self) -> None:
        query = urlencode({"path": "project"})
        status, payload = self.request("GET", self.endpoint(f"/fs/query/list?{query}"))
        self.assertEqual(200, status)
        self.assertEqual("hello.txt", payload["entries"][0]["name"])
        self.assertEqual("file", payload["entries"][0]["type"])

        status, _, item = self.read_one("project/hello.txt", offset=6, limit=5)
        self.assertEqual(200, status)
        self.assertEqual("world", item["content"])
        self.assertTrue(item["truncated"])
        self.assertEqual(11, item["next_offset"])

    def test_write_create_and_safe_replace(self) -> None:
        status, made = self.request(
            "POST", self.endpoint("/fs/write/mkdir"), {"path": "new", "exist_ok": True},
        )
        self.assertIn(status, (200, 201), made)
        status, payload = self.mutate([
            {"op": "file.create", "path": "new/answer.py", "content": "answer = 41\n"},
        ])
        self.assertEqual(200, status)
        self.assertTrue(payload["committed"])
        self.assertEqual("answer = 41\n", (self.root / "new" / "answer.py").read_text())

        etag = payload["items"][0]["etag"]
        status, payload = self.mutate([
            {"op": "text.replace", "path": "new/answer.py", "expected_etag": etag,
             "replacements": [{"old": "41", "new": "42", "expected_count": 1}]},
        ])
        self.assertEqual(200, status)
        self.assertEqual(1, payload["items"][0]["replacements"])
        self.assertEqual("answer = 42\n", (self.root / "new" / "answer.py").read_text())

        (self.root / "duplicate.txt").write_text("x x", encoding="utf-8")
        status, payload = self.mutate([
            {"op": "text.replace", "path": "duplicate.txt", "expected_etag": self.file_etag("duplicate.txt"),
             "replacements": [{"old": "x", "new": "y", "expected_count": 1}]},
        ])
        self.assertEqual(409, status)
        self.assertEqual("match_count_mismatch", payload["error"]["code"])
        self.assertEqual(2, payload["error"]["details"]["actual"])
        self.assertEqual(
            [{"replacement_index": 0, "expected": 1, "actual": 2, "matches": False}],
            payload["error"]["details"]["match_counts"],
        )
        self.assertEqual("x x", (self.root / "duplicate.txt").read_text())

    def test_file_create_missing_parent_returns_client_error(self) -> None:
        plan_id = self._ensure_test_plan("test-token")
        status, payload = self.mutate(
            [
                {
                    "op": "file.create",
                    "path": "missing-parent/child.txt",
                    "content": "x",
                }
            ],
            plan_id=plan_id,
            taskname="file-create",
            message="Verify missing parent error mapping",
        )
        self.assertEqual(400, status, payload)
        self.assertEqual("parent_not_found", payload["error"]["code"])
        self.assertFalse((self.root / "missing-parent").exists())

    def test_batch_replace_supports_multiple_original_text_edits_per_file(self) -> None:
        first = self.root / "project" / "batch-first.txt"
        second = self.root / "project" / "batch-second.txt"
        overlap = self.root / "project" / "batch-overlap.txt"
        first.write_text("alpha beta alpha\n", encoding="utf-8")
        second.write_text("left right\n", encoding="utf-8")
        overlap.write_text("abcdef\n", encoding="utf-8")

        first_etag = self.file_etag("project/batch-first.txt")
        second_etag = self.file_etag("project/batch-second.txt")
        overlap_etag = self.file_etag("project/batch-overlap.txt")
        status, rejected = self.mutate([
            {"op": "text.replace", "path": "project/batch-first.txt", "expected_etag": first_etag,
             "replacements": [{"old": "alpha", "new": "changed", "expected_count": 2}]},
            {"op": "text.replace", "path": "project/batch-second.txt", "expected_etag": second_etag,
             "replacements": [{"old": "missing", "new": "value", "expected_count": 1}]},
        ])
        self.assertEqual(409, status)
        self.assertEqual("match_count_mismatch", rejected["error"]["code"])
        self.assertEqual("alpha beta alpha\n", first.read_text(encoding="utf-8"))
        self.assertEqual("left right\n", second.read_text(encoding="utf-8"))

        status, rejected = self.mutate([
            {"op": "text.replace", "path": "project/batch-overlap.txt", "expected_etag": overlap_etag,
             "replacements": [{"old": "abc", "new": "one"}, {"old": "bc", "new": "two"}]},
        ])
        self.assertEqual(400, status)
        self.assertEqual("overlapping_replacements", rejected["error"]["code"])
        self.assertEqual("abcdef\n", overlap.read_text(encoding="utf-8"))

        status, updated = self.mutate([
            {"op": "text.replace", "path": "project/batch-first.txt", "expected_etag": first_etag,
             "replacements": [
                 {"old": "alpha", "new": "beta", "expected_count": 2},
                 {"old": "beta", "new": "gamma", "expected_count": 1},
             ]},
            {"op": "text.replace", "path": "project/batch-second.txt", "expected_etag": second_etag,
             "replacements": [
                 {"old": "left", "new": "up", "expected_count": 1},
                 {"old": "right", "new": "down", "expected_count": 1},
             ]},
        ])
        self.assertEqual(200, status)
        self.assertTrue(updated["committed"])
        self.assertEqual(2, updated["changed"])
        self.assertEqual(5, sum(item.get("replacements", 0) for item in updated["items"]))
        self.assertEqual("beta gamma beta\n", first.read_text(encoding="utf-8"))
        self.assertEqual("up down\n", second.read_text(encoding="utf-8"))

    def test_file_reads_and_writes_reject_parent_symlink_swap(self) -> None:
        race = self.root / "race"
        race.mkdir()
        (race / "secret.txt").write_text("inside", encoding="utf-8")
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("outside", encoding="utf-8")
        original_resolve = WorkspaceRequestHandler._resolve_path

        def swapped_resolve(handler, value, *, write=False):
            resolved = original_resolve(handler, value, write=write)
            if (
                value in {"race/secret.txt", "race/new.txt"}
                and race.is_dir()
                and not race.is_symlink()
            ):
                race.rename(self.root / "race-original")
                race.symlink_to(outside, target_is_directory=True)
            return resolved

        try:
            with patch.object(WorkspaceRequestHandler, "_resolve_path", swapped_resolve):
                status, _, item = self.read_one("race/secret.txt")
                self.assertEqual(207, status)
                self.assertEqual(409, item["status"])
                self.assertEqual("path_changed", item["error"]["code"])
            race.unlink()
            (self.root / "race-original").rename(race)
            with patch.object(WorkspaceRequestHandler, "_resolve_path", swapped_resolve):
                status, payload = self.mutate([
                    {"op": "file.create", "path": "race/new.txt", "content": "must stay inside"},
                ])
                self.assertEqual(403, status)
                self.assertEqual("path_outside_root", payload["error"]["code"])
            self.assertFalse((outside / "new.txt").exists())
        finally:
            if race.is_symlink():
                race.unlink()
            original = self.root / "race-original"
            if original.exists() and not race.exists():
                original.rename(race)

    def test_share_feature_is_not_exposed_in_rest_discovery_or_mcp(self) -> None:
        paths = (
            ("POST", self.endpoint("/share/create"), {"path": "project/test.txt"}),
            ("POST", self.endpoint("/share/import/abcdefghijklmnopqrstuv"), {"destination": "x"}),
            ("DELETE", self.endpoint("/share/abcdefghijklmnopqrstuv"), None),
            ("GET", "/kapsel/share/query/abcdefghijklmnopqrstuv", None),
            ("GET", self.endpoint("/discovery/sharing"), None),
        )
        for method, path, body in paths:
            with self.subTest(method=method, path=path):
                status, payload = self.request(method, path, body)
                self.assertEqual(404, status, payload)
        status, full = self.request("GET", self.endpoint("/discovery/full"))
        self.assertEqual(200, status)
        self.assertNotIn("share", full["endpoints"])
        self.assertNotIn("sharing", full["capabilities"])
        self.assertNotIn("sharing", full.get("mcp", {}).get("operation_families", {}))
        status, main = self.request("GET", self.endpoint("/"))
        self.assertEqual(200, status)
        self.assertNotIn("sharing", main["sections"])
        self.assertNotIn("sharing", main.get("capabilities", {}))
        status, listed, _ = self.mcp_request("test-token", 99, "tools/list")
        self.assertEqual(200, status)
        names = {tool["name"] for tool in listed["result"]["tools"]}
        self.assertTrue({"share_create", "share_query", "share_import", "share_delete"}.isdisjoint(names))
        status, reply, _ = self.mcp_request("test-token", 100, "tools/call", {
            "name": "capability_call", "arguments": {"family": "sharing", "operation": "query", "args": {"share_id": "abcdefghijklmnopqrstuv"}},
        })
        self.assertEqual(200, status)
        if "error" in reply:
            self.assertEqual(-32602, reply["error"]["code"])
        else:
            self.assertTrue(reply["result"]["isError"], reply)

    def test_mkdir_move_rename_and_delete(self) -> None:
        record = self.server.tokens.create(
            name="Operations token",
            expires_at=None,
            path_prefix="operations",
            can_read=True,
            can_write=True,
            shell_mode="none",
            allowed_commands=(),
        )
        scope = self.root / "operations"
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"
        self.assertTrue((scope / ".openkapsel" / "recycle").is_dir())
        self.assertTrue((scope / ".openkapsel" / "context").is_dir())

        status, payload = self.request(
            "POST",
            endpoint("/fs/write/mkdir"),
            {"path": "assets/generated", "parents": True},
        )
        self.assertEqual(201, status)
        self.assertTrue(payload["created"])
        self.assertTrue((scope / "assets" / "generated").is_dir())

        source = scope / "assets" / "generated" / "draft.txt"
        source.write_text("draft", encoding="utf-8")
        status, payload = self.request(
            "POST",
            endpoint("/fs/write/move"),
            {"source": "assets/generated/draft.txt", "destination": "assets/final.txt"},
        )
        self.assertEqual(200, status)
        self.assertTrue(payload["moved"])
        self.assertFalse(source.exists())
        self.assertEqual("draft", (scope / "assets" / "final.txt").read_text())

        status, payload = self.request(
            "POST",
            endpoint("/fs/write/move"),
            {"source": "assets/final.txt", "destination": "assets/renamed.txt"},
        )
        self.assertEqual(200, status)
        self.assertTrue((scope / "assets" / "renamed.txt").is_file())

        status, payload = self.mutate([
            {"op": "path.delete", "path": "assets", "expected_etag": self.file_etag("assets", token=record.token)},
        ], token=record.token)
        self.assertEqual(200, status)
        deleted = payload["items"][0]
        self.assertTrue(deleted["recycled"])
        recycle_id = deleted["recycle_id"]
        self.assertRegex(recycle_id, r"^\d{8}T\d{6}\.\d{6}Z-[0-9a-f]{8}$")
        self.assertFalse((scope / "assets").exists())

        status, listing = self.request("GET", endpoint("/recycle/list"))
        self.assertEqual(200, status)
        self.assertEqual(1, listing["total"])
        self.assertEqual("assets", listing["entries"][0]["original_path"])
        self.assertTrue((scope / listing["entries"][0]["stored_path"]).is_dir())

        (scope / "assets").mkdir()
        status, conflict = self.request(
            "POST", endpoint("/recycle/restore"), {"recycle_id": recycle_id}
        )
        self.assertEqual(409, status)
        self.assertEqual("restore_target_exists", conflict["error"]["code"])
        (scope / "assets").rmdir()

        status, payload = self.request(
            "POST", endpoint("/recycle/restore"), {"recycle_id": recycle_id}
        )
        self.assertEqual(200, status)
        self.assertTrue(payload["restored"])
        self.assertTrue((scope / "assets" / "renamed.txt").is_file())

        status, listing = self.request("GET", endpoint("/recycle/list"))
        self.assertEqual(200, status)
        self.assertEqual(0, listing["total"])
        status, listing = self.request("GET", endpoint("/fs/query/list?path="))
        self.assertEqual(200, status)
        self.assertNotIn(".openkapsel", [item["name"] for item in listing["entries"]])
        status, payload = self.request("GET", endpoint("/fs/query/list?path=.openkapsel"))
        self.assertEqual(403, status)
        self.assertEqual("reserved_path", payload["error"]["code"])

        # A cached recycle bin must recover if a trusted host/full Shell removes
        # its directory. A replacement file or symlink must never be followed.
        recycle_root = scope / ".openkapsel" / "recycle"
        recycle_root.rmdir()
        status, listing = self.request("GET", endpoint("/recycle/list"))
        self.assertEqual(200, status)
        self.assertEqual(0, listing["total"])
        self.assertTrue(recycle_root.is_dir())
        self.assertEqual(0o700, recycle_root.stat().st_mode & 0o777)

        recycle_root.rmdir()
        victim = scope / "recreate-recycle.txt"
        victim.write_text("recoverable", encoding="utf-8")
        status, recreated = self.mutate([
            {"op": "path.delete", "path": victim.name,
             "expected_etag": self.file_etag(victim.name, token=record.token)},
        ], token=record.token)
        self.assertEqual(200, status)
        recreated_item = recreated["items"][0]
        self.assertTrue(recreated_item["recycled"])
        self.assertTrue(recycle_root.is_dir())
        status, restored = self.request(
            "POST",
            endpoint("/recycle/restore"),
            {"recycle_id": recreated_item["recycle_id"]},
        )
        self.assertEqual(200, status)
        self.assertTrue(restored["restored"])

        recycle_root.rmdir()
        outside_recycle = Path(self.temp.name) / "outside-recycle"
        outside_recycle.mkdir()
        recycle_root.symlink_to(outside_recycle, target_is_directory=True)
        protected = scope / "must-not-move.txt"
        protected.write_text("keep", encoding="utf-8")
        status, rejected = self.mutate([
            {"op": "path.delete", "path": protected.name,
             "expected_etag": self.file_etag(protected.name, token=record.token)},
        ], token=record.token)
        self.assertEqual(409, status)
        self.assertEqual("recycle_unavailable", rejected["error"]["code"])
        self.assertTrue(protected.is_file())
        self.assertEqual([], list(outside_recycle.iterdir()))
        recycle_root.unlink()
        recycle_root.mkdir(mode=0o700)

        other = self.server.tokens.create(
            name="Other workspace",
            expires_at=None,
            path_prefix="other-operations",
            can_read=True,
            can_write=True,
            shell_mode="none",
            allowed_commands=(),
        )
        status, listing = self.request("GET", f"/kapsel/w/{other.token}/recycle/list")
        self.assertEqual(200, status)
        self.assertEqual(0, listing["total"])

    def test_mutating_file_operations_are_safe_by_default(self) -> None:
        (self.root / "source.txt").write_text("source", encoding="utf-8")
        (self.root / "target.txt").write_text("target", encoding="utf-8")
        status, payload = self.request(
            "POST",
            self.endpoint("/fs/write/move"),
            {"source": "source.txt", "destination": "target.txt"},
        )
        self.assertEqual(409, status)
        self.assertEqual("path_exists", payload["error"]["code"])
        self.assertEqual("source", (self.root / "source.txt").read_text())
        self.assertEqual("target", (self.root / "target.txt").read_text())

        status, payload = self.mutate([
            {"op": "path.delete", "path": ".", "expected_etag": '"root"'},
        ])
        self.assertEqual(403, status)
        self.assertEqual("root_protected", payload["error"]["code"])

        status, payload = self.request(
            "POST",
            self.endpoint("/fs/write/mkdir"),
            {"path": "../escape"},
        )
        self.assertEqual(403, status)
        self.assertEqual("path_outside_root", payload["error"]["code"])

    def test_parent_and_symlink_escape_are_rejected(self) -> None:
        status, _, item = self.read_one("../outside.txt")
        self.assertEqual(207, status)
        self.assertEqual(403, item["status"])
        self.assertEqual("path_outside_root", item["error"]["code"])

        outside = Path(self.temp.name).parent / f"outside-{os.getpid()}.txt"
        outside.write_text("secret", encoding="utf-8")
        try:
            (self.root / "escape").symlink_to(outside)
            status, _, item = self.read_one("escape")
            self.assertEqual(207, status)
            self.assertEqual(403, item["status"])
            self.assertEqual("path_outside_root", item["error"]["code"])
        finally:
            outside.unlink(missing_ok=True)

    def test_nul_paths_return_client_errors_instead_of_internal_errors(self) -> None:
        status, _, item = self.read_one("\x00")
        self.assertEqual(207, status)
        self.assertEqual(400, item["status"])
        self.assertEqual("invalid_path", item["error"]["code"])

        record = self.server.tokens.update("test-token", can_preview=True)
        status, raw, _ = self.raw_request(
            "GET",
            f"/{record.preview_token}/%00",
            headers={"Host": "preview.ws.example.test"},
        )
        payload = json.loads(raw)
        self.assertEqual(400, status)
        self.assertEqual("invalid_preview_path", payload["error"]["code"])
        self.assertNotIn("request_id", payload["error"])

        status, payload = self.request(
            "POST",
            self.endpoint("/fs/write/mkdir"),
            {"path": "bad\x00directory"},
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_path", payload["error"]["code"])

        status, payload = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "pwd", "cwd": "bad\x00directory"},
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_path", payload["error"]["code"])

    def test_extra_accessible_path_and_full_shell_cwd(self) -> None:
        published = Path(self.temp.name) / "published"
        published.mkdir()
        page = published / "index.html"
        page.write_text("old", encoding="utf-8")
        logs = Path(self.temp.name) / "published-logs"
        logs.mkdir()
        log_file = logs / "app.log"
        log_file.write_text("log", encoding="utf-8")
        status, _, item = self.read_one(str(page))
        self.assertEqual(207, status)
        self.assertEqual(403, item["status"])
        self.assertEqual("path_outside_root", item["error"]["code"])

        self.server.tokens.update(
            "test-token",
            allowed_paths=(
                PathGrant(path=str(published), read_only=False),
                PathGrant(path=str(logs), read_only=True),
            ),
        )
        status, _, item = self.read_one(str(page))
        self.assertEqual(200, status)
        self.assertEqual("old", item["content"])

        page_etag = item["etag"]
        status, payload = self.mutate([
            {"op": "file.replace", "path": str(page), "content": "published", "expected_etag": page_etag},
        ])
        self.assertEqual(200, status)
        self.assertEqual("published", page.read_text(encoding="utf-8"))

        status, _, item = self.read_one(str(log_file))
        self.assertEqual(200, status)
        self.assertEqual("log", item["content"])
        log_etag = item["etag"]
        status, payload = self.mutate([
            {"op": "file.replace", "path": str(log_file), "content": "blocked", "expected_etag": log_etag},
        ])
        self.assertEqual(403, status)
        self.assertEqual("read_only_path", payload["error"]["code"])
        self.assertEqual("log", log_file.read_text(encoding="utf-8"))

        status, payload = self.mutate([
            {"op": "path.delete", "path": str(page), "expected_etag": self.file_etag(str(page))},
        ])
        self.assertEqual(403, status)
        self.assertEqual("outside_delete_not_supported", payload["error"]["code"])
        self.assertTrue(page.exists())

        status, payload = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "pwd", "cwd": str(published)},
        )
        self.assertEqual(202, status)
        task = self.wait_for_task(payload["task_id"])
        self.assertFalse(task["sandboxed"])
        self.assertTrue(task["network_access"])
        self.assertEqual(str(published.resolve()), task["stdout"].strip())

    def test_mutations_reject_completed_or_cancelled_plan_ids(self) -> None:
        plan_id = self._ensure_test_plan("test-token")
        record = self.server.tokens.get("test-token")
        store = self.server.context_for(
            (self.server.config.root / record.path_prefix).resolve()
        )
        current = store.query(entry_id=plan_id)[0][0]
        closed = store.update_plan(
            plan_id,
            expected_revision=current["revision"],
            taskname="test-task",
            plan_status="cancelled",
        )
        self.assertEqual("cancelled", closed["status"])

        status, blocked_file = self.mutate([
            {"op": "file.create", "path": "closed-plan.txt", "content": "blocked"},
        ])
        self.assertEqual(400, status)
        self.assertEqual("invalid_context_plan", blocked_file["error"]["code"])
        self.assertIn("in_progress", blocked_file["error"]["message"])
        self.assertFalse((self.root / "closed-plan.txt").exists())

        status, blocked_shell = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "printf should-not-run"},
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_context_plan", blocked_shell["error"]["code"])
        self.assertIn("in_progress", blocked_shell["error"]["message"])

        status, blocked_memory = self.request(
            "POST",
            self.endpoint("/memory"),
            {
                "content": "should not be stored",
                "tags": ["closed-plan"],
                "plan_id": plan_id,
                "taskname": "test-task",
                "message": "blocked memory write",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_memory_plan", blocked_memory["error"]["code"])
        self.assertIn("in_progress", blocked_memory["error"]["message"])

        status, blocked_mcp_file, _ = self.mcp_request(
            "test-token",
            8801,
            "tools/call",
            {
                "name": "fs_write",
                "arguments": {
                    "path": "mcp-closed-plan.txt",
                    "content": "blocked",
                    "plan_id": plan_id,
                    "taskname": "test-task",
                    "message": "blocked MCP file write",
                },
            },
        )
        self.assertEqual(200, status)
        self.assertTrue(blocked_mcp_file["result"]["isError"])
        self.assertEqual(
            "invalid_context_plan",
            blocked_mcp_file["result"]["structuredContent"]["error"]["code"],
        )
        self.assertFalse((self.root / "mcp-closed-plan.txt").exists())

        status, blocked_mcp_memory, _ = self.mcp_request(
            "test-token",
            8802,
            "tools/call",
            {
                "name": "memory_add",
                "arguments": {
                    "content": "blocked MCP memory",
                    "tags": ["closed-plan"],
                    "plan_id": plan_id,
                    "taskname": "test-task",
                    "message": "blocked MCP memory write",
                },
            },
        )
        self.assertEqual(200, status)
        self.assertTrue(blocked_mcp_memory["result"]["isError"])
        self.assertEqual(
            "invalid_memory_plan",
            blocked_mcp_memory["result"]["structuredContent"]["error"]["code"],
        )

        status, blocked_note = self.request(
            "POST",
            self.endpoint("/context"),
            {
                "type": "note",
                "content": "should not be attached",
                "taskname": "test-task",
                "plan_id": plan_id,
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_context_entry", blocked_note["error"]["code"])
        self.assertIn("in_progress", blocked_note["error"]["message"])

        self.server.tokens.update("test-token", can_schedule=True)
        status, blocked_schedule = self.request(
            "POST",
            self.endpoint("/schedule"),
            {
                "name": "closed plan schedule",
                "schedule": {"type": "interval", "minutes": 3, "timezone": "UTC"},
                "command": "printf should-not-run",
                "cwd": ".",
                "plan_id": plan_id,
                "taskname": "test-task",
                "message": "blocked schedule",
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_context_plan", blocked_schedule["error"]["code"])
        self.assertIn("in_progress", blocked_schedule["error"]["message"])

    def test_shell_timeout_defaults_to_120_and_explicit_billion_is_allowed(self) -> None:
        self.assertEqual(120, self.server.config.default_command_timeout)
        status, payload = self.request(
            "POST", self.endpoint("/shell/exec"),
            {"command": "printf 'extended'", "cwd": "project",
             "timeout_seconds": 1e9},
        )
        self.assertEqual(202, status, payload)
        self.assertRegex(payload["task_id"], r"^&[A-Za-z0-9]{4}&$")
        self.assertEqual("extended", self.wait_for_task(payload["task_id"])["stdout"])

    def test_shell_is_async_and_returns_output_and_exit_code(self) -> None:
        status, payload = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "printf 'hello'; printf 'warning' >&2; exit 3", "cwd": "project"},
        )
        self.assertEqual(202, status)
        task_id = payload["task_id"]
        self.assertRegex(task_id, r"^&[A-Za-z0-9]{4}&$")

        task = self.wait_for_task(task_id)
        self.assertEqual(3, task["exit_code"])
        self.assertEqual("hello", task["stdout"])
        self.assertEqual("warning", task["stderr"])
        self.assertEqual(str((self.root / "project").resolve()), task["cwd"])

    def test_shell_timeout_terminates_task(self) -> None:
        status, payload = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "sleep 2", "timeout_seconds": 0.1},
        )
        self.assertEqual(202, status)
        task = self.wait_for_task(payload["task_id"], timeout=4)
        self.assertTrue(task["timed_out"])
        self.assertIn("timed out", task["stderr"])

    def test_finished_tasks_are_disk_backed_and_capped_per_token(self) -> None:
        task_ids = []
        for index in range(5):
            status, started = self.request(
                "POST",
                self.endpoint("/shell/exec"),
                {"command": f"printf archived-{index}"},
            )
            self.assertEqual(202, status)
            task_ids.append(started["task_id"])
            self.wait_for_task(started["task_id"])

        deadline = time.monotonic() + 5
        while any(task_id in self.server.tasks._tasks for task_id in task_ids) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(all(task_id not in self.server.tasks._tasks for task_id in task_ids))

        history_root = self.server.config.task_history_dir
        self.assertIsNotNone(history_root)
        token_key = hashlib.sha256(b"test-token").hexdigest()[:32]
        token_dir = history_root / token_key
        retained = sorted(path.name for path in token_dir.iterdir() if path.is_dir())
        self.assertEqual(4, len(retained))
        self.assertNotIn("test-token", str(token_dir))
        for directory in token_dir.iterdir():
            if not directory.is_dir():
                continue
            self.assertEqual(0o600, (directory / "meta.json").stat().st_mode & 0o777)
            self.assertEqual(0o600, (directory / "stdout.bin").stat().st_mode & 0o777)
            self.assertEqual(0o600, (directory / "stderr.bin").stat().st_mode & 0o777)

        status, missing = self.request("GET", self.endpoint(f"/task/get/{task_ids[0]}"))
        self.assertEqual(404, status)
        self.assertEqual("task_not_found", missing["error"]["code"])
        status, newest = self.request("GET", self.endpoint(f"/task/get/{task_ids[-1]}"))
        self.assertEqual(200, status)
        self.assertEqual("archived-4", newest["stdout"])
        status, listing = self.request("GET", self.endpoint("/task/list?status=finished"))
        self.assertEqual(200, status)
        self.assertEqual(4, listing["total"])

    def test_finished_task_retention_expires_from_disk(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            workspace = base / "workspace"
            workspace.mkdir()
            config = ServerConfig(
                root=workspace,
                task_history_dir=base / "tasks",
                finished_task_retention_seconds=1,
                max_finished_tasks_per_token=4,
            )
            registry = TaskRegistry(config, TokenCgroupManager(enabled=False))
            try:
                task = registry.start("printf ttl", workspace, 5, owner_token="ttl-token")
                deadline = time.monotonic() + 5
                while task.id in registry._tasks and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertNotIn(task.id, registry._tasks)
                self.assertEqual("ttl", registry.get(task.id, "ttl-token").serialize()["stdout"])
                registry.close()
                registry = TaskRegistry(config, TokenCgroupManager(enabled=False))
                self.assertEqual("ttl", registry.get(task.id, "ttl-token").serialize()["stdout"])
                time.sleep(1.05)
                with self.assertRaises(ApiError) as raised:
                    registry.get(task.id, "ttl-token")
                self.assertEqual("task_not_found", raised.exception.code)
            finally:
                registry.close()

    def test_complete_read_fix_execute_loop(self) -> None:
        demo = self.root / "demo"
        demo.mkdir()
        (demo / "calculator.py").write_text(
            "def add(left, right):\n    return left - right\n", encoding="utf-8"
        )
        (demo / "test_calculator.py").write_text(
            "import unittest\n"
            "from calculator import add\n\n"
            "class TestCalculator(unittest.TestCase):\n"
            "    def test_add(self):\n"
            "        self.assertEqual(5, add(2, 3))\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )

        status, payload = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "python3 -m unittest -v", "cwd": "demo"},
        )
        self.assertEqual(202, status)
        failed = self.wait_for_task(payload["task_id"])
        self.assertNotEqual(0, failed["exit_code"])
        self.assertIn("FAILED", failed["stderr"])

        status, _, source = self.read_one("demo/calculator.py")
        self.assertEqual(200, status)
        self.assertIn("left - right", source["content"])

        status, payload = self.mutate([
            {"op": "text.replace", "path": "demo/calculator.py", "expected_etag": source["etag"],
             "replacements": [{"old": "left - right", "new": "left + right  # fixed", "expected_count": 1}]},
        ])
        self.assertEqual(200, status)
        self.assertEqual(1, payload["items"][0]["replacements"])

        status, payload = self.request(
            "POST",
            self.endpoint("/shell/exec"),
            {"command": "python3 -m unittest -v", "cwd": "demo"},
        )
        self.assertEqual(202, status)
        fixed = self.wait_for_task(payload["task_id"])
        self.assertEqual(0, fixed["exit_code"])
        self.assertIn("OK", fixed["stderr"])

    def test_admin_pages_use_builtin_favicon(self) -> None:
        for page_path, icon_path in (
            ("/kapsel/admin", "/kapsel/favicon.svg"),
            ("/kapsel/admin/", "/kapsel/admin/favicon.svg"),
        ):
            status, page, page_headers = self.raw_request("GET", page_path)
            self.assertEqual(200, status)
            policy = page_headers["Content-Security-Policy"].split("; ")
            self.assertIn("default-src 'none'", policy)
            self.assertIn("img-src 'self'", policy)
            self.assertIn(
                '<link rel="icon" href="favicon.svg">',
                page.decode("utf-8"),
            )
            status, icon, headers = self.raw_request("GET", icon_path)
            self.assertEqual(200, status)
            self.assertTrue(headers["Content-Type"].startswith("image/svg+xml"))
            self.assertTrue(icon.lstrip().startswith(b"<svg"))
            etag = headers["ETag"]
            status, cached, cached_headers = self.raw_request(
                "GET", icon_path, headers={"If-None-Match": etag}
            )
            self.assertEqual(304, status)
            self.assertEqual(b"", cached)
            self.assertEqual(etag, cached_headers["ETag"])

        status, body, headers = self.raw_request("HEAD", "/kapsel/favicon.svg")
        self.assertEqual(200, status)
        self.assertEqual(b"", body)
        self.assertGreater(int(headers["Content-Length"]), 0)

    def test_admin_login_create_permissions_and_expiration(self) -> None:
        status, body, _ = self.raw_request("GET", "/kapsel/admin")
        self.assertEqual(200, status)
        self.assertIn("Sign in to administration.", body.decode("utf-8"))

        bad_form = urlencode({"username": "admin", "password": "wrong-password"}).encode()
        status, _, _ = self.raw_request(
            "POST",
            "/kapsel/admin/login",
            bad_form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(401, status)

        login_form = urlencode(
            {"username": "admin", "password": "correct-horse-battery"}
        ).encode()
        status, _, headers = self.raw_request(
            "POST",
            "/kapsel/admin/login",
            login_form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(303, status)

        cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("Secure", headers["Set-Cookie"])
        self.assertIn("Path=/kapsel/admin", headers["Set-Cookie"])

        status, dashboard, _ = self.raw_request("GET", "/kapsel/admin", headers={"Cookie": cookie})
        self.assertEqual(200, status)
        dashboard_text = dashboard.decode("utf-8")
        self.assertIn('data-initial-panel="tokens"', dashboard_text)
        self.assertIn('data-admin-tab="tokens"', dashboard_text)
        self.assertIn('data-admin-tab="password"', dashboard_text)
        self.assertIn('data-admin-panel="tokens"', dashboard_text)
        self.assertIn('data-admin-panel="password" hidden', dashboard_text)
        self.assertIn("function setAdminPanel", dashboard_text)
        self.assertIn('<details class="card token-card" data-token-app=', dashboard_text)
        self.assertNotIn('<details class="card token-card" open', dashboard_text)
        self.assertIn('<strong>Workspace</strong><span>.</span>', dashboard_text)
        self.assertIn('<strong>Workspace lifetime</strong><span>Never expires</span>', dashboard_text)
        self.assertIn('class="summary-toggle"', dashboard_text)
        self.assertLess(
            dashboard_text.index("Existing tokens (1)"),
            dashboard_text.index("<h2>Create token</h2>"),
        )

        self.assertIn("https://ws.example.test/kapsel/w/test-token/", dashboard_text)
        self.assertNotIn("https://ws.example.test/kapsel/w/test-token/mcp", dashboard_text)
        self.assertIn("Static MCP", dashboard_text)
        self.assertNotIn("MCP Streamable HTTP URL", dashboard_text)
        self.assertIn(
            f"https://preview.ws.example.test/"
            f"{self.server.tokens.get('test-token').preview_token}/",
            dashboard_text,
        )
        self.assertIn("Copy web preview URL", dashboard_text)
        self.assertIn("Copy Authorization header", dashboard_text)
        self.assertIn("Copy URL + control token", dashboard_text)
        self.assertIn("function copyUrlAndToken", dashboard_text)
        self.assertIn("writeClipboard(url+'\\n'+control,button)", dashboard_text)
        self.assertIn(
            "copyUrlAndToken('url-testtoken','control-testtoken',this)",
            dashboard_text,
        )
        self.assertIn("Regenerate control token", dashboard_text)
        self.assertIn("Regenerate read-only URL token", dashboard_text)
        self.assertIn("Renew read + control tokens", dashboard_text)
        self.assertIn('name="renew_days" value="3" min="1" max="30"', dashboard_text)
        self.assertIn("Renewal does not change the preview token or workspace lifetime", dashboard_text)
        self.assertNotIn("Regenerate primary token", dashboard_text)
        self.assertIn(
            self.server.tokens.get("test-token").control_token,
            dashboard_text,
        )
        self.assertIn("Regenerate preview token", dashboard_text)
        self.assertIn('name="network_mode"', dashboard_text)
        self.assertIn('name="allowed_domains"', dashboard_text)
        self.assertIn('<option value="domain_allowlist" selected>Allowed domains only</option>', dashboard_text)
        self.assertIn("github.com", dashboard_text)
        self.assertIn('name="can_preview"', dashboard_text)
        self.assertIn('name="sandbox_backend"', dashboard_text)
        self.assertIn("<label>Workspace expiration</label>", dashboard_text)
        self.assertNotIn("Workspace expiration (UTC; blank means never)", dashboard_text)
        create_token_position = dashboard_text.index("<h2>Create token</h2>")
        for form_markup in (
            dashboard_text[:create_token_position],
            dashboard_text[create_token_position:],
        ):
            self.assertLess(
                form_markup.index("<label>Shell permission</label>"),
                form_markup.index("<label>Network mode</label>"),
            )
        self.assertNotIn("Web App username", dashboard_text)
        self.assertNotIn('name="web_password"', dashboard_text)
        self.assertNotIn("revoke_web_sessions", dashboard_text)
        self.assertIn('name="allowed_path"', dashboard_text)
        self.assertIn('name="allowed_path_mode"', dashboard_text)
        self.assertIn('<option value="2184">91 days</option>', dashboard_text)
        self.assertIn('<option value="8760">365 days</option>', dashboard_text)
        self.assertIn('<option value="17520">730 days</option>', dashboard_text)
        self.assertNotIn('value="1">1 hour', dashboard_text)
        csrf_match = re.search(r'name="csrf" value="([^"]+)"', dashboard_text)
        self.assertIsNotNone(csrf_match)
        csrf = csrf_match.group(1)

        admin_read_only = Path(self.temp.name) / "admin-read-only"
        admin_read_only.mkdir()
        create_form = urlencode(
            {
                "csrf": csrf,
                "action": "create",
                "name": "Restricted project token",
                "ttl_hours": "24",
                "path_prefix": "new-project",
                "can_read": "on",
                "can_preview": "on",
                "shell_mode": "restricted",
                "allowed_path": str(admin_read_only),
                "allowed_path_mode": "ro",
                "sandbox_max_processes": "72",
                "sandbox_memory_mb": "768",
                "sandbox_cpu_percent": "150",
            }
        ).encode()
        status, _, _ = self.raw_request(
            "POST",
            "/kapsel/admin/tokens",
            create_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        record = next(item for item in self.server.tokens.list() if item.name == "Restricted project token")
        self.assertFalse(record.can_write)
        self.assertTrue(record.can_preview)
        self.assertEqual("restricted", record.shell_mode)
        self.assertEqual("auto", record.sandbox_backend)
        self.assertEqual("none", record.network_mode)
        self.assertEqual(72, record.sandbox_max_processes)
        self.assertEqual(768, record.sandbox_memory_mb)
        self.assertEqual(150, record.sandbox_cpu_percent)
        self.assertEqual(
            (PathGrant(path=str(admin_read_only.resolve()), read_only=True),),
            record.allowed_paths,
        )
        self.assertTrue((self.root / "new-project" / ".openkapsel" / "recycle").is_dir())
        self.assertTrue((self.root / "new-project" / ".openkapsel" / "context").is_dir())
        token_file = Path(self.temp.name) / "tokens.json"
        self.assertEqual(0o600, token_file.stat().st_mode & 0o777)
        self.assertNotIn("correct-horse-battery", token_file.read_text(encoding="utf-8"))

        old_preview_token = record.preview_token
        rotate_form = urlencode(
            {"csrf": csrf, "action": "rotate_preview", "token": record.token}
        ).encode()
        status, _, _ = self.raw_request(
            "POST",
            "/kapsel/admin/tokens",
            rotate_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        record = self.server.tokens.get(record.token)
        self.assertNotEqual(old_preview_token, record.preview_token)
        status, raw, _ = self.raw_request(
            "GET",
            f"/{old_preview_token}/missing.html",
            headers={"Host": "preview.ws.example.test"},
        )
        old_preview = json.loads(raw.decode("utf-8"))
        self.assertEqual(404, status)
        self.assertEqual("not_found", old_preview["error"]["code"])
        status, raw, _ = self.raw_request(
            "GET",
            f"/{record.preview_token}/missing.html",
            headers={"Host": "preview.ws.example.test"},
        )
        new_preview = json.loads(raw.decode("utf-8"))
        self.assertEqual(404, status)
        self.assertEqual("preview_not_found", new_preview["error"]["code"])

        old_record = record
        old_control_token = record.control_token
        rotate_control_form = urlencode(
            {"csrf": csrf, "action": "rotate_control", "token": record.token}
        ).encode()
        status, _, headers = self.raw_request(
            "POST",
            "/kapsel/admin/tokens",
            rotate_control_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        self.assertEqual("/kapsel/admin?control_token_rotated=1", headers["Location"])
        record = self.server.tokens.get(record.token)
        self.assertNotEqual(old_control_token, record.control_token)
        self.assertEqual(old_record.token, record.token)
        old_values = old_record.to_dict()
        new_values = record.to_dict()
        old_values.pop("control_token")
        new_values.pop("control_token")
        self.assertEqual(old_values, new_values)
        self.assertIsNone(self.server.tokens.authenticate_control(old_control_token))
        self.assertEqual(record, self.server.tokens.authenticate_control(record.control_token))
        self.assertEqual(record, self.server.tokens.authenticate(record.token))
        self.assertEqual(record, self.server.tokens.authenticate_preview(record.preview_token))
        self.assertNotIn(old_control_token, token_file.read_text(encoding="utf-8"))

        old_token = record.token
        control_token = record.control_token
        rotate_read_form = urlencode(
            {"csrf": csrf, "action": "rotate_read", "token": old_token}
        ).encode()
        status, _, headers = self.raw_request(
            "POST",
            "/kapsel/admin/tokens",
            rotate_read_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        self.assertEqual("/kapsel/admin?read_token_rotated=1", headers["Location"])
        record = next(item for item in self.server.tokens.list() if item.name == "Restricted project token")
        self.assertNotEqual(old_token, record.token)
        self.assertEqual(control_token, record.control_token)
        self.assertIsNone(self.server.tokens.authenticate(old_token))
        status, old_main = self.request("GET", f"/kapsel/w/{old_token}/")
        self.assertEqual(404, status)
        self.assertEqual("not_found", old_main["error"]["code"])

        old_read_token = record.token
        old_control_token = record.control_token
        preview_token = record.preview_token
        renew_started = datetime.now(timezone.utc)
        renew_form = urlencode(
            {
                "csrf": csrf,
                "action": "renew",
                "token": record.token,
                "renew_days": "5",
            }
        ).encode()
        status, _, headers = self.raw_request(
            "POST",
            "/kapsel/admin/tokens",
            renew_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        self.assertEqual("/kapsel/admin?credentials_renewed=1", headers["Location"])
        record = next(
            item
            for item in self.server.tokens.list()
            if item.name == "Restricted project token"
        )
        self.assertNotEqual(old_read_token, record.token)
        self.assertNotEqual(old_control_token, record.control_token)
        self.assertEqual(preview_token, record.preview_token)
        renewed_until = datetime.fromisoformat(record.credentials_expires_at)
        self.assertGreaterEqual(renewed_until, renew_started + timedelta(days=5))
        self.assertLess(renewed_until, renew_started + timedelta(days=5, seconds=5))
        self.assertIsNone(self.server.tokens.authenticate(old_read_token))
        self.assertIsNone(self.server.tokens.authenticate_control(old_control_token))
        self.assertEqual(record, self.server.tokens.authenticate(record.token))
        self.assertEqual(record, self.server.tokens.authenticate_control(record.control_token))
        self.assertEqual(record, self.server.tokens.authenticate_preview(preview_token))

        rejected_renew = urlencode(
            {
                "csrf": csrf,
                "action": "renew",
                "token": record.token,
                "renew_days": "31",
            }
        ).encode()
        status, rejected_dashboard, _ = self.raw_request(
            "POST",
            "/kapsel/admin/tokens",
            rejected_renew,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(400, status)
        self.assertIn("credential lifetime must be between 1 and 30 days", rejected_dashboard.decode())
        self.assertEqual(record, self.server.tokens.get(record.token))

        status, discovery = self.request(
            "GET", f"/kapsel/w/{record.token}/discovery/full"
        )
        self.assertEqual(200, status)
        self.assertEqual(str((self.root / "new-project").resolve()), discovery["root"])
        self.assertFalse(discovery["capabilities"]["files"]["write"])
        self.assertTrue(discovery["capabilities"]["recycle"])
        self.assertTrue(discovery["capabilities"]["web_preview"]["enabled"])
        self.assertEqual("restricted", discovery["capabilities"]["shell"])
        self.assertEqual("bubblewrap", discovery["capabilities"]["shell_sandbox"])
        self.assertEqual("auto", discovery["capabilities"]["shell_sandbox_requested"])
        self.assertIn("bubblewrap", discovery["capabilities"]["sandbox_backends"])
        self.assertFalse(discovery["capabilities"]["network"])
        self.assertEqual(
            record.credentials_expires_at,
            discovery["authentication"]["credentials_expires_at"],
        )
        self.assertEqual(
            [{"path": str(admin_read_only.resolve()), "read_only": True,
              "access": "ro"}],
            discovery["capabilities"]["extra_paths"],
        )

        record = self.server.tokens.update(
            record.token,
            sandbox_backend="podman",
            sandbox_image="docker.io/library/python:3.14-slim-trixie",
        )
        status, discovery = self.request(
            "GET", f"/kapsel/w/{record.token}/discovery/shell"
        )
        self.assertEqual(200, status)
        self.assertEqual("podman", discovery["capabilities"]["shell_sandbox"])
        self.assertEqual(
            "docker.io/library/python:3.14-slim-trixie",
            discovery["capabilities"]["shell_sandbox_image"],
        )
        self.assertEqual(
            "docker.io/library/python:3.14-slim-trixie",
            discovery["capabilities"]["shell_sandbox_image_requested"],
        )
        record = self.server.tokens.update(
            record.token,
            sandbox_backend="auto",
            sandbox_image=None,
        )

        record = self.server.tokens.update(
            record.token,
            network_mode="domain_allowlist",
            allowed_domains=("github.com", ".githubusercontent.com"),
        )
        status, discovery = self.request(
            "GET", f"/kapsel/w/{record.token}/discovery/network"
        )
        self.assertEqual(200, status)
        self.assertTrue(discovery["capabilities"]["network"])
        self.assertEqual(
            "domain_allowlist", discovery["capabilities"]["network_mode"]
        )
        self.assertEqual(
            ["github.com", ".githubusercontent.com"],
            discovery["capabilities"]["network_domains"],
        )
        record = self.server.tokens.update(record.token, network_mode="none")

        status, payload = self.request(
            "POST",
            f"/kapsel/w/{record.token}/fs/write/mutate",
            {"items": [{"op": "file.create", "path": "blocked.txt", "content": "no"}]},
        )
        self.assertEqual(403, status)
        self.assertEqual("permission_denied", payload["error"]["code"])

        # A fast task can be archived before the HTTP response arrives. Capture
        # the real launch arguments without relying on the live-task registry.
        with patch.object(self.server.tasks, "start", wraps=self.server.tasks.start) as start_task:
            status, payload = self.request(
                "POST",
                f"/kapsel/w/{record.token}/shell/exec",
                {"command": "python3 --version"},
            )
        self.assertEqual(202, status)
        start_task.assert_called_once()
        launch_argv = start_task.call_args.kwargs["argv"]
        restricted_task = self.wait_for_task(payload["task_id"], token=record.token)
        self.assertEqual(0, restricted_task["exit_code"])
        self.assertTrue(restricted_task["sandboxed"])
        self.assertFalse(restricted_task["network_access"])
        self.assertIsNotNone(launch_argv)
        self.assertIn("--unshare-user", launch_argv)
        self.assertIn("--unshare-pid", launch_argv)
        self.assertIn("--unshare-net", launch_argv)
        self.assertEqual(("/bin/sh", "-c", "python3 --version"), launch_argv[-3:])
        launch_mounts = tuple(zip(launch_argv, launch_argv[1:], launch_argv[2:]))
        self.assertNotIn(("--ro-bind", "/", "/"), launch_mounts)
        self.assertIn(("--ro-bind", "/usr", "/usr"), launch_mounts)
        self.assertIn(("--proc", "/proc"), tuple(zip(launch_argv, launch_argv[1:])))
        self.assertNotIn(
            ("--ro-bind", "/proc", "/proc"),
            launch_mounts,
        )
        self.assertIn(
            ("--ro-bind", str((self.root / "new-project").resolve()), str((self.root / "new-project").resolve())),
            launch_mounts,
        )
        self.assertIn(
            ("--tmpfs", str((self.root / "new-project" / ".openkapsel").resolve())),
            tuple(zip(launch_argv, launch_argv[1:])),
        )

        external_path = Path(self.temp.name) / "restricted-extra"
        external_path.mkdir()
        read_only_external = Path(self.temp.name) / "restricted-read-only"
        read_only_external.mkdir()
        record = self.server.tokens.update(
            record.token,
            can_write=True,
            network_mode="full",
            allowed_paths=(
                PathGrant(path=str(external_path), read_only=False),
                PathGrant(path=str(read_only_external), read_only=True),
            ),
        )
        with patch.object(self.server.tasks, "start", wraps=self.server.tasks.start) as start_task:
            status, payload = self.request(
                "POST",
                f"/kapsel/w/{record.token}/shell/exec",
                {"command": "python3 --version"},
            )
        self.assertEqual(202, status)
        start_task.assert_called_once()
        enabled_argv = start_task.call_args.kwargs["argv"]
        enabled_task = self.wait_for_task(payload["task_id"], token=record.token)
        self.assertTrue(enabled_task["sandboxed"])
        self.assertTrue(enabled_task["network_access"])
        self.assertEqual(str(self.fake_rootlesskit.resolve()), enabled_argv[0])
        self.assertIn("--copy-up=/etc", enabled_argv)
        self.assertIn("--net=slirp4netns", enabled_argv)
        self.assertIn("--disable-host-loopback", enabled_argv)
        bwrap_index = enabled_argv.index(str(self.fake_bwrap.resolve()))
        sandbox_argv = enabled_argv[bwrap_index:]
        self.assertIn("--unshare-user", sandbox_argv)
        self.assertIn("--unshare-pid", sandbox_argv)
        self.assertNotIn("--unshare-net", sandbox_argv)
        self.assertNotIn("--pidns", enabled_argv[:bwrap_index])
        mounts = tuple(zip(enabled_argv, enabled_argv[1:], enabled_argv[2:]))
        self.assertNotIn(("--ro-bind", "/", "/"), mounts)
        self.assertIn(("--ro-bind", "/usr", "/usr"), mounts)
        resolved_external = str(external_path.resolve())
        self.assertIn(("--bind", resolved_external, resolved_external), mounts)
        resolved_read_only = str(read_only_external.resolve())
        self.assertIn(
            ("--ro-bind", resolved_read_only, resolved_read_only),
            mounts,
        )

        status, payload = self.request(
            "POST",
            f"/kapsel/w/{record.token}/shell/exec",
            {"command": "printf first; printf second"},
        )
        self.assertEqual(202, status)
        shell_syntax_task = self.wait_for_task(payload["task_id"], token=record.token)
        self.assertEqual(0, shell_syntax_task["exit_code"])
        self.assertEqual("firstsecond", shell_syntax_task["stdout"])

        status, payload = self.request(
            "POST",
            f"/kapsel/w/{record.token}/shell/exec",
            {"command": "uname -a"},
        )
        self.assertEqual(202, status)
        arbitrary_task = self.wait_for_task(payload["task_id"], token=record.token)
        self.assertEqual(0, arbitrary_task["exit_code"])
        self.assertTrue(arbitrary_task["stdout"].strip())

        self.server.tokens.update(record.token, expires_at="2000-01-01T00:00:00+00:00")
        status, payload = self.request("GET", f"/kapsel/w/{record.token}/")
        self.assertEqual(404, status)
        self.assertEqual("not_found", payload["error"]["code"])

    def test_admin_dashboard_derives_public_url_behind_proxy(self) -> None:
        session = self.server.admin_sessions.create()
        original_public_base_url = self.server.config.public_base_url
        object.__setattr__(self.server.config, "public_base_url", None)
        try:
            status, dashboard, _ = self.raw_request(
                "GET",
                "/kapsel/admin",
                headers={
                    "Cookie": f"ws_admin={session.id}",
                    "Host": "workspace.example.test",
                    "X-Forwarded-Proto": "https",
                },
            )
        finally:
            object.__setattr__(
                self.server.config,
                "public_base_url",
                original_public_base_url,
            )
        self.assertEqual(200, status)
        self.assertIn(
            "https://workspace.example.test/kapsel/w/test-token",
            dashboard.decode("utf-8"),
        )

    def test_admin_login_limiter_ignores_forwarded_for_even_from_loopback(self) -> None:
        body = urlencode({"username": "admin", "password": "wrong"}).encode("utf-8")
        with patch.object(
            self.server.admin_login_limiter,
            "retry_after",
            return_value=60,
        ) as retry_after:
            status, _, _ = self.raw_request(
                "POST",
                "/kapsel/admin/login",
                body,
                {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-Forwarded-For": "192.0.2.10, 198.51.100.27",
                },
                authorize=False,
            )
        self.assertEqual(429, status)
        retry_after.assert_called_once_with("127.0.0.1")

    def test_admin_login_limiter_escalates_windows_and_success_clears(self) -> None:
        limiter = AdminLoginLimiter()
        address = "198.51.100.40"
        for now in (0.0, 1.0, 2.0):
            with patch("openkapsel.server_runtime.admin_sessions.time.time", return_value=now):
                self.assertEqual(0, limiter.retry_after(address))
                limiter.failed(address)
        with patch("openkapsel.server_runtime.admin_sessions.time.time", return_value=2.0):
            self.assertEqual(58, limiter.retry_after(address))
        with patch("openkapsel.server_runtime.admin_sessions.time.time", return_value=60.0):
            self.assertEqual(0, limiter.retry_after(address))
            limiter.failed(address)
            self.assertEqual(60, limiter.retry_after(address))
        with patch("openkapsel.server_runtime.admin_sessions.time.time", return_value=120.0):
            self.assertEqual(0, limiter.retry_after(address))
            limiter.failed(address)
            self.assertEqual(60, limiter.retry_after(address))
            limiter.succeeded(address)
            self.assertEqual(0, limiter.retry_after(address))

    def test_admin_login_rejects_short_password_without_recording_failure(self) -> None:
        status, login, _ = self.raw_request("GET", "/kapsel/admin")
        self.assertEqual(200, status)
        self.assertIn('minlength="8"', login.decode("utf-8"))
        body = urlencode({"username": "admin", "password": "short"}).encode("utf-8")
        with patch.object(self.server.admin_login_limiter, "failed") as failed:
            status, _, _ = self.raw_request(
                "POST",
                "/kapsel/admin/login",
                body,
                {"Content-Type": "application/x-www-form-urlencoded"},
                authorize=False,
            )
        self.assertEqual(400, status)
        failed.assert_not_called()

    def test_admin_login_returns_429_after_three_failures(self) -> None:
        body = urlencode({"username": "admin", "password": "wrong-password"}).encode("utf-8")
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Forwarded-For": "198.51.100.41",
        }
        # Each request forges a different XFF. It must not allocate a fresh
        # limiter bucket when the socket peer remains loopback.
        for index in range(3):
            headers["X-Forwarded-For"] = f"198.51.100.{index + 41}"
            status, _, _ = self.raw_request(
                "POST", "/kapsel/admin/login", body, headers, authorize=False
            )
            self.assertEqual(401, status)
        headers["X-Forwarded-For"] = "203.0.113.250"
        status, _, response_headers = self.raw_request(
            "POST", "/kapsel/admin/login", body, headers, authorize=False
        )
        self.assertEqual(429, status)
        self.assertGreaterEqual(int(response_headers["Retry-After"]), 1)

    def test_web_preview_serves_index_assets_ranges_and_safe_errors(self) -> None:
        site = self.root / "project" / "site"
        site.mkdir()
        index = (
            "<!doctype html><meta charset=utf-8><title>Preview works</title>"
            '<link rel="stylesheet" href="style.css">'
            '<h1 id="status">loading</h1>'
            '<script src="app.js"></script>'
        )
        (site / "index.html").write_text(index, encoding="utf-8")
        (site / "style.css").write_text("h1 { color: rgb(12, 34, 56); }", encoding="utf-8")
        (site / "app.js").write_text(
            "document.querySelector('#status').textContent = 'preview-ready';",
            encoding="utf-8",
        )
        (site / "data.bin").write_bytes(b"0123456789")
        (self.root / "index.html").write_text("preview root", encoding="utf-8")

        status, hidden = self.request(
            "GET", self.endpoint("/web/project/site/index.html")
        )
        self.assertEqual(404, status)
        self.assertEqual("not_found", hidden["error"]["code"])
        for method, path in (
            ("GET", "/kapsel/admin"),
            ("GET", "/test-token/fs/query/list"),
            ("POST", self.preview_endpoint("/project/site/index.html")),
        ):
            status, raw, _ = self.raw_request(
                method,
                path,
                headers={"Host": "preview.ws.example.test"},
            )
            self.assertEqual(404, status)
            self.assertEqual("not_found", json.loads(raw)["error"]["code"])
        preview_token = self.server.tokens.get("test-token").preview_token
        status, hidden = self.request(
            "GET", f"/kapsel/w/{preview_token}/fs/query/list?path=."
        )
        self.assertEqual(404, status)
        self.assertEqual("not_found", hidden["error"]["code"])
        status, hidden = self.preview_request("GET", "/fs/query/list?path=.")
        self.assertEqual(404, status)
        self.assertEqual("preview_not_found", hidden["error"]["code"])

        preview_root = self.preview_endpoint()
        status, _, headers = self.raw_preview_request("GET")
        self.assertEqual(308, status)
        self.assertEqual(preview_root + "/", headers["Location"])
        status, body, _ = self.raw_preview_request("GET", "/")
        self.assertEqual(200, status)
        self.assertEqual(b"preview root", body)

        status, body, headers = self.raw_preview_request("GET", "/favicon.svg")
        self.assertEqual(200, status)
        self.assertTrue(body.lstrip().startswith(b"<svg"))
        self.assertTrue(headers["Content-Type"].startswith("image/svg+xml"))
        fallback_svg_etag = headers["ETag"]
        status, cached, cached_headers = self.raw_preview_request(
            "GET", "/favicon.svg", headers={"If-None-Match": fallback_svg_etag}
        )
        self.assertEqual(304, status)
        self.assertEqual(b"", cached)
        self.assertEqual(fallback_svg_etag, cached_headers["ETag"])

        status, body, headers = self.raw_preview_request("GET", "/favicon.ico")
        self.assertEqual(200, status)
        self.assertEqual(b"\x00\x00\x01\x00", body[:4])
        self.assertIn("image/", headers["Content-Type"])
        fallback_ico_size = len(body)
        status, body, headers = self.raw_preview_request(
            "GET", "/favicon.ico", headers={"Range": "bytes=0-3"}
        )
        self.assertEqual(206, status)
        self.assertEqual(b"\x00\x00\x01\x00", body)
        self.assertEqual(f"bytes 0-3/{fallback_ico_size}", headers["Content-Range"])

        workspace_svg = b'<svg xmlns="http://www.w3.org/2000/svg"><title>workspace</title></svg>'
        workspace_ico = b"workspace ico"
        (self.root / "favicon.svg").write_bytes(workspace_svg)
        (self.root / "favicon.ico").write_bytes(workspace_ico)
        status, body, headers = self.raw_preview_request("GET", "/favicon.svg")
        self.assertEqual(200, status)
        self.assertEqual(workspace_svg, body)
        self.assertTrue(headers["Content-Type"].startswith("image/svg+xml"))
        status, body, headers = self.raw_preview_request("GET", "/favicon.ico")
        self.assertEqual(200, status)
        self.assertEqual(workspace_ico, body)
        self.assertIn("image/", headers["Content-Type"])

        status, body, headers = self.raw_preview_request(
            "GET", "/project/site/index.html"
        )
        self.assertEqual(200, status)
        self.assertEqual(index, body.decode("utf-8"))
        self.assertTrue(headers["Content-Type"].startswith("text/html"))
        self.assertEqual("no-referrer", headers["Referrer-Policy"])
        self.assertIn(
            "sandbox allow-scripts allow-same-origin",
            headers["Content-Security-Policy"],
        )
        self.assertNotIn("Access-Control-Allow-Origin", headers)
        self.assertEqual("same-origin", headers["Cross-Origin-Resource-Policy"])
        self.assertEqual("DENY", headers["X-Frame-Options"])
        self.assertNotIn("Set-Cookie", headers)

        status, _, headers = self.raw_preview_request("GET", "/project/site?mode=test")
        self.assertEqual(308, status)
        self.assertEqual(
            self.preview_endpoint("/project/site/?mode=test"),
            headers["Location"],
        )
        status, body, _ = self.raw_preview_request("GET", "/project/site/")
        self.assertEqual(200, status)
        self.assertEqual(index, body.decode("utf-8"))

        status, body, headers = self.raw_preview_request(
            "GET", "/project/site/data.bin", headers={"Range": "bytes=2-5"}
        )
        self.assertEqual(206, status)
        self.assertEqual(b"2345", body)
        self.assertEqual("bytes 2-5/10", headers["Content-Range"])

        status, body, headers = self.raw_preview_request(
            "HEAD", "/project/site/style.css"
        )
        self.assertEqual(200, status)
        self.assertEqual(b"", body)
        self.assertTrue(headers["Content-Type"].startswith("text/css"))

        status, missing = self.preview_request("GET", "/project/site/missing.html")
        self.assertEqual(404, status)
        self.assertEqual("preview_not_found", missing["error"]["code"])
        status, escaped = self.preview_request("GET", "/%2e%2e/config.json")
        self.assertEqual(403, status)
        self.assertEqual("path_outside_root", escaped["error"]["code"])

        self.server.tokens.update("test-token", can_preview=False)
        status, denied = self.preview_request("GET", "/project/site/index.html")
        self.assertEqual(403, status)
        self.assertEqual("permission_denied", denied["error"]["code"])
        status, discovery = self.request("GET", self.endpoint("/discovery/web"))
        self.assertEqual(200, status)
        self.assertFalse(discovery["capabilities"]["web_preview"]["enabled"])
        self.assertFalse(
            discovery_operation(discovery, "web", "preview")["available"]
        )
        self.assertFalse(discovery["capabilities"]["web_app_api"]["database"]["enabled"])
        self.assertFalse(
            discovery_operation(discovery, "web", "api")["available"]
        )

    def test_nested_api_directories_mount_independent_fastapi_apps(self) -> None:
        site_a = self.root / "project" / "site-a"
        site_b = self.root / "project" / "site-b"
        for site in (site_a, site_b):
            (site / "api").mkdir(parents=True)
            (site / "api" / "app.py").write_text("app = object()\n", encoding="utf-8")
            (site / "index.html").write_text(site.name, encoding="utf-8")
        (site_a / ".openkapsel" / "sql").mkdir(parents=True)
        (site_a / ".openkapsel" / "sql" / "secret.txt").write_text("private", encoding="utf-8")
        (site_a / "database-alias").symlink_to(".openkapsel/sql", target_is_directory=True)
        (self.root / "project" / "orphan" / "api").mkdir(parents=True)
        (self.root / "api").mkdir()
        (self.root / "api" / "app.py").write_text("app = object()\n", encoding="utf-8")

        calls: list[dict[str, object]] = []

        class StubResponse:
            status = 200

            @staticmethod
            def read(_limit: int) -> bytes:
                return b'{"proxied":true}'

            @staticmethod
            def getheaders() -> list[tuple[str, str]]:
                return [("Content-Type", "application/json")]

        class StubConnection:
            def __init__(self, call: dict[str, object]):
                self.call = call

            def request(
                self,
                method: str,
                target: str,
                body: bytes | None = None,
                headers: dict[str, str] | None = None,
            ) -> None:
                self.call.update(
                    method=method,
                    target=target,
                    body=body,
                    headers=headers,
                )

            @staticmethod
            def getresponse() -> StubResponse:
                return StubResponse()

            @staticmethod
            def close() -> None:
                return None

        def connection(record, workspace, root_path, worker_key):
            call = {
                "record": record,
                "workspace": workspace,
                "root_path": root_path,
                "worker_key": worker_key,
            }
            calls.append(call)
            return StubConnection(call)

        preview_token = self.server.tokens.get("test-token").preview_token
        with patch.object(self.server.api_workers, "connection", side_effect=connection):
            body = b'{"name":"one"}'
            status, response, _ = self.raw_preview_request(
                "POST",
                "/project/site-a/api/items?draft=1",
                body=body,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(200, status)
            self.assertEqual(b'{"proxied":true}', response)
            self.assertEqual(site_a.resolve(), calls[-1]["workspace"])
            self.assertEqual(
                f"/{preview_token}/project/site-a/api",
                calls[-1]["root_path"],
            )
            self.assertEqual("/items?draft=1", calls[-1]["target"])
            self.assertEqual(body, calls[-1]["body"])

            call_count = len(calls)
            for documentation_path in (
                "/docs",
                "/docs/",
                "/docs/oauth2-redirect",
                "/redoc",
                "/openapi.json",
            ):
                status, blocked = self.preview_request(
                    "GET", f"/project/site-a/api{documentation_path}"
                )
                self.assertEqual(404, status)
                self.assertEqual("api_not_found", blocked["error"]["code"])
            self.assertEqual(call_count, len(calls))

            status, _, _ = self.raw_preview_request(
                "GET", "/project/site-b/api/status"
            )
            self.assertEqual(200, status)
            self.assertEqual(site_b.resolve(), calls[-1]["workspace"])
            self.assertEqual(
                f"/{preview_token}/project/site-b/api",
                calls[-1]["root_path"],
            )
            self.assertNotEqual(calls[-2]["worker_key"], calls[-1]["worker_key"])

            status, _, _ = self.raw_preview_request(
                "GET", "/project/site-a/api/nested/api/value"
            )
            self.assertEqual(200, status)
            self.assertEqual(site_a.resolve(), calls[-1]["workspace"])
            self.assertEqual("/nested/api/value", calls[-1]["target"])

            status, _, _ = self.raw_preview_request(
                "GET", "/project/site-a/api/app.py"
            )
            self.assertEqual(200, status)
            self.assertEqual("/app.py", calls[-1]["target"])

            control_token = self.server.tokens.get("test-token").control_token
            status, _, _ = self.raw_request(
                "GET",
                self.endpoint("/api/private"),
                headers={"Authorization": f"Bearer {control_token}"},
                authorize=False,
            )
            self.assertEqual(200, status)
            self.assertNotIn("Authorization", calls[-1]["headers"])

            status, _, _ = self.raw_preview_request(
                "GET",
                "/project/site-a/api/private",
                headers={"Authorization": "Bearer application-user-token"},
            )
            self.assertEqual(200, status)
            self.assertEqual(
                "Bearer application-user-token",
                calls[-1]["headers"]["Authorization"],
            )

        status, payload = self.preview_request("GET", "/project/orphan/api/value")
        self.assertEqual(404, status)
        self.assertEqual("api_not_found", payload["error"]["code"])
        status, payload = self.preview_request(
            "GET", "/project/site-a/.openkapsel/sql/secret.txt"
        )
        self.assertEqual(404, status)
        self.assertEqual("preview_not_found", payload["error"]["code"])
        status, payload = self.preview_request(
            "GET", "/project/site-a/database-alias/secret.txt"
        )
        self.assertEqual(404, status)
        self.assertEqual("preview_not_found", payload["error"]["code"])
        status, _, item = self.read_one("project/site-a/.openkapsel/sql/secret.txt")
        self.assertEqual(207, status)
        self.assertEqual(403, item["status"])
        self.assertEqual("reserved_path", item["error"]["code"])
        status, _, item = self.read_one("project/site-a/database-alias/secret.txt")
        self.assertEqual(207, status)
        self.assertEqual(403, item["status"])
        self.assertEqual("reserved_path", item["error"]["code"])
        status, listing = self.request(
            "GET", self.endpoint("/fs/query/list?path=project/site-a")
        )
        self.assertEqual(200, status)
        self.assertNotIn(".openkapsel", [entry["name"] for entry in listing["entries"]])
        status, body, _ = self.raw_preview_request("GET", "/project/site-a/index.html")
        self.assertEqual(200, status)
        self.assertEqual(b"site-a", body)

    def test_workspace_api_sse_streams_before_eof_and_uses_shared_limits(self) -> None:
        site = self.root / "project" / "live"
        (site / "api").mkdir(parents=True)
        (site / "api" / "app.py").write_text("app = object()\n", encoding="utf-8")
        allow_eof = threading.Event()
        upstream_closed = threading.Event()

        class StubResponse:
            status = 200

            def __init__(self) -> None:
                self.reads = 0

            @staticmethod
            def getheader(name: str, default: str = "") -> str:
                if name.lower() == "content-type":
                    return "text/event-stream; charset=utf-8"
                return default

            @staticmethod
            def getheaders() -> list[tuple[str, str]]:
                return [
                    ("Content-Type", "text/event-stream; charset=utf-8"),
                    ("Transfer-Encoding", "chunked"),
                    ("Content-Length", "999"),
                    ("Connection", "keep-alive"),
                ]

            def read1(self, _limit: int) -> bytes:
                self.reads += 1
                if self.reads == 1:
                    return b"event: pixel\ndata: {\"rev\":1}\n\n"
                allow_eof.wait(2)
                return b""

            def read(self, _limit: int) -> bytes:
                raise AssertionError("SSE must not use the buffered response path")

        class StubConnection:
            sock = None

            @staticmethod
            def request(
                method: str,
                target: str,
                body: bytes | None = None,
                headers: dict[str, str] | None = None,
            ) -> None:
                return None

            @staticmethod
            def getresponse() -> StubResponse:
                return StubResponse()

            @staticmethod
            def close() -> None:
                upstream_closed.set()

        client = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        with patch.object(
            self.server.api_workers,
            "connection",
            side_effect=lambda *_args: StubConnection(),
        ):
            client.request(
                "GET",
                self.preview_endpoint("/project/live/api/events"),
                headers={"Host": "preview.ws.example.test"},
            )
            response = client.getresponse()
            self.assertEqual(200, response.status)
            headers = dict(response.getheaders())
            self.assertTrue(headers["Content-Type"].startswith("text/event-stream"))
            self.assertEqual("no-store", headers["Cache-Control"])
            self.assertEqual("no", headers["X-Accel-Buffering"])
            self.assertEqual("close", headers["Connection"])
            self.assertNotIn("Content-Length", headers)
            self.assertNotIn("Transfer-Encoding", headers)

            first_line = response.readline()
            self.assertEqual(b"event: pixel\n", first_line)
            self.assertFalse(allow_eof.is_set(), "the first event must arrive before upstream EOF")

            status, limited, limited_headers = self.raw_preview_request(
                "GET", "/project/live/api/events"
            )
            self.assertEqual(429, status)
            self.assertEqual("1", limited_headers["Retry-After"])
            error = json.loads(limited)["error"]
            self.assertEqual("too_many_streams", error["code"])
            self.assertEqual("token", error["details"]["scope"])

            allow_eof.set()
            self.assertIn(b'data: {"rev":1}', response.read())
            client.close()

        self.assertTrue(upstream_closed.wait(1))
        self.assertNotIn(
            self.server.tokens.get("test-token").token,
            self.server.sse_streams_by_token,
        )

    def test_admin_requires_csrf(self) -> None:
        login_form = urlencode(
            {"username": "admin", "password": "correct-horse-battery"}
        ).encode()
        _, _, headers = self.raw_request(
            "POST",
            "/kapsel/admin/login",
            login_form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        form = urlencode({"action": "delete", "token": "test-token", "csrf": "wrong"}).encode()
        status, _, _ = self.raw_request(
            "POST",
            "/kapsel/admin/tokens",
            form,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(403, status)
        self.assertIsNotNone(self.server.tokens.authenticate("test-token"))

    def test_legacy_admin_sha256_login_is_rejected_and_not_upgraded(self) -> None:
        legacy_hash = hashlib.sha256(
            b"openkapsel_1.0\0correct-horse-battery"
        ).hexdigest()
        original = json.loads(self.config_path.read_text(encoding="utf-8"))
        original["admin"] = {"username": "admin", "password_hash": legacy_hash}
        self.config_path.write_text(json.dumps(original), encoding="utf-8")
        self.server.admin_password_hash = legacy_hash
        form = urlencode({"username": "admin", "password": "correct-horse-battery"}).encode()
        status, body, _headers = self.raw_request(
            "POST", "/kapsel/admin/login", form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(401, status, body)
        self.assertIn("Invalid username or password", body.decode("utf-8"))
        admin = json.loads(self.config_path.read_text(encoding="utf-8"))["admin"]
        self.assertEqual({"username": "admin", "password_hash": legacy_hash}, admin)

    def test_admin_can_change_password_online(self) -> None:
        strong_hash = hash_password("correct-horse-battery")
        config_payload = json.loads(self.config_path.read_text(encoding="utf-8"))
        config_payload["admin"] = {
            "username": "admin",
            "password_hash": strong_hash,
        }
        self.config_path.write_text(json.dumps(config_payload), encoding="utf-8")
        self.config_path.chmod(0o600)
        self.server.admin_password_hash = strong_hash
        login_form = urlencode(
            {"username": "admin", "password": "correct-horse-battery"}
        ).encode()
        status, _, headers = self.raw_request(
            "POST",
            "/kapsel/admin/login",
            login_form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(303, status)
        saved_admin = json.loads(self.config_path.read_text(encoding="utf-8"))["admin"]
        self.assertEqual(strong_hash, saved_admin["password_hash"])
        self.assertFalse(password_hash_needs_upgrade(saved_admin["password_hash"]))
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        status, dashboard, _ = self.raw_request(
            "GET", "/kapsel/admin", headers={"Cookie": cookie}
        )
        self.assertEqual(200, status)
        dashboard_text = dashboard.decode("utf-8")
        self.assertIn("Change administrator password", dashboard_text)
        csrf = re.search(r'name="csrf" value="([^"]+)"', dashboard_text).group(1)

        wrong_old = urlencode(
            {
                "csrf": csrf,
                "old_password": "wrong-old-password",
                "new_password": "new-password-12345",
                "confirm_password": "new-password-12345",
            }
        ).encode()
        status, body, _ = self.raw_request(
            "POST",
            "/kapsel/admin/password",
            wrong_old,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(400, status)
        wrong_old_page = body.decode("utf-8")
        self.assertIn("The current password is incorrect", wrong_old_page)
        self.assertIn('data-initial-panel="password"', wrong_old_page)
        self.assertIn('data-admin-panel="tokens" hidden', wrong_old_page)
        self.assertIn('data-admin-panel="password"', wrong_old_page)

        mismatch = urlencode(
            {
                "csrf": csrf,
                "old_password": "correct-horse-battery",
                "new_password": "new-password-12345",
                "confirm_password": "different-password-12345",
            }
        ).encode()
        status, body, _ = self.raw_request(
            "POST",
            "/kapsel/admin/password",
            mismatch,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(400, status)
        self.assertIn("The new password entries do not match", body.decode("utf-8"))

        valid = urlencode(
            {
                "csrf": csrf,
                "old_password": "correct-horse-battery",
                "new_password": "new-password-12345",
                "confirm_password": "new-password-12345",
            }
        ).encode()
        status, _, headers = self.raw_request(
            "POST",
            "/kapsel/admin/password",
            valid,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        self.assertEqual("/kapsel/admin?password_changed=1", headers["Location"])
        status, body, _ = self.raw_request(
            "GET",
            "/kapsel/admin?password_changed=1",
            headers={"Cookie": cookie},
        )
        self.assertEqual(200, status)
        password_success_page = body.decode("utf-8")
        self.assertIn('data-initial-panel="password"', password_success_page)
        self.assertIn("Administrator password updated", password_success_page)
        saved = self.config_path.read_text(encoding="utf-8")
        self.assertNotIn("new-password-12345", saved)
        saved_admin = json.loads(saved)["admin"]
        saved_hash = saved_admin["password_hash"]
        self.assertTrue(verify_password("new-password-12345", saved_hash))
        self.assertNotIn("password_sha256", saved_admin)
        self.assertEqual(0o600, self.config_path.stat().st_mode & 0o777)

        old_login = urlencode(
            {"username": "admin", "password": "correct-horse-battery"}
        ).encode()
        status, _, _ = self.raw_request(
            "POST",
            "/kapsel/admin/login",
            old_login,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(401, status)
        new_login = urlencode(
            {"username": "admin", "password": "new-password-12345"}
        ).encode()
        status, _, _ = self.raw_request(
            "POST",
            "/kapsel/admin/login",
            new_login,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(303, status)

    def test_admin_workspace_image_lifecycle_and_token_binding(self) -> None:
        class FakeImages:
            enabled = True

            def __init__(fake_self):
                fake_self.items: dict[str, WorkspaceImage] = {}

            def list(fake_self):
                return list(fake_self.items.values())

            def create(fake_self, name, size_bytes):
                (self.root / name).mkdir()
                image = WorkspaceImage(name, size_bytes, 4096, True)
                fake_self.items[name] = image
                return image

            def grow(fake_self, name, size_bytes):
                current = fake_self.items[name]
                image = WorkspaceImage(name, size_bytes, current.allocated_bytes, True)
                fake_self.items[name] = image
                return image

            def delete(fake_self, name):
                fake_self.items.pop(name)

        self.server.workspace_images = FakeImages()
        login = urlencode(
            {"username": "admin", "password": "correct-horse-battery"}
        ).encode()
        status, _, headers = self.raw_request(
            "POST", "/kapsel/admin/login", login,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(303, status)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        status, dashboard, _ = self.raw_request(
            "GET", "/kapsel/admin", headers={"Cookie": cookie}
        )
        self.assertEqual(200, status)
        page = dashboard.decode()
        self.assertIn('data-admin-tab="images"', page)
        self.assertIn('name="workspace_type"', page)
        self.assertIn('<option value="image">Workspace image</option>', page)
        self.assertIn('name="size_mib" value="256"', page)
        self.assertGreaterEqual(
            page.count('class="token-name-field"><label>Name</label>'),
            2,
        )
        match = re.search(r'name="csrf" value="([^"]+)"', page)
        self.assertIsNotNone(match)
        csrf = match.group(1)

        status, _, headers = self.raw_request(
            "POST", "/kapsel/admin/images",
            urlencode({"csrf": csrf, "action": "create", "name": "disk-site", "size_mib": "128"}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        self.assertIn("image_created=1", headers["Location"])
        status, _, headers = self.raw_request(
            "POST", "/kapsel/admin/images",
            urlencode({"csrf": csrf, "action": "grow", "name": "disk-site", "size_mib": "256"}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        self.assertIn("image_grown=1", headers["Location"])
        self.assertEqual(256 * 1024 * 1024, self.server.workspace_images.items["disk-site"].size_bytes)

        create_token = {
            "csrf": csrf, "action": "create", "name": "Disk site token",
            "ttl_hours": "168", "workspace_type": "image",
            "workspace_image": "disk-site", "can_read": "on", "can_write": "on",
            "shell_mode": "none", "sandbox_max_processes": "64",
            "sandbox_memory_mb": "256", "sandbox_cpu_percent": "100",
        }
        status, _, _ = self.raw_request(
            "POST", "/kapsel/admin/tokens", urlencode(create_token).encode(),
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        record = next(item for item in self.server.tokens.list() if item.name == "Disk site token")
        self.assertEqual("disk-site", record.path_prefix)
        self.assertEqual("disk-site", record.workspace_image)
        status, discovery = self.request("GET", f"/kapsel/w/{record.token}/discovery/files")
        self.assertEqual(200, status)
        storage = discovery["limits"]["workspace_storage"]
        self.assertEqual("ext4_image", storage["backend"])
        self.assertEqual("disk-site", storage["image_name"])
        self.assertTrue(storage["hard_quota_enforced"])
        self.assertEqual(256 * 1024 * 1024, storage["quota_bytes"])

        delete_image = urlencode(
            {"csrf": csrf, "action": "delete", "name": "disk-site"}
        ).encode()
        status, error_page, _ = self.raw_request(
            "POST", "/kapsel/admin/images", delete_image,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(400, status)
        self.assertIn("Disk site token", error_page.decode())
        self.assertIn("disk-site", self.server.workspace_images.items)

        status, _, _ = self.raw_request(
            "POST", "/kapsel/admin/tokens",
            urlencode({"csrf": csrf, "action": "delete", "token": record.token}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        status, _, headers = self.raw_request(
            "POST", "/kapsel/admin/images", delete_image,
            {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
        )
        self.assertEqual(303, status)
        self.assertIn("image_deleted=1", headers["Location"])

    def test_short_lived_credentials_and_preview_independence(self) -> None:
        started = datetime.now(timezone.utc)
        record = self.server.tokens.create(
            name="Short credentials",
            expires_at=None,
            path_prefix="short-credentials",
            can_read=True,
            can_write=True,
            can_preview=True,
            shell_mode="none",
        )
        initial_expiry = datetime.fromisoformat(record.credentials_expires_at)
        self.assertGreaterEqual(initial_expiry, started + timedelta(days=3))
        self.assertLess(initial_expiry, started + timedelta(days=3, seconds=5))

        expired = self.server.tokens.update(
            record.token,
            credentials_expires_at="2000-01-01T00:00:00+00:00",
        )
        self.assertIsNone(self.server.tokens.authenticate(expired.token))
        self.assertIsNone(
            self.server.tokens.authenticate_control(expired.control_token)
        )
        self.assertEqual(
            expired,
            self.server.tokens.authenticate_preview(expired.preview_token),
        )

        old_read_token = expired.token
        old_control_token = expired.control_token
        old_preview_token = expired.preview_token
        renewed_started = datetime.now(timezone.utc)
        renewed = self.server.tokens.renew_credentials(expired.token, 7)
        self.assertNotEqual(old_read_token, renewed.token)
        self.assertNotEqual(old_control_token, renewed.control_token)
        self.assertEqual(old_preview_token, renewed.preview_token)
        renewed_expiry = datetime.fromisoformat(renewed.credentials_expires_at)
        self.assertGreaterEqual(renewed_expiry, renewed_started + timedelta(days=7))
        self.assertLess(renewed_expiry, renewed_started + timedelta(days=7, seconds=5))
        self.assertIsNone(self.server.tokens.authenticate(old_read_token))
        self.assertIsNone(self.server.tokens.authenticate_control(old_control_token))
        self.assertEqual(renewed, self.server.tokens.authenticate(renewed.token))
        self.assertEqual(
            renewed,
            self.server.tokens.authenticate_control(renewed.control_token),
        )
        self.assertEqual(
            renewed,
            self.server.tokens.authenticate_preview(old_preview_token),
        )
        with self.assertRaisesRegex(ValueError, "between 1 and 30 days"):
            self.server.tokens.renew_credentials(renewed.token, 0)
        with self.assertRaisesRegex(ValueError, "between 1 and 30 days"):
            self.server.tokens.renew_credentials(renewed.token, 31)

        reloaded = TokenStore(
            self.root,
            Path(self.temp.name) / "tokens.json",
            bootstrap_token=None,
        )
        restored = reloaded.get(renewed.token)
        self.assertEqual(renewed.credentials_expires_at, restored.credentials_expires_at)
        self.assertEqual(old_preview_token, restored.preview_token)

    def test_token_registry_survives_reload(self) -> None:
        with self.assertRaisesRegex(ValueError, "direct child directory name"):
            self.server.tokens.create(
                name="Invalid root token",
                expires_at=None,
                path_prefix=".",
                can_read=True,
                can_write=False,
                shell_mode="none",
                allowed_commands=(),
            )
        persistent_extra = Path(self.temp.name) / "persistent-extra"
        persistent_extra.mkdir()
        record = self.server.tokens.create(
            name="Persistent token",
            expires_at=None,
            path_prefix="project",
            can_read=True,
            can_write=False,
            shell_mode="none",
            allowed_commands=(),
            can_preview=True,
            sandbox_backend="podman",
            sandbox_image="docker.io/library/python:3.14-slim-trixie",
            network_mode="full",
            allowed_paths=(PathGrant(path=str(persistent_extra), read_only=True),),
        )
        token_file = Path(self.temp.name) / "tokens.json"
        payload = json.loads(token_file.read_text(encoding="utf-8"))
        saved_record = next(item for item in payload["tokens"] if item["token"] == record.token)
        saved_record.update(
            {
                "web_username": "legacy-user",
                "web_password_hash": "legacy-hash",
                "web_session_ttl_seconds": 3600,
                "web_auth_version": 7,
            }
        )
        token_file.write_text(json.dumps(payload), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "filesystem root"):
            self.server.tokens.update(
                record.token,
                allowed_paths=(PathGrant(path="/", read_only=True),),
            )
        with self.assertRaisesRegex(ValueError, "cannot contain Workspace Root"):
            self.server.tokens.update(
                record.token,
                allowed_paths=(PathGrant(path=self.temp.name, read_only=True),),
            )
        reloaded = TokenStore(
            self.root,
            token_file,
            bootstrap_token=None,
        )
        migrated_payload = json.loads(token_file.read_text(encoding="utf-8"))
        self.assertTrue(
            all(
                not {
                    "web_username",
                    "web_password_hash",
                    "web_session_ttl_seconds",
                    "web_auth_version",
                }.intersection(item)
                for item in migrated_payload["tokens"]
            )
        )
        restored = reloaded.authenticate(record.token)
        self.assertIsNotNone(restored)
        self.assertEqual(record, reloaded.authenticate_preview(record.preview_token))
        self.assertIsNone(reloaded.authenticate_preview(record.token))
        self.assertEqual(16, len(record.preview_token))
        self.assertRegex(record.preview_token, r"^[A-Za-z0-9_-]{16}$")
        self.assertNotEqual(record.token[:16], record.preview_token)
        self.assertEqual("Persistent token", restored.name)
        self.assertEqual("project", restored.path_prefix)
        self.assertFalse(restored.can_write)
        self.assertTrue(restored.can_preview)
        self.assertEqual("podman", restored.sandbox_backend)
        self.assertEqual(
            "docker.io/library/python:3.14-slim-trixie",
            restored.sandbox_image,
        )
        self.assertEqual("full", restored.network_mode)
        self.assertEqual(
            (PathGrant(path=str(persistent_extra.resolve()), read_only=True),),
            restored.allowed_paths,
        )

        with patch(
            "openkapsel.random_ids.secrets.token_urlsafe",
            side_effect=[
                "read-token-safe-generated",
                "PreviewToken0001",
                "control-token-safe-generated",
            ],
        ) as generator:
            unique = reloaded.create(
                name="Independent preview token",
                expires_at=None,
                path_prefix="unique-preview",
                can_read=True,
                can_write=False,
                shell_mode="none",
            )
        self.assertEqual("PreviewToken0001", unique.preview_token)
        self.assertEqual("ks-control-token-safe-generated", unique.control_token)
        self.assertEqual(3, generator.call_count)
        self.assertEqual(unique, reloaded.authenticate_preview("PreviewToken0001"))
        self.assertEqual(unique, reloaded.authenticate_control(unique.control_token))

        old_preview_token = unique.preview_token
        with patch(
            "openkapsel.random_ids.secrets.token_urlsafe",
            side_effect=[old_preview_token, "PreviewToken0002"],
        ) as generator:
            rotated = reloaded.rotate_preview_token(unique.token)
        self.assertEqual(2, generator.call_count)
        self.assertEqual("PreviewToken0002", rotated.preview_token)
        self.assertIsNone(reloaded.authenticate_preview(old_preview_token))
        self.assertEqual(rotated, reloaded.authenticate_preview(rotated.preview_token))
        self.assertEqual(unique.token, rotated.token)

        old_control_token = rotated.control_token
        with patch(
            "openkapsel.random_ids.secrets.token_urlsafe",
            side_effect=[old_control_token.removeprefix("ks-"), "new-full-token-safe-generated"],
        ) as generator:
            main_rotated = reloaded.rotate_control_token(rotated.token)
        self.assertEqual(2, generator.call_count)
        self.assertEqual("ks-new-full-token-safe-generated", main_rotated.control_token)
        self.assertEqual(rotated.token, main_rotated.token)
        self.assertEqual(rotated.preview_token, main_rotated.preview_token)
        self.assertIsNone(reloaded.authenticate_control(old_control_token))
        self.assertEqual(main_rotated, reloaded.authenticate_control(main_rotated.control_token))
        self.assertEqual(main_rotated, reloaded.authenticate(main_rotated.token))
        self.assertEqual(main_rotated, reloaded.authenticate_preview(main_rotated.preview_token))
        rotated_values = rotated.to_dict()
        main_rotated_values = main_rotated.to_dict()
        rotated_values.pop("control_token")
        main_rotated_values.pop("control_token")
        self.assertEqual(rotated_values, main_rotated_values)

        old_read_token = main_rotated.token
        with patch(
            "openkapsel.random_ids.secrets.token_urlsafe",
            side_effect=[main_rotated.control_token, "new-read-token-safe-generated"],
        ) as generator:
            read_rotated = reloaded.rotate_read_token(old_read_token)
        self.assertEqual(2, generator.call_count)
        self.assertEqual("new-read-token-safe-generated", read_rotated.token)
        self.assertEqual(main_rotated.control_token, read_rotated.control_token)
        self.assertIsNone(reloaded.authenticate(old_read_token))
        self.assertEqual(read_rotated, reloaded.authenticate(read_rotated.token))
        rotated_reloaded = TokenStore(
            self.root,
            Path(self.temp.name) / "tokens.json",
            bootstrap_token=None,
        )
        self.assertIsNone(rotated_reloaded.authenticate(old_read_token))
        self.assertIsNone(rotated_reloaded.authenticate_control(old_control_token))
        self.assertEqual(read_rotated, rotated_reloaded.authenticate(read_rotated.token))
        self.assertEqual(
            read_rotated,
            rotated_reloaded.authenticate_control(read_rotated.control_token),
        )

        legacy_file = Path(self.temp.name) / "legacy-tokens.json"
        legacy_payload = json.loads(
            (Path(self.temp.name) / "tokens.json").read_text(encoding="utf-8")
        )
        for item in legacy_payload["tokens"]:
            item.pop("preview_token", None)
            item.pop("control_token", None)
            item.pop("credentials_expires_at", None)
            item.pop("sandbox_image", None)
        migration_started = datetime.now(timezone.utc)
        legacy_file.write_text(json.dumps(legacy_payload), encoding="utf-8")
        migrated = TokenStore(self.root, legacy_file, bootstrap_token=None)
        migrated_records = migrated.list()
        self.assertTrue(migrated_records)
        self.assertTrue(all(len(item.preview_token) == 16 for item in migrated_records))
        self.assertTrue(all(item.control_token for item in migrated_records))
        saved_legacy = json.loads(legacy_file.read_text(encoding="utf-8"))
        self.assertTrue(
            all(len(item["preview_token"]) == 16 for item in saved_legacy["tokens"])
        )
        self.assertTrue(all(item["control_token"] for item in saved_legacy["tokens"]))
        self.assertTrue(
            all(item["credentials_expires_at"] for item in saved_legacy["tokens"])
        )
        self.assertTrue(all("sandbox_image" in item for item in saved_legacy["tokens"]))
        for item in migrated_records:
            migrated_expiry = datetime.fromisoformat(item.credentials_expires_at)
            self.assertGreaterEqual(
                migrated_expiry, migration_started + timedelta(days=3)
            )
            self.assertLess(
                migrated_expiry, migration_started + timedelta(days=3, seconds=5)
            )

    def test_plan_completion_memory_debrief_is_atomic(self) -> None:
        record = self.server.tokens.create(
            name="Atomic Memory workspace",
            expires_at=None,
            path_prefix="atomic-memory-workspace",
            can_read=True,
            can_write=True,
            shell_mode="none",
        )
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"
        conversation = self._new_test_conversation(
            record,
            "atomic Memory completion",
        )
        status, plan = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "plan",
                "todos": [],
                "taskname": "atomic-memory",
                "content": "Verify Plan completion Memory mutations are atomic.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the atomic Memory Plan.",
                ),
            },
        )
        self.assertEqual(201, status)

        memory_store = self.server.memory_for(
            (self.server.config.root / record.path_prefix).resolve()
        )
        existing = memory_store.create(
            content="Initial Memory value.",
            tags=["memory", "atomicity", "completion", "test"],
            path="server:.",
            plan_id=plan["id"],
            actor_id=record.actor_id,
            message="Create Memory for atomic completion test",
        )
        revised = memory_store.update(
            existing["memory_id"],
            changes={"content": "Stable revision two."},
            expected_revision=1,
            plan_id=plan["id"],
            actor_id=record.actor_id,
            message="Prepare revision two",
        )
        self.assertEqual(2, revised["revision"])
        memory_store.record_helpful_feedback(
            plan_id=plan["id"],
            feedback=[
                {
                    "memory_id": existing["memory_id"],
                    "revision": 1,
                }
            ],
            actor_id=record.actor_id,
        )

        status, rejected = self.request(
            "PATCH",
            endpoint(f"/context/plans/{plan['id']}"),
            {
                "taskname": "atomic-memory",
                "expected_revision": plan["revision"],
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI attempts the atomic Memory completion.",
                ),
                "debrief": {
                    "items": [
                        {
                            "content": "This newly created Memory must roll back.",
                            "tags": ["memory", "atomicity", "rollback", "create"],
                        }
                    ],
                    "outcome": "partial",
                    "memory_actions": [
                        {
                            "action": "update",
                            "memory_id": existing["memory_id"],
                            "expected_revision": 2,
                            "content": "This revision-three update must also roll back.",
                        }
                    ],
                    "memory_feedback": [
                        {
                            "memory_id": existing["memory_id"],
                            "revision": 2,
                        }
                    ],
                    "memory_conflicts": [],
                },
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_memory", rejected["error"]["code"])
        self.assertIn("already recorded a different revision", rejected["error"]["message"])

        memories, total = memory_store.query(include_archived=True, limit=100)
        self.assertEqual(1, total)
        self.assertEqual(existing["memory_id"], memories[0]["memory_id"])
        after = memory_store.get(existing["memory_id"])
        self.assertEqual(2, after["revision"])
        self.assertEqual("Stable revision two.", after["content"])
        self.assertEqual(1, after["helpful_count"])
        self.assertEqual(
            [2, 1],
            [item["revision"] for item in memory_store.revisions(existing["memory_id"])],
        )

        current_plan = self.server.context_for(
            (self.server.config.root / record.path_prefix).resolve()
        ).query(entry_id=plan["id"])[0][0]
        self.assertEqual("in_progress", current_plan["status"])
        self.assertEqual(plan["revision"], current_plan["revision"])

    def test_project_memory_rest_mcp_relevance_revisions_and_debrief(self) -> None:
        record = self.server.tokens.create(
            name="Memory workspace",
            expires_at=None,
            path_prefix="memory-workspace",
            can_read=True,
            can_write=True,
            shell_mode="none",
        )
        endpoint = lambda suffix: f"/kapsel/w/{record.token}{suffix}"
        conversation = self._new_test_conversation(
            record,
            "project Memory integration",
        )
        status, source_plan = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "plan",
                "todos": [],
                "taskname": "auth-memory",
                "content": "Investigate login failures.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the source Memory investigation Plan.",
                ),
                "scope_paths": ["frontend/auth"],
                "memory_tags": ["auth"],
            },
        )
        self.assertEqual(201, status)
        self.assertEqual([], source_plan["related_memory"])

        status, memory = self.request(
            "POST",
            endpoint("/memory"),
            {
                "content": "Wait for the async request before resetting the form.",
                "tags": ["auth", "frontend", "login", "lifecycle"],
                "path": "server:frontend/auth",
                "plan_id": source_plan["id"],
                "taskname": "auth-memory",
                "message": "Record the reusable login failure",
            },
        )
        self.assertEqual(201, status)
        self.assertEqual(1, memory["revision"])
        self.assertIn("memory_id", memory)
        self.assertNotIn("id", memory)
        self.assertTrue(
            (
                self.root
                / "memory-workspace"
                / ".openkapsel"
                / "context"
                / "memory.sqlite3"
            ).is_file()
        )

        status, tagged = self.request("GET", endpoint("/memory?tag=auth"))
        self.assertEqual(200, status)
        self.assertEqual(1, tagged["total"])
        self.assertEqual(memory["memory_id"], tagged["memories"][0]["memory_id"])
        self.assertNotIn("id", tagged["memories"][0])
        status, next_plan = self.request(
            "POST",
            endpoint("/context"),
            {
                "type": "plan",
                "todos": [],
                "taskname": "auth-followup",
                "content": "Change the login page.",
                **self._conversation_plan_fields(
                    conversation,
                    "AI creates the login follow-up Plan.",
                ),
                "scope_paths": ["frontend/auth/login.js"],
                "memory_tags": ["auth"],
            },
        )
        self.assertEqual(201, status)
        related = next_plan["related_memory"]
        self.assertEqual(memory["memory_id"], related[0]["memory_id"])
        self.assertEqual(["auth"], related[0]["matched_tags"])

        status, raw_memory, memory_headers = self.raw_request(
            "GET",
            endpoint(f"/memory/{memory['memory_id']}"),
        )
        self.assertEqual(200, status)
        self.assertEqual(
            memory["memory_id"], json.loads(raw_memory)["memory_id"]
        )
        current_etag = memory_headers["ETag"]
        revised_body = json.dumps(
            {
                "content": "The verified fix waits for the async request before reset.",
                "plan_id": next_plan["id"],
                "taskname": "auth-followup",
                "message": "Update the verified login fix",
            }
        ).encode("utf-8")
        status, raw_revised, _ = self.raw_request(
            "PATCH",
            endpoint(f"/memory/{memory['memory_id']}"),
            revised_body,
            {
                "Content-Type": "application/json",
                "If-Match": current_etag,
            },
        )
        self.assertEqual(200, status)
        revised = json.loads(raw_revised)
        self.assertEqual(2, revised["revision"])
        status, history = self.request(
            "GET",
            endpoint(f"/memory/{memory['memory_id']}/revisions"),
        )
        self.assertEqual(200, status)
        self.assertEqual([2, 1], [item["revision"] for item in history["revisions"]])

        self.assertEqual(1, next_plan["revision"])
        status, stale_plan = self.request(
            "PATCH",
            endpoint(f"/context/plans/{next_plan['id']}"),
            {
                "taskname": "auth-followup",
                "expected_revision": next_plan["revision"] + 1,
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI attempts a stale Plan completion.",
                ),
                "debrief": {
                    "items": [
                        {
                            "content": "A stale Plan completion must not create Memory.",
                            "tags": ["plan", "revision", "stale", "atomicity"],
                        }
                    ],
                    "outcome": "partial",
                    "memory_actions": [],
                    "memory_feedback": [],
                    "memory_conflicts": [],
                },
            },
        )
        self.assertEqual(412, status)
        self.assertEqual(
            "context_plan_revision_conflict",
            stale_plan["error"]["code"],
        )
        status, after_stale_plan = self.request("GET", endpoint("/memory"))
        self.assertEqual(200, status)
        self.assertEqual(1, after_stale_plan["total"])

        status, invalid_long = self.request(
            "PATCH",
            endpoint(f"/context/plans/{next_plan['id']}"),
            {
                "taskname": "auth-followup",
                "expected_revision": next_plan["revision"],
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI attempts completion with invalid long Memory.",
                ),
                "debrief": {
                    "items": [{"content": "x" * 257, "tags": ["memory"]}],
                    "outcome": "partial",
                    "memory_actions": [],
                    "memory_feedback": [],
                    "memory_conflicts": [],
                },
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_plan_debrief", invalid_long["error"]["code"])

        status, invalid_tags = self.request(
            "PATCH",
            endpoint(f"/context/plans/{next_plan['id']}"),
            {
                "taskname": "auth-followup",
                "expected_revision": next_plan["revision"],
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI attempts completion with invalid Memory tags.",
                ),
                "debrief": {
                    "items": [{"content": "Validated a concise fact.", "tags": []}],
                    "outcome": "partial",
                    "memory_actions": [],
                    "memory_feedback": [],
                    "memory_conflicts": [],
                },
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("invalid_plan_debrief", invalid_tags["error"]["code"])

        status, unresolved = self.request(
            "PATCH",
            endpoint(f"/context/plans/{next_plan['id']}"),
            {
                "taskname": "auth-followup",
                "expected_revision": next_plan["revision"],
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI attempts completion with an unresolved Memory conflict.",
                ),
                "debrief": {
                    "items": [
                        {
                            "content": "Detected a contradictory Memory without repairing it.",
                            "tags": ["memory", "conflict", "validation", "repair"],
                        }
                    ],
                    "outcome": "partial",
                    "memory_actions": [],
                    "memory_feedback": [],
                    "memory_conflicts": [
                        {
                            "memory_id": memory["memory_id"],
                            "revision": 2,
                            "reason": "Verified state contradicts the retained lesson.",
                        }
                    ],
                },
            },
        )
        self.assertEqual(400, status)
        self.assertEqual("unresolved_memory_conflict", unresolved["error"]["code"])

        status, stale_action = self.request(
            "PATCH",
            endpoint(f"/context/plans/{next_plan['id']}"),
            {
                "taskname": "auth-followup",
                "expected_revision": next_plan["revision"],
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI attempts completion with a stale Memory action.",
                ),
                "debrief": {
                    "items": [
                        {
                            "content": "This item must not survive a stale action.",
                            "tags": ["memory", "preflight", "atomicity", "revision"],
                        }
                    ],
                    "outcome": "partial",
                    "memory_actions": [
                        {
                            "action": "update",
                            "memory_id": memory["memory_id"],
                            "expected_revision": 1,
                            "content": "Stale update must be rejected before creation.",
                        }
                    ],
                    "memory_feedback": [],
                    "memory_conflicts": [],
                },
            },
        )
        self.assertEqual(412, status)
        self.assertEqual("memory_revision_conflict", stale_action["error"]["code"])
        status, after_stale = self.request("GET", endpoint("/memory"))
        self.assertEqual(200, status)
        self.assertEqual(1, after_stale["total"])

        context_store = self.server.context_for(self.root / "memory-workspace")
        for changed_path in ("frontend/auth/login.js", "frontend/auth/session.js"):
            operation_id = context_store.add(
                "operation",
                f"Write {changed_path}",
                taskname="auth-followup",
                actor_id=record.actor_id,
                operation="fs.content.put",
                status="running",
                plan_id=next_plan["id"],
                request={"path": changed_path},
            )
            context_store.finish_operation(
                operation_id,
                succeeded=True,
                result_summary=f"Wrote {changed_path}",
                result={"path": changed_path},
            )

        status, completed = self.request(
            "PATCH",
            endpoint(f"/context/plans/{next_plan['id']}"),
            {
                "taskname": "auth-followup",
                "expected_revision": next_plan["revision"],
                "status": "completed",
                **self._conversation_plan_fields(
                    conversation,
                    "AI records the successful login lifecycle Plan completion.",
                ),
                "debrief": {
                    "items": [
                        {
                            "content": "Verified the login lifecycle fix.",
                            "tags": ["login", "lifecycle", "fix", "verification"],
                        },
                        {
                            "content": "Login reset must wait for request completion.",
                            "tags": ["login", "async", "reset", "form"],
                        },
                    ],
                    "outcome": "succeeded",
                    "memory_actions": [
                        {
                            "action": "update",
                            "memory_id": memory["memory_id"],
                            "expected_revision": 2,
                            "content": "Always await login completion before resetting the form.",
                        }
                    ],
                    "memory_feedback": [
                        {"memory_id": memory["memory_id"], "revision": 2}
                    ],
                    "memory_conflicts": [],
                },
            },
        )
        self.assertEqual(200, status)
        self.assertEqual("completed", completed["status"])
        self.assertEqual(2, completed["revision"])
        refs = completed["debrief"]["memory_refs"]
        self.assertEqual(3, len(refs))
        self.assertEqual(["create", "create", "update"], [item["action"] for item in refs])
        self.assertNotEqual(refs[0]["memory_id"], refs[1]["memory_id"])
        self.assertEqual(1, refs[0]["revision"])
        self.assertEqual(1, refs[1]["revision"])
        self.assertEqual(memory["memory_id"], refs[2]["memory_id"])
        self.assertEqual(3, refs[2]["revision"])
        self.assertEqual(
            memory["memory_id"],
            completed["debrief"]["memory_feedback"][0]["memory_id"],
        )
        self.assertEqual(2, completed["debrief"]["memory_feedback"][0]["revision"])
        self.assertEqual([], completed["debrief"]["memory_conflicts"])
        self.assertEqual(
            "Verified the login lifecycle fix.",
            completed["debrief"]["items"][0]["content"],
        )
        self.assertEqual(
            ["login", "lifecycle", "fix", "verification"],
            completed["debrief"]["items"][0]["tags"],
        )

        expected_created = [
            (
                refs[0]["memory_id"],
                "Verified the login lifecycle fix.",
                ["login", "lifecycle", "fix", "verification"],
            ),
            (
                refs[1]["memory_id"],
                "Login reset must wait for request completion.",
                ["login", "async", "reset", "form"],
            ),
        ]
        for created_id, expected_content, expected_tags in expected_created:
            status, created_memory = self.request("GET", endpoint(f"/memory/{created_id}"))
            self.assertEqual(200, status)
            self.assertEqual(expected_content, created_memory["content"])
            self.assertEqual(expected_tags, created_memory["tags"])
            self.assertEqual("server:frontend/auth", created_memory["path"])
            self.assertNotIn("category", created_memory)
            self.assertNotIn("title", created_memory)

        status, completed_history = self.request(
            "GET",
            endpoint(f"/memory/{memory['memory_id']}/revisions"),
        )
        self.assertEqual(200, status)
        self.assertEqual([3, 2, 1], [item["revision"] for item in completed_history["revisions"]])
        self.assertEqual(
            f"Plan {next_plan['id']} completion",
            completed_history["revisions"][0]["message"],
        )

        status, mcp_payload, _ = self.mcp_request(
            record.token,
            990,
            "tools/call",
            {"name": "memory_query", "arguments": {"tag": "auth"}},
        )
        self.assertEqual(200, status)
        self.assertFalse(mcp_payload["result"]["isError"])
        self.assertEqual(1, mcp_payload["result"]["structuredContent"]["total"])
        self.assertEqual(
            memory["memory_id"],
            mcp_payload["result"]["structuredContent"]["memories"][0]["memory_id"],
        )
        self.assertEqual(
            1,
            mcp_payload["result"]["structuredContent"]["memories"][0]["helpful_count"],
        )
        self.assertIsNotNone(
            mcp_payload["result"]["structuredContent"]["memories"][0]["last_helpful_at"]
        )

        status, raw, _ = self.raw_request(
            "GET",
            endpoint("/memory/project"),
            authorize=False,
        )
        self.assertEqual(401, status)
        self.assertEqual("control_token_required", json.loads(raw)["error"]["code"])

    def test_shared_workspace_survives_token_deletion_and_valid_tokens_sort_first(self) -> None:
        first = self.server.tokens.create(
            name="Disabled shared token",
            expires_at=None,
            path_prefix="shared-project",
            can_read=True,
            can_write=True,
            shell_mode="none",
        )
        second = self.server.tokens.create(
            name="Active shared token",
            expires_at=None,
            path_prefix="shared-project",
            can_read=True,
            can_write=False,
            shell_mode="none",
        )
        marker = self.root / "shared-project" / "keep.txt"
        marker.write_text("keep", encoding="utf-8")
        first = self.server.tokens.update(first.token, enabled=False)

        records = self.server.tokens.list()
        self.assertLess(records.index(second), records.index(first))

        self.server.tokens.delete(first.token)
        self.assertTrue(marker.is_file())
        self.assertEqual(
            (self.root / "shared-project").resolve(),
            self.server.tokens.scope_root(second),
        )

    def wait_for_task(self, task_id: str, timeout: float = 5, token: str = "test-token") -> dict:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            status, payload = self.request("GET", f"/kapsel/w/{token}/task/get/{task_id}")
            self.assertEqual(200, status)
            if payload["status"] == "finished":
                return payload
            time.sleep(0.02)
        self.fail(f"task {task_id} did not finish")




if __name__ == "__main__":
    unittest.main()
