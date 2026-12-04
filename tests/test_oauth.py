from __future__ import annotations

import base64
import http.client
import json
import re
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from unittest.mock import patch

from openkapsel.auth.oauth_store import ACCESS_SECONDS, REFRESH_SECONDS, OAuthError, OAuthStore, challenge
from openkapsel.auth.security import hash_password
from openkapsel.server import ServerConfig, create_server


class OAuthStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "oauth.sqlite3"
        self.store = OAuthStore(self.path)
        self.cid = self.store.create("app", "project", "Client A")["id"]
        self.resource = "https://example.test/kapsel/connect/" + self.cid + "/mcp"
        self.client = self.store.register(self.cid, {"redirect_uris": ["https://client.test/callback"], "token_endpoint_auth_method": "none"})
        self.verifier = "v" * 64

    def tearDown(self):
        self.temp.cleanup()

    def params(self, **changes):
        params = {"client_id": self.client["client_id"], "response_type": "code", "redirect_uri": "https://client.test/callback", "code_challenge": challenge(self.verifier), "code_challenge_method": "S256", "resource": self.resource, "state": "opaque-state"}
        params.update(changes)
        return params

    def form(self, code, **changes):
        result = {"grant_type": "authorization_code", "client_id": self.client["client_id"], "redirect_uri": "https://client.test/callback", "code": code, "code_verifier": self.verifier, "resource": self.resource}
        result.update(changes)
        return result

    def issue(self):
        rid = self.store.start(self.cid, self.params(), self.resource)
        _, code = self.store.approve(rid)
        return self.store.exchange(self.cid, self.form(code), self.resource, "none")

    def test_registration_does_not_bind_and_requires_owner_approval(self):
        other = self.store.register(self.cid, {"redirect_uris": ["https://other.test/cb"], "token_endpoint_auth_method": "none"})
        self.assertIsNone(self.store.get(self.cid)["client_id"])
        rid = self.store.start(self.cid, self.params(), self.resource)
        with self.assertRaises(OAuthError):
            self.store.exchange(self.cid, self.form(rid), self.resource, "none")
        self.store.approve(rid)
        with self.assertRaises(OAuthError):
            self.store.start(self.cid, self.params(client_id=other["client_id"], redirect_uri="https://other.test/cb"), self.resource)
        with self.assertRaises(OAuthError):
            self.store.register(self.cid, {"redirect_uris": ["https://new.test/cb"]})

    def test_pkce_redirect_resource_and_client_binding(self):
        for changes in ({"redirect_uri": "https://evil.test/cb"}, {"code_challenge_method": "plain"}, {"resource": "https://evil.test/mcp"}):
            with self.subTest(changes=changes), self.assertRaises(OAuthError):
                self.store.start(self.cid, self.params(**changes), self.resource)
        rid = self.store.start(self.cid, self.params(), self.resource)
        _, code = self.store.approve(rid)
        for changes in ({"code_verifier": "x" * 64}, {"redirect_uri": "https://evil.test/cb"}, {"resource": "https://evil.test/mcp"}, {"client_id": "wrong"}):
            with self.subTest(changes=changes), self.assertRaises(OAuthError):
                self.store.exchange(self.cid, self.form(code, **changes), self.resource, "none")
        token = self.store.exchange(self.cid, self.form(code), self.resource, "none")
        self.assertEqual(self.cid, self.store.authenticate(self.cid, token["access_token"])["id"])
        with self.assertRaises(OAuthError):
            self.store.exchange(self.cid, self.form(code), self.resource, "none")

    def test_refresh_rotation_replay_revokes_family_and_persists(self):
        token = self.issue()
        self.store = OAuthStore(self.path)
        form = {"grant_type": "refresh_token", "client_id": self.client["client_id"], "resource": self.resource, "refresh_token": token["refresh_token"]}
        renewed = self.store.exchange(self.cid, form, self.resource, "none")
        self.store.authenticate(self.cid, renewed["access_token"])
        with self.assertRaises(OAuthError):
            self.store.exchange(self.cid, form, self.resource, "none")
        for access in (token["access_token"], renewed["access_token"]):
            with self.assertRaises(OAuthError):
                self.store.authenticate(self.cid, access)
        data = self.path.read_bytes()
        for raw in (token["access_token"], token["refresh_token"], renewed["access_token"]):
            self.assertNotIn(raw.encode(), data)

    def refresh(self, token):
        return self.store.exchange(self.cid, {
            "grant_type": "refresh_token", "client_id": self.client["client_id"],
            "resource": self.resource, "refresh_token": token["refresh_token"],
        }, self.resource, "none")

    def connection_status(self):
        return next(c for c in self.store.list() if c["id"] == self.cid)

    def test_sliding_expiry_and_replay_after_original_deadline(self):
        start = time.time()
        day = 86400
        with patch("openkapsel.auth.oauth_store.time.time", return_value=start):
            token = self.issue()
            self.assertEqual(ACCESS_SECONDS, token["expires_in"])
            self.assertEqual(start + REFRESH_SECONDS, self.connection_status()["grant_expires_at"])
        with patch("openkapsel.auth.oauth_store.time.time", return_value=start + 29 * day):
            rotated = self.refresh(token)
            self.assertEqual(start + 29 * day + REFRESH_SECONDS, self.connection_status()["grant_expires_at"])
        with patch("openkapsel.auth.oauth_store.time.time", return_value=start + 31 * day):
            # The original fixed grant would be expired, but the rotated token works.
            latest = self.refresh(rotated)
            self.assertEqual("Active", self.connection_status()["status"])
            self.assertEqual(start + 31 * day + REFRESH_SECONDS, self.connection_status()["grant_expires_at"])
            self.assertEqual(start, self.connection_status()["last_authorized_at"])
            self.store.authenticate(self.cid, latest["access_token"])
            # The consumed token is still a replay marker after its original expiry.
            with self.assertRaisesRegex(OAuthError, "reuse detected"):
                self.refresh(token)
            self.assertEqual("Revoked", self.connection_status()["status"])
            with self.assertRaises(OAuthError):
                self.store.authenticate(self.cid, latest["access_token"])
            with self.assertRaises(OAuthError):
                self.store.reconnect(self.cid)

    def test_expired_reconnect_preserves_url_and_requires_new_consent(self):
        start = time.time()
        original = self.store.get(self.cid)
        self.assertEqual("Pending authorization", self.connection_status()["status"])
        with self.assertRaises(OAuthError):
            self.store.reconnect(self.cid)
        with patch("openkapsel.auth.oauth_store.time.time", return_value=start):
            token = self.issue()
            with self.assertRaises(OAuthError):
                self.store.reconnect(self.cid)
        with patch("openkapsel.auth.oauth_store.time.time", return_value=start + REFRESH_SECONDS):
            self.assertEqual("Expired", self.connection_status()["status"])
            with self.assertRaises(OAuthError):
                self.refresh(token)
            with self.assertRaises(OAuthError):
                self.store.authenticate(self.cid, token["access_token"])
            # Even after pruning, retain the historical expiry for display.
            rid = self.store.start(self.cid, self.params(), self.resource)
            _, old_code = self.store.approve(rid)
            self.assertEqual(start + REFRESH_SECONDS, self.connection_status()["grant_expires_at"])
            self.store.reconnect(self.cid)
            reset = self.connection_status()
            for field in ("id", "app_id", "workspace", "comment", "created_at"):
                self.assertEqual(original[field], reset[field])
            self.assertEqual("Pending authorization", reset["status"])
            self.assertIsNone(reset["grant_expires_at"])
            self.assertIsNone(reset["client_id"])
            with self.assertRaises(OAuthError):
                self.store.reconnect(self.cid)
            with self.assertRaises(OAuthError):
                self.store.exchange(self.cid, self.form(old_code), self.resource, "none")
            with self.store._db() as db:
                for table in ("clients", "grants", "credentials", "requests"):
                    self.assertEqual(0, db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0])
            self.client = self.store.register(self.cid, {"redirect_uris": ["https://client.test/callback"], "token_endpoint_auth_method": "none"})
            rid = self.store.start(self.cid, self.params(), self.resource)
            self.assertEqual("Pending authorization", self.connection_status()["status"])
            _, code = self.store.approve(rid)
            self.assertEqual("Awaiting token exchange", self.connection_status()["status"])
            renewed = self.store.exchange(self.cid, self.form(code), self.resource, "none")
            self.assertEqual("Active", self.connection_status()["status"])
            self.store.authenticate(self.cid, renewed["access_token"])

    def _restore_legacy_connection_schema(self):
        # SQLite before 3.35 does not support DROP COLUMN. Rebuild only the
        # connections table in this temporary fixture, preserving child rows.
        columns = "id, app_id, workspace, comment, created_at, client_id, authenticated_at, last_authorized_at, last_used_at"
        db = sqlite3.connect(self.path)
        try:
            db.execute("PRAGMA foreign_keys=OFF")
            with db:
                db.execute("""CREATE TABLE legacy_connections (
                    id TEXT PRIMARY KEY, app_id TEXT NOT NULL, workspace TEXT NOT NULL,
                    comment TEXT NOT NULL, created_at REAL NOT NULL, client_id TEXT,
                    authenticated_at REAL, last_authorized_at REAL, last_used_at REAL
                )""")
                db.execute(f"INSERT INTO legacy_connections ({columns}) SELECT {columns} FROM connections")
                db.execute("DROP TABLE connections")
                db.execute("ALTER TABLE legacy_connections RENAME TO connections")
                self.assertEqual([], db.execute("PRAGMA foreign_key_check").fetchall())
        finally:
            db.close()

    def test_upgrade_preserves_active_grant_and_recovers_pruned_expiry(self):
        start = time.time()
        with patch("openkapsel.auth.oauth_store.time.time", return_value=start):
            token = self.issue()
        self._restore_legacy_connection_schema()
        self.store = OAuthStore(self.path)
        self.assertEqual(start + REFRESH_SECONDS, self.connection_status()["grant_expires_at"])
        self.assertEqual("Active", self.connection_status()["status"])
        self.store.authenticate(self.cid, token["access_token"])
        with patch("openkapsel.auth.oauth_store.time.time", return_value=start + REFRESH_SECONDS + 1):
            with self.store._db() as db:
                self.store._prune(db)
            self._restore_legacy_connection_schema()
            self.store = OAuthStore(self.path)
            self.assertEqual("Expired", self.connection_status()["status"])
            self.assertEqual(start + REFRESH_SECONDS, self.connection_status()["grant_expires_at"])
            self.store.reconnect(self.cid)
            self.assertEqual("Pending authorization", self.connection_status()["status"])

    def test_cross_connection_and_delete_revoke(self):
        token = self.issue()
        other = self.store.create("other", "another", "Client B")["id"]
        with self.assertRaises(OAuthError):
            self.store.authenticate(other, token["access_token"])
        self.store.delete(self.cid)
        with self.assertRaises(OAuthError):
            self.store.authenticate(self.cid, token["access_token"])
        with self.store._db() as db:
            for table in ("clients", "grants", "credentials", "requests"):
                self.assertEqual(0, db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0])

    def test_concurrent_code_redemption_only_one_succeeds(self):
        rid = self.store.start(self.cid, self.params(), self.resource)
        _, code = self.store.approve(rid)
        def redeem(_):
            try:
                self.store.exchange(self.cid, self.form(code), self.resource, "none")
                return True
            except OAuthError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(1, sum(pool.map(redeem, range(4))))

    def test_expiration_deny_and_registration_bounds(self):
        rid = self.store.start(self.cid, self.params(), self.resource)
        self.store.deny(rid)
        with self.assertRaises(OAuthError):
            self.store.approve(rid)
        token = self.issue()
        with self.store._db() as db:
            db.execute("UPDATE credentials SET expires_at=?", (time.time() - 1,))
        with self.assertRaises(OAuthError):
            self.store.authenticate(self.cid, token["access_token"])
        for metadata in ({"redirect_uris": ["http://evil.test/cb"]}, {"redirect_uris": ["https://a.test/cb#fragment"]}, {"redirect_uris": ["https://a.test/cb"], "grant_types": [{}]}):
            with self.subTest(metadata=metadata), self.assertRaises(OAuthError):
                self.store.register(self.cid, metadata)


class OAuthHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name) / "workspace"
        root.mkdir()
        self.server = create_server("127.0.0.1", 0, ServerConfig(
            root=root, token="legacy", token_data_file=Path(self.temp.name) / "tokens.json",
            public_base_url="https://example.test", url_base_path="/kapsel",
            admin_username="admin", admin_password_hash=hash_password("test-password-123"),
        ))
        self.record = self.server.tokens.create(name="Project", path_prefix="project", shell_mode="none", expires_at=None, can_read=True, can_write=True)
        (root / "project" / "hello.txt").write_text("hello", encoding="utf-8")
        self.cid = self.server.oauth.create(self.record.app_id, "project", "OAuth test")["id"]
        self.prefix = "/kapsel/oauth/" + self.cid
        self.mcp = "/kapsel/connect/" + self.cid + "/mcp"
        self.resource = "https://example.test" + self.mcp
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        self.temp.cleanup()

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def form(self, path, form, headers=None):
        return self.request("POST", path, urlencode(form), {"Content-Type": "application/x-www-form-urlencoded", **(headers or {})})

    def authorize(self, auth="none"):
        metadata = {"redirect_uris": ["https://client.test/callback"], "token_endpoint_auth_method": auth, "client_name": "Test client"}
        status, _, raw = self.request("POST", self.prefix + "/register", json.dumps(metadata), {"Content-Type": "application/json"})
        self.assertEqual(201, status, raw)
        client = json.loads(raw)
        verifier = "x" * 64
        params = {"client_id": client["client_id"], "response_type": "code", "redirect_uri": metadata["redirect_uris"][0], "code_challenge": challenge(verifier), "code_challenge_method": "S256", "resource": self.resource, "state": "state-123"}
        status, headers, _ = self.request("GET", self.prefix + "/authorize?" + urlencode(params))
        self.assertEqual(303, status)
        location = headers["Location"]
        rid = parse_qs(urlsplit(location).query)["request"][0]
        self.assertNotIn("/admin", location)
        status, consent_headers, raw = self.request("GET", location)
        self.assertEqual(200, status, raw)
        self.assertIn(b'name="control_token"', raw)
        self.assertNotIn(b'name="password"', raw)
        cookie = consent_headers["Set-Cookie"].split(";", 1)[0]
        csrf = re.search(r'name="csrf" value="([^"]+)"', raw.decode()).group(1)
        self.assertIn("form-action 'self' https://client.test", consent_headers["Content-Security-Policy"])
        self.assertIn("script-src 'none'", consent_headers["Content-Security-Policy"])
        session = None  # Browser consent is not an administrator session.
        status, _, _ = self.form(self.prefix + "/consent", {"request": rid, "decision": "approve", "csrf": "wrong", "control_token": self.record.control_token}, {"Cookie": cookie})
        self.assertEqual(403, status)
        status, headers, raw = self.form(self.prefix + "/consent", {"request": rid, "decision": "approve", "csrf": csrf, "control_token": self.record.control_token}, {"Cookie": cookie, "Origin": "https://example.test"})
        self.assertEqual(303, status, raw)
        self.assertNotIn(self.record.control_token, headers["Location"])
        self.assertNotIn("ws_admin", headers.get("Set-Cookie", ""))
        callback = parse_qs(urlsplit(headers["Location"]).query)
        self.assertEqual(["state-123"], callback["state"])
        form = {"grant_type": "authorization_code", "client_id": client["client_id"], "code": callback["code"][0], "redirect_uri": metadata["redirect_uris"][0], "code_verifier": verifier, "resource": self.resource}
        headers = {}
        if auth == "client_secret_post":
            form["client_secret"] = client["client_secret"]
        if auth == "client_secret_basic":
            headers["Authorization"] = "Basic " + base64.b64encode((client["client_id"] + ":" + client["client_secret"]).encode()).decode()
        status, _, raw = self.form(self.prefix + "/token", form, headers)
        self.assertEqual(200, status, raw)
        return json.loads(raw), cookie, session

    def rpc(self, token, name, arguments=None):
        message = {"jsonrpc": "2.0", "id": 1, "method": name}
        if arguments is not None:
            message["params"] = arguments
        status, _, raw = self.request("POST", self.mcp, json.dumps(message), {"Content-Type": "application/json", "Authorization": "Bearer " + token})
        return status, json.loads(raw)

    def test_chunked_mcp_initialize_tools_and_keepalive(self):
        token, _, _ = self.authorize()
        headers = {"Authorization": "Bearer " + token["access_token"],
                   "Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            for index, (method, params) in enumerate((
                ("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                "clientInfo": {"name": "Chunked test", "version": "1"}}),
                ("tools/list", {}),
                ("ping", {}),
            )):
                body = json.dumps({"jsonrpc": "2.0", "id": index, "method": method, "params": params}).encode()
                conn.request("POST", self.mcp, body=iter((body[:7], body[7:31], body[31:])),
                             headers=headers, encode_chunked=True)
                response = conn.getresponse()
                payload = json.loads(response.read())
                self.assertEqual(200, response.status, payload)
                self.assertEqual(index, payload["id"])
                self.assertIn("result", payload)
                if method == "tools/list":
                    self.assertTrue(payload["result"]["tools"])
            # A regular Content-Length request must still work on this connection.
            conn.request("POST", self.mcp, json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
                         headers=headers)
            response = conn.getresponse()
            self.assertEqual(200, response.status)
            self.assertEqual({}, json.loads(response.read())["result"])
        finally:
            conn.close()

    def test_chunked_mcp_rejects_invalid_framing_and_limits(self):
        token, _, _ = self.authorize()
        headers = {"Authorization": "Bearer " + token["access_token"],
                   "Content-Type": "application/json", "Transfer-Encoding": "chunked"}
        for body, extra, expected, code in (
            (b"0\r\n\r\n", {"Content-Length": "5"}, 400, "ambiguous_request_length"),
            (b"0\r\n\r\n", {"Transfer-Encoding": "gzip, chunked"}, 501, "unsupported_transfer_encoding"),
            (b"nothex\r\n", {}, 400, "invalid_chunked_body"),
            (b"1\r\nX!!", {}, 400, "invalid_chunked_body"),
            (b"0\r\nContent-Length: 10\r\n\r\n", {}, 400, "invalid_chunked_body"),
            (f"{self.server.config.max_body_bytes + 1:x}\r\n".encode(),
             {}, 413, "body_too_large"),
        ):
            with self.subTest(code=code):
                status, response_headers, raw = self.request("POST", self.mcp, body, {**headers, **extra})
                self.assertEqual(expected, status, raw)
                self.assertEqual(code, json.loads(raw)["error"]["data"]["code"])
                self.assertEqual("close", response_headers.get("Connection"))

    def test_chunked_mcp_extensions_and_trailers(self):
        token, _, _ = self.authorize()
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        wire = f"{len(body):x};foo=bar\r\n".encode() + body + b"\r\n0\r\nX-Test: ignored\r\n\r\n"
        status, _, raw = self.request("POST", self.mcp, wire, {
            "Authorization": "Bearer " + token["access_token"], "Content-Type": "application/json",
            "Transfer-Encoding": "chunked",
        })
        self.assertEqual(200, status, raw)
        self.assertEqual({}, json.loads(raw)["result"])

    def test_project_icon_is_advertised_by_oauth_and_mcp(self):
        icon = "https://example.test/kapsel/favicon.png"
        for path in (
            self.prefix + "/resource",
            "/.well-known/oauth-protected-resource" + self.mcp,
            "/.well-known/oauth-authorization-server" + self.prefix,
        ):
            with self.subTest(path=path):
                status, _, raw = self.request("GET", path, headers={"Host": "dns-exit.test"})
                self.assertEqual(200, status, raw)
                metadata = json.loads(raw)
                self.assertEqual(icon, metadata["logo_uri"])
                self.assertNotIn("dns-exit.test", raw.decode())

        for ext, mime, signature in (
            ("png", "image/png", b"\x89PNG\r\n\x1a\n"),
            ("ico", "image/x-icon", b"\x00\x00\x01\x00"),
            ("svg", "image/svg+xml", b"<svg"),
        ):
            with self.subTest(ext=ext):
                path = "/kapsel/favicon." + ext
                status, headers, content = self.request("GET", path)
                self.assertEqual(200, status)
                self.assertIn(mime, headers["Content-Type"])
                self.assertTrue(content.lstrip().startswith(signature))
                self.assertEqual("nosniff", headers["X-Content-Type-Options"])
                status, _, head = self.request("HEAD", path)
                self.assertEqual(200, status)
                self.assertEqual(b"", head)
                status, _, cached = self.request(
                    "GET", path, headers={"If-None-Match": headers["ETag"]}
                )
                self.assertEqual(304, status)
                self.assertEqual(b"", cached)

        token, _, _ = self.authorize()
        status, payload = self.rpc(token["access_token"], "initialize", {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        })
        self.assertEqual(200, status)
        self.assertEqual([
            {"src": icon, "mimeType": "image/png", "sizes": ["256x256"]},
            {"src": "https://example.test/kapsel/favicon.svg",
             "mimeType": "image/svg+xml", "sizes": ["any"]},
        ], payload["result"]["serverInfo"]["icons"])

        status, payload = self.rpc(token["access_token"], "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"},
        })
        self.assertEqual(200, status)
        self.assertNotIn("icons", payload["result"]["serverInfo"])

    def test_discovery_and_full_flow_survive_credential_renewal(self):
        status, headers, _ = self.request("POST", self.mcp, "{}", {"Content-Type": "application/json"})
        self.assertEqual(401, status)
        self.assertIn("/.well-known/oauth-protected-resource" + self.mcp, headers["WWW-Authenticate"])
        for path in (self.prefix + "/resource", "/.well-known/oauth-protected-resource" + self.mcp, "/.well-known/oauth-authorization-server" + self.prefix):
            status, _, raw = self.request("GET", path)
            self.assertEqual(200, status, raw)
            status, head_headers, raw = self.request("HEAD", path)
            self.assertEqual(200, status)
            self.assertEqual(b"", raw)
            self.assertGreater(int(head_headers["Content-Length"]), 0)
        token, cookie, session = self.authorize()
        status, payload = self.rpc(token["access_token"], "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
        self.assertEqual(200, status, payload)
        self.assertIn("serverInfo", payload["result"])
        self.server.tokens.renew_credentials(self.record.token)
        renewed = self.server.tokens.get_by_app_id(self.record.app_id)
        self.server.tokens.update(renewed.token, credentials_expires_at="2000-01-01T00:00:00+00:00")
        status, payload = self.rpc(token["access_token"], "tools/list")
        self.assertEqual(200, status, payload)
        self.assertIn("tools", payload["result"])
        status, payload = self.rpc(token["access_token"], "tools/call", {"name": "discovery", "arguments": {"section": "authentication"}})
        self.assertEqual(200, status)
        text = json.dumps(payload)
        self.assertIn("oauth2", text)
        current = self.server.tokens.get_by_app_id(self.record.app_id)
        for secret in (current.token, current.control_token, current.preview_token):
            self.assertNotIn(secret, text)
        status, payload = self.rpc(token["access_token"], "tools/call", {"name": "capability_call", "arguments": {"family": "file_transfer", "operation": "download", "args": {"path": "hello.txt"}}})
        transfer = payload["result"]["structuredContent"]["transfer"]["url"]
        self.assertIn("/connect/" + self.cid + "/transfer/", transfer)
        parsed = urlsplit(transfer)
        status, _, raw = self.request("GET", parsed.path + "?" + parsed.query, headers={"Authorization": "Bearer " + token["access_token"]})
        self.assertEqual((200, b"hello"), (status, raw))
        self.assertIsNotNone(self.server.oauth.get(self.cid)["last_used_at"])
        reassigned = self.server.tokens.create(
            name="OAuth reassigned", path_prefix="oauth-reassigned", shell_mode="none",
            expires_at=None, can_read=True, can_write=False,
        )
        (self.server.config.root / "oauth-reassigned" / "new.txt").write_text("new", encoding="utf-8")
        self.server.oauth.update(
            self.cid, "Client reassigned", app_id=reassigned.app_id, workspace="oauth-reassigned"
        )
        status, payload = self.rpc(token["access_token"], "tools/call", {"name": "fs_list", "arguments": {"path": "."}})
        self.assertEqual(200, status)
        self.assertEqual(["new.txt"], [item["name"] for item in payload["result"]["structuredContent"]["entries"]])
        self.assertEqual("Client reassigned", self.server.oauth.get(self.cid)["comment"])
        status, _, raw = self.request("GET", "/kapsel/admin", headers={"Cookie": cookie})
        self.assertEqual(200, status)
        self.assertIn(b"Sign in to administration", raw)
        status, headers, _ = self.form("/kapsel/admin/login", {"username": "admin", "password": "test-password-123"})
        self.assertEqual(303, status)
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        session = self.server.admin_sessions.get(cookie.split("=", 1)[1])
        status, _, raw = self.request("GET", "/kapsel/admin", headers={"Cookie": cookie})
        self.assertEqual(200, status)
        self.assertIn(b"OAuth connections", raw)
        status, _, _ = self.form("/kapsel/admin/oauth", {"action": "delete", "connection_id": self.cid, "csrf": session.csrf}, {"Cookie": cookie})
        self.assertEqual(303, status)
        status, _ = self.rpc(token["access_token"], "tools/list")
        self.assertEqual(404, status)

    def test_admin_expiry_and_reconnect_enforce_csrf_and_server_status(self):
        token, _, _ = self.authorize()
        session = self.server.admin_sessions.create()
        headers = {"Cookie": "ws_admin=" + session.id}
        path = "/kapsel/admin/oauth"
        form = {"action": "reconnect", "connection_id": self.cid, "csrf": session.csrf}
        status, _, raw = self.request("GET", "/kapsel/admin", headers=headers)
        self.assertEqual(200, status)
        self.assertIn(b">Active</span>", raw)
        self.assertIn(b"Expires:", raw)
        self.assertNotIn(b'value="reconnect"', raw)
        self.assertEqual(409, self.form(path, form, headers)[0])
        self.assertEqual(200, self.rpc(token["access_token"], "tools/list")[0])
        with self.server.oauth._db() as db:
            expired = time.time() - 1
            db.execute("UPDATE grants SET expires_at=? WHERE connection_id=?", (expired, self.cid))
            db.execute("UPDATE connections SET grant_expires_at=? WHERE id=?", (expired, self.cid))
        status, _, raw = self.request("GET", "/kapsel/admin", headers=headers)
        self.assertEqual(200, status)
        self.assertIn(b">Expired</span>", raw)
        self.assertIn(b'value="reconnect"', raw)
        self.assertEqual(401, self.form(path, form)[0])
        self.assertEqual(403, self.form(path, {**form, "csrf": "wrong"}, headers)[0])
        self.assertEqual(401, self.rpc(token["access_token"], "tools/list")[0])
        self.assertEqual(303, self.form(path, form, headers)[0])
        self.assertEqual(409, self.form(path, form, headers)[0])
        status, _, raw = self.request("GET", "/kapsel/admin", headers=headers)
        self.assertEqual(200, status)
        self.assertIn(b">Pending authorization</span>", raw)
        self.assertIn(self.resource.encode(), raw)
        self.assertNotIn(b'value="reconnect"', raw)
        fresh, _, _ = self.authorize()
        self.assertEqual(200, self.rpc(fresh["access_token"], "tools/list")[0])
        self.assertEqual(401, self.rpc(token["access_token"], "tools/list")[0])

    def test_confidential_client_and_workspace_disable(self):
        token, _, _ = self.authorize("client_secret_basic")
        self.server.tokens.update(self.record.token, enabled=False)
        self.assertEqual(403, self.rpc(token["access_token"], "tools/list")[0])

    def test_post_secret_client_and_path_change(self):
        token, _, _ = self.authorize("client_secret_post")
        self.server.tokens.update(self.record.token, path_prefix="other")
        self.assertEqual(403, self.rpc(token["access_token"], "tools/list")[0])

    def test_admin_creation_requires_csrf_and_escapes_comment(self):
        form = {"action": "create", "app_id": self.record.app_id, "comment": "<script>alert(1)</script>"}
        self.assertEqual(401, self.form("/kapsel/admin/oauth", form)[0])
        session = self.server.admin_sessions.create()
        headers = {"Cookie": "ws_admin=" + session.id}
        self.assertEqual(403, self.form("/kapsel/admin/oauth", form, headers)[0])
        form["csrf"] = session.csrf
        self.assertEqual(303, self.form("/kapsel/admin/oauth", form, headers)[0])
        status, _, raw = self.request("GET", "/kapsel/admin", headers=headers)
        self.assertEqual(200, status)
        self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;", raw)
        self.assertNotIn(b"<script>alert(1)</script>", raw)

    def test_keepalive_does_not_reuse_authorization_and_rest_stays_separate(self):
        token, _, _ = self.authorize()
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            conn.request("POST", self.mcp, body, {"Content-Type": "application/json", "Authorization": "Bearer " + token["access_token"]})
            response = conn.getresponse()
            self.assertEqual(200, response.status)
            response.read()
            conn.request("POST", self.mcp, body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            self.assertEqual(401, response.status)
            response.read()
        finally:
            conn.close()
        status, _, _ = self.request("GET", "/kapsel/w/" + self.record.token + "/", headers={"Authorization": "Bearer " + token["access_token"]})
        self.assertEqual(401, status)
        self.assertEqual(401, self.rpc(self.record.control_token, "tools/list")[0])

    def test_oauth_mcp_fs_copy_and_transfer_status(self):
        token, _, _ = self.authorize()
        access = token["access_token"]
        status, listed = self.rpc(access, "tools/list")
        self.assertEqual(200, status, listed)
        tool_names = {tool["name"] for tool in listed["result"]["tools"]}
        self.assertIn("fs_copy", tool_names)

        status, conv = self.rpc(access, "tools/call", {
            "name": "conversation_create",
            "arguments": {
                "conversation_id": 0,
                "entries": [
                    {"role": "user", "content": "copy hello.txt"},
                    {"role": "ai", "content": "starting copy"},
                ],
            },
        })
        self.assertEqual(200, status, conv)
        nonce = conv["result"]["structuredContent"]["writer_nonce"]

        status, plan = self.rpc(access, "tools/call", {
            "name": "context_add",
            "arguments": {
                "type": "plan",
                "conversation_id": 0,
                "writer_nonce": nonce,
                "conversation_entries": [{"role": "ai", "content": "plan for copy"}],
                "taskname": "copy-test",
                "content": "Test fs_copy via OAuth MCP",
                "todos": [],
            },
        })
        self.assertEqual(200, status, plan)
        plan_id = plan["result"]["structuredContent"]["id"]

        status, copied = self.rpc(access, "tools/call", {
            "name": "fs_copy",
            "arguments": {
                "source": "hello.txt",
                "destination": "hello-copy.txt",
                "plan_id": plan_id,
                "taskname": "copy-test",
                "message": "copy hello.txt via OAuth MCP",
            },
        })
        self.assertEqual(200, status, copied)
        self.assertFalse(copied["result"].get("isError"), copied)
        job = copied["result"]["structuredContent"]
        self.assertFalse(job["move"])
        tid = job["id"]

        final_state = job["state"]
        for _ in range(50):
            if final_state in {"completed", "failed", "cancelled"}:
                break
            time.sleep(0.05)
            status, polled = self.rpc(access, "tools/call", {
                "name": "capability_call",
                "arguments": {
                    "family": "file_transfer",
                    "operation": "transfer_get",
                    "args": {"transfer_id": tid},
                },
            })
            self.assertEqual(200, status, polled)
            self.assertFalse(polled["result"].get("isError"), polled)
            final_state = polled["result"]["structuredContent"]["state"]
        self.assertEqual("completed", final_state)

        ws_dir = Path(self.temp.name) / "workspace" / self.record.path_prefix
        expected = (ws_dir / "hello.txt").read_text(encoding="utf-8")
        self.assertEqual(expected, (ws_dir / "hello-copy.txt").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
