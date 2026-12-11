"""Unified Shell placement, RPC lifetime and permission regression tests."""

import base64
import json
import os
import time
import unittest
from unittest.mock import patch
from openkapsel.client_runtime.client_tasks import ClientTasks
from openkapsel.client_runtime.shared_job_tasks import SharedClientTasks
from openkapsel.job_manager import shutdown as shutdown_manager
from tests import test_mapping_file_api as fixture
from tests import test_oauth


@unittest.skipIf(os.name == "nt", "HTTP server runs on POSIX")
class UnifiedShellHTTPTests(unittest.TestCase):
    request = fixture.MappingFileHTTPTests.request
    api = fixture.MappingFileHTTPTests.api
    form = test_oauth.OAuthHTTPTests.form
    authorize = test_oauth.OAuthHTTPTests.authorize
    rpc = test_oauth.OAuthHTTPTests.rpc

    def setUp(self):
        fixture.MappingFileHTTPTests.setUp(self)
        self.record = self.server.tokens.update(self.record.token, shell_mode="full")
        self.row, _ = self.server.mappings.store.update(self.row["id"], allow_exec=True)
        self.legacy_tasks = ClientTasks(self.files, enabled=True, sandbox=False)
        self.manager_home = self.export.parent / "job-manager"
        self.tasks = SharedClientTasks(
            self.legacy_tasks,
            url="ws://127.0.0.1/mapping-connect/" + self.row["id"],
            home=self.manager_home,
        )
        self.session.capabilities["execution"] = self.tasks.capabilities()
        self.session.call = self.tasks.dispatch

    def tearDown(self):
        self.tasks.close()
        for task in self.legacy_tasks.tasks.values():
            task["done"].wait(5)
        try:
            shutdown_manager(self.manager_home, force=True)
        except (OSError, ConnectionError):
            pass
        fixture.MappingFileHTTPTests.tearDown(self)

    def finished(self, tid):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status, result = self.api("/task/get/" + tid)
            self.assertEqual(200, status, result)
            if result["status"] in {"finished", "finished_output_unread"}:
                return result
            time.sleep(.02)
        self.fail("task did not finish")

    def test_finished_output_unread_and_empty_output(self):
        for timeout in (30, 180):
            with self.subTest(timeout=timeout):
                _, task = self.api("/shell/exec", {
                    "command": "head -c 150000 /dev/zero",
                    "cwd": "laptop", "timeout_seconds": timeout,
                })
                tid = task["task_id"]
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    _, listing = self.api("/task/list?target=client&status=finished_output_unread")
                    if tid in {item["task_id"] for item in listing["tasks"]}:
                        break
                    time.sleep(.02)
                else:
                    self.fail("unread completed task missing")
                _, page = self.api("/task/output/" + tid)
                self.assertEqual("finished_output_unread", page["status"])
                self.assertTrue(page["finished"])
                while page["stdout"]["next_offset"] < page["stdout"]["available_end"]:
                    _, page = self.api("/task/output/" + tid + "?stdout_offset=" +
                                       str(page["stdout"]["next_offset"]))
                self.assertEqual("finished", page["status"])
                _, listing = self.api("/task/list?target=client&status=finished")
                self.assertIn(tid, {item["task_id"] for item in listing["tasks"]})
                _, empty = self.api("/shell/exec", {
                    "command": "true", "cwd": "laptop", "timeout_seconds": timeout,
                })
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    _, listing = self.api("/task/list?target=client&status=finished")
                    if empty["task_id"] in {item["task_id"] for item in listing["tasks"]}:
                        break
                    time.sleep(.02)
                else:
                    self.fail("empty completed task not directly finished")

    def test_auto_and_explicit_placement_and_listing(self):
        (self.export / "nested").mkdir()
        status, remote = self.api("/shell/exec", {"command": "printf client > result", "cwd": "laptop/nested"})
        self.assertEqual(202, status, remote)
        self.assertEqual("client", remote["location"])
        self.finished(remote["task_id"])
        self.assertEqual("client", (self.export / "nested/result").read_text())
        self.assertFalse((self.mount / "nested/result").exists())
        with patch.object(self.server.mappings, "mount") as mounted:
            status, local = self.api("/shell/exec", {"command": "printf server", "cwd": "laptop", "target": "server"})
        mounted.assert_called_once()
        self.assertEqual(202, status, local)
        self.assertEqual("server", local["location"])
        self.assertEqual("server", self.finished(local["task_id"])["stdout"])
        status, root = self.api("/shell/exec", {"command": "printf root"})
        self.assertEqual("server", root["location"])
        self.finished(root["task_id"])
        status, listing = self.api("/task/list")
        self.assertEqual(200, status, listing)
        self.assertEqual({remote["task_id"], local["task_id"], root["task_id"]}, {t["task_id"] for t in listing["tasks"]})
        self.assertEqual(1, self.api("/task/list?target=client")[1]["total"])

    def test_detached_mapping_shell_pid_disk_output_and_validation(self):
        base = {"command": "printf 'OUT'; printf 'ERR' >&2",
                "cwd": "laptop", "target": "client", "detached": True}
        for change in ({"timeout_seconds": 120},
                       {"timeout_seconds": None},
                       {"detached": "true"}):
            with self.subTest(change=change):
                code, response = self.api("/shell/exec", dict(base, **change))
                self.assertEqual(400, code, response)
        code, response = self.api("/shell/exec", dict(base, target="server"))
        self.assertEqual(400, code, response)
        self.session.capabilities["execution"].pop("detached")
        code, response = self.api("/shell/exec", base)
        self.assertEqual(409, code, response)
        self.session.capabilities["execution"] = self.tasks.capabilities()
        code, response = self.api("/shell/exec", base)
        self.assertEqual(202, code, response)
        self.assertTrue(response["detached"])
        self.assertGreater(response["pid"], 0)
        self.assertFalse(response["supervision_lost"])
        finished = self.finished(response["task_id"])
        self.assertEqual(0, finished["exit_code"])
        self.assertEqual("OUTERR", finished["stdout"])
        self.assertEqual(response["pid"], finished["pid"])
        self.assertTrue(finished["detached"])
        self.assertTrue(finished["output_combined"])

    def test_detached_requires_unsandboxed_execution_policy(self):
        self.legacy_tasks.approval_only = True
        self.session.capabilities["execution"] = self.tasks.capabilities()
        code, data = self.api("/shell/exec", {
            "command": "echo blocked", "cwd": "laptop",
            "target": "client", "detached": True,
        })
        self.assertEqual(403, code, data)
        self.assertEqual("capability_approval_required", data["error"]["code"])

    def test_no_fallback_and_workspace_authorization(self):
        body = {"command": "touch forbidden", "cwd": "laptop"}
        self.session.closed = True
        self.assertEqual(503, self.api("/shell/exec", body)[0])
        with patch("openkapsel.mapping.mapping_manager.time.sleep") as retry_sleep:
            self.assertTrue(self.api("/task/list")[1]["unavailable_mappings"])
        retry_sleep.assert_not_called()
        self.session.closed = False
        self.session.capabilities["execution"].pop("shell_command")
        self.assertEqual(409, self.api("/shell/exec", body)[0])
        self.session.capabilities["execution"] = self.tasks.capabilities()
        self.server.mappings.store.update(self.row["id"], allow_exec=False)
        self.assertEqual(403, self.api("/shell/exec", body)[0])
        self.assertFalse((self.mount / "forbidden").exists())
        self.assertEqual(400, self.api("/shell/exec", dict(body, target="client", cwd="."))[0])
        self.assertEqual(400, self.api("/shell/exec", dict(body, target=[]))[0])
        self.assertEqual(400, self.api("/shell/exec", dict(body, cwd="laptop\x00"))[0])
        self.server.mappings.store.update(self.row["id"], allow_exec=True)
        self.assertEqual(202, self.api("/shell/exec", dict(body, timeout_seconds=601))[0])
        self.server.mappings.store.update(self.row["id"], writable=False)
        self.assertEqual(403, self.api("/shell/exec", body)[0])
        self.server.mappings.store.update(self.row["id"], writable=True)
        self.server.tokens.update(self.record.token, can_write=False)
        self.assertEqual(403, self.api("/shell/exec", body)[0])
        self.server.tokens.update(self.record.token, can_write=True, shell_mode="none")
        self.assertEqual(403, self.api("/shell/exec", body)[0])
        self.server.tokens.update(self.record.token, shell_mode="full")
        other, _ = self.server.mappings.store.create("other", "foreign", writable=True)
        try:
            self.assertEqual(404, self.api("/task/get/client." + other["id"] + ".abcdefgh")[0])
        finally:
            self.server.mappings.store.delete(other["id"])

    def test_windows_literal_powershell_is_checked_before_shell_approval(self):
        # Simulate a guarded Windows Client without launching a native process.
        self.legacy_tasks.approval_only = True
        self.session.capabilities["execution"] = dict(
            self.tasks.capabilities(), platform="win32"
        )
        (self.export / "visible.txt").write_text("VISIBLE")
        status, safe = self.api(
            "/shell/exec",
            {"command": "Get-Content -LiteralPath visible.txt",
             "cwd": "laptop", "target": "client"},
        )
        self.assertEqual(202, status, safe)
        self.assertEqual("VISIBLE", self.finished(safe["task_id"])["stdout"])
        status, outside = self.api(
            "/shell/exec",
            {"command": "Get-Content -LiteralPath ../secret",
             "cwd": "laptop", "target": "client"},
        )
        self.assertNotEqual(202, status, outside)
        status, unknown = self.api(
            "/shell/exec",
            {"command": "Get-Process",
             "cwd": "laptop", "target": "client"},
        )
        self.assertEqual(403, status, unknown)
        self.assertEqual("capability_approval_required", unknown["error"]["code"])
        status, chained = self.api(
            "/shell/exec",
            {"command": "Get-ChildItem; whoami",
             "cwd": "laptop", "target": "client"},
        )
        self.assertEqual(403, status, chained)

    def test_windows_native_shell_uses_advertised_policy_for_short_and_long_jobs(self):
        self.session.capabilities["execution"] = dict(
            self.tasks.capabilities(), platform="win32"
        )
        for timeout in (5, 121):
            with self.subTest(timeout=timeout):
                status, task = self.api("/shell/exec", {
                    "command": "echo WINDOWS_NATIVE", "cwd": "laptop",
                    "target": "client", "timeout_seconds": timeout,
                })
                self.assertEqual(202, status, task)
                result = self.finished(task["task_id"])
                self.assertEqual(0, result["exit_code"])
                self.assertIn("WINDOWS_NATIVE", result["stdout"])
        # Old Windows Clients never opted into native execution.
        self.session.capabilities["execution"].pop("approval_required")
        status, denied = self.api("/shell/exec", {
            "command": "echo old-client", "cwd": "laptop", "target": "client",
        })
        self.assertEqual(403, status, denied)
        self.assertEqual("capability_approval_required", denied["error"]["code"])

    def test_remote_output_input_reconnect_and_termination(self):
        status, result = self.api("/shell/exec", {"command": "cat", "cwd": "laptop", "target": "client", "interactive": True})
        self.assertEqual(202, status, result)
        tid = result["task_id"]
        self.session.closed = True
        with patch("openkapsel.mapping.mapping_manager.time.sleep") as retry_sleep:
            self.assertEqual(503, self.api("/task/get/" + tid)[0])
        retry_sleep.assert_not_called()
        self.session.closed = False
        self.assertEqual(413, self.api("/task/stdin/" + tid, {"data": "x" * 16385})[0])
        status, result = self.api("/task/stdin/" + tid, {"data": "hello\n", "close": True})
        self.assertEqual(200, status, result)
        self.assertEqual(6, result["bytes_written"])
        self.assertEqual("hello\n", self.finished(tid)["stdout"])
        status, result = self.api("/task/output/" + tid + "?limit=3")
        self.assertEqual("hel", result["stdout"]["data"])
        self.assertTrue(result["output_combined"])
        self.assertEqual("lo\n", self.api("/task/output/" + tid + "?stdout_offset=3")[1]["stdout"]["data"])
        status, task = self.api("/shell/exec", {"command": "sleep 30", "cwd": "laptop"})
        self.assertEqual(202, status, task)
        headers = dict(self.headers, **{"OpenKapsel-Plan-Id": str(self.plan), "OpenKapsel-Taskname": "rpc", "OpenKapsel-Message": "Interrupt task"})
        status, _, raw = self.request("POST", self.base + "/task/interrupt/" + task["task_id"], None, headers)
        self.assertEqual(200, status, raw)
        self.finished(task["task_id"])

        status, task = self.api("/shell/exec", {"command": "sleep 30", "cwd": "laptop"})
        self.assertEqual(202, status, task)
        headers = dict(self.headers, **{"OpenKapsel-Plan-Id": str(self.plan), "OpenKapsel-Taskname": "rpc", "OpenKapsel-Message": "Kill task"})
        status, _, raw = self.request("DELETE", self.base + "/task/" + task["task_id"], None, headers)
        self.assertEqual(200, status, raw)
        self.finished(task["task_id"])

    def test_sse_drains_finished_output_larger_than_one_rpc(self):
        status, task = self.api("/shell/exec", {"command": "head -c 150000 /dev/zero", "cwd": "laptop"})
        self.assertEqual(202, status, task)
        self.finished(task["task_id"])
        status, _, raw = self.request("GET", self.base + "/task/stream/" + task["task_id"], None, self.headers)
        self.assertEqual(200, status, raw[:500])
        chunks = [json.loads(line[6:]) for line in raw.decode().splitlines() if line.startswith("data: ")]
        self.assertEqual(150000, sum(len(base64.b64decode(c["stdout"]["data_base64"])) for c in chunks if "stdout" in c))
        self.assertEqual("finished", chunks[-1]["status"])

    def test_mcp_uses_same_target_and_task_tools(self):
        credentials, _, _ = self.authorize()
        status, listing = self.rpc(credentials["access_token"], "tools/list")
        self.assertEqual(200, status, listing)
        names = {tool["name"] for tool in listing["result"]["tools"]}
        self.assertIn("capability_call", names)
        self.assertNotIn("shell_exec", names)
        status, discovery = self.rpc(credentials["access_token"], "tools/call", {
            "name": "discovery", "arguments": {"section": "shell"}})
        self.assertEqual(200, status, discovery)
        structured = discovery["result"]["structuredContent"]
        self.assertEqual({"shell", "task"}, set(structured["capabilities"]["mcp"]["operation_families"]))
        self.assertNotIn("skills", structured)
        self.assertNotIn("authentication", structured)
        self.assertNotIn("errors", structured)
        self.assertNotIn("endpoints", structured)
        run_schema = structured["capabilities"]["mcp"]["operation_families"]["shell"]["operation_specs"]["exec"]["input_schema"]
        self.assertEqual(["auto", "server", "client"], run_schema["properties"]["target"]["enum"])
        self.assertEqual("boolean", run_schema["properties"]["detached"]["type"])
        self.assertNotIn("default", run_schema["properties"]["timeout_seconds"])
        self.assertEqual("boolean", run_schema["properties"]["detached"]["type"])
        self.assertNotIn("default", run_schema["properties"]["timeout_seconds"])
        status, response = self.rpc(credentials["access_token"], "tools/call", {
            "name": "capability_call", "arguments": {
                "family": "shell", "operation": "exec",
                "args": {"command": "printf mcp-client", "cwd": "laptop", "target": "auto"},
                "plan_id": self.plan, "taskname": "rpc", "message": "Test MCP routing"}})
        self.assertEqual(200, status, response)
        result = response["result"]["structuredContent"]
        self.assertEqual("client", result["location"])
        self.finished(result["task_id"])
        status, response = self.rpc(credentials["access_token"], "tools/call", {
            "name": "capability_call",
            "arguments": {"family": "task", "operation": "get", "args": {"task_id": result["task_id"]}},
        })
        self.assertEqual("mcp-client", response["result"]["structuredContent"]["stdout"])


if __name__ == "__main__":
    unittest.main()
