"""Phase A: only local Skill metadata and safe on-demand reads, never MCP execution."""
from __future__ import annotations

import errno
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openkapsel.client_runtime.client_files import ClientFiles
from openkapsel.client_runtime.local_client import LocalClient
from openkapsel.extensions.local_skills import (
    MAX_SKILL_BYTES, SkillRegistry, parse_settings,
)
from openkapsel.rpc_plugins.registry import load_client_rpc_registry, load_server_rpc_registry
from openkapsel.server_runtime.config import ServerConfig


class LocalSkillDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.skills = self.base / "configured-skills"
        self.skills.mkdir()
        self.export = self.base / "export"
        self.export.mkdir()

    def config(self, *roots):
        return {"local_extensions": {
            "enabled": True, "scan_on_start": True,
            "directories": [str(root) for root in (roots or (self.skills,))],
            "skills": {"load": "metadata_only"},
        }}

    def skill(self, name="demo", *, root=None, frontmatter=None, body="Body\n"):
        folder = (root or self.skills) / name
        folder.mkdir(parents=True)
        if frontmatter is None:
            frontmatter = f"name: {name}\ndescription: Demonstrate one local Skill\n"
        (folder / "SKILL.md").write_text(f"---\n{frontmatter}---\n{body}", encoding="utf-8")
        return folder

    def registry(self, *roots):
        return SkillRegistry(parse_settings(self.config(*roots)))

    def invoke(self, files, operation, **args):
        result = files.dispatch("rpc", {"family": "local_skill", "operation": operation, "args": args})
        if result["status"] != 200:
            raise OSError(errno.ENOENT, result["error"]["code"])
        return result["body"]

    def test_disabled_has_no_scanning_and_no_advertised_capability(self):
        self.skill()
        self.assertEqual(0, len(SkillRegistry(parse_settings({})).records))
        rpc = load_client_rpc_registry({})
        self.assertNotIn("local_skill", rpc.capability_map({}))
        files = ClientFiles(self.export, rpc_registry=rpc)
        self.addCleanup(files.close)
        with self.assertRaises(OSError):
            self.invoke(files, "list")
        with self.assertRaises(ValueError):
            parse_settings({"local_extensions": {"enabled": True}})

    def test_skill_index_is_metadata_only_with_hash_and_paging(self):
        folder = self.skill("demo")
        (folder / "references").mkdir()
        (folder / "references" / "help.md").write_text("Reference")
        registry = self.registry()
        listing = registry.list(origin="client", offset=0, limit=20)
        self.assertEqual(1, listing["total"])
        self.assertEqual(0, listing["errors"])
        entry = listing["items"][0]
        self.assertEqual("demo", entry["name"])
        self.assertEqual("client", entry["origin"])
        self.assertNotIn("content", json.dumps(entry))
        self.assertNotIn(str(folder), json.dumps(listing))
        self.assertEqual("Body\n", registry.read("demo", origin="client")["content"].split("---\n")[-1])
        self.assertEqual([], registry.list(origin="client", offset=1)["items"])
        self.assertEqual(64, len(entry["hash"]))

    def test_folded_yaml_metadata_and_dangerous_yaml_are_isolated(self):
        self.skill("one", frontmatter="name: one\ndescription: >\n  Multi-line\n  description.\n")
        self.skill("evil", frontmatter="name: evil\ndescription: !!python/object/apply:os.system ['touch /tmp/openkapsel-bad']\n")
        registry = self.registry()
        self.assertEqual(["one"], sorted(registry.records))
        self.assertEqual("Multi-line description.", registry.records["one"].description)
        self.assertGreaterEqual(registry.errors, 1)

    def test_invalid_yaml_name_and_oversize_are_isolated(self):
        self.skill("good")
        self.skill("broken", frontmatter="description: [unterminated\n")
        self.skill("bad-name", frontmatter="name: INVALID!\ndescription: Bad\n")
        self.skill("huge", body="X" * (MAX_SKILL_BYTES + 1))
        reg = self.registry()
        self.assertEqual(["good"], sorted(reg.records))
        self.assertEqual(3, reg.errors)

    def test_duplicate_name_is_rejected_across_roots(self):
        second = self.base / "other"
        second.mkdir()
        self.skill("demo")
        self.skill("dup", frontmatter="name: demo\ndescription: A duplicate\n", root=second)
        reg = self.registry(self.skills, second)
        self.assertNotIn("demo", reg.records)
        self.assertIn("demo", reg.conflicts)
        self.assertIn("demo", reg.list(origin="client")["conflicts"])
        with self.assertRaises(OSError):
            reg.read("demo", origin="client")

    @unittest.skipIf(os.name == "nt", "POSIX scandir uses dirfds; Windows uses native guard")
    def test_scanner_uses_descriptor_anchored_directory_enumeration(self):
        self.skill()
        original = os.scandir
        observed = []

        def guarded(path):
            observed.append(path)
            return original(path)

        with patch("openkapsel.extensions.local_skills.os.scandir", side_effect=guarded):
            self.assertEqual(["demo"], sorted(self.registry().records))
        self.assertTrue(observed)
        self.assertTrue(all(type(item) is int for item in observed), observed)

    def test_symlink_directories_and_source_are_not_indexed(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "SKILL.md").write_text("---\nname: leak\ndescription: Bad\n---\nSecret")
        try:
            (self.skills / "link").symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("directory symlinks require privilege on this platform")
        folder = self.skills / "symlink-file"
        folder.mkdir()
        (folder / "SKILL.md").symlink_to(outside / "SKILL.md")
        reg = self.registry()
        self.assertEqual({}, dict(reg.records))

    def test_no_path_escape_and_only_whitelisted_text_resources(self):
        folder = self.skill()
        (folder / "references").mkdir()
        (folder / "references" / "safe.md").write_text("safe")
        (folder / "references" / "binary.md").write_bytes(b"binary\x00contents")
        try:
            (folder / "references" / "escape.md").symlink_to(self.base / "secret.md")
        except (OSError, NotImplementedError):
            self.skipTest("file symlinks require privilege on this platform")
        (self.base / "secret.md").write_text("secret")
        reg = self.registry()
        self.assertEqual("safe", reg.resource("demo", "references/safe.md", origin="server")["content"])
        for path in ("../secret.md", "references/../../secret.md", "references//safe.md",
                     "/references/safe.md", "scripts/main.sh", "references/escape.md",
                     "references/binary.md", "references/safe.png", "references\\safe.md"):
            with self.subTest(path=path), self.assertRaises(OSError):
                reg.resource("demo", path, origin="server")

    def test_mutated_or_removed_source_fails_closed_until_restart(self):
        folder = self.skill()
        reg = self.registry()
        old_hash = reg.records["demo"].content_hash
        (folder / "SKILL.md").write_text("---\nname: demo\ndescription: New description\n---\n")
        with self.assertRaises(OSError) as caught:
            reg.read("demo", origin="client")
        self.assertEqual(errno.EAGAIN, caught.exception.errno)
        with self.assertRaises(OSError):
            reg.resource("demo", "references/help.md", origin="client")
        new = self.registry()
        self.assertNotEqual(old_hash, new.records["demo"].content_hash)
        with self.assertRaises(OSError):
            new.read("demo", expected_hash=old_hash, origin="client")
        (folder / "SKILL.md").unlink()
        with self.assertRaises(OSError):
            new.read("demo", origin="client")

    def test_metadata_list_and_resource_are_strictly_bounded(self):
        self.skill()
        reg = self.registry()
        for offset, limit in [(-1, 1), (0, 0), (0, 101), (False, 1), (0, True)]:
            with self.subTest(offset=offset, limit=limit), self.assertRaises(OSError):
                reg.list(offset=offset, limit=limit, origin="client")
        with self.assertRaises(OSError):
            reg.read("missing", origin="client")

    def test_exact_explicit_roots_and_no_implicit_repo_scan(self):
        self.skill()
        not_enabled = SkillRegistry(parse_settings({"local_extensions": {"directories": [str(self.skills)]}}))
        self.assertEqual({}, dict(not_enabled.records))
        for bad in (
            {"enabled": True, "directories": ["relative"]},
            {"enabled": True, "directories": [str(self.skills)] * 2},
            {"enabled": True, "directories": [str(self.skills)], "mcp": {}},
            {"enabled": True, "directories": [str(self.skills)], "scan_on_start": False},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_settings({"local_extensions": bad})

    def test_client_rpc_and_server_local_rpc_are_separate_and_read_only(self):
        client_skill = self.skill()
        server_root = self.base / "server-skills"
        server_root.mkdir()
        self.skill("server-only", root=server_root)
        client_config = self.config()
        client = load_client_rpc_registry(client_config)
        cap = client.capability_map(client_config)
        self.assertEqual({"list", "read", "resource"}, set(cap["local_skill"]["operations"]))
        self.assertTrue(cap["local_skill"]["read_only"])
        self.assertTrue(all(not meta["write"] for meta in cap["local_skill"]["operation_specs"].values()))
        files = ClientFiles(self.export, rpc_registry=client, rpc_capabilities=cap, writable=False)
        self.addCleanup(files.close)
        self.assertEqual("demo", self.invoke(files, "list")["items"][0]["name"])
        self.assertEqual("Body\n", self.invoke(files, "read", name="demo")["content"].split("---\n")[-1])
        server = load_server_rpc_registry(self.config(server_root))
        self.addCleanup(server.close)
        server_cap = server.capability_map({})
        local = LocalClient(server, server_cap)
        session = local.rpc_session(self.export, writable=False)
        self.assertEqual("server-only", session.dispatch_sync("local_skill", "list", {})["body"]["items"][0]["name"])
        self.assertEqual(404, session.dispatch_sync("local_skill", "read", {"name": "demo"})["status"])
        with self.assertRaises(OSError):
            self.invoke(files, "read", name="server-only")
        with self.assertRaises(OSError):
            self.invoke(files, "read", name="demo", bogus=1)

    def test_rpc_staleness_uses_explicit_409_contract(self):
        folder = self.skill()
        settings = self.config()
        rpc = load_client_rpc_registry(settings)
        files = ClientFiles(self.export, rpc_registry=rpc, rpc_capabilities=rpc.capability_map(settings))
        self.addCleanup(files.close)
        (folder / "SKILL.md").write_text(
            "---\nname: demo\ndescription: Changed\n---\n", encoding="utf-8"
        )
        raw = files.dispatch("rpc", {"family": "local_skill", "operation": "read",
                                     "args": {"name": "demo"}})
        self.assertEqual(409, raw["status"])
        self.assertEqual("local_skill_stale", raw["error"]["code"])

    def test_server_configuration_validates_extension_fields(self):
        self.skill()
        config = ServerConfig(root=self.export, local_extensions=self.config()["local_extensions"])
        self.assertEqual(True, config.local_extensions["enabled"])
        for bad in (
            {"enabled": "yes"}, {"enabled": True}, {"directories": [42]},
            {"enabled": True, "directories": [str(self.skills)], "skills": {"load": "execute"}},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ServerConfig(root=self.export, local_extensions=bad)


if __name__ == "__main__":
    unittest.main()
