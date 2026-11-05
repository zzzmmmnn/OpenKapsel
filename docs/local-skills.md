# Local Agent Skills (Phase A)

OpenKapsel can index local Agent Skills on either the Server host or a Mapping
Client. **No MCP server, script, shell, or Python module is started by discovery.**
The feature is disabled by default and never scans the whole workspace or home.

Enable the same configuration section in a Server JSON config or a Client
`client.json` (with host-specific directory paths):

```json
{
  "local_extensions": {
    "enabled": true,
    "scan_on_start": true,
    "directories": ["/absolute/path/to/agent-skills"],
    "skills": {"load": "metadata_only"}
  }
}
```

The directories must be explicitly authorized by the local operator. Each
contains Skill subdirectories with a UTF-8 `SKILL.md` and YAML frontmatter:

```markdown
---
name: example
description: Explain or perform a clearly scoped task.
---

# Example

Instructions are loaded only when `local_skill.read` is called.
```

### Available operations

Use the existing `rpc_call` / REST RPC routing, with family `local_skill`:

- `list({offset?, limit?})`: paginated metadata: id, name, description,
  SHA-256 hash, origin and status, plus generation and bounded error counts.
- `read({name, expected_hash?})`: bounded UTF-8 `SKILL.md` contents after
  rechecking the startup hash.
- `resource({name, path, expected_hash?})`: bounded UTF-8 text beneath the
  named Skill's `references/` or `assets/` directory, with guarded path access.

Server use: `POST /rpc/local_skill/<operation>` or `rpc_call` without
`mapping_id`. Client use: `POST /mapping/<mapping_name>/rpc/local_skill/<operation>`
or `rpc_call` with the exact Mapping name. There is no cross-host fallback:
the `origin` field distinguishes Server/Client, and the mapping target in
the outer RPC call identifies which Client.

### Security and lifecycle

- Scan occurs once per Client/Server startup. This phase does **not**
  implement rescan, file watching, MCP transports, or execution of skills.
- Only regular bounded files are read. The scanner skips symlink directories,
  hidden directories, node_modules and nested Skill assets. Read operations use
  descriptor-anchored access on POSIX and Windows native pinned handles
  to reject path replacement or reparse points.
- Invalid YAML, oversized Skill files and inaccessible roots are isolated as
  scan errors; duplicate Skill names are excluded rather than selected
  nondeterministically.
- Changed/deleted `SKILL.md` content returns a stale-index error until restart;
  matching hashes can be supplied by the caller for an additional guard.
- Scan depth is at most four directories; at most eight configured roots,
  1,024 scan entries per root, 256 indexed Skills, 128 KiB per text file,
  and 100 list entries per RPC.
- `local_skill` operations are read-only RPC operations; they cannot execute
  `scripts/` or relax OpenKapsel's separate Shell/Sandbox/Approval rules.
  The operator must not configure roots containing private credentials.

For a minimal Client installation, install `.[client,local-skills]` to enable
safe YAML parsing. The `server` extra already provides PyYAML. A configured
but unavailable Skill parser is reported
as isolated scan errors, never an implicit plugin import or command execution.
