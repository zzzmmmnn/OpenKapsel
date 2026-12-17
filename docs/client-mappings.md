# Client mappings and execution

[Back to README](../README.md)

## Direction and storage

A Python client exports a local directory over an outbound WebSocket connection. File APIs expose it as a virtual child directory and operate directly over RPC. Native FUSE mounts are optional and are acquired only when a server Shell task or FastAPI application needs a real filesystem path. Neither registration nor provider connection starts a FUSE worker. No client FUSE driver, inbound client port, directory synchronization, or full server-side copy is required. See [RPC-first operation and migration](mapping-rpc-first.md).

Each mapping is independently registered for one workspace and a single child directory name. Multiple mappings may share a workspace. Existing mappings can be reassigned to another active workspace from Administration without changing their mapping ID or provider credential; the provider is disconnected and reconnects at the new virtual path. All caller permissions still apply. Provider tokens are independent of the rotating REST tokens and are stored hashed by the server. Editing or rotating a mapping disconnects the provider. Only one active provider is accepted per mapping.

Mapped content consumes client storage, not the workspace image quota. Server API transfer-size limits still apply. Offline access fails rather than falling back to a local backing directory. Files already cached/opened by application code are not a substitute for reconnecting; old provider handles become stale on reconnection.

## Server setup

Install the declared Python dependencies. RPC-only file operations do not need `/dev/fuse` or a native mount helper. For optional server-side native execution, also install Linux FUSE userspace support (`libfuse2` or the distribution's `libfuse2t64`, plus `fuse3` providing `fusermount`). The service unit allows `/dev/fuse`; do not run the main service as root or enable `allow_other`. Set `mapping_fuse_enabled=false` to prohibit native mounts altogether.

Set `"mappings_enabled": true` in the server configuration and restart the service. The default is false. The existing reverse proxy must forward WebSocket upgrades on the normal application prefix. Caddy's normal `reverse_proxy` handles this; no separate client-facing port is needed.

Open **Administration → Client mappings**, choose the workspace, directory name, writable state, and optional client execution permission. Save the generated client configuration: the provider token is shown only once. The name must not already exist. There is no fixed 16-registration limit. `max_active_mapping_mounts` defaults to 16 and limits concurrently active native FUSE mounts, not registrations or connected providers.

Expand an existing mapping to edit its directory name. Renaming changes only the server mountpoint: the mapping ID, provider credential, client root and recycle store remain unchanged. The provider disconnects and can reconnect with its existing configuration. Stop active transfers/tasks first; open handles and running sandboxes may still refer to the old mount. Existing destination names are never overwritten.

Under the server state directory, `mappings.sqlite3` holds registrations and `file-transfers` holds resumable transfer metadata. `mapping-run` next to Workspace Root holds private broker IPC. With the installed image helper, fixed-command transient `openkapsel-mapping-<id>.service` units run FUSE as the non-root service account in the host mount namespace. This makes mappings visible to both the service and rootless Podman's persistent namespace. The helper accepts only mapping IDs and relative workspace/directory names, not arbitrary commands or mount options. Without a helper, development-mode mounts stay in the server's own namespace; persistent Podman namespaces may not see them.

## Python client installation

Use Python **3.10 or later**. From an OpenKapsel source checkout, use the
idempotent Client environment builder (Linux and macOS):

```sh
python3 scripts/setup_client_venv.py
.venv/bin/python -m openkapsel.client --config /path/to/client.json
```

On Windows (PowerShell):

```powershell
py -3 scripts\setup_client_venv.py
.\.venv\Scripts\python.exe -m openkapsel.client --config C:\path\to\client.json
```

The setup script detects Linux, macOS or Windows, creates `.venv` if absent,
then checks the current checkout for all three Client dependency groups:
client, data-rpc, and ssh-rpc, plus any shared base requirements. These
provide mapping WebSocket/proxy support, Linux/Windows file monitoring,
structured/tabular formats, and SSH RPC. The Server extra is not installed:
the Client needs neither Server scientific packages nor its HTTP framework.
The script checks transitive dependencies, installs only missing/incompatible
packages, and installs the local editable checkout only when needed.

For minimal Client installation without optional RPC plugins:

```sh
python3 -m pip install -e '.[client]'
```

For all bundled Client RPC features:

```sh
python3 -m pip install -e '.[client,data-rpc,ssh-rpc]'
```

Use `python3 scripts/setup_client_venv.py --check` (or `py -3` on Windows)
to report missing packages without making changes; it exits nonzero if the
environment needs repair. The optional `--venv /custom/path` changes the
venv location. An existing directory that is not a healthy Python venv is
**never overwritten automatically**. Dependency installation uses pip and
therefore needs access to a configured package index or cached wheels.

This script installs **Python dependencies only**. Windows does not require
Node.js/npm or an external sandbox runtime. With `job_sandbox`, Windows Shell
uses guarded literal file commands and explicit approval for other commands.
Without it, enabled writable Clients run native Shell directly.

A minimal manual installation with only `websocket-client` and
`python-socks` can still be used for basic Client connection where the
optional RPC functionality is not required; the automated script deliberately
installs the complete set by default.

On Linux, the optional native filename index uses recursive inotify watches.
A large directory tree may exhaust the per-user `fs.inotify.max_user_watches`
quota. When watcher setup fails, filename searches fall back to recursive
filesystem scanning; functionality is preserved, but searches may be slower.
Check the current limit with `cat /proc/sys/fs/inotify/max_user_watches`.
For large exports, an administrator may raise it temporarily with
`sudo sysctl -w fs.inotify.max_user_watches=524288`. To persist the setting,
add `fs.inotify.max_user_watches=524288` to a configuration file under
`/etc/sysctl.d/` and load it with `sudo sysctl --system`.
The quota is shared by processes running under the same Linux user.

Treat the client configuration as secret-bearing control-plane input: it contains the mapping token and may also contain SSH passwords, key passphrases, or paths to private keys. The selected `--config` file **must be outside the exported mapping root**; the client refuses to start otherwise. Keep it outside source control as well, and on POSIX systems use mode `0600`. This prevents ordinary mapping files, recursive search/tree/manifest operations, Archive/Git RPC snapshots, and sandboxed Shell tasks from treating the active configuration as workspace data. The file-provider layer also treats protected configuration paths as nonexistent as defense in depth. When SSH profiles are configured and `allow_exec=true` without `job_sandbox`, the client warns that native Shell commands use the Client OS account and can access the configuration or referenced SSH key files.

The client opens the selected configuration once and holds an exclusive process-lifetime lock. On Windows it opens the file with kernel-enforced share mode `0`, so while the client holds the handle other processes cannot newly open that path for read, write, or delete/rename access; if another process already has an incompatible handle open, client startup fails. On POSIX the lock uses advisory `flock`. A second client cannot start with the same locked file. If an automatic source reload re-execs the client, the original configuration SHA-256 is carried across the exec and verified before the new process parses the file; a changed or replaced configuration fails closed instead of being loaded. POSIX advisory locking cannot stop an arbitrary same-user process that ignores it, so the digest check remains the security boundary for automatic re-exec there. On Windows, a source reload starts a successor Python process and then releases the predecessor's exclusive configuration lock. The digest-pinned successor retries opening that lock for at most 15 seconds; ordinary second-instance startup never retries. If the Windows successor cannot be launched, the existing Client stays alive and retries later instead of exiting. A fresh operator/service restart after the old client has exited intentionally reads the current file again.

```json
{
  "url": "wss://host.example/kapsel/mapping-connect/<MAPPING_ID>",
  "token": "<MAPPING_TOKEN>",
  "root": "/path/to/local/project",
  "writable": true,
  "allow_exec": false,
  "auto_reload": true,
  "auto_git_pull": false,
  "transport_timeout_seconds": 60,
  "rpc": {
    "git": true,
    "archive": true
  },
  "rpc_plugins": {},
  "proxy": "socks5://127.0.0.1:1080"
}
```

Supported proxy schemes are `http`, `https`, `socks4`, `socks4a`, `socks5`, and `socks5h`. Use the `a`/`h` variants for proxy-side DNS. Optional proxy credentials use URL userinfo. Every configured proxy first establishes a target-specific TCP tunnel before the WebSocket handshake. An `https://` proxy uses TLS plus HTTP CONNECT; for the normal `wss://` mapping URL the client then establishes the target TLS session inside that encrypted proxy tunnel (TLS-in-TLS). Both the HTTPS proxy certificate and the mapping server certificate use normal system trust and hostname verification. A proxy connection failure never falls back to direct access, and proxied WebSocket redirects are rejected rather than retried outside the pre-established target tunnel. `transport_timeout_seconds` defaults to 60 seconds and controls client WebSocket connect/receive tolerance. The server separately waits up to `mapping_rpc_timeout_seconds` (90 seconds by default) for one RPC reply. An RPC timeout ends only that request: the provider connection, heartbeat and other pending RPCs remain active, and late replies for the timed-out request are discarded. Mutation timeouts remain ambiguous and are never replayed automatically. Use `--once` to disable automatic reconnection during diagnostics.

### Concurrent client RPC

The client receives requests independently of their execution and runs up to 32
RPC workers per process, including workers still finishing after a reconnect.
Replies are matched by request ID and may arrive out of order. SSH operations
use their own connection/channel synchronization and do not hold the local file
provider lock, so a slow SSH request does not block local file RPC or task polling.
Local file operations and other synchronous plugins retain their filesystem lock
for handle/seek and mutation safety. Requests beyond the worker limit fail with
`EBUSY`; there is no unbounded request queue.

Disconnect invalidates the session immediately without waiting for blocked RPC
workers. Late replies are discarded, pending local operations do not start after
session invalidation, and file handles belong only to their original session.
Already-started operations may complete after disconnect; uncertain mutations
must not be automatically replayed. Background tasks and the SSH connection pool
remain process-scoped. Optional source reload waits for active RPC workers as
well as running background tasks.

### Version handshake and local source reload

Mapping client 1.62.0+ keeps provider authentication in the HTTP WebSocket Upgrade. Once that Bearer credential succeeds, the server sends the first application frame with the mapping handshake version, full server version, a 44-character SHA-256/Base64 server source fingerprint, the minimum compatible client version, and a 30-second client-hello deadline. The provider is not online and cannot serve file/RPC/task traffic until it replies with a valid `client_hello` containing its full client version, its own 44-character client source fingerprint, and the existing capability document. The server then sends `ready`. There is no silent fallback to the old client-first hello.

Server and client fingerprints are separate deterministic change detectors. Shared protocol files affect both fingerprints; side-specific files affect only their corresponding fingerprint. Fingerprints hash an ordered, explicit source manifest using raw file bytes and the manifest itself. Fingerprint equality is not a compatibility requirement: compatibility is governed by the mapping handshake version, `minimum_client_version`, and the existing RPC/capability versions.

`auto_reload` is optional. When `auto_reload=true` and `source_root` is omitted, the client uses the OpenKapsel project root that contains the currently running source modules; it does not use the process working directory. `source_root` remains an optional absolute-path override for advanced setups that want to reload into a different trusted checkout. The client never scans arbitrary directories and never imports candidate source just to inspect it; it reads the release version, mapping handshake version, and fingerprint as data. When a reload is selected, the process is replaced and the selected source root is inserted ahead of the current working directory/import path.

Optional `auto_git_pull=true` requires `auto_reload=true` and a trusted local
Git **worktree root** (the running project checkout by default, or explicit
`source_root`). The Client itself runs `git pull --ff-only` with submodule
recursion disabled before any automatic source re-exec. It uses the Client OS
user's Git credentials, Git configuration and network access; it does not
reuse the Mapping Server's network or credential policies. Git needs an
upstream tracking branch and a clean, fast-forwardable checkout. The option
is disabled by default.

Git runs on a background thread. On failure (including offline, dirty or
diverged checkout, missing Git, or an authentication error), it **retries
every 30 seconds without closing or interrupting a compatible, already READY
Mapping connection**. RPC, tasks and heartbeats continue normally. After
the first successful pull the Client rechecks the source fingerprint and
handshake/release compatibility. If compatible updated source exists, normal
reload starts, after waiting for active tasks to drain. Successful pulls
without a change to Client source do not cause pointless restarts. With
`auto_git_pull=true`, the normal once-per-24-hour source refresh can also
discover updates from Git even when files have not been manually changed.
When a new Server requires an incompatible protocol/version, the old Client
cannot become READY while waiting for Git, but Git still retries in the
background until a usable source becomes available.

Before the first READY session, a client whose mapping handshake version differs from the server requirement, or whose release is below the server minimum, checks that local source. If a changed local source satisfies both the required handshake version and minimum release it reloads; otherwise required-upgrade retries use delays of 0, 60, 120, then 300 seconds for the fourth and later attempts. Ordinary network reconnect failures do not advance this backoff. Ordinary provider reconnects use a separate consecutive-disconnect backoff of 1, 3, 5, 10, then 20 seconds for the fifth and later disconnects. Receiving a valid READY resets that disconnect counter, so the next disconnect again retries after one second.

After a successful READY session, reconnect compares the newly received server fingerprint with the last successful server fingerprint. A changed server fingerprint triggers an immediate local-source check. Even when the server fingerprint is unchanged, a disconnect triggers the same check when at least 24 hours have elapsed since the process last loaded/reloaded code. A changed compatible local client fingerprint reloads immediately. Optional reload is deferred while client-local tasks are still running; normal transport reconnects continue preserving the in-memory task runtime. A client below the server minimum never becomes READY merely to preserve tasks.

Reload state is stored atomically beside the client config as `<client.json>.state.json` with restrictive permissions. The successful server fingerprint is recorded only after READY, never just after seeing `server_hello`.

If local DNS returns a proxy's synthetic address (for example an address from `198.18.0.0/15`), use `socks5h` instead of `socks5`; this still uses SOCKS5, but sends the hostname to the proxy for resolution.

## Files, recycling, and transfers

Use normal file APIs and client RPC for mapped paths; explicit server Shell and FastAPI execution acquire native views only when needed. `GET /mapping` reports online state, writable state, client capabilities, mount state, and native mount reference counts. Mapping roots cannot be moved or deleted through file APIs; detach them through administration.

Updated clients advertise a generic `capabilities.rpc` map. Core file RPC is
always enabled and reports `available`; its version and supported operations
are still negotiated. Plugin families are advertised only when they are enabled
and their runtime probe succeeds. A disabled family, or an enabled family whose
dependency/runtime is unavailable, is omitted from `capabilities.rpc`; the
server therefore treats it as not advertised. The client configuration can override a built-in plugin with either the boolean
shorthand `rpc.<family>: true|false` or the expanded form
`rpc.<family>: {"enabled": true|false, "config": {...}}`. The `config` object is
passed only to that plugin's `probe(config)` hook. The removed `rpc.file` key is
rejected: delete it from older client configurations before starting the updated
client. Read/write restrictions remain controlled by the caller token, mapping
permissions, and client `writable` setting.

Local Skill discovery is available through the fixed `local_skill` RPC family
when explicitly enabled with `local_extensions`. See
[Local Skills](local-skills.md) for scanning and configuration. Skills never
execute automatically, and discovery is independent of existing `rpc_plugins`.

Built-in `git`, `archive`, `file_search`, `structured`, and `tabular`
families are enabled by default. `ssh` is opt-in and requires
`rpc.ssh: true`. Git is omitted when the local Git executable is missing;
`file_search` is omitted when the platform index backend is unavailable.
Mapping clients advertise RPC capabilities only through `capabilities.rpc`.

Git and Archive are client RPC plugins rather than branches hard-coded into the
filesystem provider. Built-in plugins are registered explicitly by the client.
Additional installed packages can be loaded from the `rpc_plugins` object. Each
key is a `module:object` import spec and each value uses the same boolean or
`{"enabled": ..., "config": {...}}` form as `rpc`. A false entry is not imported;
an enabled entry is imported and its `config` object is passed to
`probe(config)`. Third-party activation/configuration lives entirely under
`rpc_plugins`; do not repeat the plugin family under `rpc`. The object must expose
a bounded family name, version, family `description`, an `operations` mapping,
`probe(config)`, and `dispatch(files, operation, args)`. Every operation declares
`{description, input_schema, write}`; `write` defaults to `false` and is the
authoritative mutation declaration for that operation. `input_schema` is a
bounded JSON object schema. The client publishes both the compatible
operation-name list and the full `operation_specs` metadata in
`GET /mapping`. A derived family `read_only` value remains only for
rolling-upgrade compatibility. Loading is opt-in: merely installing a Python
package does not execute its plugin code.

Dynamic operations use the same family/operation shape on both execution hosts.
For a mapping, inspect `GET /mapping` and call
`POST /mapping/<mapping_name>/rpc/<family>/<operation>`; legacy mapping IDs remain accepted for compatibility. For a server-workspace family,
call `POST /rpc/<family>/<operation>`. MCP uses one `rpc_call` tool: provide
`mapping_id` for client execution or omit it for server execution. Each operation
publishes `write` and `execution`. The registry default is `execution=sync` for
reads and `execution=task` for writes, although plugins may declare either mode
explicitly. `sync` returns the result directly. `task` returns HTTP 202 and a
normal task ID: Mapping RPC tasks retain their existing `client.<mapping_id>.<task_id>` format, and Server RPC tasks retain the original `task_...` ID. Only Shell jobs use `&a1B2&` (with the Mapping prefix for client-side Shell). Poll `/task/get/<id>` or `/task/output/<id>`, and use the ordinary interrupt/kill task controls. Mapping RPC tasks survive WebSocket reconnects only while the Client process remains alive; they are not routed through Job Manager and do not survive Client exit. A selected target never falls back to the other host after an error.

For `write=false`, read permission is sufficient and no Plan Context is
required. For `write=true`, the caller needs the control credential, token write
permission, and `plan_id`, `taskname`, and `message`; mapped writes additionally
require that mapping to be enabled with `writable=true`. Task operations accept
optional `timeout_seconds` with the pre-existing RPC task validation and Client-local `max_seconds` policy. Shell alone defaults to 120 seconds on both Server and Mapping Client; explicitly specified positive finite Shell timeouts have no upper bound (e.g. `1e9`). Mapping Shell with `timeout_seconds` omitted/null or at most 120 seconds runs in the Client (in-memory output, Client process lifetime). Only Mapping Shell with an explicit timeout **greater than 120 seconds** uses Job Manager (128 global/8 per Mapping by default); RPC tasks keep their Client/Server task engines, lifecycle, limits, and original IDs. Client-configured third-party RPC plugins execute in the Client process, not the Manager, and remain trusted local code; only registered server RPC families execute against the server workspace.

The file family currently uses version `3` and advertises its supported
operations. The server automatically sends one complete file operation over the
existing WebSocket when all its paths belong to the same mapping and the
operation is available. The client performs filesystem work locally and returns
the normal REST response. For example, SHA-256 calculation sends back the digest
rather than transferring the file to the server, and directory listing returns
metadata in one RPC.

The file RPC path supports list, stat/hash, text read (including byte offsets),
tree, search, text write, replace, mkdir, same-mapping move, recoverable delete,
and same-mapping manifest/replace/delete batches. Multi-file reads, filtered
search and recursive manifests require the corresponding client capabilities;
text codecs and exact newline preservation require file RPC version 3. Transactional multi-file mutation and dedicated large-file range read/equal-length replace require file RPC version 4.

Binary downloads, static Web Preview, direct uploads, resumable upload commits,
cross-root copies/moves and mixed-root batches use a
common guarded local/RPC backend. Root listings merge registered mappings without
opening native mountpoints or contacting providers. A root search, tree, or
recursive manifest sends one coarse query per visited mapping, with the remaining
depth and result/node budget. Search filtering and SHA-256 calculation stay on
the client; the server merges results rather than downloading remote files.
Search globs remain relative to the original request root. Slash-containing
globs across a mapping boundary require the client's `file_stream.search_prefix`
capability; older clients return an upgrade error rather than ignoring filters.
Search reports failed mappings in `unavailable_mappings` and sets `truncated=true`;
tree/recursive manifest entries use `is_mapping`, `mapping_id`, `unavailable`,
and `error`. In both cases successful local/other-mapping results remain usable.
Traversal crosses a mapping boundary through RPC;
an unavailable mapping remains identified rather than appearing as an empty
ordinary directory. Direct streaming clients advertise `file_stream.version=1`
and provide descriptor metadata, including device/inode identity and nanosecond
timestamps. Upgrade clients before using these paths with an RPC-first server.

File RPC is not a FUSE optimization anymore: unsupported client operations
return a capability error, and oversized requests return an explicit size error.
Legacy clients advertising disabled file RPC are still rejected, not overridden.
No ordinary file request mounts FUSE or silently accesses an existing native view.
RPC messages remain bounded to 1 MiB; raw file streams use bounded chunks. An
oversized response returns `mapping_response_too_large` (413): use a smaller page,
read limit, tree depth, or batch, or a binary transfer for large content.

A timeout or disconnect after dispatch is never automatically replayed. Inspect
the affected paths before retrying a mutation with an unknown result. This also
applies to an oversized response with `mutation_may_have_completed: true`.
Streams remain bound to one provider generation; reconnecting invalidates old
handles instead of redirecting in-progress I/O to a replacement provider.
Client path guards, protected internal directories, and mapping/client write
restrictions still apply. Unmounted backing directories are inaccessible.

Git RPC family `git` version `2` offers `status`, `diff`, `diff_stat`, `log`,
`show`, `ls_files`, `branch`, `blame`, `tag`, and `stash` as
`write=false, execution=sync` queries against the original repository.
`branch`, `tag`, and `stash` list local Git state, and `blame` attributes a file.
MCP exposes all operations via the generic `rpc_call` tool. Writes `add`,
`commit`, `restore`, `checkout`, `branch_create`, `branch_delete`, `tag_create`,
`tag_delete`, `stash_push`, `stash_apply`, `stash_pop`, `stash_drop`, `fetch`,
`pull`, `push`, and `clone` use `write=true, execution=task`; provide `mapping_id` for a mapping or omit it to
run against the server workspace. Git RPC tasks do not require Shell or client
`allow_exec`. Mutations require write permission and Plan Context; mapped writes
also require a writable mapping. For Git `fetch`/`pull`/`push`/`clone`,
**Server-hosted Git uses the Server Token network policy; Mapping Git uses its
own Client `job_sandbox.network` policy** instead (never the Server Token's
network setting). Configured Mapping modes are `none` (deny),
`domain_allowlist` (validate HTTPS destination hostname), and `full`;
without `job_sandbox`, Mapping Git uses normal Client host networking.
Git RPC tasks run in the Client RPC engine, not the Shell Job Manager, so
this is a validated HTTPS remote policy, **not an OS network sandbox**.
Git RPC uses the host's existing system and user Git configuration, including
its credential helpers on macOS, Linux and Windows, without choosing an
OS-specific helper or requiring Git Credential Manager. AI-writable repository
Git metadata is parsed using Git's own config parser: benign sections and
operator-compatible settings no longer fail solely on their names, but
AI-writable repository entries that launch arbitrary helpers or rewrite URLs
remain denied. Git read-only queries honor the operator's system/user global
ignore and attributes files; repository-supplied executable filters stay
disabled. Hooks and signing are disabled by explicit command options. Terminal prompts
are disabled (`GIT_TERMINAL_PROMPT=0`) and GCM, if configured by the operator,
uses `GCM_INTERACTIVE=never`. Native OS keychain helpers control any system
prompts themselves. HTTPS redirects are disabled and the requested network
URL is validated against the token's policy. Push sends only the selected
branch's HEAD without force or tags, and never follows an unvalidated
`pushurl`. Git RPC rejects linked worktrees,
alternate object stores, unsafe Git metadata/configuration, arbitrary Git
hooks/signing/helper commands, and private `.openkapsel` paths. Host Git is required on the selected execution
host. There is no fallback from one selected host to the other. See
[Git inspection](shell-and-mcp.md#git-inspection) for read limits and layouts.

Archive RPC family `archive` version `1` keeps `list` and `read`
as `write=false, execution=sync` previews and adds `create` and `extract`
as `write=true, execution=task`. Create writes to a private
`.openkapsel/rpc-tasks` temporary file, fsyncs it, then renames it into the
requested destination only after success. Extract writes into a private temporary
directory and renames that directory into a previously absent destination only
after every member succeeds. Cancellation/failure removes the temporary artifact,
so a provider disconnect never exposes a half-written final archive or extraction
tree. Links/reparse points/special source or archive members are rejected.
Listing is capped at 100000 entries, one member preview at 256 KiB, and preview
offset at 16 MiB. Supported formats come from the current Python standard library:
normally `.zip`, `.tar`, `.tar.gz`/`.tgz`,
`.tar.bz2`/`.tbz2`, `.tar.xz`/`.txz`, and where available
`.tar.zst`/`.tzst`. Archive keeps the generic RPC appearance: use the advertised
family/operation schema for list/read/create/extract. In MCP, provide `mapping_id`
for a mapped archive or omit it for the server workspace; REST uses the matching
mapping RPC endpoint or `/rpc/archive/<operation>`. No archive-specific MCP tools
are added.

API deletion moves files to `.openkapsel/recycle` on the client. Recycle list/restore use `root=.` for the ordinary workspace or the mapping directory name for a client recycle store. Raw Shell deletion is still direct deletion. Symlinks, Windows reparse points, and special files are not exported in this version. POSIX `chmod` is unsupported on Windows; filesystem case sensitivity remains that of the client. Full distributed file-lock semantics are not promised.

`POST /fs/write/copy` starts a verified, resumable copy. `fs/move` between different roots uses verified copy followed by source recycling. Both return 202 with a transfer ID; poll `/fs/transfer/<id>` and use POST `/fs/transfer/cancel/<id>` or `/fs/transfer/resume/<id>` with mutation Context. A move is not atomic. `copied_source_retained` means the destination exists but the source still needs attention. Publication never silently overwrites an existing destination. Cancellation retains partial data on the destination for resumption, so it still consumes client/destination space.

## Client execution policy

### Client sandbox configuration (Linux/macOS; Windows approval-only)

The presence of `job_sandbox` (including an empty `{}`) enables Client-controlled
sandbox policy. Omitting the field disables Client sandboxing.
On Linux/macOS, configured `job_sandbox` selects Bubblewrap or Seatbelt for Mapping
Shell. Do not set `type` manually: the Client derives and validates it.
On **Windows**, the same `job_sandbox.paths` entries inform the guarded
PowerShell file-command interpreter but **no OS sandbox is started**.
Approved Windows Shell commands run with the Client's OS-user rights.

```json
{
  "url": "wss://host.example/kapsel/mapping-connect/<MAPPING_ID>",
  "token": "<MAPPING_TOKEN>",
  "root": "/home/me/project",
  "writable": true,
  "allow_exec": true,
  "job_sandbox": {
    "paths": [
      {"path": "/home/me/reference", "access": "r"},
      {"path": "/home/me/outputs", "access": "rw"},
      {"path": "/home/me/outputs/.openkapsel", "access": "deny"},
      {"path": "/home/me/outputs/secret.json", "access": "deny"}
    ],
    "network": {
      "mode": "domain_allowlist",
      "domains": ["github.com", ".githubusercontent.com"]
    }
  }
}
```

The exported Mapping root is always included; its write permission follows
`writable`. Extra `job_sandbox.paths` entries use `rw`, `ro` (alias `r`),
`protect` or `deny`. **The most-specific matching path wins**, independent of
configuration order; a child `rw` may override parent `ro` or `protect`.
Absolute `deny` at any ancestor cannot be overridden by child rules or
File Approval. Otherwise deepest path wins, with same-path priority
`deny > protect > ro > rw`. `protect` blocks ordinary reads/writes but can
be independently approved for itself or a narrower child. Broad ancestor
approvals never unlock nested `protect`.

Configured `deny` rules restrict sandboxed Shell and File API operations
(including File Approval), but do **not** prevent an explicitly approved
unsandboxed Shell. The approved host process uses the Client OS account's
permissions and can access paths blocked by sandbox `deny`; its starting
`cwd` and the Mapping/caller authorization still require validation.
Up to 32 rules are supported. Invalid or nonexistent paths fail closed.
Client configuration and `.openkapsel` / `.openkapsel-*` private metadata are denied, including mixed-case spellings such as `.OpenKapsel` on case-insensitive filesystems. The check rejects these spellings on every platform before filesystem traversal.
Extra `ro`/`rw` paths are shared Shell and File policy: File API requests that
explicitly select the Mapping with `target=<mapping ID or name>` can read
(and, for `rw`, write) those external scopes without browser approval. See
[Client-configured external File access](client-configured-file-paths.md).

On Linux/macOS, `job_sandbox.network.mode` accepts `none` (default),
`full` or `domain_allowlist`; for the last option the Manager uses a
domain-filtering proxy. With native sandboxing configured, **every Shell
job**, including short ones, is managed in the sandbox; a failed sandbox
start never falls back to unrestricted execution. Linux needs Bubblewrap
(and RootlessKit where applicable); macOS uses `/usr/bin/sandbox-exec`.

On Windows, path rules are enforced only for recognized literal PowerShell
commands, within the Mapping export or a configured external `ro`/`rw`
scope. Paths outside those scopes are refused. The `network` configuration is validated
but **not enforced** on approved native Windows Shell processes. There is no
OS network or filesystem sandbox for approved commands; unrecognized
commands require `shell.request_approval`. Async RPC and SSH are separate
capabilities not constrained by Shell sandbox settings.

See [Job Manager sandbox](job-manager-sandbox.md) for native Linux/macOS
isolation and the Manager IPC contract.

### Windows approval-only Shell mode

With `job_sandbox` configured on Windows, OpenKapsel does not start an OS
sandbox for Mapping Shell jobs. The Client interprets a small, literal-only set of PowerShell
filesystem commands directly using the same guarded file provider as File RPC.
It does **not** invoke PowerShell for these commands. Supported aliases include:

- `Get-Location`/`pwd`, `Get-ChildItem`/`ls`/`dir`, `Get-Item`,
  `Get-Content`/`cat`/`type`, and `Test-Path`.
- `Set-Content -LiteralPath <path> -Value <literal>`,
  `Add-Content -LiteralPath <path> -Value <literal>`,
  `New-Item -ItemType Directory -LiteralPath <path>`,
  and `Remove-Item -LiteralPath <file>`.

No pipelines, variables, wildcards, command substitutions, semicolons,
redirection, optional switches, recursive deletion, or scripts are recognized.
Known file commands whose paths fall outside the Mapping export and the
configured external scopes, target a protected/reparse path, or violate
`ro`/`deny` are refused. In-scope reads
require token read permission; writes require token write permission and an
enabled writable Mapping. The token must also allow Shell invocation. Unknown
Shell commands require explicit `shell.request_approval` and then
`approved=true`; otherwise they are rejected. Approved commands execute with
the Client's full Windows OS-user rights and **are not sandboxed**. The
`job_sandbox.network` policy does not restrict approved native processes.
This is an application-level command allowlist, **not** an OS sandbox.

Linux/macOS retain their configured Sandbox backends.

Execution requires server caller Shell/write permissions, a writable mapping with client execution enabled, and client-local `allow_exec: true`. `job_sandbox` alone determines Client sandbox activation: when present, Linux/macOS use their native Job Manager sandbox, and Windows uses guarded commands/approval without OS sandboxing; when absent, all three platforms execute natively as the Client OS user without temporary Shell approval. No Podman installation is required for Client Shell. Mapping Shell defaults to 120 seconds. Without `job_sandbox`, jobs at or below 120 seconds run directly in ClientRuntime; longer jobs use the shared Job Manager. With `job_sandbox`, **all** Linux/macOS Shell jobs run in Manager, with a limit of 128 total and 8 per Mapping by default ID. Explicit finite positive Shell timeouts have no upper bound. `limits.max_seconds` limits asynchronous RPC tasks, not Shell jobs.

To run unrestricted native Shell tasks on Linux/macOS/Windows, omit `job_sandbox` entirely.
Client-local `allow_exec: true` and `writable: true` are required; with
`allow_exec: true`, `writable: false` and no `job_sandbox`, the Client refuses
to start. The top-level `backend`, `image` and `network` keys are legacy and
have no effect.
Windows native commands use `cmd.exe /d /s /c`; invoke PowerShell explicitly
when PowerShell syntax is needed. Both Server and Client must be updated and
the Client reconnected so Server sees `execution.approval_required: false`.
Older Windows Clients retain their approval requirement.
Such tasks inherit the Client OS account's permissions: `cwd`, Mapping read/write
configuration and legacy `network` values do not confine a native process.
The Client warns at startup. An explicitly approved unsandboxed Shell inherits
the host user's normal environment (including HOME and SSH_AUTH_SOCK) for both
short and long jobs; sandboxed jobs still receive their restricted environment.
A configured `job_sandbox` never falls back to native execution after a sandbox launch failure.

The unified `POST /shell/exec` entry defaults to `target=auto`: a workspace-relative mapped `cwd` selects client execution. Set `target=server` to execute on the server or `target=client` to require a mapping. This requires client 1.60.0+ (`execution.shell_command`); offline/denied/older clients never cause server fallback. Use its returned task ID with ordinary `/task/*` APIs. See [execution placement](shell-and-mcp.md#execution-placement) for platform, input, output, and timeout details.

There is no mapping-specific public task or argv API. Client execution starts through the unified `/shell/exec` interface and its returned ID is controlled through ordinary `/task/*` routes. Client Shell output combines stdout/stderr. For legacy short Shell (≤120 seconds, without `job_sandbox`), output remains in the Client's existing 2 MiB memory buffer. Manager-owned jobs (all when `job_sandbox` is enabled, otherwise >120 seconds) append output to a bounded 64 MiB disk spool; clients read it incrementally as base64 and advancing the read offset reclaims acknowledged bytes. Stdin is likewise queued on disk and reclaimed as the child consumes it. Stdin accepts bounded chunks. Interrupt and force-kill are supported; native POSIX tasks use process groups and Windows uses process-tree termination. These are lifecycle controls, not sandbox boundaries, and deliberately detached native processes are outside the guarantee.

### Persistent Mapping Shell Job Manager

Long Mapping Shell jobs (explicit timeout >120 seconds) run in one **per-OS-user shared on-demand Job Manager process**, independently of ClientRuntime. With native `job_sandbox` configured, short Shell jobs run in the same Manager too. Otherwise, short Shell jobs (≤120 seconds) remain in ClientRuntime and stop when Client exits. Listing or querying Manager-owned jobs can start the singleton manager if required. Linux/macOS use `multiprocessing.connection` AF_UNIX and Windows uses AF_PIPE Named Pipes. Both transports use `authkey=None` only to disable `multiprocessing.connection`'s built-in authentication. Before dispatching any RPC, Client and Manager instead perform a bounded, mutual HMAC-SHA256 challenge-response using a private, per-Manager 32-byte `ipc.key`. IPC payloads are length-bounded JSON byte messages (`send_bytes/recv_bytes`, not pickle); a peer that fails authentication cannot access Manager operations. The manager stores jobs in SQLite and stdin/stdout in private disk spools outside every Mapping export. If its default per-user state directory lies inside an exported root, Client startup refuses that unsafe arrangement; set `OPENKAPSEL_JOB_MANAGER_HOME` to a private directory outside all exports. Podman bind-mount mask files also live in Manager-owned private state until their Jobs exit, rather than disappearing when the initiating Client closes. It terminates its long-running jobs only on explicit interrupt/kill, expiration, or explicit manager shutdown, not when the Mapping Client reconnects, exits, reloads, or starts again.

The Client URL's final 24-character `mapping_id` is the **partition key** for all Jobs. The Client obtains it once from its fixed Mapping URL; Server callers cannot supply or override it through Job operation arguments. The Manager uses only `(mapping_id, job_id)` to select records and spool files, without any Mapping Token, credential hash, initial owner registration, or token rotation. Public `&a1B2&` IDs are scoped to one Mapping, so separate Mappings may have identical Job IDs without mixing their records. Changing a Client's Server Mapping Token does not affect existing Manager Jobs. IPC peers possessing the private Manager authentication key are trusted across Mapping partitions; the Manager's Mapping key is a routing/indexing field, **not an access-control credential**.

The Manager has a global safety ceiling of **128** running long Shell jobs, with **8** per Mapping by default (configurable as `limits.max_jobs`, 1–128); short Client-owned Shell jobs use the Client's original local task limits. Job IDs are six-character `&a1B2&` references: four randomly selected case-sensitive ASCII letters/digits between ampersands. The Server prefixes mapped IDs as `client.<mapping_id>.&a1B2&`; normal `/task/*` and MCP task APIs remain available. Duplicate starts with an already-owned ID return the existing job; do not replay a failed start with a different ID without checking `task_list`.

Output is retained on disk in bounded 64 MiB spools per job. Advancing the offset confirms receipt, allowing the manager to discard the consumed prefix; output lost to quota is reported as truncated/a gap. The manager may remove old completed, read-through jobs after one hour or when more than four retained records exist. Manager shutdown is **graceful by default**: `python -m openkapsel.job_manager --stop` exits only when no active jobs remain. Otherwise it keeps running and returns JSON `{ "stopping": false, "jobs": [...] }` listing the active jobs and their Mapping IDs, with exit status 2. `--stop --force` kills **all** running Manager jobs across all Mappings before shutdown; their final exit state is saved. After exit the next long-job Client request may start a new singleton. On startup, the Manager discards the obsolete `auth.key` file and SQLite
`owners` table from earlier versions, while maintaining an independent
private `ipc.key` for authenticated IPC (including same-UID local Clients).
A previously running, unauthenticated Manager must be stopped with the
previous Client version before upgrading to this protocol. If **the Manager itself** crashes or restarts, its SQLite records and output survive, but still-running child processes and anonymous stdin/stdout pipes are not reattached; they are marked interrupted. No Client configuration is registered with or sent ahead of time to Job Manager. On each Shell invocation, the Client sends its fixed Mapping URL key together with only that command's prepared process parameters. Both synchronous and asynchronous RPC always remain outside Manager.

To request shutdown through the Client CLI, run `python -m openkapsel.client --config /path/to/client.json --stop-manager` (or append `--force`). The configuration file is mandatory and is held by the existing exclusive `ClientConfigLock` during the command. If another Client instance already owns **that same configuration**, the command refuses to run; stop that Client first. The Manager is per **OS user**, not per Client config: forcing shutdown affects jobs from other Mapping configurations too. The stop command never launches an absent Manager. The Client only reads and locks the specified config; it does not connect to the Mapping Server while requesting the Manager stop. The configuration lock also prevents two ordinary Client processes from running simultaneously with the same config.

The Job Manager `task_start` IPC accepts an optional `sandbox` **JSON string**.
Omission or `"{\"type\":\"current_user\"}"` selects
OS-user execution in the Manager. With `job_sandbox` configured, Client supplies a
validated JSON string with native `type`, exported `root`, root `writable`,
extra `allowed_paths`, name-pattern `pattern_rules`, `hidden_paths`,
`network_mode`, and normalized `allowed_domains`. The Manager validates these again and rejects unsupported
sandboxes; it never falls back silently.

Native Job Manager sandboxing covers Linux Bubblewrap and macOS Seatbelt.
With `job_sandbox` configured, Windows uses guarded literal commands or explicit approval.

Client JSON example (merge this fragment into the existing config, keeping URL, token and root):

```json
{
  "allow_exec": true,
  "writable": true,
  "limits": {"max_tasks": 16, "max_jobs": 32}
}
```

Restart the Client to load new limits. The shared Job Manager uses a global
128-process ceiling separately for ordinary and detached jobs; each Mapping
uses its own configured max_jobs limit in both pools.

Local resource limits can be set in `limits`: `memory_mb`, `processes`, and `cpus`. They are **not** forwarded to the Job Manager: native Bubblewrap jobs use fixed Manager limits (64 processes, 256 MiB), and Seatbelt has no per-job resource quota. `max_tasks` (1–64, default 4) limits Client-owned tasks. `max_jobs` (1–128, default 8) limits concurrently running regular or detached Manager Shell jobs per Mapping; Manager also enforces a fixed global ceiling of 128 in each pool. `max_seconds` (1–86400, default 600) continues to limit Client-owned asynchronous RPC tasks; it does not restrict Shell. The Job Manager alone enforces its 128-global/8-default-per-Mapping running limit for Shell timeouts greater than 120 seconds. Short Shell jobs use the existing Client local limits; all Shell jobs default to 120 seconds when omitted, and explicitly requested finite positive timeouts have no upper bound (Manager-owned after 120 seconds). Native unsandboxed execution has the OS account's host permissions and is not a sandbox.

`POST /recycle/purge` removes one selected recycle entry permanently. It requires the root selector, entry ID, normal mutation Context, and `confirm: true`.

## Indexed file search RPC

On Linux x86-64, the Server and Client extras install `pysqlite3-binary>=0.5.4,<0.6` into the Python virtual environment. The filename index prefers its bundled SQLite (with FTS5 Trigram) without replacing system SQLite; other architectures or installations without it retain the metadata-search fallback. The installer uses project extras, so upgrades reinstall it.

On Linux, the SQLite filename index uses a versioned, persistent database:
`entries` holds file metadata, `pending_index` durably records outstanding
changes, and contentless FTS5 Trigram stores only search postings. On startup
and every periodic scan, only added, modified, or removed paths are updated;
unchanged entries are never deleted/reinserted. An asynchronous worker updates
FTS5 in transactions while searches merge unindexed pending paths and hide
tombstoned paths. FTS5 index updates are skipped for metadata-only changes.
Pending changes survive process restarts. An existing database is discarded
only on an incompatible `PRAGMA user_version` (including legacy databases
without a declared version). Failed directory reads never imply deletion.
Queries shorter than three characters and SQLite builds without Trigram FTS5
scan the cached metadata table instead of traversing the filesystem.

The built-in read-only `file_search` family exposes the same `search` and `status` operations on server workspaces and mapping clients. Windows uses a running, same-session-accessible Everything instance through local QUERY2 `WM_COPYDATA` IPC (no ETP server, `es.exe`, or SDK DLL). Installing Everything or starting only its background service does not guarantee an IPC window visible to the Client; `file_search.status` reports `everything_ipc` when connected, or `recursive` with reason `everything_ipc_unavailable` when not. Without accessible Everything, Windows uses bounded on-demand recursive traversal, not SQLite or `watchfiles`: permanent per-directory watcher handles can block folder rename/removal, and duplicating Everything's index wastes disk. Windows reparse-point directories, including junctions, are excluded. Previously created `files-*.sqlite3` caches are not rewritten; after stopping older Clients, they can be removed from the legacy `OpenKapsel/state` or `.openkapsel-client-state` directory. macOS uses `mdfind`: Glob `?` and `[]` are broadened to Spotlight `*` before exact filename filtering. For modified-time sorting, it searches disjoint UTC windows (newest: from the last day backward with exponentially wider windows; oldest: from before 1971 forward). For size sorting, descending starts at 200 GiB then halves the lower cutoff; ascending searches zero-byte files first, then 1–256 bytes, 257–512 bytes, etc. Each window is fully ranked before taking Top N; expanding stops after enough matching records or the entire range is covered. All windows share the request timeout. The Linux SQLite index uses `watchfiles` and stores relative paths, names, file/directory type, size in bytes, and UTC Unix epoch nanosecond creation and modification timestamps; creation time is NULL when the filesystem does not expose birth time (Linux ctime is not creation time). Searches use literal filename-substring semantics by default, or `mode=glob` for `*`, `?`, and bracket classes. Omitting the query matches all filenames. A broad Server `fs_find` searches native local files only: registered Mapping and Storage Provider mount roots (including offline placeholders) are excluded, not traversed and not returned. Search a Mapping or Storage Provider separately by explicitly setting `path` within its own mount. `sort_by=name|path|size|modified` and `sort_order=asc|desc` select the best `max_results` matches (default 50; explicit maximum 1000 or a lower configured server limit). Everything QUERY2 on Windows uses native sort/offset/page size for size or modification-time Top N; SQLite uses indexed ordering and macOS Spotlight post-sorts candidates. `file_type=file` excludes directories, so `sort_by=modified&sort_order=desc&file_type=file&max_results=10` returns the newest ten files. Results include `size_bytes`, `modified_utc_ns` and nullable `created_utc_ns`. On deadline, results are partial and `truncated=true`. Linux Server and Linux Client share one persistent SQLite implementation; the database stays outside exported roots. Windows instead uses Everything IPC or bounded recursive traversal without a private filename index. The Linux watcher is registered before initial incremental reconciliation; indexed search becomes ready after the scan. Searches are restricted to the selected export-relative `path`, and return only export-relative paths after an additional boundary/private-path check. `search.timeout_seconds` defaults to 5 seconds and preserves partial results on timeout.

The normal `fs_find` MCP tool and `GET /fs/query/find` REST endpoint provide the portable filename-search façade. Inside mappings, current clients use `file_search` automatically when it is advertised and otherwise recursively traverse the export, with one shared deadline and result format. Content grep is exposed consistently as MCP `fs_grep`, REST `/fs/query/grep`, and core file operation `fs_grep`. Set `rpc.file_search` to false on a mapping client to force recursive filename search.

## Structured and table RPC

The built-in `structured` and `tabular` families are enabled by default, with optional per-format dependencies. Set `rpc.structured` or `rpc.tabular` to false to disable a family. JSON/CSV work without additional parser packages. See [data-rpc.md](data-rpc.md) for installation, conditional edits, large CSV cursors and bounded read-only scans.

## SSH RPC

The built-in `ssh` family is opt-in. Prefer `rpc.ssh: {"enabled": true, "config": {...}}`; the inline config contains the SSH profiles and settings and is authoritative. For compatibility, `rpc.ssh: true` still reads the legacy top-level `ssh` object. When SSH is disabled, its profile configuration is not initialized. Connections are owned by the long-lived client runtime, so provider WebSocket reconnects do not discard them. A connection becomes idle only after its last active SSH/SFTP operation ends; the default idle timeout is 60 seconds. Explicit connection IDs are never silently replaced after expiry or transport loss. All SSH operations are privileged (`write=true`) because they use client-local credentials and therefore require control/write authorization, a writable mapping, and Plan Context. See [ssh-rpc.md](ssh-rpc.md).

## Validation status

The deployment checks below describe the original always-mounted implementation.
For the RPC-first refactor, consult [validation and remaining deployment checks](mapping-rpc-first.md#validation). Automated regression coverage does not by itself validate a real Linux FUSE mount or host-helper namespace propagation; those remain deployment-level checks.

Validated with a Linux server and a native macOS client over a SOCKS5 proxy: REST read/write/rename, client-local recycle/restore, cross-root copy/move, Podman Shell access, client stdin/output/interrupt/kill, offline errors, and reconnect after service restart. A 300 MiB sparse client file was visible without consuming that size in the server workspace image; this is not a large-file throughput benchmark. Native Windows client operation has also been validated locally, including the Windows filesystem provider and native task/process handling; the native macOS client test suite is likewise validated locally.

Automated tests cover path containment, credential separation, CSRF, generation fencing, bounded tasks, transfer resume, and the fixed unprivileged mount launcher. Windows-specific tests remain part of the client CI matrix in addition to native local validation. Native Linux client execution, client-side Podman execution, real Linux FUSE mounting, host-helper namespace propagation, and project backend access still require environment-specific deployment validation.
