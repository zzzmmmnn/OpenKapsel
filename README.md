# OpenKapsel

OpenKapsel is a Python 3 remote-workspace service for AI clients. It gives an AI a scoped project directory, file APIs, asynchronous Shell tasks, browser previews, per-project FastAPI backends, Context, Memory, and MCP without trying to be an online IDE.

A Workspace Root contains direct child workspaces. Each token record points to one child directory or one capacity-limited ext4 workspace image. Read, control, and browser-preview credentials are independent, so a preview URL never exposes a credential that can modify the project.

Python 3.10 or later is required. Linux production hosts can isolate restricted Shell and application workers with Bubblewrap or rootless Podman, private PID and network namespaces, explicit mounts, cgroup v2 resource limits, and token-scoped network policy.

## What it can do

- Read text and binary files, inspect metadata and SHA-256, list directory trees, and search across files.
- Create directories; write, replace, move, rename, recycle, restore, upload, and download files.
- Transfer large files with resumable raw-byte uploads and HTTP Range downloads.
- Run asynchronous Shell tasks with stdin, incremental output, SSE streaming, process inspection, graceful interruption, and forced termination. Unified execution defaults to `target=auto` (mapped cwd runs on its client); explicitly select `server` or `client` when needed.
- Persist once, interval, and strict six-field cron Shell schedules with Context attribution and run history.
- Store app-identity-scoped Shell variables and POSIX initialization, then inject them into full, Bubblewrap, and Podman tasks.
- Give each token a restricted Bubblewrap or Podman sandbox, or explicitly grant trusted tokens full Shell access.
- Restrict outbound networking to disabled, an exact domain allowlist, or full network access.
- Publish static browser previews on an independent origin and run project-owned FastAPI applications with live Server-Sent Events.
- Provide project databases through a portable SQLAlchemy runtime without exposing raw database paths.
- Record mutation history and hierarchical Plans in Context, and retain longer project knowledge in Memory.
- Expose focused Discovery documents, a portable REST Skill, and a stateless Streamable HTTP MCP endpoint.
- Connect remote MCP clients through individually revocable OAuth connections with stable URLs and control-token owner-approved access.
- Manage token lifetimes, permissions, workspace images, sandbox limits, preview credentials, and administrator credentials from a browser console.
- Mount Google Drive, Dropbox, pCloud, Microsoft OneDrive, WebDAV, S3-compatible storage, SFTP, and SMB as server-managed Storage Providers, then bind them into selected workspace directories without pre-downloading the remote dataset.

## Credential model

A workspace has three independent credentials:

- The read token is embedded in the Workspace URL and is always read-only.
- The matching control token is sent as `Authorization: Bearer ...` for mutations, Shell, schedules, Context, and Memory.
- The preview token only serves the browser preview and can be shared without exposing Workspace access.

Read and control credentials are short-lived and rotate together. The workspace lifetime and preview token are independent. Every state-changing API operation also belongs to a Plan and includes a short task name and operation message, giving later AI clients an auditable project history.

## Production installation

The supported layout is:

- application: `/opt/openkapsel`
- configuration and token registry: `/var/lib/openkapsel`
- Workspace Root: `/var/lib/openkapsel/workspace`
- service account: the non-login `openkapsel` user
- Storage Provider account: the separate non-login `openkapsel-storage` user
- private Storage Provider mounts/cache: `/var/lib/openkapsel-storage/providers`
- public HTTPS and routing: an existing reverse proxy such as Caddy

Run from the project directory:

```bash
sudo ./install.sh
```

The first installation prints a random eight-character administrator name and sixteen-character password once. Existing credentials, tokens, workspaces, images, and path grants are preserved on upgrade.

Install the optional rootless Podman backend with:

```bash
sudo ./install.sh --with-podman
```

Use `--no-package-install` when dependencies are already installed, `--no-start` to install without starting services, and `--migrate-from /old/path` to migrate an older combined installation. See [Installation and reverse proxy](docs/installation.md) before using migration, host path grants, Podman, or production Caddy routing.

Edit `/var/lib/openkapsel/config.json`, then restart and verify:

```bash
sudo systemctl restart openkapsel
sudo systemctl status openkapsel openkapsel-images
```

### Minimal Caddy routing

Keep the API under a fixed prefix and serve previews from a separate origin:

```caddyfile
{
    servers {
        timeouts {
            read_header 15s
            idle 2m
        }
        max_header_size 64KB
    }
}

ws.example.com {
    # OAuth-capable MCP clients discover these endpoints at the origin root.
    @kapsel_oauth_metadata path /.well-known/oauth-authorization-server/kapsel/oauth/* /.well-known/oauth-protected-resource/kapsel/connect/*
    handle @kapsel_oauth_metadata {
        reverse_proxy 127.0.0.1:8765
    }

    handle /kapsel/* {
        reverse_proxy 127.0.0.1:8765
    }
}

preview.example.com {
    reverse_proxy 127.0.0.1:8765
}
```

Here `idle 2m` only limits how long an already completed Keep-Alive connection waits for the next request. It does not impose a two-minute limit on an active upload, download, Shell task, or SSE stream. Do not add short global `read_body` or `write` timeouts unless the resulting limits on legitimate large transfers and streaming responses are intentional. The detailed timeout model and recommended values are in [Installation and reverse proxy](docs/installation.md#recommended-caddy-connection-limits).

OpenKapsel itself listens on HTTP. Production configuration requires HTTPS public and preview URLs; the reverse proxy owns certificates, HSTS, and public routing.

The two root-level `/.well-known/` matchers are required for OAuth MCP discovery. A proxy that forwards only `/kapsel/*` will serve ordinary REST and MCP traffic, but OAuth-capable clients will fail before authorization begins.

`install.sh` also generates `/var/lib/openkapsel/caddy-routes.caddyfile` from the configured `url_base_path`. Import or merge that fragment into the API-origin site block, then validate and reload the existing Caddy process. The installer deliberately does not rewrite or reload a host's existing proxy configuration automatically.

## Source-based Python dependencies

The package has separate Client and Server extras. The Client extra installs
only WebSocket, proxy, and cross-platform file-monitoring dependencies;
Server-specific scientific libraries and HTTP frameworks are not installed.

```sh
python3 -m pip install -e '.[client]'
python3 -m pip install -e '.[server]'
```

For structured/tabular and SSH Client RPC, additionally select
the data-rpc and ssh-rpc extras. The production installer automatically
installs the Server extra.

## Development mode

```bash
cp config.example.json config.json
python3 set_password.py --config config.json
python3 -m openkapsel --config config.json
```

The service can run locally without HTTPS when both public URLs are configured for local HTTP use. Restricted Linux sandbox features are unavailable on macOS, but regular workspace APIs and trusted full-Shell development remain usable. See [Development and testing](docs/development.md).

### Source layout

The Python package is grouped by functional domain rather than kept as one flat module directory:

- `openkapsel/api/`: Discovery, MCP, preview, and Skill-facing API composition.
- `openkapsel/auth/`: administrator UI, token policy, OAuth, Static MCP, and authentication security.
- `openkapsel/client_runtime/`: mapping-client filesystem, task, reload, and Windows runtime support.
- `openkapsel/context/`: Context plans and Memory storage/handlers.
- `openkapsel/execution/`: sandboxing, cgroups, Shell/tasks, schedules, environment, and network proxying.
- `openkapsel/files/`: file APIs, safe paths, recycle, uploads, and bounded direct Git read/mutation primitives.
- `openkapsel/mapping/`: provider transport, registry, RPC/native mapping, transfers, and mapping administration.
- `openkapsel/rpc_plugins/`: shared Git/Archive and extensible client RPC families.
- `openkapsel/server_runtime/`: server configuration, listener lifecycle, dispatch, Context/task HTTP, and shared HTTP support.
- `openkapsel/storage/`: rclone-backed Storage Providers, private credentials, lifecycle, workspace binds, and administration.
- `openkapsel/workspace/`: workspace layout and workspace-image helpers.

`server.py` and `client.py` remain stable top-level entry points; only genuinely cross-cutting primitives remain beside them.

## Connecting an AI client

The canonical Workspace URL is:

```text
https://ws.example.com/kapsel/w/<READ_TOKEN>/
```

Open that URL as JSON to receive compact Discovery, capability summaries, current limits, and links to focused documents. Mutating requests add the matching control token:

```http
Authorization: Bearer <CONTROL_TOKEN>
```

The portable `skills/openkapsel-rest` Skill translates the REST interface into higher-level file, directory, retry, resumable-upload, and batch workflows. MCP clients use administrator-created static or OAuth connections with independent credentials. REST Discovery describes only REST and Skill usage. Runtime Discovery is authoritative for the permissions and limits of the current token.

For an OAuth-capable remote MCP client, open **Administration → OAuth connections**, select a workspace configuration, enter a comment, and copy the generated MCP URL into the client. On OpenKapsel's independent authorization page, review the permissions and enter that exact configuration's current control token; administrator login is not needed for approval. Each connection binds one OAuth client, survives read/control token renewal, extends its 30-day authorization on successful refresh, and can be deleted independently. Administration displays the actual grant status and expiry; expired connections can be reset with Reconnect while keeping their MCP URL. Authenticated OAuth and Static MCP connections may explicitly export the linked configuration's current REST workspace URL/control token, or rotate that REST pair inside the normal renewal window, so users can continue on another platform without reopening administration. See [OAuth connections](docs/oauth-connections.md), including the required reverse-proxy metadata routes.

## Documentation

- [Installation and reverse proxy](docs/installation.md): production layout, migration, path grants, Caddy, timeouts, and verification.
- [Authentication and administration](docs/authentication-and-administration.md): credentials, Discovery, token settings, renewal, and workspace images.
- [Static MCP connections](docs/static-mcp-connections.md): fixed Bearer credentials, client JSON, independent expiry, and revocation.
- [Storage Providers](docs/storage-providers.md): Google Drive, Dropbox, pCloud, Microsoft OneDrive, WebDAV, S3-compatible storage, SFTP and SMB mounts, lazy VFS cache, credential isolation, and workspace bindings.
- [OAuth connections](docs/oauth-connections.md): remote MCP onboarding, consent, client registration, refresh, and revocation.
- [Sandboxing and networking](docs/sandboxing-and-networking.md): Bubblewrap, Podman, cgroups, path isolation, and domain-restricted egress.
- [REST files and transfers](docs/rest-files-and-transfers.md): endpoints, mutation context, ETags, recycle, large files, and cross-root transfers.
- [Web preview and applications](docs/web-applications.md): preview security, FastAPI layout, bundled libraries, and SQLAlchemy runtime.
- [Shell tasks and MCP](docs/shell-and-mcp.md): environments, task lifecycle, streaming, connection limits, process control, and MCP transport.
- [Scheduled Shell tasks](docs/schedules.md): timing rules, permissions, dispatch behavior, Context, and run history.
- [Context and Memory](docs/context-and-memory.md): Plans, operations, Notes, long-lived Memory, revisions, and queries.
- [Client mappings and execution](docs/client-mappings.md): outbound mapping setup, client security, unified execution, RPC families, reconnects, and source reloads.
- [Local Agent Skills](docs/local-skills.md): opt-in Skill indexing and bounded, read-only RPC lookup on Server and Mapping Clients.
- [Job Manager sandbox](docs/job-manager-sandbox.md): Client Job Manager sandbox IPC contract, path rules, and IPC security.
- [Client-configured external File access](docs/client-configured-file-paths.md): `job_sandbox.paths` scopes outside the Mapping export for File API and Windows file commands.
- [RPC-first mapping architecture](docs/mapping-rpc-first.md): native-mount leasing, migration behavior, boundaries, and validation.
- [Structured and tabular RPC](docs/data-rpc.md): JSON/YAML/TOML operations plus bounded CSV/Excel inspection and scans.
- [SSH RPC](docs/ssh-rpc.md): client-local SSH profiles, connection lifecycle, remote commands, and SFTP transfer.
- [REST Skill](docs/rest-skill.md): installation, `.openkapsel.env`, automatic credential renewal, batch uploads, and filtering.
- [Security model](docs/security.md): trust boundaries, private data, sandbox exceptions, and response protections.
- [Development and testing](docs/development.md): source layout, local configuration, tests, and current boundaries.

## Scope

OpenKapsel is AI workspace infrastructure, not a multi-user IDE or a general website account system. Authentication for a project-owned FastAPI application belongs to that application. Restricted sandboxing requires Linux, and full Shell is deliberately outside the token sandbox boundary; grant it only to trusted tokens.

## Client-backed workspaces

Optional reverse directory mappings let a Linux server access files kept on a
connected client without synchronizing them into the workspace image. Each
mapping has independent provider credentials, read/write policy, and a local
recycle bin. Clients can also opt into remote task execution. Client
sandboxing is opt-in through `job_sandbox`; without it, enabled tasks run
natively as the Client OS user. See [client mappings and execution](docs/client-mappings.md)
for setup, proxy support, permissions, and current platform limitations.

Read-only Git inspection, multi-file reads, recursive manifests, and glob-filtered search are available through REST and MCP. Fixed RPC operations do not require Shell/client execution permission; write RPCs still require write access. Git uses bounded sanitized snapshots; see [Git inspection and limits](docs/shell-and-mcp.md#git-inspection).

### RPC-first client mappings

Client mappings now keep provider RPC connections independent of native mounts.
File APIs, binary transfer, static preview and cross-root copy/move do not start
FUSE workers. Server Shell and FastAPI acquire leased native views only for their
declared mapping dependencies. Mapping client 1.62.0+ uses an authenticated
server-first version handshake; an optional trusted local source checkout can be
reloaded automatically for a required handshake/minimum-version upgrade before
READY, when the server source fingerprint changes, or when a periodic 24-hour
source check finds compatible changed client code. See
[client mapping configuration](docs/client-mappings.md) and
[configuration and migration](docs/mapping-rpc-first.md).

## Parsed configuration and large tables

Optional `structured` and `tabular` client RPC families support JSON/YAML/TOML read/write and read-only CSV/Excel access. Large CSVs use bounded streaming pages and asynchronous segment scans without FUSE or whole-file loading. See [data RPC setup and validation](docs/data-rpc.md).

Optional `ssh` RPC uses client-local Paramiko profiles for reusable SSH/SFTP connections. The first operation may name a profile and returns an opaque `connection_id`; later commands and transfers reuse that transport until explicitly closed, lost, or idle for 60 seconds by default. SSH credentials never enter RPC arguments or results. See [SSH RPC](docs/ssh-rpc.md).
