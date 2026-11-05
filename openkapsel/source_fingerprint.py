"""Deterministic source fingerprints for mapping server/client reload decisions."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

FINGERPRINT_FORMAT = 1
_FORMAT_MARKER = f"openkapsel-source-fingerprint-v{FINGERPRINT_FORMAT}\0".encode("ascii")
_VERSION_RE = re.compile(rb'^__version__\s*=\s*["\']([0-9]+(?:\.[0-9]+){2})["\']\s*$', re.M)
_HANDSHAKE_VERSION_RE = re.compile(rb'^MAPPING_HANDSHAKE_VERSION\s*=\s*([0-9]+)\s*$', re.M)

SHARED_FILES = (
    "openkapsel/__init__.py",
    "openkapsel/source_fingerprint.py",
    "openkapsel/extensions/__init__.py",
    "openkapsel/extensions/local_skills.py",
    "openkapsel/rpc_plugins/local_skill.py",
    "openkapsel/files/file_support.py",
    "openkapsel/files/mutation.py",
    "openkapsel/files/filename_index.py",
    "openkapsel/files/find_order.py",
    "openkapsel/files/file_handlers.py",
    "openkapsel/execution/function_registry.py",
    "openkapsel/execution/builtin_functions.py",
    "openkapsel/execution/sandbox_backends.py",
    "openkapsel/client_runtime/file_approval.py",
    "openkapsel/client_runtime/approved_file_api.py",
    "openkapsel/client_runtime/approved_file_stream.py",
    "openkapsel/job_manager.py",
    "openkapsel/mapping/mapping_transport.py",
    "openkapsel/mapping/mapping_capabilities.py",
)

SERVER_FILES = (
    "openkapsel/server.py",
    "openkapsel/server_runtime/__init__.py",
    "openkapsel/server_runtime/admin_sessions.py",
    "openkapsel/server_runtime/authentication.py",
    "openkapsel/server_runtime/config.py",
    "openkapsel/server_runtime/context_http.py",
    "openkapsel/server_runtime/dispatch.py",
    "openkapsel/server_runtime/http_server.py",
    "openkapsel/server_runtime/http_support.py",
    "openkapsel/server_runtime/request_handler.py",
    "openkapsel/server_runtime/startup.py",
    "openkapsel/server_runtime/task_http.py",
    "openkapsel/mapping/mapping_api.py",
    "openkapsel/mapping/mapping_fuse.py",
    "openkapsel/mapping/mapping_handlers.py",
    "openkapsel/mapping/mapping_host.py",
    "openkapsel/mapping/mapping_io.py",
    "openkapsel/mapping/mapping_leases.py",
    "openkapsel/mapping/mapping_manager.py",
    "openkapsel/mapping/mapping_process.py",
    "openkapsel/mapping/mapping_queries.py",
    "openkapsel/mapping/mapping_store.py",
    "openkapsel/mapping/mapping_transfers.py",
    "openkapsel/mapping/mapping_ui.py",
    "openkapsel/mapping/mapping_uploads.py",
    "openkapsel/storage/__init__.py",
    "openkapsel/storage/storage_handlers.py",
    "openkapsel/storage/storage_host.py",
    "openkapsel/storage/storage_manager.py",
    "openkapsel/storage/storage_oauth.py",
    "openkapsel/storage/storage_sftp.py",
    "openkapsel/storage/storage_store.py",
    "openkapsel/storage/storage_shutdown.py",
    "openkapsel/storage/storage_ui.py",
    "openkapsel/auth/admin_handlers.py",
    "openkapsel/auth/admin_ui.py",
    "openkapsel/client_runtime/local_client.py",
    "openkapsel/auth/function_grants.py",
    "openkapsel/auth/function_handlers.py",
    "openkapsel/auth/capability_handlers.py",
    "openkapsel/auth/capability_grants.py",
    "openkapsel/workspace/workspace_image_helper.py",
    "openkapsel/workspace/workspace_images.py",
    "openkapsel/execution/shell_routing.py",
    "openkapsel/rpc_plugins/registry.py",
    "openkapsel/rpc_plugins/archive/__init__.py",
    "openkapsel/rpc_plugins/git/__init__.py",
    "openkapsel/rpc_plugins/file_search/__init__.py",
    "openkapsel/rpc_plugins/file_search/everything_ipc.py",
    "openkapsel/rpc_plugins/file_search/spotlight_adaptive.py",
)

CLIENT_FILES = (
    "openkapsel/client.py",
    "openkapsel/client_runtime/client_config.py",
    "openkapsel/client_runtime/client_reload.py",
    "openkapsel/client_runtime/client_file_api.py",
    "openkapsel/client_runtime/client_files.py",
    "openkapsel/client_runtime/client_rpc.py",
    "openkapsel/client_runtime/client_tasks.py",
    "openkapsel/client_runtime/job_backend.py",
    "openkapsel/client_runtime/shared_job_tasks.py",
    "openkapsel/client_runtime/client_windows.py",
    "openkapsel/files/git_operations.py",
    "openkapsel/files/git_read.py",
    "openkapsel/files/git_write.py",
    "openkapsel/files/rename_exclusive.py",
    "openkapsel/files/safe_paths.py",
    "openkapsel/files/text_encoding.py",
    "openkapsel/network/__init__.py",
    "openkapsel/network/proxy.py",
    "openkapsel/rpc_plugins/__init__.py",
    "openkapsel/rpc_plugins/_data.py",
    "openkapsel/rpc_plugins/registry.py",
    "openkapsel/rpc_plugins/archive/__init__.py",
    "openkapsel/rpc_plugins/git/__init__.py",
    "openkapsel/rpc_plugins/file_search/__init__.py",
    "openkapsel/rpc_plugins/file_search/everything_ipc.py",
    "openkapsel/rpc_plugins/file_search/spotlight_adaptive.py",
    "openkapsel/rpc_plugins/structured/__init__.py",
    "openkapsel/rpc_plugins/tabular/__init__.py",
    "openkapsel/rpc_plugins/tabular/csv_stream.py",
    "openkapsel/rpc_plugins/tabular/excel.py",
    "openkapsel/rpc_plugins/ssh/__init__.py",
)


def project_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _manifest(side: str) -> tuple[str, ...]:
    if side == "server":
        specific = SERVER_FILES
    elif side == "client":
        specific = CLIENT_FILES
    else:
        raise ValueError("fingerprint side must be server or client")
    files = SHARED_FILES + specific
    if len(files) != len(set(files)):
        raise ValueError("fingerprint manifest contains duplicate paths")
    return files


def source_fingerprint(root: str | Path, side: str) -> str:
    root = Path(root).expanduser().resolve()
    manifest = _manifest(side)
    digest = hashlib.sha256()
    digest.update(_FORMAT_MARKER)
    digest.update(side.encode("ascii") + b"\0")
    # Explicitly bind the ordered manifest in addition to hashing the module
    # which contains it. This makes membership/order part of the format.
    for relative in manifest:
        encoded = relative.encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
    digest.update(b"\0files\0")
    for relative in manifest:
        path = root / relative
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(f"fingerprint source file is missing or invalid: {relative}")
        data = path.read_bytes()
        encoded = relative.encode("utf-8")
        digest.update(len(encoded).to_bytes(4, "big"))
        digest.update(encoded)
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return base64.b64encode(digest.digest()).decode("ascii")


def running_fingerprint(side: str) -> str:
    return source_fingerprint(project_root(), side)


def source_version(root: str | Path) -> str:
    data = (Path(root).expanduser().resolve() / "openkapsel" / "__init__.py").read_bytes()
    match = _VERSION_RE.search(data)
    if not match:
        raise ValueError("OpenKapsel source version is missing or invalid")
    return match.group(1).decode("ascii")


def source_mapping_handshake_version(root: str | Path) -> int:
    data = (
        Path(root).expanduser().resolve()
        / "openkapsel"
        / "mapping"
        / "mapping_transport.py"
    ).read_bytes()
    match = _HANDSHAKE_VERSION_RE.search(data)
    if not match:
        raise ValueError("mapping handshake version is missing or invalid")
    return int(match.group(1))


def parse_release_version(value: str) -> tuple[int, int, int]:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value):
        raise ValueError("version must be numeric MAJOR.MINOR.PATCH")
    return tuple(int(part) for part in value.split("."))  # type: ignore[return-value]


def version_at_least(value: str, minimum: str) -> bool:
    return parse_release_version(value) >= parse_release_version(minimum)


def guarded_source_files(root: str | Path, side: str) -> set[str]:
    """Files expected to be represented by a manifest; used by tests/CI."""
    root = Path(root).expanduser().resolve()
    result = set(SHARED_FILES)
    if side == "server":
        result.update(
            path.relative_to(root).as_posix()
            for path in (root / "openkapsel" / "mapping").glob("mapping_*.py")
        )
        result.add("openkapsel/server.py")
        result.update(
            path.relative_to(root).as_posix()
            for path in (root / "openkapsel" / "server_runtime").glob("*.py")
        )
        result.update(
            path.relative_to(root).as_posix()
            for path in (root / "openkapsel" / "storage").glob("*.py")
        )
        result.update({
            "openkapsel/auth/admin_handlers.py", "openkapsel/auth/admin_ui.py",
            "openkapsel/files/file_handlers.py",
            "openkapsel/workspace/workspace_image_helper.py", "openkapsel/workspace/workspace_images.py",
            "openkapsel/execution/shell_routing.py",
        })
    elif side == "client":
        result.update(
            path.relative_to(root).as_posix()
            for path in (root / "openkapsel" / "client_runtime").glob("client*.py")
        )
        result.update(
            path.relative_to(root).as_posix()
            for path in (root / "openkapsel" / "rpc_plugins").rglob("*.py")
        )
        result.update(
            path.relative_to(root).as_posix()
            for path in (root / "openkapsel" / "network").glob("*.py")
        )
        result.update({
            "openkapsel/files/git_operations.py", "openkapsel/files/git_read.py",
            "openkapsel/files/git_write.py", "openkapsel/files/rename_exclusive.py",
            "openkapsel/files/safe_paths.py", "openkapsel/files/text_encoding.py",
        })
    else:
        raise ValueError("fingerprint side must be server or client")
    return result
