"""Generic request, path, transfer, and response helpers."""

from __future__ import annotations

import io

import errno
import hashlib
import json
import logging
import os
import re
import time
from http import HTTPStatus
from pathlib import Path
from typing import Any

from openkapsel.errors import ApiError
from openkapsel.files.safe_paths import SafePathAccess
from openkapsel.auth.path_access import effective_path_access
from openkapsel.workspace.workspace_layout import INTERNAL_DIRECTORY

LOGGER = logging.getLogger("openkapsel")
OAUTH_DISCOVERY_LOGGER = logging.getLogger("openkapsel.oauth.discovery")
OAUTH_DISCOVERY_LOGGER.setLevel(logging.INFO)

class HttpSupportMixin:
    def _resolve_mapping_alias(self, candidate: Path) -> Path:
        """Resolve aliases without traversing a native Mapping mount.

        Only local prefix symlinks are resolved. Once a Mapping root is found,
        its descendants remain lexical paths for the remote RPC provider.
        """
        mappings = self.server.mappings
        if mappings.at_path(candidate) is not None:
            return candidate
        current = Path(candidate.anchor)
        for index, part in enumerate(candidate.parts[1:], 1):
            current /= part
            if mappings.at_path(current) is not None:
                return current.joinpath(*candidate.parts[index + 1:])
            if current.is_symlink():
                current = current.resolve(strict=False)
                if mappings.at_path(current) is not None:
                    return current.joinpath(*candidate.parts[index + 1:])
        return candidate.resolve(strict=False)

    def _resolve_path(self, value: str, *, write: bool = False) -> Path:
        root = self.token_scope_root
        if "\x00" in value:
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_path",
                "path must not contain a NUL byte",
            )
        candidate = Path(value).expanduser() if value else root
        if not candidate.is_absolute():
            candidate = root / candidate
        candidate = Path(os.path.abspath(candidate))
        policy = getattr(self, "_file_function_policy", None)
        if policy is not None:
            from openkapsel.client_runtime.file_approval import FileApproval
            FileApproval.check(value, root, policy[0], write=write, rules=policy[1])
        # A permanently allowed extra path never substitutes for the separate
        # Conversation-scoped external File approval grant. In batch reads,
        # denied items are still reported individually instead of globally.
        if str(candidate) in getattr(self, "_file_approval_denied_paths", ()):
            raise ApiError(404, "path_unavailable",
                           "path does not exist or access is denied")
        try:
            self.server.mappings.check_path(candidate, write=write, protect_root=write)
        except OSError as exc:
            raise ApiError(403 if exc.errno in {errno.EROFS, errno.EBUSY} else 503, "mapping_unavailable", "mapping is protected, read-only, or offline") from None
        try:
            self.server.storage_providers.check_path(candidate, write=write, protect_root=write)
        except OSError as exc:
            raise ApiError(
                403 if exc.errno in {errno.EROFS, errno.EBUSY} else 503,
                "storage_provider_unavailable",
                "Storage Provider mapping is protected, read-only, or offline",
            ) from None
        resolved = self._resolve_mapping_alias(candidate)
        approved = getattr(self, "_file_approval_approved_directory", None)
        if approved is not None and resolved != approved and approved not in resolved.parents:
            raise ApiError(403, "file_approval_path_mismatch",
                           "resolved file path no longer belongs to the approved directory")
        for checked in (candidate.absolute(), resolved):
            try:
                relative_to_workspace = checked.relative_to(self.token_scope_root)
            except ValueError:
                continue
            if any(part.startswith(".openkapsel-") for part in relative_to_workspace.parts):
                raise ApiError(
                    HTTPStatus.FORBIDDEN,
                    "reserved_path",
                    "workspace transport staging paths are not available through file endpoints",
                )
            if any(part.casefold() == INTERNAL_DIRECTORY.casefold()
                   for part in relative_to_workspace.parts):
                # Keep legacy reserved_path and preview-404 behavior for
                # default-denied workspace metadata. Explicit admin rules
                # permitting it are not blocked by this check.
                mode = effective_path_access(
                    checked, self.token_scope_root, self.token_record.can_write,
                    self.token_record.allowed_paths, resolve_symlinks=False)
                if mode == "deny":
                    raise ApiError(
                        HTTPStatus.FORBIDDEN, "reserved_path",
                        "workspace internal directories are not available",
                    )
        # Examine both spellings: symlinks or mapping-root translations must
        # never bypass a deny/readonly entry.
        self._assert_inside_root(candidate)
        self._assert_inside_root(resolved)
        if write:
            self._assert_path_writable(candidate)
            self._assert_path_writable(resolved)
        if any(self._is_internal_transfer_name(part) for part in resolved.parts):
            raise ApiError(
                HTTPStatus.FORBIDDEN,
                "reserved_path",
                "temporary transfer files are not available through file endpoints",
            )
        return resolved


    def _safe_path_access(self) -> SafePathAccess:
        return SafePathAccess(
            (
                self.token_scope_root,
                *(Path(item.path.rstrip("/")).resolve(strict=False)
                  for item in self.token_record.allowed_paths
                  if item.access in {"ro", "rw"} and not item.path.startswith("*/")),
            )
        )


    def _assert_path_writable(self, path: Path) -> None:
        # Mutating a parent directory (rename/delete) must not indirectly
        # remove any protected descendant. Ordinary writes to its siblings
        # still pass because those targets are not ancestors.
        # The native FUSE mount may be inaccessible; this Mapping is RPC-only.
        mappings = getattr(getattr(self, "server", None), "mappings", None)
        mapped = mappings is not None and mappings.at_path(Path(path)) is not None
        target = (Path(os.path.abspath(path)) if mapped
                  else Path(path).resolve(strict=False))
        # Root mutation has a dedicated root_protected response downstream.
        if target == self.token_scope_root:
            return
        approval = getattr(self, "_file_function_policy", None)
        elevated = approval is not None and approval[2] is True
        if elevated:
            from openkapsel.client_runtime.file_approval import FileApproval
            FileApproval.check(str(path), self.token_scope_root, approval[0],
                               write=True, rules=approval[1])
        rules = approval[1] if elevated else self.token_record.allowed_paths
        if not mapped and target.is_dir() and not target.is_symlink():
            from openkapsel.auth.path_access import existing_pattern_masks
            masks = existing_pattern_masks(target, self.token_record.can_write, rules)
            if masks:
                raise ApiError(403, "path_access_denied",
                               "directory contains protected named paths")
        for rule in rules:
            if rule.path.startswith("*/"):
                continue  # Pattern descendants are checked by effective_path_access below.
            protected = Path(rule.path.rstrip("/"))
            if protected != target and target in protected.parents:
                if rule.access == "deny" or (not elevated and rule.access in {"ro", "protect"}):
                    raise ApiError(HTTPStatus.FORBIDDEN, "path_access_denied",
                                   "directory contains restricted sandbox paths")
                if elevated and rule.access == "protect":
                    from openkapsel.client_runtime.file_approval import FileApproval
                    try:
                        FileApproval.check(str(protected), self.token_scope_root,
                                           approval[0], write=True, rules=rules)
                    except ApiError:
                        raise ApiError(HTTPStatus.FORBIDDEN, "path_access_denied",
                                       "directory contains protected paths") from None
        if elevated:
            # An approved external canonical directory is not under the
            # normal Token root. FileApproval.check above already validated
            # its explicit scope and immutable deny/protect boundaries.
            return
        policy = effective_path_access(
            path, self.token_scope_root, self.token_record.can_write,
            self.token_record.allowed_paths, resolve_symlinks=not mapped,
        )
        if policy in {"protect", "deny"}:
            raise ApiError(HTTPStatus.FORBIDDEN, "path_access_denied", "path is protected or denied")
        if policy != "rw":
            raise ApiError(HTTPStatus.FORBIDDEN, "read_only_path",
                           "path is read-only or outside authorized directories")

    def _assert_inside_root(self, path: Path) -> None:
        mappings = getattr(getattr(self, "server", None), "mappings", None)
        mapped = mappings is not None and mappings.at_path(Path(path)) is not None
        approval = getattr(self, "_file_function_policy", None)
        if approval is not None:
            # Verify scoped approval and immutable absolute deny before
            # bypassing the ordinary Token read/write policy.
            from openkapsel.client_runtime.file_approval import FileApproval
            FileApproval.check(str(path), self.token_scope_root, approval[0],
                               write=approval[2], rules=approval[1])
            return
        policy = effective_path_access(
            path, self.token_scope_root, self.token_record.can_write,
            self.token_record.allowed_paths, resolve_symlinks=not mapped,
        )
        if policy in {"protect", "deny"}:
            raise ApiError(HTTPStatus.FORBIDDEN, "path_access_denied", "path is protected or denied")
        if policy is None:
            operation = getattr(self, "_file_approval_operation", None)
            details = None
            if operation:
                from openkapsel.files.file_handlers import FILE_APPROVAL_WRITE
                details = {
                    "approval": "Use File API request_approval with an explicit target "
                                 "(server or Mapping ID), the absolute directory path, "
                                 "writer_nonce and in-progress plan_id; approve the returned URL. "
                                 "Retry with approved=true, matching target and writer_nonce.",
                    "access": "write" if operation in FILE_APPROVAL_WRITE else "read",
                    "path": str(path),
                }
            raise ApiError(
                HTTPStatus.FORBIDDEN, "path_outside_root",
                "path is outside the token workspace and extra accessible paths",
                details,
            )

    @staticmethod
    def _require_permission(granted: bool, message: str) -> None:
        if not granted:
            raise ApiError(HTTPStatus.FORBIDDEN, "permission_denied", message)


    def _run_transfer(self, operation: Any, *args: Any, **kwargs: Any) -> Any:
        if not self.server.transfer_slots.acquire(blocking=False):
            raise ApiError(
                HTTPStatus.SERVICE_UNAVAILABLE,
                "transfer_limit_reached",
                "too many file transfers are currently running",
            )
        try:
            return operation(*args, **kwargs)
        finally:
            self.server.transfer_slots.release()


    def _request_body_reader(self):
        """Return verified signed body bytes to raw-stream handlers without rereading socket."""
        raw = getattr(self, "_signed_envelope_body", None)
        if raw is None:
            return self.rfile
        stream = getattr(self, "_signed_envelope_body_reader", None)
        if stream is None:
            stream = io.BytesIO(raw)
            self._signed_envelope_body_reader = stream
        return stream

    def _read_json(self, *, allow_chunked: bool = False) -> dict[str, Any]:
        if hasattr(self, "_file_approval_cached_body"):
            return self._file_approval_cached_body
        if hasattr(self, "_mcp_tool_arguments"):
            body = self._mcp_tool_arguments
            self._begin_deferred_context_operation(body)
            return body
        raw = getattr(self, "_signed_envelope_body", None)
        if raw is None:
            content_type = self.headers.get_content_type()
            if content_type != "application/json":
                raise ApiError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "content_type", "Content-Type must be application/json")
            if allow_chunked and self.headers.get_all("Transfer-Encoding", []):
                raw = self._read_chunked_body(self.server.config.max_body_bytes)
            else:
                length = self._request_content_length(required=True)
                if length > self.server.config.max_body_bytes:
                    raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_too_large", "request body is too large")
                raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_json", "request body must be valid UTF-8 JSON")
        if not isinstance(body, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "invalid_request", "JSON body must be an object")
        self._begin_deferred_context_operation(body)
        return body


    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()


    def _content_length(self, maximum: int) -> int:
        length = self._request_content_length(required=True)
        if length > maximum:
            raise ApiError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "body_too_large",
                f"request body exceeds the {maximum}-byte limit",
            )
        return length


    def _read_chunked_body(self, maximum: int) -> bytes:
        """Decode bounded HTTP/1.1 chunked JSON without changing other body readers."""
        def fail(status, code, message):
            self.close_connection = True
            raise ApiError(status, code, message)

        def malformed():
            fail(HTTPStatus.BAD_REQUEST, "invalid_chunked_body", "Invalid chunked request body")

        if self.headers.get_all("Content-Length", []):
            fail(HTTPStatus.BAD_REQUEST, "ambiguous_request_length",
                 "Content-Length and Transfer-Encoding must not be combined")
        encodings = self.headers.get_all("Transfer-Encoding", [])
        if len(encodings) != 1 or encodings[0].strip().lower() != "chunked":
            fail(HTTPStatus.NOT_IMPLEMENTED, "unsupported_transfer_encoding",
                 "Only chunked Transfer-Encoding is supported for MCP JSON")
        if self.request_version != "HTTP/1.1":
            malformed()

        # Bound both decoded bytes and the chunk framing overhead independently.
        # Ignore extension and trailer values; they never become request headers.
        deadline = time.monotonic() + self.server.config.http_socket_timeout_seconds
        old_timeout = self.connection.gettimeout()
        framing = 0
        body = bytearray()
        token = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
        quoted = rb'"(?:[\x09\x20-\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\x09\x20-\x7e\x80-\xff])*"'
        extension = rb"[ \t]*;[ \t]*" + token + rb"(?:[ \t]*=[ \t]*(?:" + token + rb"|" + quoted + rb"))?"
        chunk_line = re.compile(rb"([0-9A-Fa-f]{1,16})(?:" + extension + rb")*[ \t]*")
        trailer_line = re.compile(rb"(" + token + rb"):[\x09\x20-\x7e\x80-\xff]*")

        def refresh_timeout():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                fail(HTTPStatus.REQUEST_TIMEOUT, "request_body_timeout", "Chunked request body timed out")
            self.connection.settimeout(remaining if old_timeout is None else min(old_timeout, remaining))

        def read_line():
            nonlocal framing
            line = bytearray()
            # peek/read1 keeps the absolute deadline effective even if a peer
            # trickles a chunk header one byte at a time.
            while len(line) <= 8192:
                refresh_timeout()
                available = self.rfile.peek(1)
                if not available:
                    malformed()
                limit = min(len(available), 8193 - len(line))
                newline = available.find(b"\n", 0, limit)
                take = newline + 1 if newline >= 0 else limit
                line.extend(self.rfile.read1(take))
                if newline >= 0:
                    break
            framing += len(line)
            if framing > 65536:
                fail(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_too_large", "Chunk framing is too large")
            if len(line) > 8192 or not line.endswith(b"\r\n"):
                malformed()
            return line[:-2]

        def read_exact(size):
            result = bytearray()
            while len(result) < size:
                refresh_timeout()
                part = self.rfile.read1(min(size - len(result), 65536))
                if not part:
                    malformed()
                result.extend(part)
            return result

        try:
            while True:
                match = chunk_line.fullmatch(read_line())
                if match is None:
                    malformed()
                size = int(match.group(1), 16)
                if size == 0:
                    while True:
                        line = read_line()
                        if not line:
                            return bytes(body)
                        trailer = trailer_line.fullmatch(line)
                        if trailer is None or trailer.group(1).lower() in {
                            b"content-length", b"transfer-encoding", b"host",
                            b"authorization", b"connection", b"trailer",
                        }:
                            malformed()
                if size > maximum - len(body):
                    fail(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_too_large", "request body is too large")
                body.extend(read_exact(size))
                if read_exact(2) != b"\r\n":
                    malformed()
                framing += 2
                if framing > 65536:
                    fail(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "body_too_large", "Chunk framing is too large")
        except TimeoutError:
            fail(HTTPStatus.REQUEST_TIMEOUT, "request_body_timeout", "Chunked request body timed out")
        finally:
            self.connection.settimeout(old_timeout)


    def _request_content_length(self, *, required: bool) -> int:
        if self.headers.get_all("Transfer-Encoding", []):
            self.close_connection = True
            raise ApiError(
                HTTPStatus.NOT_IMPLEMENTED,
                "unsupported_transfer_encoding",
                "Transfer-Encoding request bodies are not supported; send Content-Length",
            )
        raw_values = self.headers.get_all("Content-Length", [])
        values = [item.strip() for raw in raw_values for item in raw.split(",")]
        if not values:
            if required:
                raise ApiError(
                    HTTPStatus.LENGTH_REQUIRED,
                    "length_required",
                    "Content-Length is required",
                )
            return 0
        if len(values) != 1 or not values[0].isdigit():
            self.close_connection = True
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                "invalid_length",
                "Content-Length must be one non-negative decimal integer",
            )
        return int(values[0])


    def _discard_request_body(self) -> None:
        if getattr(self, "_signed_envelope_body", None) is not None:
            return  # Signed native body was already consumed for HMAC verification.
        length = self._request_content_length(required=False)
        if length == 0:
            return
        if length > self.server.config.max_body_bytes:
            self.close_connection = True
            raise ApiError(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "body_too_large",
                f"unexpected request body exceeds the {self.server.config.max_body_bytes}-byte limit",
            )
        remaining = length
        while remaining:
            chunk = self.rfile.read(min(remaining, self.server.config.transfer_buffer_bytes))
            if not chunk:
                self.close_connection = True
                raise ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "incomplete_body",
                    "request body ended before Content-Length",
                )
            remaining -= len(chunk)


    def _check_if_match(self, current_etag: str | None) -> None:
        supplied = self.headers.get("If-Match")
        if supplied is None:
            return
        matches = any(
            self._expected_etag_matches(candidate.strip(), current_etag)
            for candidate in supplied.split(",")
        )
        if not matches:
            raise ApiError(
                HTTPStatus.PRECONDITION_FAILED,
                "etag_mismatch",
                "If-Match does not match the current file",
                {"actual_etag": current_etag},
            )


    @staticmethod
    def _parse_byte_range(value: str, size: int) -> tuple[int, int]:
        if not value.startswith("bytes=") or "," in value:
            raise ApiError(
                HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE,
                "invalid_range",
                "only one byte range is supported",
                {"size": size},
            )
        spec = value.removeprefix("bytes=").strip()
        if "-" not in spec:
            raise ApiError(
                HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE,
                "invalid_range",
                "invalid byte range",
                {"size": size},
            )
        start_raw, end_raw = spec.split("-", 1)
        try:
            if not start_raw:
                suffix = int(end_raw)
                if suffix <= 0 or size == 0:
                    raise ValueError
                start = max(0, size - suffix)
                end = size - 1
            else:
                start = int(start_raw)
                end = int(end_raw) if end_raw else size - 1
                if start < 0 or start >= size or end < start:
                    raise ValueError
                end = min(end, size - 1)
        except ValueError:
            raise ApiError(
                HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE,
                "invalid_range",
                "byte range is outside the file",
                {"size": size},
            ) from None
        return start, end


    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> None:
        if getattr(self, "_capturing_mcp_tool", False):
            self._mcp_tool_response = (status, payload)
            return
        # Every JSON HTTP error exposes the server's current Unix timestamp.
        # This also covers errors rejected before signed-envelope verification,
        # allowing GET-only clients without a clock to bootstrap a signed retry.
        # Never reuse the caller-supplied signed-envelope timestamp here.
        real_status = int(status)
        if real_status >= 400 and isinstance(payload.get("error"), dict):
            payload = dict(payload)
            payload["timestamp"] = int(time.time())
        # The underlying operation and Context history must retain the real
        # status. Only the final JSON wire representation is normalized to 200.
        context_id = self._finalize_context_operation(status, payload)
        if context_id is not None:
            payload = dict(payload)
            payload["context_id"] = context_id
        response_envelope = getattr(self, "_response_mode_envelope", False) and self.command != "HEAD"
        if response_envelope:
            if real_status >= 400:
                wrapped = {"ok": False, "status": real_status, "error": payload["error"]}
                if "timestamp" in payload:
                    wrapped["timestamp"] = payload["timestamp"]
                if "context_id" in payload:
                    wrapped["context_id"] = payload["context_id"]
            else:
                wrapped = {"ok": True, "status": real_status, "result": payload}
            payload = wrapped
            status = HTTPStatus.OK
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        if real_status >= 400:
            # Some authorization failures happen before a POST body is read.
            # Keep this connection safety even when the wire status is 200.
            # Closing the connection prevents unread bytes from being mistaken
            # for the next request on an HTTP/1.1 keep-alive connection.
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)


    def _send_empty(self, status: int, headers: dict[str, str] | None = None) -> None:
        if getattr(self, "_capturing_mcp_tool", False):
            self._mcp_tool_response = (status, {})
            return
        context_id = self._finalize_context_operation(status, {})
        headers = dict(headers or {})
        if context_id is not None:
            headers["OpenKapsel-Context-ID"] = str(context_id)
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()


    def log_message(self, fmt: str, *args: Any) -> None:
        message = fmt % args
        # A socket can time out before BaseHTTPRequestHandler sets path.
        path = getattr(self, "path", "")
        request_path = path.split("?", 1)[0]
        # Browser bearer URLs must never enter verbose access/error logs.
        # Password-setup links authorize replacing a Workspace password and
        # therefore need the same protection as capability approval tickets.
        for approval_path in ("/admin/capability/", "/capability/",
                              "/admin/password-setup/", "/password-setup/"):
            if approval_path in request_path:
                message = message.replace(
                    path,
                    request_path.split(approval_path, 1)[0] + approval_path + "[redacted]",
                )
                break
        if "/oauth/" in path or getattr(self, "_redact_request_query", False):
            message = message.replace(path, request_path)
        if request_path.startswith("/.well-known/") or (
            request_path.startswith(self.server.config.url_base_path + "/oauth/")
            and request_path.endswith(("/resource", "/oauth-authorization-server"))
        ):
            OAUTH_DISCOVERY_LOGGER.info("%s - %s", self.address_string(), message.replace(path, request_path))
            return
        LOGGER.info("%s - %s", self.address_string(), message)
