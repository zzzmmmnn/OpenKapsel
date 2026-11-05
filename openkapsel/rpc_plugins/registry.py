"""Explicit, bounded client RPC plugin loading and self-description."""

from __future__ import annotations

import errno
import importlib
import json
import re
from dataclasses import dataclass
from typing import Any, Protocol


_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
MAX_DESCRIPTION_CHARS = 1000
MAX_OPERATIONS_PER_PLUGIN = 64
MAX_OPERATION_SCHEMA_BYTES = 32 * 1024


class RpcPlugin(Protocol):
    family: str
    version: int
    description: str
    default_enabled: bool
    operations: dict[str, dict[str, Any]]

    def probe(self, config: dict[str, Any]) -> tuple[str, str | None, dict[str, Any] | None]:
        ...

    def dispatch(self, files: Any, operation: str, args: dict[str, Any]) -> dict[str, Any]:
        ...

    def dispatch_task(self, files: Any, operation: str, args: dict[str, Any], task: Any) -> dict[str, Any]:
        ...


@dataclass(frozen=True)
class RegisteredPlugin:
    family: str
    plugin: RpcPlugin
    source: str
    description: str
    default_enabled: bool
    operations: dict[str, dict[str, Any]]
    configured_enabled: bool | None = None
    plugin_config: dict[str, Any] | None = None
    config_owner: str = "rpc"


def _entry_settings(value: Any, *, label: str) -> tuple[bool, dict[str, Any]]:
    if isinstance(value, bool):
        return value, {}
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a boolean or an object")
    unknown = set(value) - {"enabled", "config"}
    if unknown:
        raise ValueError(f"unsupported {label} settings: " + ", ".join(sorted(unknown)))
    if "enabled" not in value or not isinstance(value["enabled"], bool):
        raise ValueError(f"{label}.enabled must be a boolean")
    plugin_config = value.get("config", {})
    if plugin_config is None:
        plugin_config = {}
    if not isinstance(plugin_config, dict):
        raise ValueError(f"{label}.config must be an object")
    return value["enabled"], plugin_config


def _description(value: Any, *, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} description must be a string")
    value = value.strip()
    if not value or len(value) > MAX_DESCRIPTION_CHARS:
        raise ValueError(f"{label} description must contain 1-{MAX_DESCRIPTION_CHARS} characters")
    return value


def _operation_specs(value: Any, *, family: str) -> dict[str, dict[str, Any]]:
    if not isinstance(value, dict) or not value or len(value) > MAX_OPERATIONS_PER_PLUGIN:
        raise ValueError(f"RPC plugin {family} must declare 1-{MAX_OPERATIONS_PER_PLUGIN} operations")
    result: dict[str, dict[str, Any]] = {}
    for operation, raw in value.items():
        if not isinstance(operation, str) or not _NAME.fullmatch(operation):
            raise ValueError(f"RPC plugin {family} has an invalid operation name")
        if (
            not isinstance(raw, dict)
            or not {"description", "input_schema"} <= set(raw)
            or set(raw) - {"description", "input_schema", "write", "execution"}
        ):
            raise ValueError(
                f"RPC plugin {family}.{operation} must declare description/input_schema and optional write/execution"
            )
        description = _description(raw["description"], label=f"RPC plugin {family}.{operation}")
        schema = raw["input_schema"]
        if not isinstance(schema, dict) or schema.get("type") != "object":
            raise ValueError(f"RPC plugin {family}.{operation} input_schema must be an object schema")
        try:
            encoded = json.dumps(schema, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError(f"RPC plugin {family}.{operation} input_schema must be JSON serializable") from None
        if len(encoded) > MAX_OPERATION_SCHEMA_BYTES:
            raise ValueError(f"RPC plugin {family}.{operation} input_schema is too large")
        write = raw.get("write", False)
        if not isinstance(write, bool):
            raise ValueError(f"RPC plugin {family}.{operation} write must be boolean")
        execution = raw.get("execution", "task" if write else "sync")
        if execution not in {"sync", "task"}:
            raise ValueError(f"RPC plugin {family}.{operation} execution must be sync or task")
        result[operation] = {
            "description": description,
            "input_schema": json.loads(encoded.decode("utf-8")),
            "write": write,
            "execution": execution,
        }
    return result


def _plugin_object(value: Any) -> tuple[RpcPlugin, str, bool, dict[str, dict[str, Any]]]:
    if isinstance(value, type):
        value = value()
    elif callable(value) and not hasattr(value, "family"):
        value = value()
    family = getattr(value, "family", None)
    version = getattr(value, "version", None)
    if not isinstance(family, str) or not _NAME.fullmatch(family):
        raise ValueError("RPC plugin family must match [a-z][a-z0-9_]{0,31}")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError(f"RPC plugin {family} has an invalid version")
    description = _description(getattr(value, "description", None), label=f"RPC plugin {family}")
    default_enabled = getattr(value, "default_enabled", False)
    if not isinstance(default_enabled, bool):
        raise ValueError(f"RPC plugin {family} default_enabled must be boolean")
    operations = _operation_specs(getattr(value, "operations", None), family=family)
    if not callable(getattr(value, "probe", None)) or not callable(getattr(value, "dispatch", None)):
        raise ValueError(f"RPC plugin {family} must implement probe and dispatch")
    if any(spec["execution"] == "task" for spec in operations.values()) and not callable(
        getattr(value, "dispatch_task", None)
    ):
        raise ValueError(f"RPC plugin {family} task operations require dispatch_task")
    return value, description, default_enabled, operations


class ClientRpcRegistry:
    def __init__(self):
        self._plugins: dict[str, RegisteredPlugin] = {}

    @property
    def families(self) -> frozenset[str]:
        return frozenset(self._plugins)

    def register(
        self, plugin: RpcPlugin, *, source: str, configured_enabled: bool | None = None,
        plugin_config: dict[str, Any] | None = None, config_owner: str = "rpc",
    ) -> None:
        plugin, description, default_enabled, operations = _plugin_object(plugin)
        if plugin.family == "file":
            raise ValueError("file is a reserved core RPC family")
        if plugin.family in self._plugins:
            raise ValueError(f"duplicate RPC plugin family: {plugin.family}")
        self._plugins[plugin.family] = RegisteredPlugin(
            plugin.family, plugin, source, description, default_enabled, operations,
            configured_enabled, plugin_config, config_owner,
        )

    @staticmethod
    def _split_import_spec(spec: str) -> tuple[str, str]:
        if not isinstance(spec, str) or not spec or spec.count(":") != 1:
            raise ValueError("rpc_plugins keys must use module:object syntax")
        module_name, object_name = spec.split(":", 1)
        if not module_name or not object_name or object_name.startswith("_"):
            raise ValueError("invalid RPC plugin import spec")
        return module_name, object_name

    def load_import_spec(
        self, spec: str, *, enabled: bool = True, plugin_config: dict[str, Any] | None = None
    ) -> None:
        module_name, object_name = self._split_import_spec(spec)
        if not enabled:
            return
        module = importlib.import_module(module_name)
        try:
            plugin = getattr(module, object_name)
        except AttributeError:
            raise ValueError(f"RPC plugin object not found: {spec}") from None
        self.register(
            plugin, source=spec, configured_enabled=True, plugin_config=plugin_config or {},
            config_owner="rpc_plugins",
        )

    def capability_map(self, config: dict[str, Any]) -> dict[str, dict[str, Any]]:
        raw = config.get("rpc", {})
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ValueError("rpc must be an object")
        if "file" in raw:
            raise ValueError("rpc.file has been removed; remove this key, core file RPC is always enabled")
        allowed = {
            family for family, registered in self._plugins.items()
            if registered.config_owner == "rpc"
        }
        unknown = set(raw) - allowed
        if unknown:
            raise ValueError("unsupported rpc categories: " + ", ".join(sorted(unknown)))

        from openkapsel.mapping.mapping_transport import FILE_API_OPERATIONS
        result: dict[str, dict[str, Any]] = {
            "file": {
                "state": "available",
                "version": 4,
                "operations": sorted(FILE_API_OPERATIONS),
            }
        }
        for family, registered in self._plugins.items():
            if registered.config_owner == "rpc_plugins":
                enabled = bool(registered.configured_enabled)
                plugin_config = registered.plugin_config or {}
            elif family in raw:
                enabled, plugin_config = _entry_settings(raw[family], label=f"rpc.{family}")
            else:
                enabled, plugin_config = registered.default_enabled, {}
            if not enabled:
                continue
            plugin = registered.plugin
            state, reason, details = plugin.probe(plugin_config)
            if state not in {"available", "unsupported"}:
                raise ValueError(f"RPC plugin {family} returned invalid probe state")
            if state != "available":
                continue
            capability: dict[str, Any] = {
                "state": "available",
                "version": plugin.version,
                "description": registered.description,
                # Keep the compact list for compatibility with existing servers.
                "operations": sorted(registered.operations),
                # New clients self-describe every operation for dynamic callers.
                "operation_specs": registered.operations,
                "read_only": not any(spec["write"] for spec in registered.operations.values()),
                "plugin": registered.source,
            }
            if details:
                capability["details"] = details
            result[family] = capability
        return result

    def close(self) -> None:
        for registered in self._plugins.values():
            close = getattr(registered.plugin, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass

    def operation_spec(self, family: str, operation: str) -> dict[str, Any] | None:
        registered = self._plugins.get(family)
        if registered is None:
            return None
        spec = registered.operations.get(operation)
        return dict(spec) if spec is not None else None

    def dispatch_sync(
        self,
        files: Any,
        family: str,
        operation: str,
        args: dict[str, Any],
    ) -> dict[str, Any]:
        if not isinstance(family, str) or not isinstance(operation, str) or not isinstance(args, dict):
            raise ValueError("invalid RPC plugin request")
        registered = self._plugins.get(family)
        if registered is None:
            raise OSError(errno.ENOSYS, "unsupported RPC plugin family")
        spec = registered.operations.get(operation)
        if spec is None:
            raise OSError(errno.ENOSYS, "unsupported RPC plugin operation")
        if spec["execution"] != "sync":
            raise OSError(errno.EINVAL, "RPC plugin operation must run as a task")
        capability = files.rpc_capabilities.get(family, {})
        if capability.get("state") != "available":
            raise OSError(errno.ENOSYS, "RPC plugin is not available")
        return registered.plugin.dispatch(files, operation, args)

    def dispatch_task(
        self,
        files: Any,
        family: str,
        operation: str,
        args: dict[str, Any],
        task: Any,
    ) -> dict[str, Any]:
        registered = self._plugins.get(family)
        if registered is None:
            raise OSError(errno.ENOSYS, "unsupported RPC plugin family")
        spec = registered.operations.get(operation)
        if spec is None:
            raise OSError(errno.ENOSYS, "unsupported RPC plugin operation")
        if spec["execution"] != "task":
            raise OSError(errno.EINVAL, "RPC plugin operation is not task-based")
        capability = files.rpc_capabilities.get(family, {})
        if capability.get("state") != "available":
            raise OSError(errno.ENOSYS, "RPC plugin is not available")
        if spec["write"] and not files.writable:
            raise OSError(errno.EROFS, "client export is read-only")
        return registered.plugin.dispatch_task(files, operation, args, task)


def load_server_rpc_registry(config: dict[str, Any] | None = None) -> ClientRpcRegistry:
    """Load RPC families that are safe to execute against a server workspace."""
    registry = ClientRpcRegistry()
    from .git import plugin as git_plugin
    from .archive import plugin as archive_plugin
    from .file_search import plugin as file_search_plugin

    registry.register(git_plugin, source="openkapsel.rpc_plugins.git:plugin")
    registry.register(archive_plugin, source="openkapsel.rpc_plugins.archive:plugin")
    registry.register(file_search_plugin, source="openkapsel.rpc_plugins.file_search:plugin")
    from .local_skill import LocalSkillRpcPlugin
    registry.register(LocalSkillRpcPlugin(config or {}, origin="server"),
                      source="openkapsel.rpc_plugins.local_skill:LocalSkillRpcPlugin")
    return registry


def load_client_rpc_registry(config: dict[str, Any]) -> ClientRpcRegistry:
    registry = ClientRpcRegistry()
    from .git import plugin as git_plugin
    from .archive import plugin as archive_plugin
    from .file_search import plugin as file_search_plugin

    registry.register(git_plugin, source="openkapsel.rpc_plugins.git:plugin")
    registry.register(archive_plugin, source="openkapsel.rpc_plugins.archive:plugin")
    registry.register(file_search_plugin, source="openkapsel.rpc_plugins.file_search:plugin")
    from .local_skill import LocalSkillRpcPlugin
    registry.register(LocalSkillRpcPlugin(config, origin="client"),
                      source="openkapsel.rpc_plugins.local_skill:LocalSkillRpcPlugin")
    from .structured import plugin as structured_plugin
    from .tabular import plugin as tabular_plugin
    from .ssh import SshRpcPlugin
    registry.register(structured_plugin, source="openkapsel.rpc_plugins.structured:plugin")
    registry.register(tabular_plugin, source="openkapsel.rpc_plugins.tabular:plugin")
    rpc_config = config.get("rpc", {})
    if rpc_config is None:
        rpc_config = {}
    if not isinstance(rpc_config, dict):
        raise ValueError("rpc must be an object")
    ssh_value = rpc_config.get("ssh", False)
    if isinstance(ssh_value, bool):
        ssh_enabled = ssh_value
        ssh_plugin_config = config.get("ssh", {}) if ssh_enabled else {}
        if ssh_plugin_config is None:
            ssh_plugin_config = {}
        if not isinstance(ssh_plugin_config, dict):
            raise ValueError("ssh must be an object")
    else:
        ssh_enabled, ssh_plugin_config = _entry_settings(ssh_value, label="rpc.ssh")
    registry.register(
        SshRpcPlugin({"ssh": ssh_plugin_config} if ssh_enabled else {}),
        source="openkapsel.rpc_plugins.ssh:SshRpcPlugin",
    )

    specs = config.get("rpc_plugins", {})
    if specs is None:
        specs = {}
    if not isinstance(specs, dict):
        raise ValueError("rpc_plugins must be an object keyed by module:object")
    if len(specs) > 32:
        raise ValueError("too many rpc_plugins")
    for spec, value in specs.items():
        registry._split_import_spec(spec)
        enabled, plugin_config = _entry_settings(value, label=f"rpc_plugins.{spec}")
        registry.load_import_spec(spec, enabled=enabled, plugin_config=plugin_config)
    return registry
