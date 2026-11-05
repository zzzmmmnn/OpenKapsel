"""Fixed read-only RPC family for locally configured Agent Skills."""
from __future__ import annotations

import errno

from openkapsel.extensions.local_skills import SkillRegistry, parse_settings
from openkapsel.errors import ApiError
from openkapsel.rpc_plugins._data import response, validate


def _schema(properties: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": properties,
            "required": required or [], "additionalProperties": False}


class LocalSkillRpcPlugin:
    family = "local_skill"
    version = 1
    description = "Discover local Agent Skills by metadata; read selected text on demand. Skills never execute."
    default_enabled = True
    operations = {
        "list": {
            "description": "List bounded local Skill metadata; no Markdown or scripts are loaded.",
            "input_schema": _schema({
                "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            }), "write": False, "execution": "sync",
        },
        "read": {
            "description": "Read a named Skill's SKILL.md if unchanged since startup.",
            "input_schema": _schema({
                "name": {"type": "string", "minLength": 1, "maxLength": 64},
                "expected_hash": {"type": "string", "minLength": 64, "maxLength": 64},
            }, ["name"]), "write": False, "execution": "sync",
        },
        "resource": {
            "description": "Read one text file under a Skill's references/ or assets/ directory.",
            "input_schema": _schema({
                "name": {"type": "string", "minLength": 1, "maxLength": 64},
                "path": {"type": "string", "minLength": 1, "maxLength": 512},
                "expected_hash": {"type": "string", "minLength": 64, "maxLength": 64},
            }, ["name", "path"]), "write": False, "execution": "sync",
        },
    }

    def __init__(self, config: dict, *, origin: str):
        self.registry = SkillRegistry(parse_settings(config))
        self.origin = origin

    def probe(self, _config: dict):
        if not self.registry.settings.enabled:
            return "unsupported", "local Skill discovery is disabled", None
        return "available", None, {"generation": self.registry.generation}

    def dispatch(self, _files, operation: str, args: dict):
        def run():
            if operation not in self.operations:
                raise ApiError(400, "local_skill_operation", "unsupported local Skill operation")
            validate(args, self.operations[operation]["input_schema"])
            try:
                if operation == "list":
                    return self.registry.list(origin=self.origin, **args)
                if operation == "read":
                    return self.registry.read(args["name"], expected_hash=args.get("expected_hash"), origin=self.origin)
                return self.registry.resource(args["name"], args["path"],
                                              expected_hash=args.get("expected_hash"), origin=self.origin)
            except OSError as exc:
                if exc.errno == errno.EAGAIN:
                    raise ApiError(409, "local_skill_stale", "Skill source changed; restart to rescan") from None
                if exc.errno == errno.EFBIG:
                    raise ApiError(413, "local_skill_too_large", "Skill file exceeds read limit") from None
                if exc.errno == errno.EINVAL:
                    raise ApiError(400, "local_skill_invalid_arguments", "invalid local Skill arguments") from None
                raise
        return response(run)
