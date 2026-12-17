"""Mapping Shell Job Manager adapter; RPC stays entirely inside ClientRuntime."""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from openkapsel.job_manager import JOB_RE, prepare_home, request, state_home


class SharedClientTasks:
    def __init__(self, legacy, *, url, home=None, job_sandbox=None):
        self.legacy = legacy
        self.job_sandbox = job_sandbox
        self.files = legacy.files
        self.id = urlsplit(url).path.rsplit("/", 1)[-1]
        self.home = (state_home() if home is None else Path(home)).expanduser().resolve()
        # The Manager stores SQLite metadata and task I/O:
        # never let the Manager's private state be exposed by the Mapping.
        try:
            self.home.relative_to(self.files.root)
        except ValueError:
            pass
        else:
            raise ValueError("shared Job Manager state must be outside Mapping exports")
        if len(self.id) != 24 or not all(c.isalnum() or c in "_-" for c in self.id):
            raise ValueError("mapping URL must end with a 24-character mapping ID")
        self.legacy.shell_mapping_key = self.id

    def __getattr__(self, name):
        return getattr(self.legacy, name)

    def capabilities(self):
        result = self.legacy.capabilities()
        result.update(
            manager_max_tasks=128,
            manager_max_per_mapping=self.legacy.max_jobs,
            job_manager=True,
            reconnect_persistence=True,
            restart_persistence=True,
            restart_persistence_timeout_gt=120,
            result_storage="client_memory_or_shared_manager_disk",
            uncollected_results="client_memory_or_disk_spool",
            manager_max_seconds=None,
            default_seconds=120,
            detached=True,
            detached_timeout_policy="forbidden",
            detached_output="direct_disk",
        )
        if self.job_sandbox is not None and not self.legacy.approval_only:
            result.update(
                sandbox=True,
                backend=self.job_sandbox["type"],
                network=self.job_sandbox["network_mode"],
                restart_persistence_timeout_gt=0,
                result_storage="shared_manager_disk",
                uncollected_results="disk_spool",
            )
        return result

    def has_active_jobs(self):
        # External Manager-owned jobs must NEVER defer a Client source reload.
        # Existing async RPC jobs are still Client-owned and block reload.
        return self.legacy.has_active_jobs()

    def close(self):
        # The legacy in-client workers still close; shared shell jobs are NOT
        # interrupted. Only explicit manager --stop or task_kill terminates.
        self.legacy.close()

    def dispatch(self, op, args):
        # RPC (both sync and async) uses the original Client code path.
        if op == "task_start" and isinstance(args.get("rpc"), dict):
            if args.get("unsandboxed", False) is not False:
                raise OSError(errno.EACCES, "Shell approval cannot authorize RPC")
            return self.legacy.dispatch(op, args)
        if op == "task_list":
            remote = request(self.home, self.id, op)
            return remote + self.legacy.dispatch(op, args)
        tid = args.get("task_id", "")
        if op == "task_start":
            if not JOB_RE.fullmatch(tid):
                raise OSError(errno.EINVAL, "Shell Job ID must be & followed by 4 alphanumeric chars and &")
            if getattr(self, "full_approval_active", lambda: False)():
                args = dict(args, unsandboxed=True)
            unsandboxed = args.get("unsandboxed", False)
            if type(unsandboxed) is not bool:
                raise OSError(errno.EINVAL, "unsandboxed must be a boolean")
            if not self.legacy.enabled and not unsandboxed:
                raise OSError(errno.EACCES, "client execution is disabled")
            detached = args.get("detached", False)
            if type(detached) is not bool:
                raise OSError(errno.EINVAL, "detached must be boolean")
            if detached:
                if "timeout_seconds" in args:
                    raise OSError(errno.EINVAL, "detached does not accept timeout_seconds")
                if not unsandboxed:
                    raise OSError(errno.EACCES, "detached requires unsandboxed Shell")
                invocation = dict(args)
                timeout = None
            else:
                timeout = args.get("timeout_seconds")
                if timeout is None:
                    timeout = 120
                if (type(timeout) not in (int, float) or
                        not 0.1 <= timeout < float("inf")):
                    raise OSError(errno.EINVAL, "invalid Shell timeout")
                invocation = dict(args, timeout_seconds=timeout)
            if self.legacy.approval_only and not unsandboxed:
                # An unapproved Windows command may only run the Client's
                # literal file-command interpreter, never the shared Manager.
                return self.legacy.dispatch(op, invocation)
            if not detached and timeout <= 120 and (self.job_sandbox is None or unsandboxed):
                # Legacy short Shell remains Client-owned. When native Job
                # sandboxing is configured, *every* Shell must use the Manager
                # or short jobs would bypass the requested restrictions.
                return self.legacy.dispatch(op, invocation)
            # Long Shell is owned by the independent shared Job Manager.
            return request(self.home, self.id, op, self._prepare(invocation))
        if not JOB_RE.fullmatch(tid):
            return self.legacy.dispatch(op, args)
        if op not in {"task_get", "task_stdin", "task_interrupt", "task_kill"}:
            raise OSError(errno.ENOSYS, "unknown task operation")
        # Short Shell jobs share the same public ID shape as long ones.
        # Choose the in-process record while it exists. No mapping key or
        # other Client configuration is requested from the API caller.
        with self.legacy.lock:
            if tid in self.legacy.tasks:
                return self.legacy.dispatch(op, args)
        return request(self.home, self.id, op, args)

    def _prepare(self, args):
        """Apply Client execution policy before the Manager gets subprocess argv."""
        legacy = self.legacy
        unsandboxed = args.get("unsandboxed", False)
        if type(unsandboxed) is not bool:
            raise OSError(errno.EINVAL, "unsandboxed must be a boolean")
        sandboxed = legacy.sandbox and not unsandboxed
        native_sandbox = self.job_sandbox if not unsandboxed else None
        command = args.get("command")
        argv = args.get("argv")
        if command is not None:
            if (argv is not None or not isinstance(command, str) or not command.strip()
                    or len(command) > 100000 or "\x00" in command):
                raise OSError(errno.EINVAL, "invalid command")
            argv = ([ "cmd.exe", "/d", "/s", "/c", command ]
                    if os.name == "nt" and not sandboxed
                    else ["/bin/sh", "-c", command])
        if not isinstance(argv, list) or not argv or len(argv) > 256 or any(
            not isinstance(arg, str) or "\x00" in arg for arg in argv
        ) or sum(map(len, argv)) > 32768:
            raise OSError(errno.EINVAL, "invalid argv")
        interactive = args.get("interactive", command is None)
        if type(interactive) is not bool:
            raise OSError(errno.EINVAL, "invalid interactive flag")
        cwd = self.files.path(args.get("cwd", "."))
        if os.name == "nt":
            with self.files.paths.guard(cwd, include_final=True):
                if not cwd.is_dir():
                    raise OSError(errno.ENOTDIR, "cwd is not a directory")
        else:
            descriptor = self.files.paths.open(cwd, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            os.close(descriptor)
        detached = args.get("detached", False)
        if type(detached) is not bool:
            raise OSError(errno.EINVAL, "detached must be boolean")
        if detached and (not unsandboxed or native_sandbox is not None or sandboxed):
            raise OSError(errno.EACCES, "detached requires unsandboxed Shell")
        if detached and "timeout_seconds" in args:
            raise OSError(errno.EINVAL, "detached does not accept timeout_seconds")
        timeout = None if detached else args.get("timeout_seconds", 120)
        if not detached and timeout is None:
            timeout = 120
        if not detached and (type(timeout) not in (int, float) or
                not 0.1 <= timeout < float("inf")):
            raise OSError(errno.EINVAL, "invalid task timeout")
        # Unsandboxed long jobs are explicitly approved host commands; don't
        # discard the operator's environment. Sandboxed jobs keep isolation.
        env = (dict(os.environ) if not sandboxed and native_sandbox is None else {
            k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "LANG")
            if k in os.environ
        })
        executable = None
        container = None
        if sandboxed:
            container = "openkapsel-client-" + self.id + "-" + args["task_id"][1:-1]
            mode = "rw" if self.files.writable else "ro"
            hidden = []
            if self.files.protected_paths:
                # The Manager must own the bind-mount source throughout the
                # running Job, even when ClientRuntime closes its temp files.
                home = prepare_home(self.home)
                masks = home / "masks"
                masks.mkdir(mode=0o700, exist_ok=True)
                mask = masks / (self.id + "." + args["task_id"])
                try:
                    fd = os.open(mask, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                except FileExistsError:
                    if not mask.is_file() or mask.stat().st_size:
                        raise OSError(errno.EACCES, "unsafe persistent sandbox mask")
                else:
                    os.close(fd)
                for protected in sorted(self.files.protected_paths, key=str):
                    relative = protected.relative_to(self.files.root).as_posix()
                    hidden.extend(["--volume", f"{mask}:/workspace/{relative}:ro"])
            argv = [
                "podman", "run", "--rm", "--name", container, "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "--pids-limit", str(legacy.processes),
                "--memory", f"{legacy.memory_mb}m", "--cpus", str(legacy.cpus),
                "--network", "slirp4netns" if legacy.network else "none",
                "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
                "--volume", f"{self.files.root}:/workspace:{mode}", *hidden,
                "--workdir", "/workspace/" + cwd.relative_to(self.files.root).as_posix(),
                "--tmpfs", "/workspace/.openkapsel:rw,nosuid,nodev,noexec,size=1m",
                "--interactive", legacy.image, *argv,
            ]
        if command is not None and os.name == "nt" and not sandboxed and native_sandbox is None:
            executable = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
            argv = f'"{executable}" /d /s /c "{command}"'
        prepared = {
            "task_id": args["task_id"], "argv": argv, "cwd": str(cwd),
            "interactive": interactive,
            "env": env, "executable": executable, "container": container,
        }
        if detached:
            prepared["detached"] = True
        else:
            prepared["timeout_seconds"] = float(timeout)
        # Client policy overrides caller arguments; Manager also enforces
        # an independent global limit.
        prepared["max_jobs"] = legacy.max_jobs
        if native_sandbox is not None:
            prepared["sandbox"] = json.dumps(
                native_sandbox, separators=(",", ":"), ensure_ascii=False,
            )
        return prepared
