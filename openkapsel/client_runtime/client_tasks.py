"""Client-owned execution policy and bounded asynchronous task lifetime."""

from __future__ import annotations

import base64
import errno
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from openkapsel.errors import ApiError
from openkapsel.podman_identifiers import is_client_container


class RpcTaskContext:
    """Cooperative task context supplied to task-based RPC plugins."""

    def __init__(self, task):
        self.task = task

    @property
    def cancelled(self):
        return self.task["cancel"].is_set()

    def check_cancelled(self):
        if self.cancelled:
            raise OSError(errno.ECANCELED, "RPC task was cancelled")

    def write(self, value):
        data = value if isinstance(value, bytes) else str(value).encode("utf-8", errors="replace")
        with self.task["output_lock"]:
            room = max(0, 2 * 1024 * 1024 - len(self.task["output"]))
            self.task["output"].extend(data[:room])
            self.task["truncated"] |= len(data) > room

    def cancel(self, *, force):
        self.task["cancel"].set()
        with self.task["process_lock"]:
            process = self.task.get("process")
        if process is None or process.poll() is not None:
            return
        try:
            if os.name == "nt":
                if force:
                    subprocess.run(
                        ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=10,
                    )
                else:
                    process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(process.pid, signal.SIGKILL if force else signal.SIGINT)
        except ProcessLookupError:
            pass

    def run_process(self, argv, *, cwd=None, env=None):
        """Run one cancellable subprocess and stream combined output into the task."""
        self.check_cancelled()
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            close_fds=True,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            shell=False,
        )
        with self.task["process_lock"]:
            self.task["process"] = process

        def collect():
            assert process.stdout is not None
            with process.stdout:
                while data := process.stdout.read(8192):
                    self.write(data)

        reader = threading.Thread(target=collect, daemon=True)
        reader.start()
        try:
            while process.poll() is None:
                if self.task["cancel"].wait(0.1):
                    self.cancel(force=self.task["force_killed"])
                else:
                    continue
                if process.poll() is None:
                    time.sleep(0.05)
            reader.join()
            self.check_cancelled()
            return process.returncode
        finally:
            with self.task["process_lock"]:
                if self.task.get("process") is process:
                    self.task["process"] = None


class ClientTasks:
    # Shell runs here only for short jobs; long Mapping Shell uses Job Manager.
    LOCAL_SHELL_MAX_SECONDS = 120

    def __init__(self, files, *, enabled=False, sandbox=True, backend="podman",
                 image="docker.io/library/python:3.14-slim-trixie", network=False,
                 max_tasks=4, max_seconds=600, memory_mb=256, processes=64, cpus=1,
                 max_jobs=8,
                 managed_sandbox=False, approval_only=False, powershell_rules=(),
                 git_network_mode="full", git_allowed_domains=()):
        self.files = files
        self.approval_only = approval_only
        self.powershell_rules = tuple(powershell_rules)
        # Network Git RPCs are independent of Shell, and do not run through
        # the Job Manager. Apply the Client-owned network policy here rather
        # than trusting Server-provided RPC arguments.
        if git_network_mode not in {"none", "full", "domain_allowlist"}:
            raise ValueError("invalid Client Git network policy")
        from openkapsel.execution.network_proxy import normalize_domain_rules
        git_allowed_domains = tuple(normalize_domain_rules(list(git_allowed_domains)))
        if git_network_mode == "domain_allowlist" and not git_allowed_domains:
            raise ValueError("Client Git domain allowlist requires domains")
        self.git_network_mode = git_network_mode
        self.git_allowed_domains = git_allowed_domains if git_network_mode == "domain_allowlist" else ()
        self.enabled, self.sandbox, self.backend = enabled, sandbox, backend
        self.image, self.network = image, network
        self.max_tasks, self.max_seconds = max_tasks, max_seconds
        self.max_jobs = max_jobs
        self.memory_mb, self.processes, self.cpus = memory_mb, processes, cpus
        for name, value in {"max_tasks": max_tasks, "max_seconds": max_seconds, "memory_mb": memory_mb, "processes": processes, "max_jobs": max_jobs}.items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        if max_tasks > 64 or max_jobs > 128 or max_seconds > 86400 or isinstance(cpus, bool) or not isinstance(cpus, (float, int)) or not 0 < cpus <= 1024:
            raise ValueError("invalid client execution limits")
        if enabled and not sandbox and not files.writable and not managed_sandbox:
            raise ValueError("native unsandboxed execution requires explicit writable=true")
        if enabled and sandbox and (backend != "podman" or not shutil.which("podman")):
            raise ValueError("enabled Podman sandbox requires Podman")
        self.secret_mask_path = None
        if enabled and sandbox and files.protected_paths:
            descriptor, mask_path = tempfile.mkstemp(prefix="openkapsel-secret-mask-")
            os.close(descriptor)
            if os.name != "nt":
                os.chmod(mask_path, 0o600)
            self.secret_mask_path = Path(mask_path)
        self.lock = threading.RLock()
        self.tasks = {}
        self.closed = False

    def capabilities(self):
        return {"enabled": self.enabled, "sandbox": self.sandbox,
                "approval_required": self.approval_only,
                "safe_powershell": self.approval_only,
                "backend": self.backend if self.sandbox else "native-unsandboxed",
                "platform": sys.platform, "max_tasks": self.max_tasks,
                "max_jobs": self.max_jobs,
                "shell_command": True, "unsandboxed": True, "shell": "cmd.exe" if os.name == "nt" and not self.sandbox else "/bin/sh",
                "reconnect_persistence": True, "result_storage": "client_memory",
                "rpc_tasks": True,
                "max_records": self.max_tasks + 4,
                "uncollected_results": "retained_until_client_exit",
                "max_seconds": self.max_seconds, "network": self.network if self.sandbox else "host"}

    def has_active_jobs(self):
        with self.lock:
            return any(item["finished_at"] is None for item in self.tasks.values())

    def dispatch(self, op, args):
        with self.lock:
            self._prune()
            if op == "task_list":
                return [self._public(task, include_result=False) for task in self.tasks.values()]
            tid = args.get("task_id", "")
            legacy_id = (isinstance(tid, str) and 8 <= len(tid) <= 64
                         and tid.replace("-", "").replace("_", "").isalnum())
            shell_id = (isinstance(tid, str) and len(tid) == 6
                        and tid.startswith("&") and tid.endswith("&")
                        and tid[1:5].isascii() and tid[1:5].isalnum())
            if not (legacy_id or (shell_id and not (
                    op == "task_start" and isinstance(args.get("rpc"), dict)))):
                raise OSError(errno.EINVAL, "invalid task id")
            if op == "task_start":
                if not isinstance(args.get("rpc"), dict) and getattr(self, "full_approval_active", lambda: False)():
                    args = dict(args, unsandboxed=True)
                if tid in self.tasks:
                    return self._public(self.tasks[tid])
                unsandboxed = args.get("unsandboxed", False)
                if type(unsandboxed) is not bool:
                    raise OSError(errno.EINVAL, "unsandboxed must be a boolean")
                if isinstance(args.get("rpc"), dict):
                    if unsandboxed:
                        raise OSError(errno.EACCES, "Shell approval cannot authorize RPC")
                    return self._start_rpc(tid, args)
                if self.approval_only and not unsandboxed:
                    from openkapsel.client_runtime.windows_powershell_policy import parse_simple_powershell
                    parsed = parse_simple_powershell(args.get("command"))
                    if parsed is None:
                        raise OSError(errno.EACCES, "Windows Shell command requires approval")
                    if not self.enabled:
                        raise OSError(errno.EACCES, "client execution is disabled")
                    return self._start_simple_powershell(tid, args, parsed)
                if not self.enabled and not unsandboxed:
                    raise OSError(errno.EACCES, "client execution is disabled")
                return self._start(tid, args)
            task = self.tasks.get(tid)
            if task is None:
                raise OSError(errno.ENOENT, "task does not exist in this client runtime")
            if op == "task_get":
                offset = self.files._number(args.get("offset", 0))
                result = self._public(task)
                with task["output_lock"]:
                    result.update(output=base64.b64encode(bytes(task["output"][offset:offset + 65536])).decode(),
                                  output_size=len(task["output"]),
                                  next_offset=min(offset + 65536, len(task["output"])))
                    if task["finished_at"] is not None and offset <= len(task["output"]) and result["next_offset"] == len(task["output"]):
                        task["collected_at"] = task["collected_at"] or time.time()
                result["output_unread"] = self._output_unread(task)
                return result
            if op in {"task_interrupt", "task_kill"}:
                self._signal(task, force=op == "task_kill")
                return self._public(task)
            if op == "task_stdin":
                if task.get("kind", "shell") != "shell":
                    raise OSError(errno.EPIPE, "RPC tasks do not accept stdin")
                data = base64.b64decode(args.get("data", ""), validate=True)
                if len(data) > 16384:
                    raise OSError(errno.E2BIG, "stdin chunk too large")
                if not task["interactive"] or task["stdin_closed"] or task["process"].poll() is not None or task["process"].stdin.closed:
                    raise OSError(errno.EPIPE, "task stdin is closed")
                # A separate bounded queue avoids blocking the provider on a child
                # which does not consume stdin.
                try:
                    eof = args.get("eof", False)
                    if not isinstance(eof, bool):
                        raise OSError(errno.EINVAL, "eof must be a boolean")
                    task["input"].put_nowait((data, eof))
                    task["stdin_closed"] = eof
                except __import__("queue").Full:
                    raise OSError(errno.EBUSY, "task stdin buffer is full") from None
                return {"accepted": len(data)}
            raise OSError(errno.ENOSYS, "unknown task operation")

    def _start(self, tid, args):
        import queue
        sandboxed = self.sandbox and not args.get("unsandboxed", False)
        if len(self.tasks) >= self.max_tasks + 4:
            collected = [t for t in self.tasks.values() if t["collected_at"] is not None]
            if collected:
                oldest = min(collected, key=lambda t: t["collected_at"])
                self.tasks.pop(oldest["id"], None)
        if self.closed or sum(t["finished_at"] is None for t in self.tasks.values()) >= self.max_tasks or len(self.tasks) >= self.max_tasks + 4:
            raise OSError(errno.EBUSY, "client task or retained-result limit reached")
        argv = args.get("argv")
        command = args.get("command")
        if command is not None:
            if argv is not None or not isinstance(command, str) or not command.strip() or len(command) > 100000 or "\x00" in command:
                raise OSError(errno.EINVAL, "provide a bounded command or argv, not both")
            argv = (["cmd.exe", "/d", "/s", "/c", command] if os.name == "nt" and not sandboxed
                    else ["/bin/sh", "-c", command])
        if not isinstance(argv, list) or not argv or len(argv) > 256 or any(not isinstance(a, str) or "\x00" in a for a in argv) or sum(map(len, argv)) > 32768:
            raise OSError(errno.EINVAL, "argv must be a bounded string array")
        interactive = args.get("interactive", command is None)
        if not isinstance(interactive, bool):
            raise OSError(errno.EINVAL, "interactive must be a boolean")
        cwd = self.files.path(args.get("cwd", "."))
        if os.name == "nt":
            with self.files.paths.guard(cwd, include_final=True):
                if not cwd.is_dir():
                    raise OSError(errno.ENOTDIR, "cwd must be a directory")
        else:
            descriptor = self.files.paths.open(cwd, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            os.close(descriptor)
        timeout = args.get("timeout_seconds", self.LOCAL_SHELL_MAX_SECONDS)
        if timeout is None:
            timeout = self.LOCAL_SHELL_MAX_SECONDS
        if (type(timeout) not in (int, float) or
                not 0.1 <= timeout <= self.LOCAL_SHELL_MAX_SECONDS):
            raise OSError(errno.EINVAL, "local Shell timeout must be within 120 seconds")
        container = None
        # An approved unsandboxed Shell runs as the host user and inherits
        # that user's normal environment, including HOME and SSH_AUTH_SOCK.
        # Keep the restricted environment for sandboxed processes.
        env = (dict(os.environ) if not sandboxed else {
            key: os.environ[key] for key in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP", "LANG")
            if key in os.environ
        })
        if sandboxed:
            shell_id = tid[1:-1] if tid.startswith("&") and tid.endswith("&") else tid
            namespace = getattr(self, "shell_mapping_key", "")
            container = "openkapsel-client-" + (namespace + "-" if namespace else "") + shell_id
            mode = "rw" if self.files.writable else "ro"
            protected_mounts = []
            for protected in sorted(self.files.protected_paths, key=str):
                relative = protected.relative_to(self.files.root).as_posix()
                protected_mounts.extend([
                    "--volume", f"{self.secret_mask_path}:/workspace/{relative}:ro",
                ])
            argv = ["podman", "run", "--rm", "--name", container, "--cap-drop=ALL", "--security-opt=no-new-privileges",
                    "--pids-limit", str(self.processes), "--memory", f"{self.memory_mb}m", "--cpus", str(self.cpus),
                    "--network", "slirp4netns" if self.network else "none", "--read-only", "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
                    "--volume", f"{self.files.root}:/workspace:{mode}", *protected_mounts,
                    "--workdir", "/workspace/" + cwd.relative_to(self.files.root).as_posix(),
                    "--tmpfs", "/workspace/.openkapsel:rw,nosuid,nodev,noexec,size=1m",
                    "--interactive", self.image, *argv]
        executable = None
        if command is not None and os.name == "nt" and not sandboxed:
            # cmd's /s /c grammar is not the C-runtime argv quoting grammar
            # used by subprocess.list2cmdline. Preserve the command body
            # literally between the outer /s quotes, including embedded quotes.
            executable = os.path.join(os.environ["SystemRoot"], "System32", "cmd.exe")
            argv = f'"{executable}" /d /s /c "{command}"'
        process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE if interactive else subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   executable=executable,
                                   stderr=subprocess.STDOUT, close_fds=True,
                                   start_new_session=os.name != "nt",
                                   creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0)
        task = {"id": tid, "kind": "shell", "process": process, "started_at": time.time(), "finished_at": None,
                "collected_at": None,
                "interactive": interactive, "stdin_closed": not interactive,
                "interrupted": False, "force_killed": False,
                "output": bytearray(), "output_lock": threading.Lock(), "truncated": False,
                "input": queue.Queue(maxsize=8), "container": container, "timeout": timeout,
                "done": threading.Event()}
        self.tasks[tid] = task
        threading.Thread(target=self._collect, args=(task,), daemon=True).start()
        if interactive:
            threading.Thread(target=self._input, args=(task,), daemon=True).start()
        threading.Thread(target=self._deadline, args=(task,), daemon=True).start()
        return self._public(task)

    def _start_simple_powershell(self, tid, args, parsed):
        """Execute only allowlisted filesystem actions; no PowerShell process."""
        from openkapsel.client_runtime.windows_powershell_policy import (
            _checked_path, execute_simple_powershell,
        )
        if args.get("argv") is not None or args.get("interactive", False) is not False:
            raise OSError(errno.EACCES, "safe PowerShell only supports a single noninteractive command")
        timeout = args.get("timeout_seconds", self.LOCAL_SHELL_MAX_SECONDS)
        if timeout is None:
            timeout = self.LOCAL_SHELL_MAX_SECONDS
        if (type(timeout) not in (int, float) or
                not 0.1 <= timeout <= self.LOCAL_SHELL_MAX_SECONDS):
            raise OSError(errno.EINVAL, "safe PowerShell timeout must be within 120 seconds")
        cwd = self.files.path(args.get("cwd", "."))
        if hasattr(self.files.paths, "guard"):
            with self.files.paths.guard(cwd, include_final=True):
                if not cwd.is_dir():
                    raise OSError(errno.ENOTDIR, "cwd must be a directory")
        else:
            descriptor = self.files.paths.open(cwd, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            os.close(descriptor)
        from openkapsel.client_runtime.approved_file_api import ConfiguredFiles
        file_view = ConfiguredFiles(self.files, {"configured_client_paths": True},
                                    parsed.write, (), client_rules=self.powershell_rules)
        if parsed.operation != "pwd":
            _checked_path(file_view, cwd, parsed.path, write=parsed.write,
                          rules=self.powershell_rules)
        if len(self.tasks) >= self.max_tasks + 4:
            raise OSError(errno.EBUSY, "client retained task limit reached")
        if self.closed or sum(t["finished_at"] is None for t in self.tasks.values()) >= self.max_tasks:
            raise OSError(errno.EBUSY, "client task limit reached")
        task = {
            "id": tid, "kind": "safe_shell", "started_at": time.time(),
            "finished_at": None, "collected_at": None, "interactive": False,
            "stdin_closed": True, "interrupted": False, "force_killed": False,
            "output": bytearray(), "output_lock": threading.Lock(),
            "truncated": False, "timeout": float(timeout),
            "cancel": threading.Event(), "done": threading.Event(), "exit_code": None,
        }
        self.tasks[tid] = task

        def run():
            try:
                if task["cancel"].is_set():
                    raise OSError(errno.ECANCELED, "task cancelled")
                output = execute_simple_powershell(
                    file_view, cwd, parsed, rules=self.powershell_rules,
                ).encode("utf-8", errors="replace")
                with task["output_lock"]:
                    if not task["cancel"].is_set():
                        task["output"].extend(output[:2 * 1024 * 1024])
                        task["truncated"] = len(output) > 2 * 1024 * 1024
                task["exit_code"] = 130 if task["cancel"].is_set() else 0
            except (OSError, ValueError) as exc:
                with task["output_lock"]:
                    data = (str(exc) + "\n").encode("utf-8", errors="replace")
                    task["output"].extend(data[:8192])
                task["exit_code"] = 1
            finally:
                task["finished_at"] = time.time()
                task["done"].set()

        threading.Thread(target=run, daemon=True).start()
        threading.Thread(target=self._deadline, args=(task,), daemon=True).start()
        return self._public(task)

    def _start_rpc(self, tid, args):
        rpc = args.get("rpc", {})
        family = rpc.get("family")
        operation = rpc.get("operation")
        rpc_args = rpc.get("args", {})
        if not isinstance(family, str) or not isinstance(operation, str) or not isinstance(rpc_args, dict):
            raise OSError(errno.EINVAL, "invalid RPC task request")
        spec = self.files.rpc_registry.operation_spec(family, operation)
        if family == "git" and operation in {"fetch", "pull", "push", "clone"}:
            # Overwrite all untrusted network hints, including any supplied
            # by a compromised Server or a direct Mapping RPC caller.
            rpc_args = dict(rpc_args)
            unrestricted = getattr(self, "full_approval_active", lambda: False)()
            rpc_args["_network_mode"] = "full" if unrestricted else self.git_network_mode
            rpc_args["_allowed_domains"] = [] if unrestricted else list(self.git_allowed_domains)
        if spec is None or spec.get("execution") != "task":
            raise OSError(errno.EINVAL, "RPC operation is not task-based")
        if spec.get("write") and not self.files.writable:
            raise OSError(errno.EROFS, "client export is read-only")
        if len(self.tasks) >= self.max_tasks + 4:
            collected = [task for task in self.tasks.values() if task["collected_at"] is not None]
            if collected:
                oldest = min(collected, key=lambda task: task["collected_at"])
                self.tasks.pop(oldest["id"], None)
        if (
            self.closed
            or sum(task["finished_at"] is None for task in self.tasks.values()) >= self.max_tasks
            or len(self.tasks) >= self.max_tasks + 4
        ):
            raise OSError(errno.EBUSY, "client task or retained-result limit reached")
        timeout = args.get("timeout_seconds", self.max_seconds)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= self.max_seconds:
            raise OSError(errno.EINVAL, "timeout exceeds local policy")
        task = {
            "id": tid,
            "kind": "rpc",
            "rpc_family": family,
            "rpc_operation": operation,
            "write": bool(spec.get("write")),
            "execution": "task",
            "started_at": time.time(),
            "finished_at": None,
            "collected_at": None,
            "interactive": False,
            "stdin_closed": True,
            "interrupted": False,
            "force_killed": False,
            "output": bytearray(),
            "output_lock": threading.Lock(),
            "truncated": False,
            "timeout": float(timeout),
            "done": threading.Event(),
            "cancel": threading.Event(),
            "process": None,
            "process_lock": threading.Lock(),
            "exit_code": None,
            "result": None,
            "error": None,
        }
        task["rpc_context"] = RpcTaskContext(task)
        self.tasks[tid] = task
        threading.Thread(
            target=self._run_rpc_task,
            args=(task, family, operation, rpc_args),
            daemon=True,
        ).start()
        threading.Thread(target=self._deadline, args=(task,), daemon=True).start()
        return self._public(task)

    def _run_rpc_task(self, task, family, operation, rpc_args):
        try:
            response = self.files.rpc_registry.dispatch_task(
                self.files,
                family,
                operation,
                rpc_args,
                task["rpc_context"],
            )
            if not isinstance(response, dict) or type(response.get("status")) is not int:
                raise OSError(errno.EPROTO, "invalid RPC task response")
            if response["status"] == 200 and isinstance(response.get("body"), dict):
                task["result"] = response["body"]
                task["exit_code"] = 0
            else:
                error = response.get("error")
                if not isinstance(error, dict):
                    error = {"code": "rpc_task_failed", "message": "RPC task failed"}
                task["error"] = {
                    "status": response["status"],
                    "code": error.get("code", "rpc_task_failed"),
                    "message": error.get("message", "RPC task failed"),
                    "details": error.get("details"),
                }
                task["exit_code"] = 1
        except ApiError as exc:
            task["exit_code"] = 1
            task["error"] = {
                "status": int(exc.status),
                "code": exc.code,
                "message": exc.message,
                "details": exc.details,
            }
        except OSError as exc:
            if task["interrupted"]:
                task["exit_code"] = 130
            elif task["force_killed"]:
                task["exit_code"] = 137
            else:
                task["exit_code"] = 1
            task["error"] = {
                "status": 409 if exc.errno == errno.ECANCELED else 500,
                "code": "rpc_task_cancelled" if exc.errno == errno.ECANCELED else "rpc_task_failed",
                "message": "RPC task was cancelled" if exc.errno == errno.ECANCELED else "RPC task failed",
                "details": {"errno": exc.errno or errno.EIO},
            }
        except Exception:
            task["exit_code"] = 1
            task["error"] = {
                "status": 500,
                "code": "rpc_task_failed",
                "message": "RPC task failed",
                "details": None,
            }
        finally:
            task["finished_at"] = time.time()
            task["done"].set()

    def _collect(self, task):
        try:
            while data := task["process"].stdout.read1(8192):
                with task["output_lock"]:
                    room = max(0, 2 * 1024 * 1024 - len(task["output"]))
                    task["output"].extend(data[:room])
                    task["truncated"] |= len(data) > room
        finally:
            task["process"].stdout.close()
            task["process"].wait()
            task["finished_at"] = time.time()
            task["done"].set()

    @staticmethod
    def _input(task):
        import queue
        stream = task["process"].stdin
        try:
            while task["process"].poll() is None:
                try:
                    data, eof = task["input"].get(timeout=1)
                except queue.Empty:
                    continue
                stream.write(data)
                stream.flush()
                if eof:
                    break
        except OSError:
            pass
        finally:
            stream.close()

    def _deadline(self, task):
        # The leader may exit while descendants still hold the output pipe.
        # Keep enforcing the lifetime and task slot until collection finishes.
        if not task["done"].wait(task["timeout"]):
            self._signal(task, force=True)

    @staticmethod
    def _output_unread(task):
        return (task["finished_at"] is not None and task["collected_at"] is None
                and (bool(task["output"]) or task.get("kind") == "rpc"))

    @staticmethod
    def _public(task, *, include_result=True):
        kind = task.get("kind", "shell")
        exit_code = task["process"].poll() if kind == "shell" else task.get("exit_code")
        result = {
            "task_id": task["id"],
            "kind": "shell" if kind == "safe_shell" else kind,
            "location": "client",
            "started_at": task["started_at"],
            "finished_at": task["finished_at"],
            "exit_code": exit_code,
            "interactive": task["interactive"],
            "stdin_open": not task["stdin_closed"] and task["finished_at"] is None,
            "interrupted": task["interrupted"],
            "force_killed": task["force_killed"],
            "running": task["finished_at"] is None,
            "output_truncated": task["truncated"],
            "output_unread": ClientTasks._output_unread(task),
        }
        if kind == "rpc":
            result.update(
                rpc_family=task["rpc_family"],
                rpc_operation=task["rpc_operation"],
                write=task["write"],
                execution="task",
            )
            if task["finished_at"] is not None:
                if task.get("result") is not None:
                    # Listing many bounded table results must not combine them
                    # into a response larger than the mapping transport limit.
                    result["result_available"] = True
                    if include_result:
                        result["result"] = task["result"]
                if task.get("error") is not None:
                    result["error"] = task["error"]
        return result

    @staticmethod
    def _force_after_grace(task, grace_seconds=2.0):
        if not task["done"].wait(grace_seconds):
            ClientTasks._signal(task, force=True)

    @staticmethod
    def _signal(task, *, force):
        if task["finished_at"] is not None:
            return
        task["force_killed" if force else "interrupted"] = True
        if task.get("kind") == "safe_shell":
            task["cancel"].set()
            return
        if task.get("kind", "shell") == "rpc":
            task["rpc_context"].cancel(force=force)
            return
        process = task["process"]
        if is_client_container(task.get("container")):
            subprocess.run(["podman", "kill", "--signal", "KILL" if force else "INT",
                            "--", task["container"]],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        try:
            if os.name == "nt":
                if force:
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                else:
                    process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(process.pid, signal.SIGKILL if force else signal.SIGINT)
        except ProcessLookupError:
            pass
        if not force and task["finished_at"] is None:
            threading.Thread(
                target=ClientTasks._force_after_grace,
                args=(task,),
                daemon=True,
            ).start()

    def _prune(self):
        for task in self.tasks.values():
            if (task["finished_at"] is not None and task["collected_at"] is None
                    and not self._output_unread(task)):
                task["collected_at"] = task["finished_at"]
        finished = sorted((t for t in self.tasks.values() if t["collected_at"] is not None), key=lambda t: t["collected_at"], reverse=True)
        for index, task in enumerate(finished):
            if index >= 4 or time.time() - task["collected_at"] > 3600:
                self.tasks.pop(task["id"], None)

    def close(self):
        with self.lock:
            self.closed = True
            for task in self.tasks.values():
                if task["finished_at"] is None:
                    self._signal(task, force=True)
            if self.secret_mask_path is not None:
                try:
                    self.secret_mask_path.unlink(missing_ok=True)
                except OSError:
                    pass
                self.secret_mask_path = None
