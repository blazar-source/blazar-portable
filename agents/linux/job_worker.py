"""One durable Linux job. Executed in a separate process, never auto-restarted."""
from __future__ import annotations

from contextlib import ExitStack
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agents.linux.paths import LinuxPaths
from agents.linux.storage import StateDirectory, fingerprint, process_identity, process_alive


LOG_LIMIT = 4_000_000


def run(directory):
    request = directory.json("request.json")
    expected = request.pop("fingerprint")
    if fingerprint(request) != expected:
        raise ValueError("job request changed")
    record = directory.json("status.json")
    if record.get("state") != "queued" or record.get("request_sha256") != expected:
        raise ValueError("job has already been attempted")
    # O_EXCL is a durable no-replay claim. It deliberately survives a crash.
    directory.write_json("attempt.json", {"worker": process_identity(os.getpid())}, exclusive=True)
    record.update(state="starting", worker=process_identity(os.getpid()), started_at=time.time())
    directory.write_json("status.json", record)
    paths = LinuxPaths(request["roots"], request["runtime"], identities=request["root_identities"])
    process = None
    stack = ExitStack()
    git = None
    log_fds = {}
    cancelled = [False]
    def request_cancel(*_):
        cancelled[0] = True
    signal.signal(signal.SIGTERM, request_cancel)
    signal.signal(signal.SIGINT, request_cancel)

    def cancel_pending():
        if cancelled[0]:
            return True
        try:
            directory.read("cancel.request", 1024)
            return True
        except FileNotFoundError:
            return False

    def terminate_group(sig):
        # waitid(WNOWAIT) below keeps our child unreaped. Its PID/process group
        # cannot be reused while it remains our live or zombie child.
        if process is not None and process_alive(record.get("process")):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                pass

    deadline = time.monotonic() + request["timeout_s"]
    try:
        if cancel_pending():
            record.update(state="cancelled", result_verified=True, execution_state="not_submitted", finished_at=time.time())
            directory.write_json("status.json", record)
            return
        log_fds = {name: directory.log_fd(name + ".log") for name in ("stdout", "stderr")}
        argv = request.get("argv") or ["/bin/bash", "--noprofile", "--norc", "-c", request["command"]]
        _, cwd_fd = stack.enter_context(paths.cwd(request["cwd"]))
        cwd, inherited, env = f"/proc/self/fd/{cwd_fd}", (cwd_fd,), None
        if request.get("git") is not None:
            from agents.linux.git_ops import invocation
            git = stack.enter_context(invocation(request["git"], paths))
            argv, cwd, inherited, env = git["argv"], git["cwd"], git["pass_fds"], git["env"]
        if cancel_pending() or time.monotonic() >= deadline:
            record.update(state="cancelled" if cancel_pending() else "timed_out", result_verified=True,
                          execution_state="not_submitted", finished_at=time.time())
            directory.write_json("status.json", record)
            return
        process = subprocess.Popen(argv, cwd=cwd, pass_fds=inherited, env=env,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True, close_fds=True)
        record.update(state="running", process=process_identity(process.pid))
        directory.write_json("status.json", record)
        count = {"stdout": 0, "stderr": 0}
        truncated = {"stdout": False, "stderr": False}
        state = None
        termination_at = None
        exited_at = None
        with selectors.DefaultSelector() as selector:
            for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while True:
                current = time.monotonic()
                # WNOWAIT avoids PID reuse until all process-group cleanup is over.
                exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
                if exited and exited_at is None:
                    exited_at = current
                if termination_at is None:
                    if cancel_pending():
                        state = "cancelled"
                    elif current >= deadline:
                        state = "timed_out"
                    elif exited_at is not None and current - exited_at > 1:
                        # Background descendants must not escape the job lifetime.
                        state = None
                        terminate_group(signal.SIGTERM)
                        termination_at = current
                    if state is not None:
                        terminate_group(signal.SIGTERM)
                        termination_at = current
                elif current - termination_at > 1:
                    terminate_group(signal.SIGKILL)
                for key, _ in selector.select(0.1):
                    data = os.read(key.fileobj.fileno(), 65536)
                    if not data:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    name = key.data
                    chunk = data[:max(0, LOG_LIMIT - count[name])]
                    if chunk:
                        os.write(log_fds[name], chunk)
                        count[name] += len(chunk)
                    truncated[name] |= len(chunk) < len(data)
                if exited and not selector.get_map():
                    break
                if termination_at is not None and current - termination_at > 4:
                    # An escaped descendant may hold a pipe open; close the pipe
                    # after terminating our group, do not wait indefinitely.
                    break
        # Finish group cleanup before wait() releases the leader's PID.
        terminate_group(signal.SIGKILL)
        code = process.wait(timeout=5)
        for fd in log_fds.values():
            os.fsync(fd)
        if git is not None and state is None and (cancel_pending() or time.monotonic() >= deadline):
            state = "cancelled" if cancel_pending() else "timed_out"
        if git is not None and state is None:
            # Snapshot files and descriptors stay alive until Git exits and the
            # worker completes guarded publication. A restart cannot replay it.
            def before_publish():
                return "cancelled" if cancel_pending() else "timed_out" if time.monotonic() >= deadline else None
            record["git_result"] = git["finish"](code, directory.read("stdout.log", LOG_LIMIT), before_publish=before_publish)
            state = record["git_result"].get("publication_skipped") or state
        record.update(state=state or ("finished" if code == 0 else "failed"), exit_code=code,
                      finished_at=time.time(), result_verified=True, logs_truncated=truncated,
                      duration_s=round(time.time() - record["started_at"], 3))
        directory.write_json("status.json", record)
    except BaseException as error:
        if process is not None:
            try:
                terminate_group(signal.SIGKILL)
                process.wait(timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
        # No raw exception text, commands, token contents or untrusted stderr.
        record.update(state="spawn_failed" if process is None else "unknown", finished_at=time.time(),
                      error=type(error).__name__, result_verified=process is None, retry_safe=False)
        if getattr(error, "recovery_path", None):
            record["recovery_path"] = error.recovery_path
        if getattr(error, "safe_message", False):
            record.update(error=str(error)[:300], error_code=error.code)
        if getattr(error, "git_limits", None):
            record["git_limits"] = error.git_limits
        if process is not None:
            record.update(outcome_unknown=True, execution_state="unknown")
        directory.write_json("status.json", record)
        raise
    finally:
        stack.close()
        for fd in log_fds.values():
            os.fsync(fd); os.close(fd)
        if process is not None:
            for stream in (process.stdout, process.stderr):
                if stream and not stream.closed:
                    stream.close()


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        return 2
    with StateDirectory(args[0], expected=(int(args[1]), int(args[2]))) as directory:
        with directory.lock("worker.lock"):
            run(directory)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
