"""Pure policy for the profile-scoped reverse SSH supervisor (no credentials/I/O)."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re

VERSION = "1.0.3"
PROTOCOL = "blazar-tunnel-supervisor-v1"
DEFAULT_TIMING = {
    "tick_seconds": 1, "worker_timeout_seconds": 20, "guard_stale_seconds": 60,
    "probe_interval_seconds": 10, "probe_timeout_seconds": 4,
    "probe_deadline_seconds": 8, "failure_threshold": 3,
    "startup_grace_seconds": 25, "backoff_initial_seconds": 2,
    "backoff_max_seconds": 60, "stable_reset_seconds": 120,
    "attempts_per_minute": 6, "resume_gap_seconds": 20,
}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


def _object(value, keys, required, label):
    if not isinstance(value, dict) or set(value) - set(keys) or set(required) - set(value):
        raise ValueError("invalid " + label)
    return value


def _integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid " + label)
    return value


def _path(value, label):
    if not isinstance(value, str) or not value or len(value) > 2048 or any(ord(c) < 32 for c in value):
        raise ValueError("invalid " + label)
    # Path.is_absolute follows the runtime OS. Profiles are machine-local files.
    path = Path(value)
    if not path.is_absolute() or value.startswith(("\\\\", "//")) or path == Path(path.anchor):
        raise ValueError(label + " must be an absolute local non-root path")
    return str(path)


def validate_profile(value):
    top = _object(value, {"schema_version", "profile", "state_directory", "ssh", "health", "timing"},
                  {"schema_version", "profile", "state_directory", "ssh", "health"}, "tunnel profile")
    if type(top["schema_version"]) is not int or top["schema_version"] != 1:
        raise ValueError("unsupported tunnel profile schema")
    name = top["profile"]
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError("invalid profile identity")
    ssh = _object(top["ssh"], {"executable", "config_file", "routes", "route", "reverse_forwards"},
                  {"executable", "config_file", "routes", "reverse_forwards"}, "SSH configuration")
    routes = ssh["routes"]
    if not isinstance(routes, list) or not 1 <= len(routes) <= 4:
        raise ValueError("one to four explicit routes required")
    normalized_routes = []
    for item in routes:
        route = _object(item, {"name", "host"}, {"name", "host"}, "SSH route")
        if any(not isinstance(route[k], str) or not _NAME.fullmatch(route[k]) for k in ("name", "host")):
            raise ValueError("route name and SSH host alias must be plain identifiers")
        normalized_routes.append(dict(route))
    route_names = [r["name"] for r in normalized_routes]
    if len(set(route_names)) != len(route_names):
        raise ValueError("duplicate route")
    selected_route = ssh.get("route", "auto")
    if selected_route != "auto" and selected_route not in route_names:
        raise ValueError("selected route is not configured")
    forwards = ssh["reverse_forwards"]
    if not isinstance(forwards, list) or not 1 <= len(forwards) <= 16:
        raise ValueError("one to sixteen reverse forwards required")
    normalized_forwards = []
    for item in forwards:
        f = _object(item, {"remote_port", "local_port"}, {"remote_port", "local_port"}, "reverse forward")
        normalized_forwards.append({k: _integer(f[k], 1024 if k == "remote_port" else 1, 65535, k)
                                    for k in ("remote_port", "local_port")})
    if len({f["remote_port"] for f in normalized_forwards}) != len(forwards):
        raise ValueError("duplicate remote listener")
    health = _object(top["health"], {"mode", "agent_directory", "local_agent_port", "remote_agent_port", "probe_bind_port"},
                     {"mode"}, "health policy")
    if health["mode"] not in {"hmac-v1", "transport-only"}:
        raise ValueError("health mode must be explicit")
    normalized_health = {"mode": health["mode"]}
    if health["mode"] == "hmac-v1":
        if set(health) - {"mode", "agent_directory", "local_agent_port", "remote_agent_port", "probe_bind_port"} or not {"agent_directory", "local_agent_port", "remote_agent_port"}.issubset(health):
            raise ValueError("HMAC health needs the enrolled Agent and exact forward")
        normalized_health.update({
            "agent_directory": _path(health["agent_directory"], "Agent directory"),
            "local_agent_port": _integer(health["local_agent_port"], 1024, 65535, "local Agent port"),
            "remote_agent_port": _integer(health["remote_agent_port"], 1024, 65535, "remote Agent port"),
            "probe_bind_port": _integer(health.get("probe_bind_port", 0), 0, 65535, "probe bind port"),
        })
        if normalized_health["probe_bind_port"] and normalized_health["probe_bind_port"] < 1024:
            raise ValueError("probe bind port must be unprivileged or zero")
        if not any(f["remote_port"] == normalized_health["remote_agent_port"] and
                   f["local_port"] == normalized_health["local_agent_port"] for f in normalized_forwards):
            raise ValueError("health must traverse one of this profile's exact reverse forwards")
        if normalized_health["probe_bind_port"] == normalized_health["local_agent_port"]:
            raise ValueError("probe port conflicts with local Agent")
    elif set(health) != {"mode"}:
        raise ValueError("transport-only health has no credential or probe fields")
    supplied = top.get("timing", {})
    if not isinstance(supplied, dict) or set(supplied) - set(DEFAULT_TIMING):
        raise ValueError("unknown timing policy")
    timing = {**DEFAULT_TIMING, **supplied}
    for key, val in timing.items():
        _integer(val, 1, 600, key)
    if timing["failure_threshold"] > 10 or timing["attempts_per_minute"] > 12:
        raise ValueError("unbounded retry policy")
    if not (timing["probe_timeout_seconds"] < timing["probe_deadline_seconds"] < timing["worker_timeout_seconds"] < timing["guard_stale_seconds"]):
        raise ValueError("require socket timeout < probe deadline < worker watchdog < guard watchdog")
    if timing["worker_timeout_seconds"] < timing["tick_seconds"] * 4 or timing["resume_gap_seconds"] < timing["tick_seconds"] * 3:
        raise ValueError("watchdog/resume tolerance too small")
    if timing["backoff_initial_seconds"] > timing["backoff_max_seconds"]:
        raise ValueError("backoff bounds reversed")
    return {"schema_version": 1, "profile": name, "state_directory": _path(top["state_directory"], "state directory"),
            "ssh": {"executable": _path(ssh["executable"], "SSH executable"),
                    "config_file": _path(ssh["config_file"], "SSH configuration file"),
                    "routes": normalized_routes, "route": selected_route, "reverse_forwards": normalized_forwards},
            "health": normalized_health, "timing": timing}


def profile_digest(profile):
    return hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def ssh_arguments(profile, route, probe_port):
    """No shell construction, dynamic destination, remote command, or host-key bypass."""
    args = [profile["ssh"]["executable"], "-F", profile["ssh"]["config_file"], "-N", "-T",
            "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes",
            "-o", "ExitOnForwardFailure=yes", "-o", "ConnectTimeout=8", "-o", "ConnectionAttempts=1",
            "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=3", "-o", "TCPKeepAlive=yes",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no",
            "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "LogLevel=ERROR"]
    for f in profile["ssh"]["reverse_forwards"]:
        args += ["-R", f"127.0.0.1:{f['remote_port']}:127.0.0.1:{f['local_port']}"]
    if profile["health"]["mode"] == "hmac-v1":
        _integer(probe_port, 1024, 65535, "allocated probe port")
        args += ["-L", f"127.0.0.1:{probe_port}:127.0.0.1:{profile['health']['remote_agent_port']}"]
    match = next((r for r in profile["ssh"]["routes"] if r["name"] == route), None)
    if match is None:
        raise ValueError("unconfigured route")
    return [*args, match["host"]]


@dataclass
class RetryPolicy:
    timing: dict
    routes: list[str]
    fixed_route: str = "auto"
    failures: int = 0
    route_index: int = 0
    next_at: float = 0
    attempts: deque = field(default_factory=deque)
    healthy_since: float | None = None

    @property
    def route(self):
        return self.fixed_route if self.fixed_route != "auto" else self.routes[self.route_index]

    def due(self, now):
        while self.attempts and now - self.attempts[0] >= 60:
            self.attempts.popleft()
        return now >= self.next_at and len(self.attempts) < self.timing["attempts_per_minute"]

    def started(self, now):
        self.attempts.append(now)
        self.healthy_since = None

    def healthy(self, now):
        if self.healthy_since is None:
            self.healthy_since = now
        if now - self.healthy_since >= self.timing["stable_reset_seconds"]:
            self.failures = 0  # only authenticated health resets the backoff

    def failed(self, now, jitter, *, rotate=True):
        self.healthy_since = None
        self.failures = min(self.failures + 1, 20)
        if rotate and self.fixed_route == "auto" and self.failures % 2 == 0:
            self.route_index = (self.route_index + 1) % len(self.routes)
        cap = self.timing["backoff_max_seconds"]
        base = min(cap, self.timing["backoff_initial_seconds"] * 2 ** (self.failures - 1))
        delay = min(cap, base + max(0.0, min(float(jitter), max(1, base / 4))))
        self.next_at = now + delay
        return delay

    def resumed(self, now):
        self.healthy_since = None
        self.next_at = now  # attempts/minute budget still applies


@dataclass
class ProbeFailureWindow:
    """Distinguish a verified but slow transport from initial route failure.

    The socket/process exit paths remain independent. Only uninterrupted
    local-good, remote-bad observations may authorize a health-driven
    reconnect. A once-verified SSH session gets a bounded time window as
    well as the existing count threshold; unknown local health breaks the
    sequence. No unsigned response is ever accepted as healthy.
    """
    timing: dict
    verified: bool = False
    failures: int = 0
    first_failure: float | None = None

    @property
    def grace_seconds(self):
        # Derived from existing timing fields, so profile schema/digest and
        # installed configuration remain compatible. Default 108 seconds.
        return min(180, max(90, 2*self.timing["failure_threshold"]*
                            (self.timing["probe_interval_seconds"]+
                             self.timing["probe_deadline_seconds"])))

    def clear(self):
        self.failures = 0
        self.first_failure = None

    def reset(self):
        self.verified = False
        self.clear()

    def observe(self, now, *, local_ok, remote_ok, eligible=True):
        if local_ok and remote_ok:
            self.verified = True
            self.clear()
            return False
        if not local_ok or not eligible:
            self.clear()
            return False
        if self.first_failure is None or now < self.first_failure:
            self.clear()
            self.first_failure = now
        self.failures += 1
        return (self.failures >= self.timing["failure_threshold"] and
                (not self.verified or now-self.first_failure >= self.grace_seconds))


@dataclass
class WorkerRestartPolicy:
    """Guard-local worker restart policy, separate from the SSH retry budget.

    The guard may live for days. Historical crashes must not permanently
    increase recovery latency after continuous authenticated channel health.
    A fresh clock/resume gap invalidates the worker immediately. Consecutive
    failures still back off; SSH retry accounting remains independently durable.
    """
    timing: dict
    failures: int = 0
    healthy_since: float | None = None
    launched_at: float | None = None
    seen_at: float | None = None
    next_at: float = 0.0

    def started(self, now):
        self.launched_at = now
        self.seen_at = None
        self.healthy_since = None

    def reported(self, stamp, authenticated):
        if self.seen_at is not None and stamp <= self.seen_at:
            return
        if (self.seen_at is not None and
                stamp - self.seen_at > self.timing["worker_timeout_seconds"]):
            self.healthy_since = None
        self.seen_at = stamp
        if not authenticated:
            self.healthy_since = None
            return
        if self.healthy_since is None:
            self.healthy_since = stamp
        if stamp - self.healthy_since >= self.timing["stable_reset_seconds"]:
            self.failures = 0

    def stale(self, now):
        if self.launched_at is None:
            return False
        if self.seen_at is None:
            # First frozen process startup can legitimately take longer
            # than one steady-state heartbeat interval.
            return now - self.launched_at > max(
                self.timing["worker_timeout_seconds"],
                self.timing["startup_grace_seconds"])
        return now - self.seen_at > self.timing["worker_timeout_seconds"]

    def stopped(self, now, reason):
        fresh_gap = reason == "resume_or_clock_gap" and self.failures == 0
        self.failures = min(self.failures + 1, 20)
        delay = 0 if fresh_gap else min(
            self.timing["backoff_max_seconds"],
            self.timing["backoff_initial_seconds"] * 2 ** (self.failures - 1))
        self.next_at = now + delay
        self.launched_at = self.seen_at = self.healthy_since = None
        return delay


@dataclass
class GapDetector:
    tolerance: float
    monotonic: float | None = None
    wall: float | None = None

    def observe(self, now, wall):
        gap = self.monotonic is not None and (now - self.monotonic > self.tolerance or
              wall - self.wall > self.tolerance or now < self.monotonic or wall < self.wall - 2)
        self.monotonic, self.wall = now, wall
        return bool(gap)
