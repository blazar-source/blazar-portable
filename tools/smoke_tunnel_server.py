#!/usr/bin/env python3
"""Real OpenSSH half-open transport test; only private loopback fixtures.

Import OpenSSHFixture(agent_port=...) to reuse the SSH/blackhole backend with
the actual BLAZAR AgentChannelClient supervisor tests. No root required.
"""
from __future__ import annotations

from contextlib import AbstractContextManager
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class BlackholeProxy:
    """Only forwards to the fixture's one fixed loopback SSH port.

    During a fault it drains and discards both directions while preserving
    client TCP sockets, including when the SSH server times out and closes.
    """
    def __init__(self, target_port: int):
        self.target_port = target_port
        self.drop = threading.Event()
        self.stop = threading.Event()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0)); self.listener.listen()
        self.listener.settimeout(.2)
        self.port = self.listener.getsockname()[1]
        self.sockets = []
        self.threads = []
        self.thread = threading.Thread(target=self.accept, daemon=True); self.thread.start()

    def accept(self):
        while not self.stop.is_set():
            try: client, _ = self.listener.accept()
            except socket.timeout: continue
            except OSError: break
            try: remote = socket.create_connection(("127.0.0.1", self.target_port), timeout=1)
            except OSError: client.close(); continue
            for s in (client, remote): s.settimeout(.2); self.sockets.append(s)
            for source, destination in ((client, remote), (remote, client)):
                t = threading.Thread(target=self.pump, args=(source, destination), daemon=True)
                self.threads.append(t); t.start()

    def pump(self, source, destination):
        while not self.stop.is_set():
            try:
                data = source.recv(16384)
                if not data:
                    if not self.drop.is_set():
                        try: destination.shutdown(socket.SHUT_RDWR)
                        except OSError: pass
                    return
                if not self.drop.is_set(): destination.sendall(data)
            except socket.timeout: continue
            except OSError: return

    def close(self):
        self.stop.set(); self.listener.close()
        for s in self.sockets:
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            s.close()
        self.thread.join(timeout=2)
        for t in self.threads: t.join(timeout=1)


class OpenSSHFixture(AbstractContextManager):
    def __init__(self, agent_port: int | None = None, interval: int = 1, count: int = 2):
        self.agent_port = agent_port
        self.interval, self.count = interval, count
        self.http = None
        self.proxy = None
        self.daemon = None
        self.processes = []
        self.logs = []
        self.token = secrets.token_bytes(32)
        self.temp = tempfile.TemporaryDirectory(prefix="blazar-ssh-fault-")
        self.root = Path(self.temp.name)
        self.sshd = shutil.which("sshd") or "/usr/sbin/sshd"
        self.ssh = shutil.which("ssh") or "ssh"
        self.user = pwd.getpwuid(os.getuid()).pw_name

    def __enter__(self):
        try:
            for name in ("host", "client-a", "client-b"):
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / name)], check=True, capture_output=True)
            if self.agent_port is None:
                outer = self
                class Handler(BaseHTTPRequestHandler):
                    def do_GET(self):
                        nonce = parse_qs(urlsplit(self.path).query).get("nonce", [""])[0]
                        if urlsplit(self.path).path != "/health" or len(nonce) != 32:
                            self.send_error(400); return
                        body = json.dumps({"ok": True, "nonce": nonce}, sort_keys=True).encode()
                        self.send_response(200); self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.send_header("X-Fixture-Proof", hmac.new(outer.token, body, hashlib.sha256).hexdigest())
                        self.end_headers(); self.wfile.write(body)
                    def log_message(self, *_): pass
                self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                self.agent_port = self.http.server_port
                threading.Thread(target=self.http.serve_forever, daemon=True).start()
            ports = set()
            while len(ports) < 5: ports.add(free_port())
            self.ssh_port, self.remote_a, self.remote_b, self.local_a, self.local_b = sorted(ports)
            authorized = []
            for suffix, remote in (("a", self.remote_a), ("b", self.remote_b)):
                pub = (self.root / ("client-" + suffix + ".pub")).read_text().split()
                authorized.append(f'restrict,port-forwarding,command="/bin/false",permitopen="127.0.0.1:{remote}",permitlisten="127.0.0.1:{remote}" {pub[0]} {pub[1]}')
            (self.root / "authorized_keys").write_text("\n".join(authorized) + "\n")
            config = f"""Port {self.ssh_port}
ListenAddress 127.0.0.1
HostKey {self.root}/host
PidFile {self.root}/sshd.pid
AuthorizedKeysFile {self.root}/authorized_keys
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin prohibit-password
AllowUsers {self.user}
AllowTcpForwarding yes
AllowStreamLocalForwarding no
GatewayPorts no
PermitOpen 127.0.0.1:{self.remote_a} 127.0.0.1:{self.remote_b}
PermitListen 127.0.0.1:{self.remote_a} 127.0.0.1:{self.remote_b}
ClientAliveInterval {self.interval}
ClientAliveCountMax {self.count}
PermitTTY no
AllowAgentForwarding no
X11Forwarding no
ForceCommand /bin/false
LogLevel ERROR
"""
            self.server_config = self.root / "sshd_config"
            self.server_config.write_text(config)
            subprocess.run([self.sshd, "-t", "-f", str(self.server_config)], check=True, capture_output=True)
            self.daemon = self.spawn([self.sshd, "-D", "-e", "-f", str(self.server_config)], "server")
            self.wait_listener(self.ssh_port)
            self.proxy = BlackholeProxy(self.ssh_port)
            host = (self.root / "host.pub").read_text().split()
            self.known_hosts = self.root / "known_hosts"
            self.known_hosts.write_text("\n".join(f"[127.0.0.1]:{port} {host[0]} {host[1]}" for port in (self.ssh_port, self.proxy.port)) + "\n")
            self.client_config = self.root / "ssh_config"
            entries = []
            for alias, port, key in (("fixture-fault", self.proxy.port, "a"), ("fixture-direct", self.ssh_port, "a"), ("fixture-unrelated", self.ssh_port, "b")):
                entries.append(f"""Host {alias}
 HostName 127.0.0.1
 Port {port}
 User {self.user}
 IdentityFile {self.root}/client-{key}
 IdentitiesOnly yes
 UserKnownHostsFile {self.known_hosts}
 StrictHostKeyChecking yes
 BatchMode yes
 ExitOnForwardFailure yes
 ConnectTimeout 3
 ServerAliveInterval 0
 RequestTTY no
""")
            self.client_config.write_text("\n".join(entries))
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def spawn(self, args, label):
        log = (self.root / (label + "-" + str(len(self.processes)) + ".log")).open("wb")
        self.logs.append(log)
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        self.processes.append(process)
        return process

    @staticmethod
    def wait_listener(port, timeout=5):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2): return
            except OSError: time.sleep(.03)
        raise AssertionError("isolated SSH listener did not start")

    def start_tunnel(self, alias="fixture-fault", local=None, remote=None, label="client"):
        local = self.local_a if local is None else local
        remote = self.remote_a if remote is None else remote
        return self.spawn([self.ssh, "-F", str(self.client_config), "-N", "-T",
                           "-L", f"127.0.0.1:{local}:127.0.0.1:{remote}",
                           "-R", f"127.0.0.1:{remote}:127.0.0.1:{self.agent_port}", alias], label)

    def probe(self, port, timeout=.5):
        nonce = secrets.token_hex(16)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        try:
            conn.request("GET", "/health?nonce=" + nonce)
            response = conn.getresponse(); body = response.read(4096)
            if response.status != 200: return False
            if not hmac.compare_digest(response.getheader("X-Fixture-Proof", ""), hmac.new(self.token, body, hashlib.sha256).hexdigest()): return False
            value = json.loads(body)
            return value == {"ok": True, "nonce": nonce}
        except (OSError, ValueError, http.client.HTTPException): return False
        finally: conn.close()

    def wait_probe(self, port, timeout=5):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.probe(port): return
            time.sleep(.05)
        raise AssertionError("fresh signed roundtrip did not succeed")

    @staticmethod
    def bind_available(port):
        with socket.socket() as s:
            # Match sshd's listener semantics: TIME_WAIT from earlier forwarded
            # HTTP requests must not be mistaken for a surviving SSH listener.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try: s.bind(("127.0.0.1", port)); return True
            except OSError: return False

    def __exit__(self, *_):
        # Only handles returned by this fixture are terminated. No process names,
        # PID-file-based killing, live ports, firewall or network adapters.
        for p in reversed(self.processes):
            if p.poll() is None: p.terminate()
        if self.proxy: self.proxy.close()
        for p in reversed(self.processes):
            try: p.wait(timeout=3)
            except subprocess.TimeoutExpired: p.kill(); p.wait(timeout=3)
        for log in self.logs: log.close()
        if self.http: self.http.shutdown(); self.http.server_close()
        self.temp.cleanup()


def main():
    started = datetime.now(timezone.utc).isoformat()
    version = subprocess.run(["ssh", "-V"], capture_output=True, text=True, check=True).stderr.strip()
    with OpenSSHFixture() as f:
        a = f.start_tunnel()
        b = f.start_tunnel("fixture-unrelated", f.local_b, f.remote_b, "unrelated")
        f.wait_probe(f.local_a); f.wait_probe(f.local_b)
        collision = f.start_tunnel("fixture-direct", free_port(), f.remote_a, "collision")
        assert collision.wait(timeout=5) == 255, "occupied remote port must fail without replacing its owner"
        assert f.probe(f.local_a) and f.probe(f.local_b)
        forbidden_local = free_port()
        prohibited = f.spawn([f.ssh, "-F", str(f.client_config), "-N", "-T", "-L", f"127.0.0.1:{forbidden_local}:127.0.0.1:{f.remote_b}", "fixture-direct"], "forbidden")
        f.wait_listener(forbidden_local)
        assert not f.probe(forbidden_local), "selected key must not reach another profile's destination"
        prohibited.terminate(); prohibited.wait(timeout=3)
        f.proxy.drop.set(); fault_start = time.monotonic()
        assert not f.probe(f.local_a), "data plane must fail even while local ssh process and listeners remain"
        unrelated_probes = 0
        while not f.bind_available(f.remote_a):
            assert time.monotonic() - fault_start < 15, "server did not release abandoned reverse port"
            assert b.poll() is None and f.probe(f.local_b), "unrelated SSH tunnel interrupted"
            unrelated_probes += 1
            time.sleep(.1)
        elapsed = time.monotonic() - fault_start
        assert a.poll() is None, "blackhole must preserve the stale client TCP/process during server cleanup"
        fresh_local = free_port()
        replacement = f.start_tunnel("fixture-direct", fresh_local, f.remote_a, "replacement")
        f.wait_probe(fresh_local)
        assert replacement.poll() is None and b.poll() is None and f.probe(f.local_b)
        result = {"status": "OPENSSH_HALF_OPEN_RECOVERY_PASS", "openssh": version,
                  "started_at_utc": started, "finished_at_utc": datetime.now(timezone.utc).isoformat(),
                  "server_keepalive_interval_s": f.interval, "server_keepalive_count": f.count,
                  "observed_stale_port_release_s": round(elapsed, 3),
                  "signed_data_plane": "PASS", "process_alive_but_channel_dead": "DETECTED",
                  "port_collision": "REFUSED_WITHOUT_DISPLACEMENT", "unauthorized_destination": "REFUSED",
                  "unrelated_tunnel_probes_passed": unrelated_probes,
                  "replacement_signed_data_plane": "PASS", "live_infrastructure_modified": False,
                  "scope": "isolated localhost sshd, temporary keys and synthetic nonce/HMAC HTTP service"}
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
