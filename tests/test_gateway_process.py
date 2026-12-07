"""Actual subprocess + HTTP protocol smoke; no remote services or real tokens."""
import hashlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class GatewayProcessTests(unittest.TestCase):
    def test_full_core_through_network_protocol(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            token = secrets.token_urlsafe(48)
            registry = base / "clients.json"
            registry.write_text(json.dumps({"version": 1, "clients": [{
                "id": "smoke", "role": "viewer", "enabled": True,
                "token_sha256": hashlib.sha256(token.encode()).hexdigest()}]}))
            registry.chmod(0o600)
            with socket.socket() as reservation:
                reservation.bind(("127.0.0.1",0))
                port=reservation.getsockname()[1]
            env=dict(os.environ, BLAZAR_HOME=str(base), BLAZAR_SMOKE_TOKEN=token)
            process=subprocess.Popen([sys.executable, str(ROOT / "bridge/server/gateway.py"),
                "--port",str(port),"--clients-file",str(registry)], env=env,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                for _ in range(50):
                    if process.poll() is not None:
                        self.fail("gateway failed to launch: " + process.stderr.read().decode())
                    try:
                        with socket.create_connection(("127.0.0.1",port),timeout=.1): break
                    except OSError: time.sleep(.05)
                smoke=subprocess.run([sys.executable,str(ROOT / "clients/check_connection.py"),
                    "--url",f"http://127.0.0.1:{port}/mcp", "--token-env","BLAZAR_SMOKE_TOKEN",
                    "--allow-loopback-test"],env=env,capture_output=True,text=True,timeout=20)
                self.assertEqual(smoke.returncode,0,smoke.stdout+smoke.stderr)
                self.assertNotIn(token,smoke.stdout+smoke.stderr)
                self.assertEqual(json.loads(smoke.stdout)["tool_count"], 100)
            finally:
                process.terminate()
                try: out,err=process.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill();out,err=process.communicate(timeout=10)
                self.assertNotIn(token.encode(),out+err)


if __name__ == "__main__": unittest.main()
