"""Loopback wizard contracts; all tunnel work is mocked."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from portable.wizard import PortableWizardServer, WizardService
from portable import tunnel_lifecycle as life


class LifecycleHTTPTests(unittest.TestCase):
    def test_exact_contract_consent_revision_and_browser_guards(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            config = Path(temp) / 'settings.json'
            service = WizardService(config)
            plan = service.preview({'topology': 'local', 'enabled_modules': ['core']}, None)
            revision = service.apply(plan['ticket'], 'create-portable-local-settings', False)['revision']
            original = config.read_bytes()
            server = PortableWizardServer(config)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            def post(action, body, **overrides):
                headers = {'Content-Type': 'application/json', 'X-Blazar-CSRF': server.csrf,
                           'Origin': f'http://127.0.0.1:{port}'}
                headers.update(overrides)
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', '/api/tunnel-' + action, json.dumps(body), headers)
                reply = conn.getresponse()
                status, data = reply.status, json.loads(reply.read())
                conn.close()
                return status, data
            try:
                with patch.object(life, 'action', return_value=life._result('DISCONNECTED')) as action:
                    for op in ('status', 'connect', 'reconnect', 'disconnect'):
                        payload = {'revision': revision}
                        if op != 'status':
                            payload['confirmation'] = 'tunnel-' + op
                        if op == 'connect':
                            payload['tunnel_id'] = 'tunnel_0123456789abcdef0123456789abcdef'
                        self.assertEqual(post(op, payload)[0], 200)
                        count = action.call_count
                        for overrides in ({'X-Blazar-CSRF': 'wrong'}, {'Origin': 'http://evil'}, {'Host': 'evil'}, {'Origin': ''}):
                            self.assertEqual(post(op, payload, **overrides)[0], 403)
                        self.assertEqual(post(op, {**payload, 'revision': 'stale'})[0], 409)
                        for field in ('secret', 'command', 'executable', 'profile_dir', 'OPENAI_API_KEY'):
                            self.assertEqual(post(op, {**payload, field: 'unsafe'})[0], 409)
                        if op != 'status':
                            self.assertEqual(post(op, {**payload, 'confirmation': 'yes'})[0], 409)
                        self.assertEqual(action.call_count, count)
                    conn = http.client.HTTPConnection('127.0.0.1', port)
                    conn.request('GET', '/api/state')
                    response = conn.getresponse(); response.read(); conn.close()
                    self.assertEqual(action.call_count, 4, 'page load must not launch or probe')
                    self.assertEqual(config.read_bytes(), original)
            finally:
                server.shutdown(); server.server_close(); thread.join(3)


if __name__ == '__main__':
    unittest.main()
