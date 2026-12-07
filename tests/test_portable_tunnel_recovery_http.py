"""Exact browser contracts and synthetic toggles; no native enrollment."""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock
from portable.wizard import PortableWizardServer, WizardService
from portable import tunnel_recovery as recovery


class RecoveryHTTPTests(unittest.TestCase):
    def test_exact_contract_revision_guards_and_no_secret(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            config = Path(temp) / 'settings.json'
            service = WizardService(config)
            plan = service.preview({'topology':'local', 'enabled_modules':['core']}, None)
            revision = service.apply(plan['ticket'], 'create-portable-local-settings', False)['revision']
            server = PortableWizardServer(config)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            def post(op, body, **overrides):
                headers = {'Content-Type':'application/json', 'X-Blazar-CSRF':server.csrf,
                           'Origin':f'http://127.0.0.1:{port}'}
                headers.update(overrides)
                conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                conn.request('POST', '/api/tunnel-recovery-' + op, json.dumps(body), headers)
                reply = conn.getresponse()
                result = reply.status, json.loads(reply.read())
                conn.close()
                return result
            provider = Mock()
            provider.preview.return_value = {'available':True, 'reason':''}
            provider.spec.return_value = {'command':'PRIVATE_PATH', 'secret':'SYNTHETIC_DO_NOT_EXPOSE'}
            try:
                with patch('portable.tunnel_startup.provider_for', return_value=provider):
                    for op in ('status', 'preview', 'set'):
                        payload = {'revision':revision}
                        if op == 'set':
                            payload.update(enabled=True, confirmation='tunnel-recovery-set')
                        for overrides in ({'X-Blazar-CSRF':'bad'}, {'Host':'evil'}, {'Origin':'http://evil'}, {'Origin':''}):
                            self.assertEqual(post(op, payload, **overrides)[0], 403)
                        self.assertEqual(post(op, {**payload, 'revision':'old'})[0], 409)
                        for field in ('secret', 'command', 'path', 'profile', 'OPENAI_API_KEY'):
                            self.assertEqual(post(op, {**payload, field:'unsafe'})[0], 409)
                        code, data = post(op, payload)
                        self.assertEqual(code, 200)
                        self.assertNotIn('PRIVATE_PATH', json.dumps(data))
                        self.assertNotIn('SYNTHETIC', json.dumps(data))
                        self.assertFalse(data['chatgpt_connected'])
                    for enabled in (1, 'true', None, [], {}):
                        self.assertEqual(post('set', {'revision':revision, 'enabled':enabled, 'confirmation':'tunnel-recovery-set'})[0], 409)
                    self.assertEqual(post('set', {'revision':revision, 'enabled':False, 'confirmation':'yes'})[0], 409)
                    provider.enable.assert_called_once()
                    code, data = post('set', {'revision':revision, 'enabled':False, 'confirmation':'tunnel-recovery-set'})
                    self.assertEqual(data['state'], 'OFF')
                    provider.disable.assert_called_once()
                    with patch.object(recovery, 'once') as tick:
                        conn = http.client.HTTPConnection('127.0.0.1', port)
                        conn.request('GET', '/api/state')
                        reply = conn.getresponse(); reply.read(); conn.close()
                        tick.assert_not_called()
            finally:
                server.shutdown(); server.server_close(); thread.join(3)
