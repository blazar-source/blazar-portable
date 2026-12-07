"""Fail CI if release docs contradict the canonical client/module status."""

from pathlib import Path
import json

root = Path(__file__).resolve().parents[1]
modules = json.loads((root / 'portable/modules.json').read_text(encoding='utf-8'))['modules']
clients = json.loads((root / 'portable/clients.json').read_text(encoding='utf-8'))['clients']
readme = (root / 'README.md').read_text(encoding='utf-8')
client_docs = (root / 'docs/CLIENTS.md').read_text(encoding='utf-8')
assert {m['id'] for m in modules if m['state']=='available'} == {'core','diagnostics','chrome','browser','files-terminal','computer-use','blender','reaper','sfx','mail','linux-agent','gateway'}
assert all(not m['tools'] for m in modules if m['state']=='planned')
assert all(c['status'] in {'RESEARCHED','INSTALLED','AUTHORIZED','TRANSPORT_PASS','MODEL_E2E_PASS','BLOCKED','OUT_OF_SCOPE'} for c in clients)
assert not any(c['status']=='MODEL_E2E_PASS' for c in clients)
for client in clients:
    row = f"| `{client['id']}` | {client['status']} |"
    assert row in client_docs, f"Client documentation drift: {client['id']}"
assert 'TRANSPORT_PASS' in client_docs and 'MODEL_E2E_PASS' in client_docs
# The ChatGPT onboarding guide must ship in RU/EN and must not claim cloud E2E.
for suffix in ('', '.en'):
    guide = (root / f'docs/CHATGPT_CONNECT{suffix}.md').read_text(encoding='utf-8')
    assert len(guide) > 1800 and 'https://help.openai.com/' in guide
    assert 'https://developers.openai.com/api/docs/guides/secure-mcp-tunnels' in guide
    for label in ('tunnel_id', 'OAuth', 'Bearer', 'portable_status', 'Refresh tools', 'localhost', 'tunnel-client', 'CONTROL_PLANE_API_KEY'):
        assert label in guide, f'ChatGPT guide {suffix}: missing {label}'
    assert 'not implemented' in guide.lower() or 'не настраивает' in guide.lower() or 'не реализовано' in guide.lower() or 'не реализована' in guide.lower()
assert '[Подключить ChatGPT' in readme
assert '(docs/CHATGPT_CONNECT.en.md)' in (root / 'README.en.md').read_text(encoding='utf-8')
for link in ('(CHATGPT_CONNECT.md)', '(CHATGPT_CONNECT.en.md)'):
    assert link in (root / 'docs/CLIENTS.md').read_text(encoding='utf-8')
assert '    "docs/CHATGPT_CONNECT.md",' in (root / 'tools/build_pilot_zip.py').read_text(encoding='utf-8')
assert '    "docs/CHATGPT_CONNECT.en.md",' in (root / 'tools/build_pilot_zip.py').read_text(encoding='utf-8')
# Guided user experience: each critical step is visible with its result.
guided = (root / 'portable/ui/index.html').read_text(encoding='utf-8')
for number in range(1, 5):
    assert f'id="chatgpt-step-{number}"' in guided
for marker in ('id="chatgpt-tunnel-help"', 'id="chatgpt-setup-status"',
               'id="chatgpt-test-prompt"', 'id="chatgpt-remote-proof"',
               'id="copy-chatgpt-prompt"'):
    assert marker in guided, f"ChatGPT onboarding marker missing: {marker}"
assert (root / 'docs/CHATGPT_TUNNEL_INSTALL_03.md').is_file()
assert (root / 'docs/CHATGPT_PROFILE_DOCTOR_04.md').is_file()
assert (root / 'docs/CHATGPT_TUNNEL_RUNTIME_KEY_05.md').is_file()
assert (root / 'portable/tunnel_runtime_key.py').is_file()
assert 'id="tunnel-runtime-vault"' in (root / 'portable/ui/index.html').read_text(encoding='utf-8')
for route in ('/api/tunnel-key-status','/api/tunnel-key-enroll','/api/tunnel-key-revoke'):
    assert route in (root / 'portable/wizard.py').read_text(encoding='utf-8')
assert '    "docs/CHATGPT_TUNNEL_RUNTIME_KEY_05.md",' in (root / 'tools/build_pilot_zip.py').read_text(encoding='utf-8')
assert (root / 'portable/tunnel_profile_check.py').is_file()
assert 'chatgpt-profile-proof' in (root / 'portable/ui/index.html').read_text(encoding='utf-8')
assert '    "docs/CHATGPT_PROFILE_DOCTOR_04.md",' in (root / 'tools/build_pilot_zip.py').read_text(encoding='utf-8')
assert (root / 'portable/tunnel_client_install.py').is_file()
assert (root / 'portable/system_tunnel_uac.py').is_file()
installed_html = (root / 'portable/ui/index.html').read_text(encoding='utf-8')
for required in ('id="check-tunnel-client"', 'id="install-tunnel-client"',
                 'id="install-tunnel-client-system"', 'id="tunnel-admin-confirm"'):
    assert required in installed_html, f"Missing tunnel installer UI: {required}"
for number in range(6):
    assert f'data-panel="{number}"' in installed_html
assert installed_html.count('class="wizard-step-help"') == 6
assert '    "docs/CHATGPT_TUNNEL_INSTALL_03.md",' in (root / 'tools/build_pilot_zip.py').read_text(encoding='utf-8')
assert (root / 'docs/CHATGPT_TUNNEL_WIZARD_01.md').is_file()
assert 'chatgpt-prepare' in (root / 'portable/wizard.py').read_text(encoding='utf-8')
assert '    "docs/CHATGPT_TUNNEL_WIZARD_01.md",' in (root / 'tools/build_pilot_zip.py').read_text(encoding='utf-8')
assert 'Start-BLAZAR-Portable.cmd' in readme
assert (root / 'portable/bootstrap.py').is_file()
assert (root / 'docs/PORTABLE_BOOTSTRAP.md').is_file()
assert (root / 'docs/PORTABLE_BUNDLE.md').is_file()
assert (root / 'docs/ACCEPTANCE_BUNDLE_2026-11-16.md').is_file()
assert (root / 'docs/PORTABLE_INSTALLER.md').is_file()
assert (root / 'docs/ACCEPTANCE_INSTALLER_2026-11-16.md').is_file()
assert (root / 'docs/ACCEPTANCE_HARDENING_2026-11-16.md').is_file()
assert (root / 'packaging/windows/portable-installer.nsi').is_file()
assert (root / 'tools/build_portable_installer.py').is_file()
assert 'public' in (root / 'README.en.md').read_text(encoding='utf-8').lower() and '(docs/RELEASE_R3.md)' in readme
assert (root / 'portable/desktop_entry.py').is_file()
assert (root / 'tools/build_portable_binary.py').is_file()
assert 'BLAZAR-Portable.exe' in readme
version = (root / 'VERSION').read_text(encoding='utf-8').strip()
package_version = (root / 'portable/__init__.py').read_text(encoding='utf-8')
assert f'VERSION = "{version}"' in package_version, 'Product version drift'
license_text = (root / 'LICENSE').read_text(encoding='utf-8')
assert license_text.startswith('# PolyForm Noncommercial License 1.0.0')
assert '## Noncommercial Organizations' in license_text
assert (root / 'NOTICE').read_text(encoding='utf-8').startswith('Required Notice: Copyright ')
for name in ('README.md', 'README.en.md'):
    text = (root / name).read_text(encoding='utf-8')
    assert '(LICENSE)' in text and '(docs/LICENSING.md)' in text
assert (root / 'docs/LICENSING.md').is_file()
for language, readme_name in (("", "README.md"), (".en", "README.en.md")):
    guide = f"docs/INSTALL_WITH_AI{language}.md"
    content = (root / guide).read_text(encoding="utf-8")
    assert "portable_status" in content and "SHA256SUMS.txt" in content
    assert "https://github.com/blazar-source/blazar-portable" in content
    assert f"({guide})" in (root / readme_name).read_text(encoding="utf-8")
    assert f'    "{guide}",' in (root / "tools/build_pilot_zip.py").read_text(encoding="utf-8")
assert (root / "portable/ui/onboarding.js").is_file()
assert 'id="setup-next-guide"' in installed_html
assert 'id="setup-next-button"' in installed_html
print('PORTABLE_DOCS_PASS')
