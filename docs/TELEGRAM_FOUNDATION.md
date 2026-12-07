# Telegram personal-account foundation - staged, not available

The module remains planned in modules.json. No MCP Telegram tools registered,
no wizard login endpoint or external credential access. Do not activate
this candidate until dependency and live test-account acceptance pass.

The candidate targets Telethon's personal-account API, not a Bot API
substitute. Official application API ID and hash plus manual local login
are required. Enrollment is an interactive Windows console-only function,
not yet wired into the product CLI. It presents at most 100 dialogue titles
locally and stores only 1-20 user-selected peer references. Never output
session strings, auth codes, passwords, API hashes or peer access hashes
through MCP, logs, Git or the installer. If the user abandons enrollment,
attempt to revoke only the newly authorized session, then disconnect.
If network revocation fails, the user must revoke it in Telegram settings.

Storage uses Windows DPAPI (current user, no machine-wide flag) plus
the existing private ACL file creation helper and config-path entropy.
No plaintext session file, no overwrite of a prior enrollment. The DPAPI
record is not intended to be moved to another computer or configuration.
A copied or privileged process running as the same Windows user is outside
this protection boundary. The read helper checks the enrolled account
identity and exact peer alias, limits reads to 20 messages, caps text,
disables updates, and disconnects. No send, edit, delete or media download
is included in this candidate.

Dependencies: Telethon is not installed in the development host's ordinary
Python environment. Source candidate uses the documented 1.x API.
Before build integration, pin and review the chosen wheel and dependencies.
PyPI lists Telethon 1.46.0 (2026-11-17), wheel SHA-256
c56e55e4a1f95fde556fe13459a542fc758e8ba501c0bf76f2fc5d8409fa81cb;
the package has no publishing provenance attestation. Do not claim
dependency audit or live API compatibility from this listing.
References:
https://pypi.org/project/Telethon/
https://docs.telethon.dev/en/stable/concepts/sessions.html
https://docs.telethon.dev/en/stable/modules/client.html

Local acceptance: 5 tests passed (native DPAPI roundtrip on synthetic bytes,
no overwrite, wrong config rejection, validation, fake Telegram client
read/deny/account mismatch and cleanup). No Telethon package, API application,
account, chat, message or live Telegram connection was tested. The real
enrollment/authorization flow is not yet accepted. No product binary
changes for this foundation; no credentials copied or requested.

Next: reviewed dependency bundle, owner-only enrollment lifecycle and
revocation, actual test-account read-only integration, then enable the
module in the common manager. Sending needs separate explicit approval
design and real acceptance. Do not block Linux/Gateway work on this gate.
