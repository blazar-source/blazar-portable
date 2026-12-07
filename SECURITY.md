# Security / Безопасность

BLAZAR Portable R3 is a public Windows alpha. It runs with the permissions of
the current user; it is not an operating-system sandbox. Use only your own
authorized devices, workspaces and accounts. Enable only needed modules.

- The wizard binds to loopback and uses Host/Origin/CSRF checks and explicit
  preview/apply confirmation. Never expose its port or the local Agent to the Internet.
- Core-only by default; optional modules register tools only when selected.
- Runtime keys use the supported OS vault (Windows DPAPI, Linux Secret Service
  when available). No plaintext fallback. Enter credentials only in the
  supported local system dialog, not chat, Git, URLs or terminal arguments.
- Reviewed Windows installer has a fixed current-user target, exact-file
  manifest, owner and reparse checks, busy-file refusal and signed Recovery
  maintenance. Repair after interruption is not atomic rollback. Keep the
  correct installer and do not manually delete maintenance state or profiles.
- Do not disable antivirus, SmartScreen, OS security, or grant broad privileges
  to run unsigned development builds. A local READY response is not a cloud
  model-tool call.
- Do not attach real credentials, personal paths, IPs, raw logs or private
  documents to public issues. Report sensitive vulnerabilities privately
  using GitHub private vulnerability reporting if available; otherwise
  request a private maintainer contact without including sensitive details.

Public Windows R3 is distinct from the maintainer's private deployments. Signing, independent review, runtime security refresh and additional client/platform acceptance remain separate gates. See [R3 release status](docs/RELEASE_R3.md)
and [licensing](docs/LICENSING.md).

На русском: подключай только свои устройства и разрешённые папки; не
публикуй ключи и личные данные. Для облака нужна поддерживаемая защищённая
схема подключения. Пользовательские настройки и ключи не входят в репозиторий.
