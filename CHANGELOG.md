# Changelog

## 0.1.0-alpha.6 R4 — 2026-12-08 — Computer Use

- Persistent local STDIO sessions retain state between calls, with bounded lifecycle and no replay after uncertain operations.
- Optional Windows-MCP 0.9.1 preparation in the existing External MCP wizard. Pinned dependencies and Python 3.14.6 are downloaded at first preparation; no manual Python install.
- Explicit owner enrollment and publication; upstream desktop control safeguards retained.
- Earlier R3 remains downloadable; public R4 is a separately built unsigned alpha.

## 0.1.0-alpha.5 R3 — 2026-12-07 — public Windows alpha

- Integrated bilingual Plug & Play wizard and copyable AI-assisted setup guides.
- External MCP manager with HTTP/STDIO enrollment, publishing, permissions
  and supported credential handling.
- Chrome Native 0.3.8 and opt-in Recovery packaging.
- Fixed busy-file installer preflight; actual upgrade with running Recovery,
  offline repair, uninstall and reinstall preserve intended configuration.
- Existing local test profile upgraded; DPAPI enrollment retained.
- 420 Windows regression tests, 391 passed and 29 skipped, no failures or errors.
- Public source snapshot omits private operational evidence and history.
  Windows EXE/ZIP now include original dependency notices and binary terms.
  Cloud ChatGPT verification, Telegram and other client/platform gates remain separate. See docs/RELEASE_R3.md.

This unsigned Windows alpha is not a production or signed release.
