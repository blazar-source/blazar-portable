# Roadmap / Дорожная карта

The current checkpoint is R4, a public Windows alpha with accepted local
Windows installer lifecycle and regression evidence. See [R4 status](RELEASE_R4.md).

| Area | State |
| --- | --- |
| Local Core, Diagnostics and MCP SDK | Passed local acceptance |
| R3 standard Windows install, upgrade, Repair and uninstall | Passed exact public native package acceptance |
| External MCP manager / Chrome Native 0.3.8 | Integrated; scoped module tests, provider-specific acceptance separate |
| Public EXE and standalone ZIP | Published; full anonymous downloads and SHA-256 verified |
| ChatGPT model call from this R3 instance | Deferred / not verified |
| Telegram, other MCP clients, new Linux R3 acceptance | Deferred |
| Persistent STDIO and optional Computer Use | R4 integration; see exact release evidence |
| Code signing and independent security/release review | Open |

Keep installation and module selection simple. Preserve user permissions,
settings, credentials and recovery intent; refuse unsafe ownership changes.
Never substitute another deployment's evidence for Portable acceptance.
