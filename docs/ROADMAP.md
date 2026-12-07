# Roadmap / Дорожная карта

The current checkpoint is R3, a public Windows alpha with accepted local
Windows installer lifecycle and regression evidence. See [R3 status](RELEASE_R3.md).

| Area | State |
| --- | --- |
| Local Core, Diagnostics and MCP SDK | Passed local acceptance |
| R3 standard Windows install, upgrade, Repair and uninstall | Passed native private candidate acceptance |
| External MCP manager / Chrome Native 0.3.8 | Integrated; scoped module tests, provider-specific acceptance separate |
| Public EXE and standalone ZIP | Published with verified package notices and original CPython DLLs |
| ChatGPT model call from this R3 instance | Deferred / not verified |
| Telegram, other MCP clients, new Linux R3 acceptance | Deferred |
| Code signing and independent security/release review | Open |

Keep installation and module selection simple. Preserve user permissions,
settings, credentials and recovery intent; refuse unsafe ownership changes.
Never substitute another deployment's evidence for Portable acceptance.
