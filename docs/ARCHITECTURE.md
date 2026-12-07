# Portable architecture (private alpha)

```mermaid
flowchart TB
  AI[Local MCP client] -->|stdio JSON-RPC| Core[Portable Core]
  Core --> Registry[Module manifest]
  Core --> Runtime[Reviewed FastMCP role policy]
  Registry --> CoreTool[Status]
  Registry -. opt-in .-> Diagnostics[Diagnostics]
  Remote[Remote web AI] -. not available .-> Gateway[Future HTTPS Gateway]
  Gateway -. future pairing .-> Agents[Windows and Linux Agents]
```

The first tested topology is a **single local computer**. `portable/modules.json` declares module compatibility, dependencies, permissions and advertised tools. Only `available` modules can be enabled; `planned` modules contain zero advertised tools. `portable/clients.json` tracks acceptance independently from the owner's personal gateway and remote models.

The existing RC4 `bridge/`, `agents/`, `setup/` and `installers/` are retained as reviewed *source candidates*. The new local bootstrap does not install any of those RC4 candidates; it prepares only Core SDK and the Portable wizard. The integration layer will reuse those components through explicit adapters and independently audited, permission-gated feature registration. The production machine, its Xray VPN, and its existing SSH/systemd/nginx configuration are never modified by this repository.

## Required next architecture gates

1. Graphical wizard: **local topology selector, optional Core/Diagnostics modules, explicit read-only permissions, preflight and confirmed settings write implemented** in `portable/wizard.py`. The separate `portable/bootstrap.py` now stages and verifies a Core-only Python venv, supports repair and owned-runtime uninstall. Bundled Python/binary packaging, broader OS-level uninstall and remote/multi-device flows remain pending.
2. Gateway: server inventory, port collisions, backup of own changes, TLS/OAuth, rollback, signed pairing and revocation.
3. Windows/Linux Agent: selected path roots, terminal allowlist, no symlink/TOCTOU bypass, no unsafe elevation.
4. Independent module adapters for Mail, Telegram, Browser, Blender, REAPER and SFX with optional dependencies and per-action confirmations.
5. Clean-machine tests for local, VPS, multi-device and VPS-with-existing-VPN topologies.

## Catalog contract

The MCP `tools/list` names and input schemas are used to build an exact SHA-256 receipt; counts are **derived**, never hard-coded to 152, 168 or 197. `MODEL_E2E_PASS` requires an independently recorded real model tool call. Auth success or `tools/list` alone is not sufficient.
