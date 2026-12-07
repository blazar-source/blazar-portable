# Connect BLAZAR Portable to ChatGPT — R3

[Русский](CHATGPT_CONNECT.md) · [Quick start](QUICK_START.en.md)

This guide applies to the frozen Windows Portable build. Download the reviewed Windows R3 release; [source build instructions](BUILD_FROM_SOURCE.md) are separate. R3 local acceptance passed, but a new real ChatGPT model call was deferred. Tunnel readiness is not proof of a model call.

## 1. Prepare your installation

Start Portable, select Core and optionally Diagnostics, preview and save. An existing configuration resumes without another Apply. Open Connect ChatGPT on the final wizard step.

- Check for the official tunnel-client. If absent, use Install for me. The wizard validates the official package SHA-256. Choose system-wide installation only if needed and personally approve Windows UAC.
- Check your ChatGPT account/workspace eligibility and supported region. Follow [OpenAI Secure MCP Tunnels](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) and [ChatGPT help](https://help.openai.com/).

## 2. Tunnel ID and credential

In [OpenAI Platform](https://platform.openai.com/settings/organization/tunnels), create or select your authorized Secure MCP Tunnel. Reuse an existing verified tunnel only when it belongs to this instance.

| Parameter | Use |
| --- | --- |
| Tunnel ID (tunnel_id) | Connection identifier: enter in the wizard and select the corresponding tunnel in ChatGPT. |
| Runtime API key (CONTROL_PLANE_API_KEY) | Minimum required tunnel read/use permissions. Enter it yourself only through the wizard's protected native system dialog. |
| Admin key | Not needed for normal connection. |
| OAuth / Bearer | Only when separately required by the selected MCP server. Do not invent a Bearer token from an OpenAI key. |

Never enter a credential in ChatGPT message text, URLs, Git, or command-line arguments. The wizard uses Windows DPAPI. Check key verifies stored enrollment; provider authorization is a separate check.

## 3. Connect the tunnel

Enter your Tunnel ID, choose Connect tunnel, and follow the wizard's guidance. Check BLAZAR and its status. READY or doctor success is not a real ChatGPT tool call.

Automatic connection at login is opt-in. Use the supported disconnect, reconnect and credential-revoke controls. Never run multiple instances with the same profile or expose localhost ports to the Internet.

## 4. Add MCP in web ChatGPT

Open Apps/Plugins settings and the available custom MCP creation flow. Select Tunnel and your prepared tunnel. Labels and availability depend on account and workspace; check the official guide. Configure separate server authorization only when necessary, read the warning and approve the connection. In a new chat select your created connection.

Ask the assistant to call **portable_status**. The separate Personal deployment may use bridge_status; this guide checks Portable. If tools change, use Refresh tools when available. Do not claim cloud PASS based on a local result.

## 5. Troubleshooting

Check the official client, workspace association, credential status and single owned process. HTTP 429, authorization or TLS errors require diagnosis, not repeated tunnel/key creation. Do not disable OS security. Stop if your provider or workspace does not permit the feature.

[Client installer](CHATGPT_TUNNEL_INSTALL_03.md) · [OS vault](CHATGPT_TUNNEL_RUNTIME_KEY_05.md) · [Recovery](CHATGPT_TUNNEL_RECOVERY_07.md) · [Client status](CLIENTS.md).

A guaranteed automated cloud acceptance workflow is not implemented for R3; an actual model call must be verified separately.
