# Portable client acceptance

Canonical source: [`portable/clients.json`](../portable/clients.json). **Do not copy acceptance statuses from the maintainer's separate deployments.**

| Client | Portable status | Reason |
| --- | --- | --- |
| `local-mcp-stdio` | TRANSPORT_PASS | Real local SDK protocol smoke; not an AI model |
| `chatgpt-web` | RESEARCHED | Cloud model call not verified |
| `claude-web` | RESEARCHED | Cloud model call not verified |
| `mistral-vibe-work` | RESEARCHED | Owner tests apply to another deployment |
| `kimi-chat` | RESEARCHED | Portable not tested |
| `qwen-desktop` | RESEARCHED | Portable not tested |
| `grok-web` | RESEARCHED | Portable not tested |

For `chatgpt-web`, the ChatGPT-side runbook documents the working **Secure MCP Tunnel → local stdio** pattern, selecting an existing tunnel, the separate `tunnel_id` and runtime key, the `bridge_status` check and Refresh tools: [Russian](CHATGPT_CONNECT.md) / [English](CHATGPT_CONNECT.en.md). Portable `chatgpt-web` stays **RESEARCHED** until this Portable build has its own authenticated model tool call. Do not copy other deployments' live acceptance or require a separate ChatGPT test account.

Later statuses: `RESEARCHED → INSTALLED → AUTHORIZED → TRANSPORT_PASS → MODEL_E2E_PASS`. `BLOCKED` and `OUT_OF_SCOPE` remain separate states. A model call transcript/receipt and timestamp are required for `MODEL_E2E_PASS`.
