# Kimi Chat — owner-managed personal MCP plugin

This is the ordinary Kimi Chat / Plugin Builder integration procedure,
not the Kimi Code CLI configuration in clients/kimi-code.example.json.

For deployments that already have a working owner-managed public HTTPS
MCP Streamable HTTP endpoint with OAuth discovery and dynamic client
registration, Kimi's native personal plugin can use one mcpServers entry
with the owner's URL, transport "http", and auth "oauth". Do not copy a
different owner's endpoint or credentials. Do not embed passwords, keys,
static tokens or per-tool filters in the plugin.

The personal BLAZAR deployment has a separate historical Kimi plugin
(1.1.0) and a prepared 1.2.0 migration; its private endpoint is intentionally
not shipped in Portable. This document does not imply that stock Portable
ships a tested public OAuth gateway or that a local stdio endpoint is
directly usable by hosted Kimi Chat.

## Update workflow

1. Keep the original plugin ID and versioned source files.
2. Verify the owner's HTTPS endpoint and OAuth metadata. Replace only the
   obsolete URL and update descriptions/version. Keep the tool catalog
   dynamic; current tool count is an acceptance checkpoint, not a limit.
3. In ordinary Kimi Chat use the built-in Plugin Builder to update the
   existing personal plugin from its source bundle. Keep the previous
   published icon if the local source lacks its public URL. Register
   privately, not in the public marketplace.
4. Install/update the registered entry if required. The owner completes
   OAuth in the system browser. Work and Chat installation are distinct:
   the historical Personal deployment needed explicit Chat registration.
5. Verify real tools/list and read-only calls from ordinary Chat. Compare
   names/count with the actual server catalog for this deployment, not
   with another deployment's count. "Already available" from select_tools
   is not evidence of a successful tools/call.

Do not change server services or weaken authentication simply to update
a client. If the new plugin has not actually been validated and installed,
report it as a source candidate, not a working client connection.

Official Plugin Builder update workflow:
https://www.kimi.com/en/help/plugins-and-skills/create
