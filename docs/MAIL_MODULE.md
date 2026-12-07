# Mail MCP - Windows local alpha

Optional embedded adapter, selectable independently in the common wizard.
The owner installs/configures the native email-mcp provider separately and
enrolls its executable path and exact existing account aliases. No passwords,
tokens or provider configuration are imported. No global account discovery.
Six exposed MCP tools: list enrolled account aliases, list mailboxes,
list emails, read email, read status and search. Reviewed schemas are taken
from the existing native 0.6.0 catalog and matched against live tools/list
before a provider call. get_email forces markRead=false, text, max 10000
characters; list/search limit 20 per page. Writes, attachments, OTP retrieval
and send are not exposed. Provider output and messages are untrusted.
The external executable is trusted by the local owner and checked for
changes during the current MCP session. No account login is automated.

Local acceptance: three tests passed, including actual nested SDK transport
against a synthetic JSON-RPC provider and enforced read flags. Source and
frozen Portable real SDK catalog, enrolled-alias isolation, denied access,
revocation and Core-only reconnect passed. Frozen job
portable-mail-frozen-20261126-01 exit 0, Core package/wizard/stdio passed.
Existing native executable --help confirmed the installed CLI, but no real
provider account or mailbox was read or modified. The synthetic enrollment
and transport fixture are not native email/account acceptance. This alpha
requires real owner-selected test-account acceptance before release.

Disabling the embedded adapter removes tools after reconnect and blocks
subsequent calls; provider accounts and installed executable are preserved.
No separate adapter binary to remove. Application repair is used for
embedded code. Provisioning the native provider, full write/confirmation
workflow, Linux acceptance and native installer remain pending.
