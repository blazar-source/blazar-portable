# External MCP Manager

This is a private evaluation candidate, separate from the installed Personal
Bridge. It does not configure a cloud tunnel automatically.

## Remote servers

1. Start BLAZAR Portable, save the local settings and open External MCP
   in the setup menu (the /external page).
2. Enter a Latin-character alias and the provider's MCP URL, select HTTP and
   the authentication mode: OAuth, Bearer, API key, or none.
3. For OAuth, check the URL and metadata first; review the issuer, scopes and
   loopback callback port. Add the connection, start authorization, open the
   displayed link and approve the provider's consent screen. If the provider
   independently issued BLAZAR its own client ID, use the dedicated field.
   Confidential-client secrets are entered in a native masked dialog.
4. For static credentials, use the native credential dialog after adding
   the connection; do not enter credentials in a URL or arguments.
5. Refresh and publish the tools. Refresh the downstream client's cached
   catalog or reconnect that existing BLAZAR connection if necessary.
6. Disable preserves local enrollment and removes tools from publication.
   Local removal clears stored credentials. Provider-side OAuth revocation
   is a separate action.

## Local STDIO

Select the installed executable, exact arguments as a JSON string array and
its working directory. Supply optional reviewed code files and names of
environment variables; enter variable values in the native dialog, never
in arguments. Local servers execute with the current OS user's rights,
not inside a sandbox. No implicit shell or automatic dependency installation.

After reviewing an updated executable or selected code file, reapprove the
same program and refresh publication. Enrolled environment values are
preserved. A changed executable target or launch command requires a new
enrollment. File hashing does not cover every transitive dependency.

## Full skills

Attach the absolute path of an owner-approved local directory containing
SKILL.md and its references. The manager preserves the complete manifest.
Agents can call ext_skill_list and ext_skill_read. Reattach a reviewed
updated package if its content changes. Skills do not independently grant
permissions or execute scripts.

## Tripo

Official server: https://msapi.tripo3d.ai/mcp.
Official package: https://github.com/Tripo-Developer/Tripo-Studio-MCP .

As of December 1, 2026, metadata discovery succeeds, but BLAZAR's own client
registration returned HTTP 429 twice. Do not clear the pending record simply
to repeat registration. Obtain the provider's supported registration route or
a legitimately issued client ID. Never reuse another application's ID.
Real Tripo consent, tool discovery and paid operations are not accepted yet.
Use read-only listing of two owned assets and two recent tasks for the first
authorized check. Empty lists are valid.

Direct signed file delivery and durable provider-operation recovery are
still open. Actual cloud ChatGPT invocation remains untested. External
tools are for authenticated operators, not viewers. Native protected
storage uses Windows DPAPI or Linux Secret Service.

## Crash recovery

The new manager uses OS-managed locks, released when the owning process
exits or crashes. Its permanent lock marker is normal; do not delete it.
An uncertain provider operation is never replayed automatically.

Do not mix old and new manager revisions in one configuration directory.
A legacy empty lock is not presumed stale. Stop the previous manager, back
up its local configuration, and verify unfinished operations before migration.
Use the pre-migration configuration backup for rollback.

## Persistent STDIO and Computer Use (R4)

Local STDIO calls reuse a process; UI Automation labels survive across calls.
After reconnect or process failure obtain a new Snapshot. Uncertain actions are
never replayed automatically. HTTP sessions retain their previous behavior.
The existing External MCP wizard can prepare the pinned Windows-MCP 0.9.1
runtime automatically. The owner explicitly enrolls and publishes it.
[Computer Use R4 / RU/EN](COMPUTER_USE_R4.md).
