# Browser 2: dedicated persistent workspace (worker 0.3.0)

## Scope
A new, separately provisioned Chrome user-data directory persists site state when its browser closes. It is not a copy of a personal Chrome profile. This uses Playwright's owned persistent Chromium context and private process transport instead of attaching to a pre-existing Chrome over a debugging TCP port. No generic CDP commands or remote debugger endpoint are exposed.

The workspace is disabled until explicitly provisioned on Windows. Only a named profile and exact public domains approved in its local manifest may be used. Anonymous browsing retains its previous network policy. Each named workspace has one concurrent owner; a new context is launched and old restored tabs are closed. No API exposes a cookie store, raw tokens or profile paths. Login must be performed locally by the owner. The Windows profile data are runtime-only and excluded from source/bundle packaging.

## Local provisioning (after reviewed deployment)
Run installers/provision-browser-workspace.ps1 locally under the Windows identity running the Agent. Supply the installed agent directory, a new profile name and an explicit list of public DNS names. The script asks for confirmation, creates a fresh directory and a restricted ACL for the owner/SYSTEM/Administrators. Do not import existing Chrome data. Thereafter browser_start accepts profile=<name>, mode=headed, url=<approved URL> and optional narrower allowed_hosts. Closing a session preserves disk state. Real sites may expire their sessions independently.

Security boundary: permissions isolate this data from other ordinary OS accounts, not arbitrary processes or shell commands running as the same owner. Do not treat this feature as a vault or make a dedicated browser profile available to untrusted agents. Disable the profile in its local manifest and close existing sessions to revoke use; a closed session is needed before changing its policy. This increment does not provide a graphical provisioning UI or live revocation of already-open contexts.

## Acceptance
- Synthetic loopback-only fixture verifies browser open, state retention after full context close and relaunch, denied unknown/out-of-scope profiles, and denied concurrent ownership.
- Policy tests cover traversal, unprovisioned and disabled names, destination narrowing and junctions/private IP denial.
- Windows provisioning tested on a disposable directory in the personal development checkout.
- This is source/test work only: no changes to the installed Agent, active VPN, ordinary Chrome, or live catalog.
- Real third-party login, file uploads, full installer integration and cross-client acceptance are separate work.

Portable preview retains its existing exact-host ceiling of four and blocks WebSockets; broader owner-approved scope, installer/module integration and ownership hardening are pending.
