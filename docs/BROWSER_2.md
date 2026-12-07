# Browser 2.0 engineering track (private preview)

This is a development branch, not a public release or a production cutover.

## Increment 1: worker 0.2.0

- Distinguish READY (dependencies present, worker not started), RUNNING, ERROR and DISABLED. The existing available flag continues to mean running; fleet diagnostics use ready.
- Headless and headed modes have separate owned browser instances. Existing per-context egress restrictions, signed loopback requests, exact Chrome policy and resource cleanup remain active.
- Session options: ttl_minutes 1-1440 (default 15); action_timeout_ms 1000-120000 (default 10000). An active request is not reaped merely for idle time.
- Browser actions: tab_list, tab_new (value = approved URL), tab_switch / tab_close (value = tab_id); up to ten tabs in each isolated context. Includes popups, browser navigation, scrolling, focus, bounded text and safe metadata reads. No arbitrary JavaScript evaluation.
- The portable preview still has a maximum of two isolated contexts, exact-host HTTPS allowlists (initial domain plus up to three explicit hosts), no private network access and no direct fallback. These are deliberate compatibility and security gates, not a claim that modern multi-domain sites have been accepted.
- The public Portable module remains planned until integrated with the opt-in installer, runtime, permissions and clean-machine acceptance.

## Acceptance remaining

1. Review and port personal worker 0.1.5 ownership hardening and newer network/navigation actions into the product branch, with regression coverage. Do not overwrite the live agent or unrelated dirty worktrees.
2. Test headed mode on a disposable Windows desktop. Confirm authenticated redirects/popups, same-site and cross-domain resources, file dialogs, downloads and session recovery. Verify timeout budgets through each MCP transport.
3. Add an owner-provisioned, dedicated persistent work profile. Never attach the personal Chrome profile. Login is performed by the owner; do not read/export cookie stores, tokens or passwords. Use an owner-controlled, local-only management interface, explicit host scope, and OS-protected profile storage. CDP, if needed, must be restricted to the dedicated owned process and never exposed on a network port.
4. Add an owner-approved single-file upload capability bound to a session, exact destination origin, approved workspace file and one-time consent; enforce canonical path, size, type and reparse checks. No arbitrary filesystem paths or automatic transfer.
5. Add bounded, typed DOM operations instead of a generic script execution endpoint. Only expand the action catalog with explicit validation and security tests.
6. Integrate Browser as an optional Portable module and test clean installation/repair/uninstall. Complete B5.2 native installer acceptance, then VPS/pairing and optional-module gates. Private GitHub branch only; no production change until independently tested.

## Stage 2 checkpoint (worker 0.3.0)

Dedicated persistent browser workspace is implemented in source; see [BROWSER_WORKSPACES.md](BROWSER_WORKSPACES.md). Native headless/visible isolated fixture and policy tests passed. Owner-local provisioning passed on a disposable Windows directory. No live activation. Next: consent-bound file uploads, real-service authentication/popup/redirect acceptance, transport compatibility and staged deployment.

## Stage 3 checkpoint (worker 0.4.0)

Single-use, owner-provisioned media upload grants and origin-scoped popup waiting implemented. Real local Chromium fixture and regression suites passed; see [BROWSER_UPLOADS.md](BROWSER_UPLOADS.md). Live runtime and third-party OAuth are not yet accepted. Next: real-service compatibility and staged deployment.

## Stage 3 large-file checkpoint (0.4.1)

2 GiB loopback Chromium upload accepted on both branches with matching SHA-256. See BROWSER_UPLOADS.md. External provider limits, live MCP deployment and expired-grant cleanup remain pending.

## Portable ownership checkpoint (2026-11-26)

Ported the reviewed Windows Job Object ownership mechanism from Personal: closing or losing the owning proxy reaps its own worker tree; no adoption or termination of foreign processes. Retained the Portable transport budget (135 seconds). Added browser_job.py to mandatory Agent install payload. Native Python browser suite: 42/42 passed on disposable processes, including owner death. Broader installer suite did not return a confirmed result over MCP and must be accepted separately; no personal installer was run. Browser remains planned in the Portable Core module catalog until local MCP registration, provisioning UI, dependency lifecycle and disposable installer E2E are implemented.
