# Browser 2, stage 3 ? controlled uploads and popup handling (Worker 0.4.0)

## Uploads
The owner locally provisions an explicit one-use upload grant with
installers/provision-browser-upload.ps1. The selected file must be inside an
explicit workspace, be an allowed media or PDF extension, and be at most 2 GiB (Worker 0.4.1).
The grant is bound to a session, tab, exact HTTPS origin, and a unique main-frame
file-input ID. It expires after 10 minutes. The staged copy is hash-checked and
the one-use marker is created before the browser receives the bytes. A consumed
grant cannot be retried; create a new grant after confirming the previous result.
The browser action upload_granted accepts a grant ID, not a filesystem path.
The local grant root is restricted by Windows ACL and excluded from packaging.
Unused expired staged files require owner cleanup in this increment.
The extension allowlist does not constitute content inspection. The site can
automatically upload or redistribute the file once it is selected; consent must
cover that disclosure. This is not an OS security boundary against shell access
under the same user account.

## Popups and authentication
tab_wait waits for a non-active tab on a specified permitted origin; tab_switch
and tab_close select and close it. URL fields omit query strings and fragments.
This is not comprehensive credential redaction of page content or browser errors.
Login and MFA remain manual; do not extract passwords, codes, or session tokens.
Actual third-party OAuth and cross-origin redirects are not yet acceptance-tested.
Existing Personal and Portable network policies are unchanged.

## Verified
- Python browser proxy regression: Personal 40/40, Portable 39/39.
- Node worker, network, auth, profile, upload tests: Personal 69/69,
  Portable 66/66.
- Real Chromium loopback E2E on both branches: staged synthetic file reaches
  fixture server, arbitrary file path denied, replay denied, popup detected,
  callback query omitted from URL fields, tab switch/close, persistent state
  retained across context restart. Portable headed fixture also passed.
- Windows provisioning script: disposable fixture, SHA-256 and restricted ACL
  verified. No external upload, real OAuth or live Agent activation performed.

Next: real service compatibility, OAuth/manual login, larger media workflows,
expiry cleanup, transport acceptance and staged deployment. Portable remains
subject to its existing tighter domain and WebSocket policies.

## Large media checkpoint ? Worker 0.4.1

- Staging and SHA-256 verification use bounded 1 MiB chunks. The owner-approved
  copy is passed to local Chromium by file path, not a full-file MCP buffer.
- Up to 128 MiB in ordinary sessions. For larger files, open a new session with
  stream_uploads=True and exact permitted hosts (or an owner-provisioned scoped
  profile). This mode skips HTTP request-body interception, but retains the
  dedicated exact-host, public-address-validated egress proxy, no DIRECT
  fallback and explicit grant bindings. Site-specific upload limits still apply.
- Selected bytes remain available until the browser context closes successfully.
  The response means file selection, not confirmed remote upload completion.
  A consumed grant cannot be retried. Abandoned/expired copies or failed
  cleanup may require owner cleanup; automatic crash recovery remains pending.
- Native Chromium sent exactly 2,147,483,648 synthetic bytes to a loopback
  fixture in both Personal and Portable; receiver SHA-256 matched. This was a
  synthetic payload, not an actual video or external service acceptance.
  128 MiB and 256 MiB were also verified during development.
- A stale test HTTP keep-alive connection after synchronous fixture creation
  caused a failed control request; fresh connections and asynchronous fixture
  creation resolved the test failure. No automatic retry of upload actions.
