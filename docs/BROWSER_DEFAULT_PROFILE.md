# One default browser workspace (Worker 0.4.2)

The owner provisions a single persistent profile named default using
installers/provision-browser-workspace.ps1 -AgentDir <installed-agent> -PublicHttps.
No list of sites or per-site profile is required. This is an explicit local
owner choice: manifest v2, scope public_https, hosts null. An existing
profile is never overwritten. Legacy restricted profiles remain supported.

Use browser_start(profile="default", mode="headed", url="https://...").
With no allowed_hosts the approved workspace can navigate across public HTTPS
sites. One active session owns the profile; use tab_new, tab_list and tab_switch
for additional sites rather than opening another context with the same profile.
Authentication is completed manually in the visible browser. Cookies are
retained in its own dedicated directory, never imported from personal Chrome.
Anonymous sessions remain separate; the profile is not silently selected.

The DNS-pinned proxy rejects private addresses, mixed DNS answers, IP literals,
non-HTTPS and nonstandard ports. Existing upload grants remain one-use and
bound to exact file, origin, tab and selector. stream_uploads=True is available
in this explicitly approved public profile without listing every CDN; anonymous
streaming sessions continue to require explicit scoped hosts. Portable retains
its existing anonymous host limits and WebSocket policy. Public sites can
still have their own restrictions or security challenges.

Verified: existing regressions plus new manifest and public proxy tests;
native headed Chromium in both variants opened example.org and example.com
in one context, rejected local destinations, closed and reopened the same
workspace. Provisioning tested on disposable directories. Provider login,
real authenticated site workflows and the Portable installer integration
remain separate acceptance steps.

## Optional isolated-worker checkpoint 0.4.3

The default dedicated profile remains available for isolated workflows, not
required for the ordinary-user path. Google sign-in is explicitly owner-only
in Playwright. A local native Chrome handoff helper and mutually exclusive
profile-use marker are included. The marker is fail-closed on uncertain
launch/crash; stale-marker recovery requires local review, never silent
removal. Native-to-worker synthetic application session persistence, popup
return, and cross-mode reservation were exercised in both branches. The
owner login PowerShell script syntax was checked; real provider sign-in
and actual owner invocation remain unverified. No live worker cutover.

Portable Browser 0.4.3 frozen lifecycle acceptance: portable-browser043-frozen-20261126-01 exit 0; repair, removal, re-enable, MCP and Core passed.
