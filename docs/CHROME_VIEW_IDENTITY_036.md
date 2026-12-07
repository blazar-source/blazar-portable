# Chrome Native 0.3.6 — Capture document identity (2026-11-30)

## Issue and scope

Follow-up to [R3 release status](RELEASE_R3.md).
Chrome Native 0.3.5 sometimes rejected WebGL previews on the owner's
Tripo retopology page with `document_identity`. The original gate required
`chrome.scripting.executeScript()` to return a nonempty `documentId`.
It did not distinguish a missing identity field from an actual document change.
The precise cause of the earlier intermittent omission was not independently
proven; this update addresses the missing-metadata failure mode without
trusting an unverified screenshot.

## Change

- `captureGuard` still checks the exact document URL, visible state, sensitive
  forms (including shadow DOM), and visible cross-origin/sensitive frames.
- The extension's **isolated world**, inaccessible to page scripts, generates
  a cryptographically random UUID once per `Document`. Repeated checks on
  the same document return the same token; a document replacement generates
  a different token. This token is never exposed to the page or MCP model.
- The background worker requires one **frame 0** scripting result with a
  valid token on each check. Before capture, after pixel capture and after
  image encoding, all document tokens must match. Chrome `documentId` is
  also compared whenever present in *both* results; if Chrome omits the field,
  the document-scoped token serves as a second identity proof.
- Page navigation, tab/window changes, permission revocation, Pause,
  sensitive fields, blank/grey center rejection, size limits, and SHA-256
  verification remain enforced. The screen is not captured when identity
  is unverified. The original native image transport and 181 MCP tools do
  not change.
- `chrome_status.last_view_identity_method` reports only one bounded
  category: `chrome_document_id`, `isolated_document_token`,
  `unverified`, or `not_checked`. It contains no URL or page data.
  `last_view_diagnostic` retains its existing semantics.

## Verification

- Portable JS unit tests: 12/12 PASS, including missing `documentId`,
  changed token, conflicting Chrome document IDs, bad frame IDs,
  permission loss, and invalid proof rejection.
- Isolated real Chromium + frozen Native Host + MCP ImageContent:
  ordinary WebGL, repeated capture across History API and document reload,
  wrong origin, sensitive form/shadow DOM, unverified cross-origin iframe,
  grey frame, inactive tab, large noisy JPEG, Pause — PASS.
- The entire same Native E2E fixture also PASS with the scripting
  `documentId` **deliberately removed from every result**. Test-only source
  injection simulates a browser omission; the production extension is not
  patched with an artificial omission.
- Owner's existing ordinary Chrome 157, Tripo retopology: 16/16 sequential
  image captures PASS, including four with the export dialog open.
  The identity status reported `chrome_document_id` on those observed
  successful images; the earlier intermittent real-world root cause
  remains unproven.
- Chrome Native 0.3.6 live: existing extension ID and owner approvals
  preserved; no new Chrome permissions. Backup of 0.3.5 created.
  Windows Agent, Native Host, VPS and SSH tunnel untouched.

## Acceptance and remaining limits

Accepted for the tested live foreground Tripo image workflow. Reliable
capture with Chrome unfocused, locked or sleeping Windows remains
unverified. No claim that all future dynamic websites work without failure.
The user's known-successful Tripo GLB transfer from 0.3.5 is unaffected;
earlier `outcome_unknown` receipts were not replayed or reclassified.
Independent Portable cloud onboarding and public signing/licensing remain
separate milestones.
