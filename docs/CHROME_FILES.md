# BLAZAR Browser — local file transfers

## Source candidate 0.3.7

See [native file picker](CHROME_NATIVE_PICKER_037.md) for the next local
source candidate. Installed 0.3.6 scope remains as documented below.

## Current scope — Chrome Native 0.3.6

The accepted Personal deployment has Chrome Native 0.3.6 and 181 MCP tools.
Portable's Chrome module contains 12 tools, including the separate screenshot
tool. Download permission and screenshot permission are independent. See the
[Russian and English connection guide](CHROME_EXTENSION.md) and
[0.3.6 capture identity acceptance](CHROME_VIEW_IDENTITY_036.md), [0.3.5 live export acceptance](CHROME_EXPORT_035.md) and [0.3.4 historical screenshot acceptance](CHROME_TAB_CAPTURE_034.md).

The transfer implementation includes direct HTTPS downloads and bounded
click-triggered exports from a fresh, exactly labelled Export/Download
reference. Earlier 0.2.1, 0.3.0 and 0.3.1 rollout statements below are dated
history; they do not describe the current installed version. The final new
0.3.5 provider export was accepted with a trusted GUI click; see the linked receipt.

## Пользовательский сценарий

Работай в своём обычном авторизованном Chrome. Один раз в мастере Portable
разреши существующие рабочие папки для файлов. Отдельный модуль Files & Terminal
не требуется. Без выбранных папок прежнее управление Chrome работает, но
файловые операции не выполняются. В расширении один раз нажми Enable downloads,
если нужны скачивания. Это разрешение Chrome, не обход его политики.

После установки согласованной сборки достаточно обычной команды ИИ:
«Загрузи этот файл в Tripo» или «Скачай готовый файл в E:\Projects\Result».
Назови локальный файл/папку и сайт; сам инструмент выбирает точный элемент
на основе текущего снимка страницы. Передача выбранного файла может
немедленно отправить его сайту. Не отправляй секреты, чужие документы или
другие файлы, на раскрытие которых нет разрешения.

## Tool contract

- chrome_upload(tab_id, selector, path, expected_origin): queues one
  explicitly requested local file; exact input selector, exact page origin,
  authorized workspace. Returns transfer_id. chrome_snapshot now also returns
  file_inputs (including eligible hidden file inputs, without file values).
- chrome_download(tab_id, selector, destination, expected_origin): starts a
  visible direct HTTPS anchor download or a fresh exactly labelled
  Export/Download control through Chrome. Both `ref:...` and explicit
  `click:ref:...` work for an eligible export button; a CSS button selector is
  not silently converted into a click. Destination is an absolute new filename
  in an existing authorized workspace. Returns transfer_id, including an
  inspectable receipt on a start failure. No implicit arbitrary URL or
  executable; no automatic replay after an uncertain submission.
- chrome_transfer_status(transfer_id): inspect the durable transfer receipt.
  For uploads, selected means Chrome's input/change events were dispatched;
  it does NOT prove the remote provider accepted, processed or billed the
  file. For downloads, saved means a completed download matched its owned
  receipt and was copied atomically to the requested new filename; bytes
  and SHA-256 are returned.
  Inspect the provider page for its final acceptance.

## Implementation and boundaries

No file bytes transit the LLM context or VPS; only path/selector metadata
and small status receipts transit MCP. Native Messaging transfers bounded
128 KiB byte chunks from a pinned local file handle into the isolated
main-frame extension world. It creates one File/DataTransfer only after
checking the complete byte count and unchanged page/input. The local host
enforces existing workspace restrictions, regular single-link files and a
media/document/3D/ZIP extension allowlist. This is not content inspection.
No debugger permission, CDP, arbitrary JS, cookie or token extraction is
introduced in the shipping extension. Tests use CDP only in disposable
Chromium fixtures, not in the actual owner profile.

Uploads currently cap at 128 MiB, with a 180 s receipt lifetime. Browser
memory grows with file size; larger videos require a subsequent tested
streaming/file-picker path. Download copy cap is 2 GiB; slow disks or very
large copies can still exceed the caller timeout, so this limit is not a
performance guarantee. Chrome performs the network download itself.
A download must be complete and safe/owner-accepted, with the extension
identity, random transfer directory, generated filename and byte size
matching its receipt. The original browser download remains in its usual
download directory. The workspace copy never overwrites an existing file.
The downloaded content is not scanned or executed by BLAZAR.

A transfer has one durable receipt; unknown results never trigger automatic
replay. Pause or module disable prevents further processing; neither rolls
back bytes already selected or sent to the provider. A claimed interrupted
receipt requires inspection before retrying. Transfer receipt cleanup is
a future maintenance improvement; no new hard lifetime job-count limit.

## Scope and rollout

Ordinary main-frame file inputs, direct visible HTTPS links, origin-bound Blob
exports and qualifying public HTTPS/CDN downloads are supported. Attribution
must match the armed transfer; arbitrary background downloads cannot be claimed.
A provider-specific export can still fail or remain uncertain. Large-video
streaming and universal provider compatibility are not claimed.

Portable exposes 12 Chrome tools when its Chrome module is selected. The
Personal Agent, Gateway and Tunnel retain the same three file contracts; the
accepted Personal catalog contains 181 tools after the addition of
`chrome_view`. Do not rerun historical catalog updaters. The owner grants
`Enable downloads` once and chooses working folders in Portable settings.
Screenshots use a separate optional permission and do not grant file access.

## Historical development and deployment checkpoints

The sections below preserve what was tested at each earlier version. A prior
failure or a pending old rollout is not a claim about the current package.
The current final export result is recorded in
[the 0.3.4 acceptance document](CHROME_TAB_CAPTURE_034.md).

## Verified development checkpoint

The Windows native-protocol tests cover chunk sequencing, matching SHA-256,
busy guard, file replacement/change denial, protected/outside workspace
denial and durable status. Real Windows handle tests verify atomic no-clobber
saving and receipt binding. The existing eight local and Personal schemas
were regression-tested; both Personal file deltas are identical.

The full isolated Windows frozen-MCP + real Native Messaging + Chromium
loopback HTTPS fixture is in tools/smoke_chrome_transfers_native.py in the
Portable repository. A disposable registry name, profile and workspace are
created and cleaned up. The fixture uses only synthetic payloads. The real
owner's Chrome/Native Messaging registration and existing VPS are untouched.

### Full frozen fixture results, 2026-11-27

- 1,048,693 bytes upload and saved download: PASS; SHA-256
  9aaba16c704306f6fb3256a3b2a727706aeb010120c31941ed3fc1359ff4eff2.
- 33,554,432 bytes (32 MiB) upload and saved download: PASS; SHA-256
  1cbd22e11bc209926b1e050d644779ba4105d7a023109c3b78bb35edf5c7c292.
- Frozen local catalog: 12 (Core + 11 Chrome), both fixtures PASS.
- Candidate executable SHA-256:
  e2d9b2f52efa26291aed7cfdc735b467742bdf7d8e4a7a440c781dd24d2cd71a.
  Private local candidate is staged at isolated test workspace
- A preliminary Chromium download fixture used Playwright's overriding
  download behavior and produced a different filename; the production
  receipt check correctly refused it. Resetting only the disposable
  fixture to Chrome's native download behavior fixed the test.
  Production Chrome permissions/settings were not changed.

Those frozen fixtures preceded the live rollout. The subsequent Personal
host/Agent/catalog update passed at 179 tools. The owner-selected working
roots are configured locally; the acceptance record is in
docs/operations/BLAZAR_CHROME_FILES_ROLLOUT_2026-11-27.md.
Chrome 0.2.1 then passed live Tripo reference navigation and synthetic PNG
selection; no paid generation or existing model export was performed.


## Chrome 0.3.1 active-surface snapshot priority

Source and real disposable Chromium / frozen Native Host regression PASS.
The element/frame limits, exact refs, file contracts and owner permissions
are unchanged. Owner-authorized 0.3.1 rollout and live Tripo snapshot priority PASS;
actual provider GLB download verified. Automatic receipt-bound workspace
delivery FAIL; the precise cause remains under investigation. See [R3 acceptance](RELEASE_R3.md).


## Chrome 0.3.2 export attribution

Origin-bound detached Blob and public HTTPS/CDN with exact page or origin
referrer are supported by the 0.3.2 source. Desktop focus is no longer an
export precondition. Native terminal browser outcomes are persisted in source;
the installed old native EXE is unchanged. The previously failed Tripo GLB
was recovered to its authorized destination without repeating the export.
See [R3 acceptance](RELEASE_R3.md)
for exact fixture, rollout, and provider acceptance status.

## Chrome Native 0.3.3 — export selector and recovery

Use a fresh exact snapshot ref:... for a labelled Export/Download button, or the explicit click:ref:... form. Direct HTTPS anchors retain their normal download path. A CSS button selector is not converted into a click. A rejected preflight is reported as not_submitted; an uncertain submission is never automatically repeated. Retain transfer_id even on failure, and use chrome_transfer_status to inspect the existing receipt. A website success toast is not a saved-file receipt. Only state=saved, verified bytes and SHA-256 confirm delivery to the requested new workspace file.
