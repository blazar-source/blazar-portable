# Chrome Native 0.3.5 — tested export recovery (2026-11-30)

## Verified scope

- Existing signed-in ordinary Chrome profile, same extension ID and previous grants; no new native host, agent, VPS or MCP tool names.
- The existing `chrome_download` accepts an optional `arm:ref:...` selector from a fresh `chrome_snapshot` for a labelled final Export/Download control. It registers one named transfer but **does not click**.
- The trusted GUI action `gui_remote_action` performs exactly one real click on that same visible final control. The prior `click:ref:...` flow remains compatible.
- The arm-only attribution window is 60 seconds; legacy synthetic export remains 15 seconds. Concurrent exports, changed origin/duplicate tabs, unrelated downloads, or ambiguous receipts fail without silent replay.
- The optional `chrome_view` diagnostics publish only one safe `last_view_diagnostic` code in `chrome_status` (e.g. `ok`, `blank_viewport`, `unverified_visible_frame`, `tab_changed`) without page text, URLs, credentials or sensitive inputs. Existing capture privacy/blank-frame gates are unchanged.
- Isolated real Chromium HTTPS/native-host checks PASS: synthetic click, trusted click, Blob, detached Blob, CDN, background, ambiguity rejection and SHA-256 file verification. 9/9 extension JS unit regressions PASS.
- **LIVE TRIPO ACCEPTANCE:** Cloud Quad model 10,154 faces / 9,269 vertices. GLB + 2K Current were selected. One arm-only transfer plus one trusted Windows GUI click saved a new GLB into the explicitly authorized project directory, 4,374,316 bytes, SHA-256 2e0ff75c79fa0c9a032ccfb3d1ef164313f1613b552fdd182e6bc86ff9c640d2, state saved. Exact owner paths and transfer journal IDs are retained only in the private project checkpoint, not in redistributed Portable guides.
- The exported GLB header/length is valid: generator Tripo, 1 mesh, 18,497 triangles, 25,245 position vertices, 3 textures, no skins/animations. It is an exported triangulated GLB, not original editable quads.
- Previous transfer IDs with `outcome_unknown` are retained and **never automatically replayed**. Chrome rendering while sleeping/locked/off-focus is not established by this acceptance.

## Пользовательский сценарий

1. Открой нужную модель в существующем Chrome и убедись, что в окне Export выбран именно необходимый формат (например, GLB).
2. Ассистент получает свежий `chrome_snapshot` и точный `ref` конечной кнопки экспорта, затем вызывает `chrome_download` с `selector="arm:" + ref` и новым именем файла в разрешённой папке.
3. После ответа `awaiting_download` ассистент выполняет **ровно один настоящий клик** по той же кнопке через разрешённый GUI-сеанс. Важно, чтобы окно и расположение кнопки не менялись.
4. Ассистент вызывает `chrome_transfer_status(transfer_id)` до `saved`, проверяет путь, байты и SHA-256; при `outcome_unknown` проверяет существующую передачу, **не нажимает повторно**.

Режим `arm:ref` нужен только для сайтов, где синтетический клик не начинает скачивание. Если обычный `chrome_download` работает, дополнительный GUI-сеанс не требуется.

## Ограничения

Это подтверждение конкретной загрузки Tripo, а не гарантия каждого другого сайта. Экспорт без зарегистрированного события браузера остаётся непроверенным. Версия 0.3.5 не добавляет разрешений Chrome и не снимает проверки опасных страниц. Portable остаётся закрытым неподписанным альфа-выпуском; независимое облачное подключение и Windows при блокировке экрана проверяются отдельно.
