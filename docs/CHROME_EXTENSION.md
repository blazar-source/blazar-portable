# BLAZAR Browser — Chrome Native 0.3.6

Chrome uses your existing profile, open tabs and signed-in sessions. This is a
private unpacked extension for Windows. The current Personal deployment has
Chrome Native 0.3.6, browser-native tab screenshots and a 181-tool catalog.
Portable exposes only the tools selected in its wizard. See
[version-specific evidence](CHROME_TAB_CAPTURE_034.md) for the tested source,
deployment and remaining acceptance gates. See [the 0.3.6 image acceptance](CHROME_VIEW_IDENTITY_036.md) and [historical 0.3.5 Tripo export](CHROME_EXPORT_035.md).

## Подключение Chrome — русский

1. В мастере BLAZAR Portable выбери **Chrome / Ordinary browser (recommended)**
   и сохрани настройки. Для скачивания файлов добавь существующую рабочую папку.
2. На последнем экране нажми **Подготовить Chrome / Prepare Chrome**.
   Мастер зарегистрирует локальное подключение и покажет путь к расширению.
3. В обычном Chrome открой `chrome://extensions/`, включи **Режим разработчика**,
   нажми **Загрузить распакованное расширение** и выбери показанную папку.
4. Открой **BLAZAR Browser** через значок пазла, нажми **Connect / Enable**
   и подтверди доступ к HTTPS-сайтам в окне Chrome.
5. Включи нужные дополнительные возможности:
   - **Enable downloads** — для скачивания и экспорта в выбранную рабочую папку.
   - **Enable tab screenshots** — чтобы ассистент видел изображение активной
     вкладки, включая 3D-просмотр. Chrome запросит более широкое разрешение
     доступа ко всем сайтам. Оно выдаётся отдельно и только с твоего согласия.
6. В мастере нажми **Проверить подключение Chrome / Check Chrome connection**.
   Ассистент также может проверить `chrome_status`: ожидаются `connected: true`
   и `version: "0.3.6"`. Для снимков нужен `tab_capture: true`, для скачивания —
   `downloads_permission: true`.

Снимки и скачивание включаются независимо. Пока разрешение на снимки не выдано,
обычные команды работы со страницей остаются доступны. Новый профиль и повторный
вход в сервисы не нужны. **Pause** останавливает новые команды; уже отправленное
действие автоматически не отменяется. Пароли, MFA и вход в аккаунты выполняет
владелец в Chrome.

### Обновление уже подключённого расширения

Используй согласованный пакет обновления именно для своей установки. Версия
0.3.6 использует совместимый Native Host от 0.3.4; в Personal также нужны маршрут Agent и
каталог с `chrome_view`. Одной замены файлов расширения для полного обновления
Personal недостаточно.

После применения пакета открой `chrome://extensions/` и нажми кнопку обновления
у **существующего** BLAZAR Browser. В его окне нажми **Connect / Enable**,
затем включи снимки и скачивание, если они нужны и ещё не разрешены. Проверь
`chrome_status`, обнови список инструментов в MCP-клиенте и проверь снимок
нужной HTTPS-вкладки. Сохраняй прежний пакет и резервную копию до приёмки.
Автоматическая миграция произвольной существующей установки не заявлена.

### Если не работает

- **Paused / нет связи:** нажми **Connect / Enable**, затем проверь подключение
  через мастер или `chrome_status`. Надпись в popup сама по себе не доказывает,
  что Native Host отвечает.
- **`tab_capture: false`:** нажми **Enable tab screenshots** и подтверди запрос
  Chrome. Если разрешение не выдано, снимок будет отклонён.
- **Нет `chrome_view`:** проверь совместимость установленного пакета и обнови
  каталог MCP-клиента. Для Personal это часть согласованного обновления Agent
  и серверного каталога.
- **Снимок отклонён:** активируй нужную HTTPS-вкладку. Формы входа, чувствительные
  поля, неподтверждённые видимые фреймы, смена страницы во время захвата и почти
  однотонный серый кадр могут привести к отказу.
- **Скачивание не завершилось:** сохрани `transfer_id` и проверь
  `chrome_transfer_status`. При `outcome_unknown` не запускай экспорт повторно
  и не перезаписывай существующий файл.

## Connect Chrome — English

1. In the BLAZAR Portable wizard select **Chrome / Ordinary browser (recommended)**
   and save the settings. Add an existing working folder for file transfers.
2. On the final page click **Prepare Chrome**. The wizard registers the local
   Native Messaging host and displays the extension folder.
3. Open `chrome://extensions/` in your usual Chrome profile, enable
   **Developer mode**, click **Load unpacked** and select that folder.
4. Open **BLAZAR Browser** from the extensions menu, click **Connect / Enable**
   and accept Chrome's HTTPS site permission prompt.
5. Enable the optional features you need:
   - **Enable downloads** permits downloads and exports into an authorized folder.
   - **Enable tab screenshots** permits an image of an eligible active tab,
     including a rendered 3D view. Chrome asks for broader access to all sites;
     this is a separate owner-approved permission.
6. Click **Check Chrome connection** in the wizard. An actual `chrome_status`
   response should report `connected: true` and `version: "0.3.6"`.
   Screenshots additionally require `tab_capture: true`; downloads require
   `downloads_permission: true`.

The optional permissions are independent. Ordinary page commands remain usable
without screenshot permission. Keep your existing profile and sign-ins.
**Pause** prevents new commands and does not undo an action already dispatched.
The owner handles passwords, MFA and account sign-in in Chrome.

### Update an existing connection

Use the coordinated update package for that installation. Version 0.3.4 needs a
compatible Native Host; Personal also needs the Agent route and `chrome_view`
catalog. Updating only the extension is not a complete Personal update.

After the package has been applied, reload the **existing** BLAZAR Browser entry
on `chrome://extensions/`. Click **Connect / Enable**, grant the optional
screenshot and download permissions you need, check `chrome_status`, refresh
the MCP client's tools and verify an image of the intended HTTPS tab.
Keep the prior package and backup until acceptance. Automatic migration of an
arbitrary existing installation is not claimed.

### Troubleshooting

- **Paused / disconnected:** click **Connect / Enable**, then run the wizard's
  connection check or `chrome_status`. A cached popup label is not acceptance.
- **`tab_capture: false`:** use **Enable tab screenshots** and accept Chrome's
  prompt. The tool refuses capture without that grant.
- **Missing `chrome_view`:** check package compatibility and refresh the MCP
  client's catalog. Personal needs the coordinated Agent and server update.
- **Capture refused:** activate the intended HTTPS tab. Sign-in or sensitive
  forms, unverified visible frames, navigation during capture and nearly uniform
  gray frames can be refused.
- **Download incomplete:** retain `transfer_id` and call
  `chrome_transfer_status`. Never repeat an uncertain export or overwrite an
  existing destination.

## Command-line connection alternative

From the installed bundle folder, as the same Windows user who runs Chrome:

```powershell
.\BLAZAR-Portable.exe chrome-connect --confirm CONNECT-CHROME
```

For a nondefault configuration, add `--config PATH` before `chrome-connect`.
Use the returned `extension_folder` for the enrollment steps above. Keep the
installed executable and extension folder at their stable paths. Do not replace
another installation's registration. The private unpacked extension is not a
Chrome Web Store publication; managed policies and Chrome security stay enabled.

## Tools and scope

`chrome_status`, `chrome_tabs`, `chrome_open`, `chrome_navigate`,
`chrome_snapshot`, `chrome_action`, `chrome_activate` and `chrome_close`
provide bounded ordinary-browser operations. `chrome_view` returns an MCP image
for one explicitly requested, already-active eligible HTTPS tab and exact
`expected_origin`. It never switches tabs automatically.

`chrome_upload`, `chrome_download` and `chrome_transfer_status` use selected
owner-authorized workspaces and durable transfer receipts. Dynamic exports use
a fresh explicitly labelled Export/Download snapshot reference. Opening an
export settings dialog and triggering the final download are separate steps.
Use a new destination and inspect the returned receipt; a website success toast
does not prove that a file has reached the workspace.
See [file transfers](CHROME_FILES.md).

The screenshot permission is broad, while the tool restricts captures to the
requested eligible tab. Guards check the tab, window, origin and document before
and after capture. Visible sensitive inputs and unverified visible frames are
refused. A nearly uniform gray central region is treated as visually unverified.
These checks cannot identify every sensitive pixel or prove that a particular
3D model is visible. Locked, sleeping and minimized-window behavior has not been
established by the live acceptance.

## Architecture and Personal deployment

Manifest V3, owner-granted optional permissions and Native Messaging connect the
extension to the packaged Portable executable. Registration is per Windows user
and binds one exact extension origin. There is no CDP listener or remote debugging
port. The worker exposes fixed typed actions without arbitrary scripts, cookies,
history, storage extraction or password entry. Normal website networking is used;
the separate opt-in Playwright test module has a different isolation model.

One native connection is used per Windows account. Personal's
`chrome_native_adapter.py` reuses that registered connector over MCP stdio.
It does not accept a caller-chosen executable, configuration or tool name.
Agent routes are HMAC authenticated. The source flags
`BLAZAR_CHROME_SCHEMAS`, `BLAZAR_CHROME_FILES_SCHEMAS` and
`BLAZAR_CHROME_VIEW_SCHEMAS` gate eight ordinary Chrome tools, three transfer
tools and one screenshot tool. Their default-off behavior preserves deployments
that have not enabled them. The accepted Personal installation exposes 181
tools in total; that count is not a requirement for every Portable installation.

The private mailbox claims requests before dispatch and never automatically
replays an uncertain command. Transfer receipts persist for inspection.
The matching Personal and Portable extension sources are byte-identical.
See [0.3.4 implementation and acceptance](CHROME_TAB_CAPTURE_034.md).

## Earlier acceptance checkpoints

The earlier 0.1.0 installation verified 149 packaged files, owner enrollment,
Native Messaging, tab operations and the live Tripo workspace. It did not test
generation, purchases or uploads. The 0.2.0 file rollout and 0.2.1 element refs
followed. Historical 0.3.1 export attribution problems and their 0.3.2 recovery
are preserved in the dated operational records. These are historical outcomes;
their old rollout limitations do not describe the current 0.3.4 installation.

The 0.3.4 record preserves the local regression results, frozen Chromium/WebGL
fixtures, prior CI, owner-authorized live screenshot acceptance and the separate
status of the final real-provider export test. Independent Portable cloud
onboarding, a signed release and arbitrary-provider compatibility remain
separate acceptance gates.
