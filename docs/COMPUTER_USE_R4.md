# Computer Use R4 / Управление рабочим столом

Windows 10/11 x64. CursorTouch [Windows-MCP 0.9.1](https://github.com/CursorTouch/Windows-MCP/tree/v0.9.1), MIT. Official wheel SHA-256 verified against the reviewed release source. The existing BLAZAR External MCP Manager provides persistent STDIO; no second public endpoint, global Python install or additional tunnel.

## Русский

1. Установи R4 и сохрани базовые настройки мастера (Core достаточно).
2. Открой «Внешние MCP». Нажми «Подготовить Computer Use». При первой подготовке нужен интернет. Мастер получает uv 0.11.21 с проверкой SHA-256, Python 3.14.6 и закреплённые wheel-пакеты с обязательной проверкой хешей. Все файлы находятся рядом с выбранным пользовательским профилем, в его каталоге `settings.json.computer-use-0.9.1`. Глобальные настройки Python не меняются.
3. Подготовка только заполняет стандартные поля STDIO. Прочитай их, нажми «Добавить MCP» и явно разреши доступ. Затем «Обновить и опубликовать инструменты». Не передавай операторский доступ незнакомым клиентам.
4. Обнови каталог в подключённом MCP-клиенте. Появятся 12 инструментов `ext_cu__*`. Начни с ControlStatus и Screenshot, затем Snapshot для дерева UI Automation. Используй идентификаторы из последнего Snapshot, пока сессия не изменилась. После переподключения обнови Snapshot. Координаты изображения пересчитывай по указанному масштабу и origin.
5. По завершении работы освободи управление через ControlStatus release=true. Можно отключить или удалить подключение обычными кнопками External MCP; это не удаляет скачанный runtime. Перед обслуживанием закрой MCP-клиент. Удаление Portable сохраняет пользовательский профиль и подготовленные компоненты.

При подготовке никаких инструментов не публикуется. Разрешение на управление относится к обычному рабочему столу текущего пользователя, включая видимое содержимое открытых приложений. Системные ограничения, встроенный отсчёт начала управления, местный перехват управления и проверка активного рабочего стола сохраняются. Защищённые экраны и блокировка не обходятся. После сбоя неизвестная операция не повторяется автоматически.

Старый модуль «Экран и приложения (локальное подтверждение)» не расширяет ранее выданные права автоматически. Не используй два GUI-исполнителя одновременно.

## English

Install R4, save the base profile, open **External MCP → Prepare Computer Use**. First preparation requires internet; it retrieves the pinned uv archive, Python 3.14.6 and hash-checked Windows-MCP 0.9.1 wheels into the profile-owned directory. No manual Python, global PATH change or extra service. The original MIT notice is included.

Preparation only fills the standard STDIO form. Explicitly approve **Add MCP**, then **Refresh and publish tools**. Refresh the existing client's tool catalog. Twelve `ext_cu__*` tools are available. Use ControlStatus, Screenshot, Snapshot and the latter's UI Automation labels; take a new Snapshot after a session reconnect. Use the screenshot scale/origin when operating on coordinates. Release desktop control after work. Disable/remove the connection in External MCP; this retains the downloaded component and user profile.

Only authorized operator clients should have access. Windows-MCP retains its ordinary desktop checks, initial takeover countdown and physical-user takeover. No UAC or locked-desktop bypass. Do not run competing GUI controllers concurrently. The earlier attended-window module retains its existing scopes. Local acceptance is not a guarantee of cloud client support.

## Provenance

Upstream source commit: `56c1a83e436abb7dd5c017d8b013c20dc8a6f3d3`.
Release package downloads the exact pinned official wheel and dependencies using hashes in `portable/computer_use_payload/requirements.lock.txt`. The additional runtime is not embedded in EXE/ZIP; it is prepared on demand. The original license is included in the payload. This is an unsigned alpha.
