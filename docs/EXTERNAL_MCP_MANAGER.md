# Внешние MCP в BLAZAR

Это отдельный проверяемый кандидат External MCP Manager. Он не заменяет
установленный Personal Bridge и не включает автоматический облачный туннель.

## Подключить удалённый сервис

1. Запусти BLAZAR Portable, сохрани локальные настройки и открой «Внешние MCP»
   в меню мастера (страница /external).
2. Введи название латиницей и URL из инструкции провайдера. Выбери HTTP и
   способ авторизации: OAuth, Bearer, API Key или без авторизации.
3. Для OAuth нажми «Проверить URL и OAuth». Проверь адрес сервера авторизации,
   scopes и локальный callback-порт. Нажми «Добавить MCP». Затем «Подключить /
   авторизовать» и открой показанную ссылку. В браузере войди в аккаунт и
   предоставь доступ. Повторный клик не создаёт вторую активную авторизацию.
   Если провайдер выдал собственный Client ID для BLAZAR, используй отдельное
   поле; для конфиденциального клиента секрет вводится в системном окне.
4. Bearer и API Key вводятся только в системном окне после добавления.
5. Нажми «Обновить и опубликовать инструменты». Должен появиться реальный
   список инструментов. Если ИИ-клиент кэширует каталог, обнови инструменты
   в нём или переподключи существующий BLAZAR. Отдельный MCP для каждого ИИ
   не нужен, если все они обращаются к этому же экземпляру BLAZAR.
6. «Отключить» убирает инструменты без удаления конфигурации. «Удалить MCP»
   удаляет локальное подключение и сохранённые учётные данные. Для OAuth
   сначала используй «Отозвать OAuth», если нужно отозвать токены у провайдера.

## Локальный STDIO

Выбери «Локальный MCP · STDIO». Укажи уже установленный исполняемый файл,
его точные аргументы как JSON-массив строк, рабочую папку. Не помещай ключи
и пароли в аргументы. При необходимости добавь имена переменных окружения,
затем введи их значения через отдельные кнопки и системное окно. Можно
указать дополнительные файлы кода для контроля изменений. BLAZAR запускает
эту программу с правами текущего пользователя, не в песочнице, без
неявного shell и без автоматической установки зависимостей.

Нажми «Обновить и опубликовать инструменты». Если программа или проверенный
скрипт изменился, проверь обновление, нажми «Подтвердить обновлённую программу»
и повторно опубликуй инструменты. Значения переменных сохраняются.
При смене физической цели исполняемого файла или команды запуска создай
новое подключение. Проверка файлов не охватывает все транзитивные зависимости.

## Skills

В карточке подключения открой Skill и укажи абсолютный путь к локальной папке,
содержащей SKILL.md и references. BLAZAR сохранит полный перечень файлов и их
контрольные суммы. ИИ может использовать ext_skill_list и ext_skill_read.
При изменении пакета прикрепи проверенную новую версию. Навык не выдаёт
дополнительных разрешений и не запускает сторонние скрипты автоматически.

## Tripo Studio

Официальный MCP: https://msapi.tripo3d.ai/mcp. Руководство и полный Skill:
https://github.com/Tripo-Developer/Tripo-Studio-MCP .

На 1 декабря 2026 года обнаружение OAuth успешно, но регистрация собственного
клиента BLAZAR дважды вернула HTTP 429. Не сбрасывай запись только для
повторных запросов регистрации. Сначала получи подтверждение разрешённого
способа регистрации у Tripo или официально выданный Client ID. Не подставляй
идентификатор другого приложения. Авторизация аккаунта, реальные инструменты
и платные операции Tripo пока не проверены.

Для первой проверки после входа достаточно получить два своих актива и два
недавних задания средствами чтения. Пустой результат допустим. Передача
локальных файлов по ссылкам Tripo и долговечное восстановление платных
заданий остаются отдельными незавершёнными задачами.

## Текущие ограничения

Внешние инструменты доступны операторам этого экземпляра BLAZAR; наблюдателям
они недоступны. Поддержка удалённого MCP подтверждена через Streamable HTTP,
локального — через STDIO. OAuth зависит от политики провайдера. Сохранение
секретов использует Windows DPAPI либо Linux Secret Service. Реальный вызов
внешнего провайдера из облачного ChatGPT отдельно не принят. Не меняй рабочий
Personal Bridge ради проверки этого закрытого кандидата.

## Восстановление после сбоя

Новый менеджер использует системную блокировку: при выходе или аварийной
остановке процесса ОС освобождает её автоматически. Файл-маркер нового
формата остаётся на диске — это нормально, удалять его не требуется.
Если операция провайдера осталась неопределённой, она не повторяется
автоматически. Сначала проверь состояние у провайдера.

Не запускай старую и новую версии менеджера с одной папкой настроек.
Старый пустой файл блокировки не считается автоматически безопасным для
удаления. Для перехода останови старый экземпляр, сохрани резервную копию
его локальной конфигурации и проверь отсутствие незавершённых операций.
Обнаруженные старые блокировки нужно разбирать отдельно. Для отката
используй сохранённую до перехода конфигурацию.

## Durable external invocation receipts (Sprint B candidate)

Existing published provider tools remain unchanged. For an explicitly
requested asynchronous or side-effecting operation, the client can use
ext_job_submit with a stable 32-character lowercase hexadecimal job_id,
exact published name and arguments. Generate the ID before dispatch;
reuse it only for inspection of that same request. This is not a new
permission or charge approval. The optional task_id_field is a declared
string task/job ID property in the upstream output schema. Only a bounded
opaque identifier from structuredContent is captured; no raw arguments,
provider response payload, signed URLs or credentials are persisted.

Private receipts record prepared, dispatching, rejected, response_received,
provider_error or outcome_unknown. Dispatch intent is durable before the
single upstream call. A per-ID native OS lease and atomic receipt update
prevent duplicate local submission. An uncertain or occupied ID never
replays, including after process death. ext_job_status and paginated
ext_job_list read metadata only and remain available after the provider
is disabled. An MCP response is not proof of provider task completion;
use the provider's separately published status tool with the captured ID.
If the provider does not expose a declared structured ID, it is not guessed.
The current candidate does not yet implement autonomous provider polling,
progress/cancel or resumable signed-URL artifact transfers. Full response
content is returned on the first successful call only; receipts are not
an archive of provider results. Unknown outcomes require reconciliation.

Windows source acceptance: 49 pass, 3 platform skips, 52 total, including
actual local HTTP provider / STDIO / HTTP gateway restart, owner/viewer
separation and actual requester-tree termination after one upstream
submission. Recovered receipt stays unknown and no second provider call.
Personal source relay updated for only the three exact new tool names.
This is not a new frozen build or activation of the existing Personal stage.

## Постоянные STDIO-сессии и Computer Use (R4)

Локальный MCP сохраняет процесс между последовательными вызовами. Это
позволяет использовать идентификаторы элементов UI Automation из Snapshot
в следующем Click/Type. По завершении/отключении или после простоя сессия
закрывается; при неопределённом результате запрос не выполняется повторно.
После переподключения получи новый Snapshot, старые идентификаторы недействительны.
HTTP-подключения сохраняют прежнее поведение.

В существующем мастере «Внешние MCP» есть подготовка CursorTouch Windows-MCP
0.9.1: закреплённые Python и зависимости автоматически скачиваются при первом
включении. Подготовка не выдаёт доступа к рабочему столу. Владелец явно
добавляет подготовленное подключение и публикует инструменты. Подробнее:
[Computer Use R4 / RU/EN](COMPUTER_USE_R4.md).
