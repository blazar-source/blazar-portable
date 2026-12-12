# Shared terminal / Общий терминал — R5

Windows: enable Files & Terminal and select a workspace in the existing wizard. Enroll the exact executable, arguments and working directory locally, with an explicit interactive grant. Use the existing command-line launcher and the same profile:

```text
BLAZAR-Portable.exe --config PATH grant-command ID --cwd PATH --argv-json JSON --interactive --confirm ALLOW-INTERACTIVE-COMMAND
```

Replace PATH, ID and JSON with your chosen profile, workspace, command identifier and JSON array of executable plus arguments. For SSH, the array contains the absolute ssh.exe path and destination, for example the owner-selected SSH user and host. Do not include passwords. The existing executable policy rejects symlinks and hardlinks, including some Windows system executables. Choose an independently installed, trusted regular executable (for example an approved OpenSSH distribution); do not disable the policy. Existing ordinary command grants stay noninteractive. This is not a sandbox: an interactive application has your OS rights. Grant only applications you trust. Reconnect the client after changing permissions.

Call terminal_start with command_id and visible=true. Enter the password yourself in the native terminal window; the agent waits until you finish, then resumes using terminal_input and terminal_output. The same child and session ID are reused when reopening the window. Hidden sessions remain the default. Use terminal_list and terminal_stop to inspect and close sessions. Output is bounded, not a credential store; echoing secrets or entering them through MCP may expose them. Input is sequential: do not type at the same time as the agent. Closing a visible window does not itself stop the PTY. Reopening starts at the live cursor, not a replay of historical screen queries. Press Enter locally to refresh the prompt. Read history via terminal_output. Local session IDs are valid only within the live MCP process; a restart does not replay or restore Windows sessions.

Linux: the existing enrolled Linux Agent and its command permission are required. On a compatible graphical Linux session with GNU Screen and Ptyxis available, use linux_terminal_start with visible=true and a stable client key, then linux_terminal_input/output/list/stop. This uses the existing signed channel. No additional server, tunnel or desktop automation service. The bundled Linux code is not an independent cross-distribution GUI acceptance claim.

## Русский

Включи Files & Terminal, выбери рабочую папку и один раз разреши точную команду с флагом --interactive через существующий локальный CLI (пример выше). Обычные разрешения остаются прежними. Прежняя политика запрещает символьные и жёсткие ссылки на исполняемые файлы (в том числе некоторые штатные программы Windows); выбирай отдельно установленный доверенный обычный exe, не обходи проверку. Разрешённое интерактивное приложение работает с правами твоей учётной записи, это не песочница.

Ассистент вызывает terminal_start с command_id и visible=true. Пароль вводишь лично в открывшемся окне; после этого ассистент продолжает работу через тот же терминал. Не отправляй пароль в MCP или чат. Вводить команды следует по очереди. terminal_output читает ограниченный буфер; секреты, которые приложение печатает в терминал, могут попасть в вывод. terminal_list и terminal_stop показывают и завершают сессии. Повторное открытие окна сохраняет процесс и ID, вывод начинается с текущего места без повторной отправки старых ANSI-запросов. Нажми Enter для обновления приглашения. Закрытие окна не останавливает PTY; перезапуск MCP не восстанавливает сессию и не повторяет команду.

Для Linux используй ранее подключённый Linux Agent с разрешением команд и существующую графическую сессию GNU Screen/Ptyxis. Инструменты linux_terminal_start/input/output/list/stop работают по штатному подписанному каналу. Отдельные службы и туннели не устанавливаются. Облачный вызов ChatGPT и полный цикл всех графических окружений требуют отдельной приёмки.
