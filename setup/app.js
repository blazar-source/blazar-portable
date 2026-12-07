"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const state = {config: null, revision: null, csrf: null, step: 0, dirty: false, busy: false, commands: "", installPreview: null, installTask: null, installCapabilities: null};
  let installPoll = null;
  const names = {chatgpt: "ChatGPT", claude: "Claude", openwebui: "Open WebUI", codex: "Codex CLI", mistral_vibe: "Mistral Vibe"};
  const modes = {vps: "Linux VPS", home: "Домашний Linux", lan: "Локальная сеть"};
  const fields = {instance_name: "instance-name", "deployment.public_url": "public-url", "deployment.port": "bridge-port", "agent.url": "agent-url", "agent.allowed_roots": "roots", "agent.scope": "scope-folders", "linux_agent.allowed_roots": "linux-roots", "linux_agent.port": "linux-port", "access.role": "role-operator", "automation.chrome.enabled": "chrome-enabled", "automation.chrome.executable_path": "chrome-path", "automation.codex.write_enabled": "codex-write", "automation.codex.windows_sandbox": "sandbox-user"};

  function message(text, kind = "error") {
    $(kind).textContent = text;
    $(kind).classList.toggle("hidden", !text);
    if (text) $(kind).scrollIntoView({block: "nearest"});
  }
  function clearMessages() { message(""); message("", "info"); }
  function busy(value) {
    state.busy = value;
    document.querySelectorAll("input,textarea,select").forEach((control) => {
      if (value) {
        if (!control.hasAttribute("data-was-disabled")) control.dataset.wasDisabled = String(control.disabled);
        control.disabled = true;
      } else if (control.hasAttribute("data-was-disabled")) {
        control.disabled = control.dataset.wasDisabled === "true";
        delete control.dataset.wasDisabled;
      }
    });
    document.querySelectorAll("button").forEach((button) => { button.disabled = value; });
    $("back").disabled = value || state.step === 0;
    syncInstallControls();
  }
  function markDirty() {
    invalidateInstallPreview();
    state.dirty = true;
    $("save-state").textContent = "Есть несохранённые изменения";
    $("plan-status").textContent = "Не сохранён";
    state.commands = ""; $("command-preview").value = "Настройки изменились. Команды обновятся на последнем шаге.";
    $("check-results").replaceChildren();
    const empty = document.createElement("div"); empty.className = "empty-state";
    empty.textContent = "Настройки изменились. Запусти проверку ещё раз.";
    $("check-results").append(empty);
    if (state.installTask) renderInstallTask(state.installTask);
    syncInstallControls();
  }
  function collect() {
    const config = structuredClone(state.config);
    config.instance_name = $("instance-name").value;
    config.deployment.mode = document.querySelector('input[name="mode"]:checked')?.value || "vps";
    config.deployment.public_url = $("public-url").value.trim();
    config.deployment.port = Number($("bridge-port").value);
    config.agent.url = $("agent-url").value.trim();
    config.agent.allowed_roots = $("roots").value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
    config.agent.scope = document.querySelector('input[name="file-scope"]:checked')?.value || "folders";
    config.linux_agent = {allowed_roots: $("linux-roots").value.split(/\r?\n/).map(x => x.trim()).filter(Boolean), port: Number($("linux-port").value)};
    config.clients = Array.from(document.querySelectorAll('input[name="client"]:checked'), x => x.value);
    config.features.am02 = $("linux-agent").checked;
    config.access = {role: document.querySelector('input[name="access-role"]:checked')?.value || "viewer"};
    config.automation = {chrome: {enabled: $("chrome-enabled").checked, executable_path: $("chrome-path").value.trim()},
      codex: {write_enabled: $("codex-write").checked, windows_sandbox: document.querySelector('input[name="windows-sandbox"]:checked')?.value || "unelevated"}};
    return config;
  }
  function populate(config) {
    $("instance-name").value = config.instance_name;
    document.querySelectorAll('input[name="mode"]').forEach(x => { x.checked = x.value === config.deployment.mode; });
    $("public-url").value = config.deployment.public_url;
    $("bridge-port").value = config.deployment.port;
    $("agent-url").value = config.agent.url;
    $("roots").value = config.agent.allowed_roots.join("\n");
    document.querySelectorAll('input[name="file-scope"]').forEach(x => { x.checked = x.value === (config.agent.scope || "folders"); });
    document.querySelectorAll('input[name="client"]').forEach(x => { x.checked = config.clients.includes(x.value); });
    $("linux-agent").checked = config.features.am02;
    $("linux-roots").value = config.linux_agent.allowed_roots.join("\n");
    $("linux-port").value = config.linux_agent.port;
    $("linux-settings").open = config.features.am02 || config.linux_agent.allowed_roots.length > 0;
    document.querySelectorAll('input[name="access-role"]').forEach(x => { x.checked = x.value === config.access.role; });
    $("chrome-enabled").checked = config.automation.chrome.enabled;
    $("chrome-path").value = config.automation.chrome.executable_path;
    $("codex-write").checked = config.automation.codex.write_enabled;
    document.querySelectorAll('input[name="windows-sandbox"]').forEach(x => { x.checked = x.value === config.automation.codex.windows_sandbox; });
    networkAdvice();
    toolAdvice();
  }
  function toolAdvice() {
    const drives = document.querySelector('input[name="file-scope"]:checked')?.value === "drives";
    $("roots-label").textContent = drives ? "Конкретные корни дисков, по одному в строке" : "Полные пути к папкам, по одному в строке";
    $("roots").placeholder = drives ? "C:\\\nD:\\\nE:\\" : "C:\\Projects\\MyApp\nC:\\Projects\\Documents";
    $("roots-help").textContent = drives ? "Например C:\\, D:\\, E:\\. В список попадёт только то, что ты ввёл. Никаких * и автоматического подключения будущих дисков." : "Отдельные папки Windows Agent. Для Linux Agent используй отдельные POSIX-пути ниже. Корни дисков и системные каталоги здесь недоступны.";
    if ($("linux-agent").checked) $("linux-settings").open = true;
    $("scope-advice").textContent = drives
      ? "Широкий доступ: обычные файлы на указанных дисках, включая программы и настройки приложений. Windows отдельно проверит физический Basic fixed NTFS-раздел. Облачные, виртуальные, сетевые, USB/съёмные и неподдержанные диски не разрешаются. Сохранение ещё не применяет доступ."
      : "Ограниченная область: только выбранные папки. Нельзя выбрать весь диск, профиль, системные каталоги или каталоги учётных данных. Смена на «Диски целиком» требует твоего явного выбора и конкретного списка.";
    $("scope-advice").classList.toggle("warm", drives);
    const role = document.querySelector('input[name="access-role"]:checked')?.value;
    $("access-advice").textContent = role === "operator"
      ? "Выбран operator: твой клиент сможет работать с изменениями после отдельной выдачи доступа. Существующие ключи не меняются."
      : "Выбран viewer: этому клиенту недоступны терминал, запись и управление Chrome. Настройка инструментов ниже не расширяет его роль.";
    $("chrome-advice").textContent = $("chrome-enabled").checked
      ? "План: включить Chrome после проверки установленного файла и подписи Google LLC. До применения разрешение не действует."
      : "План: Chrome выключен. Его включение не затрагивает Edge, Яндекс Браузер и другие приложения.";
    const sandbox = document.querySelector('input[name="windows-sandbox"]:checked')?.value;
    $("codex-advice").textContent = sandbox === "elevated"
      ? "В сохранённом плане указан elevated. Команда запуска не будет выдана: нужен отдельный шаг владельца. Можно явно выбрать режим обычного пользователя."
      : $("codex-write").checked
        ? "Подготовка задачи получит --write, запуск — --windows-sandbox unelevated. Изменения остаются в отдельной worktree до приёмки."
        : "Подготовка задачи будет без --write: Codex сможет изучать проект, но не редактировать его. Это отдельно от роли MCP-клиента.";
  }
  function networkAdvice() {
    const mode = document.querySelector('input[name="mode"]:checked')?.value;
    $("network-advice").textContent = mode === "lan"
      ? "Локальная сеть не доступна облачному чату напрямую. Выбери совместимый локальный клиент либо подготовь отдельный защищённый внешний доступ."
      : mode === "home" ? "Домашний сервер должен быть включён и доступен. Публичный адрес, DNS и HTTPS проверяются отдельно; мастер не меняет роутер."
      : "VPS нужен твой собственный. Установщик подготовит компоненты, а HTTPS и входящий доступ проверяются перед подключением ИИ.";
  }
  async function api(path, payload) {
    const response = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json", "X-Blazar-CSRF": state.csrf}, body: JSON.stringify(payload), credentials: "same-origin"});
    if (!response.ok) {
      let body; try { body = await response.json(); } catch { body = {}; }
      const error = new Error(body.error?.message || "Не удалось завершить действие. Обнови страницу или проверь локальный мастер.");
      error.field = body.error?.field;
      throw error;
    }
    return response;
  }
  function showError(error) {
    message(error.message || "Не удалось связаться с локальным мастером. Убедись, что он запущен.");
    const id = fields[error.field];
    if (id) {
      const panel = $(id).closest("[data-panel]");
      showStep(Number(panel.dataset.panel), false);
      const details = $(id).closest("details"); if (details) details.open = true;
      queueMicrotask(() => $(id).focus());
    }
  }
  async function validate() {
    const response = await api("/api/validate", {config: collect()});
    const result = await response.json(); state.config = result.config;
    return result.config;
  }
  function summary() {
    const config = collect();
    const items = [["Установка", config.instance_name], ["Сервер", modes[config.deployment.mode]], ["Режим клиента", config.access.role === "operator" ? "Работа с изменениями" : "Просмотр"], [config.agent.scope === "drives" ? "Диски целиком · явный выбор" : "Рабочие папки", config.agent.scope === "drives" ? config.agent.allowed_roots.join(", ") : `${config.agent.allowed_roots.length} выбрано`], ["Google Chrome", config.automation.chrome.enabled ? "Включить после проверки подписи" : "Выключен в плане"], ["Codex", config.automation.codex.windows_sandbox === "elevated" ? "Ожидает подготовки владельцем" : config.automation.codex.write_enabled ? "Запись в отдельной worktree" : "Только чтение"], ["ИИ-клиенты", config.clients.map(x => names[x]).join(", ") || "Не выбраны"]];
    if (config.features.am02 || config.linux_agent.allowed_roots.length) items.push(["Linux Agent · отдельная установка", `${config.linux_agent.allowed_roots.length} папок · 127.0.0.1:${config.linux_agent.port}`]);
    $("summary").replaceChildren();
    for (const [label, value] of items) {
      const card = document.createElement("div"); card.className = "summary-item";
      const title = document.createElement("span"); title.textContent = label;
      const text = document.createElement("strong"); text.textContent = value;
      card.append(title, text); $("summary").append(card);
    }
  }
  function showStep(index, focus = true) {
    state.step = Math.max(0, Math.min(index, 5));
    document.querySelectorAll("[data-panel]").forEach(x => x.classList.toggle("hidden", Number(x.dataset.panel) !== state.step));
    document.querySelectorAll("[data-step]").forEach(x => {
      const n = Number(x.dataset.step); x.classList.toggle("current", n === state.step); x.classList.toggle("visited", n < state.step);
      if (n === state.step) x.setAttribute("aria-current", "step"); else x.removeAttribute("aria-current");
    });
    $("step-count").textContent = `${state.step + 1} из 6`;
    $("back").disabled = state.step === 0;
    $("next").classList.toggle("hidden", state.step === 5);
    $("next").textContent = state.step === 4 ? "К сохранению" : "Дальше";
    if (state.step === 5) summary();
    if (focus) $(`title-${state.step}`).focus({preventScroll: true});
  }
  async function move(index) {
    if (state.busy || !state.config) return;
    clearMessages(); busy(true);
    try { if (index > state.step) await validate(); showStep(index); if (state.step === 5) await refreshCommands(); }
    catch (error) { showError(error); }
    finally { busy(false); }
  }
  document.querySelectorAll("[data-step]").forEach(x => x.addEventListener("click", () => move(Number(x.dataset.step))));
  $("next").addEventListener("click", () => move(state.step + 1));
  $("back").addEventListener("click", () => move(state.step - 1));
  document.querySelectorAll("input:not(#probe):not([data-install-control]),textarea:not([readonly])").forEach(x => x.addEventListener("input", () => { markDirty(); networkAdvice(); toolAdvice(); }));
  async function refreshCommands() {
    const response = await api("/api/commands", {config: collect()});
    const result = await response.json(); state.commands = result.commands.text;
    $("command-preview").value = state.commands;
  }
  $("copy-commands").addEventListener("click", async () => {
    clearMessages(); busy(true);
    try {
      await refreshCommands();
      if (!navigator.clipboard?.writeText) throw new Error("Браузер не разрешил копирование. Выдели текст в поле команд и скопируй его вручную.");
      await navigator.clipboard.writeText(state.commands);
      message("Команды скопированы. Они не выполнялись: проверь пути и роль перед запуском.", "info");
    } catch (error) { showError(error); queueMicrotask(() => { $("command-preview").focus(); $("command-preview").select(); }); }
    finally { busy(false); }
  });
  $("save").addEventListener("click", async () => {
    clearMessages(); busy(true);
    try {
      const response = await api("/api/save", {config: collect(), expected_revision: state.revision});
      const result = await response.json(); state.config = result.config; state.revision = result.revision; state.dirty = false;
      populate(state.config); summary(); $("save-state").textContent = "План сохранён · не применён";
      if (state.installTask) renderInstallTask(state.installTask);
      $("plan-status").textContent = "Сохранён"; await refreshCommands();
      invalidateInstallPreview();
      message("Настройки сохранены. Теперь выбери новую папку и нажми «Проверить установку» либо скачай инструкцию для другого компьютера.", "info");
    } catch (error) { showError(error); } finally { busy(false); }
  });
  $("check").addEventListener("click", async () => {
    clearMessages(); busy(true); $("check").textContent = "Проверяю…";
    try {
      const response = await api("/api/check", {config: collect(), probe_endpoint: $("probe").checked});
      const result = await response.json(); $("check-results").replaceChildren();
      for (const check of result.checks) {
        const card = document.createElement("div"); card.className = `check-item ${check.status}`;
        const icon = document.createElement("span"); icon.className = "check-icon"; icon.setAttribute("aria-hidden", "true");
        icon.textContent = check.status === "pass" ? "✓" : check.status === "fail" ? "×" : check.status === "warning" ? "!" : "·";
        const body = document.createElement("div"); const title = document.createElement("strong"); const detail = document.createElement("p");
        title.textContent = check.title; detail.textContent = check.detail; body.append(title, detail); card.append(icon, body); $("check-results").append(card);
      }
    } catch (error) { showError(error); } finally { busy(false); $("check").textContent = "Проверить настройки"; }
  });
  document.querySelectorAll("[data-export]").forEach(button => button.addEventListener("click", async () => {
    clearMessages(); busy(true);
    try {
      const response = await api("/api/export", {config: collect(), kind: button.dataset.export});
      const blob = await response.blob(); const url = URL.createObjectURL(blob);
      const link = document.createElement("a"); link.href = url;
      link.download = {config: "setup-config.json", "linux-config": "linux-agent-config.json", instructions: "BLAZAR-next-steps.md", report: "BLAZAR-safe-report.json"}[button.dataset.export];
      document.body.append(link); link.click(); link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
      message("Файл подготовлен для скачивания. Это не запускает установку.", "info");
    } catch (error) { showError(error); } finally { busy(false); }
  }));
  window.addEventListener("beforeunload", event => { if (state.dirty) { event.preventDefault(); event.returnValue = ""; } });
  function invalidateInstallPreview() {
    state.installPreview = null;
    $("install-confirm").checked = false;
    $("install-preview").classList.add("hidden");
    syncInstallControls();
  }
  function syncInstallControls() {
    const running = state.installTask?.phase === "running";
    const supported = state.installCapabilities?.components.includes($("install-component").value);
    $("install-preflight").disabled = state.busy || running || !supported || state.dirty || !state.revision;
    $("install-target").disabled = state.busy || running;
    $("install-component").disabled = state.busy || running;
    $("install-apply").disabled = state.busy || running || state.dirty || !state.installPreview || !$("install-confirm").checked;
    $("install-confirm").disabled = state.busy || running || !state.installPreview;
    $("install-save-hint").textContent = state.dirty || !state.revision ? "Сначала сохрани настройки выше." : "Сохранённые настройки готовы к предварительной проверке установки.";
  }
  function renderInstallTask(task) {
    state.installTask = task;
    const labels = {ready: "Проверено · ожидает подтверждения", preview_expired: "Нужна новая проверка", running: "Установка выполняется", created: "Экземпляр создан", recovered: "Созданные файлы подтверждены", failed: "Установка не завершена", unknown_result: "Нужна проверка результата"};
    const previousPlan = ["created", "recovered"].includes(task.phase) && (state.dirty || task.config_revision !== state.revision);
    const label = previousPlan ? "Создан по предыдущему плану" : labels[task.phase] || "Нужна проверка";
    $("install-state").textContent = label;
    const box = $("install-progress"); box.classList.remove("hidden"); box.replaceChildren();
    const heading = document.createElement("strong"); heading.textContent = label; box.append(heading);
    if (previousPlan) {
      const line = document.createElement("p"); line.textContent = "Этот результат относится к ранее сохранённому плану. Текущие изменения к этому экземпляру не применялись."; box.append(line);
    }
    for (const text of [task.message, task.error?.message, task.inspection_error?.message]) {
      if (text) { const line = document.createElement("p"); line.textContent = text; box.append(line); }
    }
    if (task.error?.cause) { const line = document.createElement("p"); line.textContent = `Код проверки: ${task.error.code} · ${task.error.cause}`; box.append(line); }
    if (task.error?.staging) { const line = document.createElement("p"); line.textContent = `Папка для проверки: ${task.error.staging}`; box.append(line); }
    if (task.inspection) {
      const line = document.createElement("p");
      line.textContent = `Файлы: ${task.inspection.verified_files} проверено. Настройки совпадают с подтверждёнными. Подключение устройств и ИИ ещё не проверено.`;
      box.append(line);
    }
    if (task.next?.length) { const list = document.createElement("ul"); for (const text of task.next) { const item = document.createElement("li"); item.textContent = text; list.append(item); } box.append(list); }
    $("install-refresh").classList.remove("hidden");
    $("install-inspect").classList.toggle("hidden", !["created", "recovered", "unknown_result", "failed"].includes(task.phase));
    if (!["ready", "preview_expired"].includes(task.phase)) invalidateInstallPreview();
    syncInstallControls();
  }
  function renderInstallPreview(task) {
    state.installPreview = task;
    $("install-confirm").checked = false;
    const componentNames = {server: "Linux Bridge", agent: "Windows Agent", "linux-agent": "Linux Agent"};
    const facts = [["Компонент", componentNames[task.component]], ["Новая папка", task.target], ["Проверено файлов пакета", String(task.verified_files)], ["Будет скопировано файлов", String(task.selected_files)], ["Роль будущего MCP-клиента", task.selected_role === "operator" ? "Работа с изменениями" : "Просмотр"], ["Файловая область", task.selected_roots.join(", ") || "Не назначена"], ["SHA-256 исходного манифеста", task.manifest_sha256], ["SHA-256 устанавливаемого состава", task.selected_manifest_sha256]];
    if (task.local_port) facts.push(["Локальный порт Agent", `127.0.0.1:${task.local_port}`]);
    $("install-facts").replaceChildren();
    for (const [name, value] of facts) { const dt = document.createElement("dt"), dd = document.createElement("dd"); dt.textContent = name; dd.textContent = value; $("install-facts").append(dt, dd); }
    $("install-changes").replaceChildren();
    $("install-dependencies").textContent = task.dependencies;
    for (const text of task.changes) { const item = document.createElement("li"); item.textContent = text; $("install-changes").append(item); }
    $("install-preview").classList.remove("hidden");
    renderInstallTask(task);
  }
  async function refreshInstallStatus() {
    if (!state.installTask) return;
    clearTimeout(installPoll);
    try {
      const response = await api("/api/install/status", {task_id: state.installTask.task_id});
      const result = await response.json(); renderInstallTask(result.task);
      if (result.task.phase === "running") installPoll = setTimeout(refreshInstallStatus, 1200);
    } catch (error) {
      $("install-state").textContent = "Связь прервалась";
      message("Не удалось получить результат установки. Нажми «Обновить результат» после восстановления связи. Команда установки не повторяется.");
      $("install-refresh").classList.remove("hidden");
    }
  }
  $("install-target").addEventListener("input", invalidateInstallPreview);
  $("install-component").addEventListener("input", () => {
    invalidateInstallPreview();
    const defaults = state.installCapabilities?.default_targets || {};
    if (!$("install-target").value || Object.values(defaults).includes($("install-target").value)) $("install-target").value = defaults[$("install-component").value] || "";
  });
  $("install-confirm").addEventListener("input", syncInstallControls);
  $("install-preflight").addEventListener("click", async () => {
    clearMessages(); invalidateInstallPreview(); busy(true);
    try {
      if (state.dirty || !state.revision) throw new Error("Сначала сохрани настройки.");
      const response = await api("/api/install/preflight", {component: $("install-component").value, target: $("install-target").value.trim(), expected_revision: state.revision});
      const result = await response.json(); renderInstallPreview(result.task);
    } catch (error) { showError(error); } finally { busy(false); }
  });
  $("install-apply").addEventListener("click", async () => {
    if (!state.installPreview || !$("install-confirm").checked) return;
    const preview = state.installPreview;
    clearMessages(); busy(true);
    try {
      const response = await api("/api/install/apply", {task_id: preview.task_id, preview_hash: preview.preview_hash, expected_revision: state.revision, confirmation: "install-new-local-instance"});
      const result = await response.json(); renderInstallTask(result.task);
    } catch (error) {
      invalidateInstallPreview();
      message(`${error.message} Проверяем сохранённый результат; повторный запуск не выполняется.`);
    } finally { busy(false); await refreshInstallStatus(); }
  });
  $("install-refresh").addEventListener("click", refreshInstallStatus);
  $("install-inspect").addEventListener("click", async () => {
    if (!state.installTask) return;
    clearMessages(); busy(true);
    try {
      const response = await api("/api/install/inspect", {task_id: state.installTask.task_id});
      const result = await response.json(); renderInstallTask(result.task);
    } catch (error) { showError(error); } finally { busy(false); }
  });
  async function init() {
    busy(true);
    try {
      const response = await fetch("/api/state", {credentials: "same-origin"});
      const body = await response.json();
      if (!response.ok) throw new Error(body.error?.message || "Настройки недоступны.");
      state.config = body.config; state.revision = body.revision; state.csrf = body.csrf;
      state.installCapabilities = body.installation.capabilities;
      const supported = state.installCapabilities.components;
      for (const option of $("install-component").options) option.disabled = !supported.includes(option.value);
      $("install-component").value = supported[0] || "server";
      $("install-target").value = state.installCapabilities.default_target;
      $("install-platform").textContent = supported.length ? "Доступны компоненты для операционной системы, где запущен мастер. Для второго устройства запусти мастер на нём." : "В этой операционной системе установка не поддерживается. Можно сохранить план и инструкцию.";
      populate(body.config); $("version").textContent = body.version;
      $("save-state").textContent = body.revision ? "План сохранён · не применён" : "Новая установка";
      $("plan-status").textContent = body.revision ? "Сохранён" : "Не сохранён";
      $("content").classList.remove("hidden"); showStep(0, false);
      if (body.installation.task) { renderInstallTask(body.installation.task); if (body.installation.task.phase === "running") installPoll = setTimeout(refreshInstallStatus, 1200); }
    } catch (error) {
      message(location.protocol === "file:" ? "Запусти мастер командой python -m setup. Этот HTML не предназначен для открытия отдельно от локальной программы." : error.message);
      $("save-state").textContent = "Настройки не открыты";
    } finally { $("loading").classList.add("hidden"); busy(false); }
  }
  init();
})();
