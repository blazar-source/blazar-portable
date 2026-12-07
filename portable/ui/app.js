"use strict";

(() => {
  const $ = id => document.getElementById(id);
  const L = window.BLAZAR_I18N, t = L.t;
  const state = {step: 0, csrf: "", revision: null, config: null, preview: null,
                 installed: null, selected: new Set(["core"]), busy: false, inventory: null, chromeResult: null, chromeCheck: null, verifyResult: null, chatgptPlan: null, chatgptError: null, tunnelClientStatus: null, tunnelInstallError: null, runtimeKeyStatus: null};
  const panels = [...document.querySelectorAll("[data-panel]")];
  const nav = [...document.querySelectorAll("[data-step]")];

  function flash(message, error = false) {
    $("error").classList.add("hidden");
    $("notice").classList.add("hidden");
    if (!message) return;
    const box = error ? $("error") : $("notice");
    box.textContent = L.message(message);
    box.classList.remove("hidden");
  }

  function setBusy(value) {
    state.busy = value;
    renderTunnelLifecycle();
    ["back", "next", "preview", "apply", "verify", "chrome-setup", "chrome-check", "quick-start", "choose-modules", "language", "prepare-chatgpt", "check-tunnel-client", "install-tunnel-client", "install-tunnel-client-system", "check-tunnel-key", "enroll-tunnel-key", "revoke-tunnel-key"].forEach(id => $(id).disabled = value);
    if (!value) syncControls();
  }

  async function request(path, payload) {
    const response = await fetch(path, {
      method: "POST", credentials: "same-origin",
      headers: {"Content-Type": "application/json", "X-Blazar-CSRF": state.csrf},
      body: JSON.stringify(payload)
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error || ((L.lang === "en" ? "HTTP error " : "Ошибка HTTP ") + response.status));
    return body;
  }

  function selection() {
    const result = {topology: "local", enabled_modules: [...state.selected].sort()};
    if (state.selected.has("files-terminal") || state.selected.has("chrome")) result.allowed_roots = $("workspace-roots").value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
    if (state.selected.has("chrome")) result.chrome_file_access = $("chrome-user-files").checked ? "user_files" : "workspaces";
    if (state.selected.has("computer-use")) result.gui_apps = $("gui-apps").value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
    if (state.selected.has("blender")) result.blender = {exe: $("blender-exe").value.trim(), root: $("blender-root").value.trim(), allow_gpu: $("blender-gpu").checked};
    if (state.selected.has("reaper")) {
      const python = $("reaper-python").value.trim(), server = $("reaper-server").value.trim();
      const editor = {exe: $("reaper-exe").value.trim(), root: $("reaper-root").value.trim(), ffmpeg: $("reaper-ffmpeg").value.trim()};
      result.reaper = {};
      if (python || server) Object.assign(result.reaper, {python, server});
      if (Object.values(editor).some(Boolean)) result.reaper.editor = editor;
    }
    if (state.selected.has("sfx")) {
      result.sfx = {exe: $("sfx-exe").value.trim(), root: $("sfx-root").value.trim()};
      const neural = {python: $("sfx-python").value.trim(), main: $("sfx-main").value.trim(), models: $("sfx-models").value.trim()};
      if (Object.values(neural).some(Boolean)) result.sfx.neural = neural;
    }
    if (state.selected.has("mail")) result.mail = {exe: $("mail-exe").value.trim(), accounts: $("mail-accounts").value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean)};
    if (state.selected.has("linux-agent")) result["linux-agent"] = {port: Number($("linux-port").value), roots: $("linux-roots").value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean), allow_commands: $("linux-commands").checked};
    if (state.selected.has("gateway")) result.gateway = {port: Number($("gateway-port").value), public_url: $("gateway-url").value.trim()};
    return result;
  }

  function syncPermissionFields() {
    const boxes = { "workspace-box": ["files-terminal", "chrome"], "gui-apps-box": ["computer-use"],
      "blender-box": ["blender"], "reaper-box": ["reaper"], "sfx-box": ["sfx"], "mail-box": ["mail"],
      "linux-box": ["linux-agent"], "gateway-box": ["gateway"] };
    for (const [id, names] of Object.entries(boxes)) $(id).classList.toggle("hidden", !names.some(n => state.selected.has(n)));
    $("chrome-access-box").classList.toggle("hidden", !state.selected.has("chrome"));
    $("workspace-box").classList.toggle("hidden", !state.selected.has("files-terminal") && (!state.selected.has("chrome") || $("chrome-user-files").checked));
  }

  function quickStart() {
    if (!state.config.configured) {
      state.selected = new Set(["core", "diagnostics"]);
      if (state.config.chrome_setup_available) state.selected.add("chrome");
      syncPermissionFields();
      renderModules(state.config.modules);
      syncModuleMaintenance();
      invalidate();
    }
    goTo(2);
  }

  function renderWorkspaceSuggestions() {
    const grid = $("workspace-suggestions");
    grid.replaceChildren();
    for (const folder of state.config.workspace_suggestions || []) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "button secondary";
      button.textContent = "+ " + t(folder.label);
      button.title = folder.path;
      button.addEventListener("click", () => {
        const paths = $("workspace-roots").value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
        if (!paths.includes(folder.path)) {
          paths.push(folder.path);
          $("workspace-roots").value = paths.join("\n");
          invalidate();
        }
      });
      grid.append(button);
    }
  }

  function syncModuleMaintenance() {
    const input = $("module-maintenance");
    const previous = input.value;
    input.replaceChildren(new Option(t("Без обслуживания"), ""));
    for (const module of state.config.modules) {
      const selected = state.selected.has(module.id);
      for (const action of module.operations || []) {
        if ((action === "repair" && !selected) ||
            (action === "remove" && (selected || module.enabled))) continue;
        const label = action === "repair" ? t("Восстановить") : t("Удалить компоненты");
        input.add(new Option(label + ": " + L.moduleInfo(module).name, module.id + ":" + action));
      }
    }
    const allowed = input.options.length > 1;
    $("module-maintenance-box").classList.toggle("hidden", !allowed);
    input.disabled = !allowed;
    if ([...input.options].some(o=>o.value===previous)) input.value=previous;
    $("module-maintenance-label").textContent = t("Обслуживание модулей");
    $("module-maintenance-note").textContent = t("Данные пользователя сохраняются. Перед обслуживанием закрой MCP-клиенты.");
  }

  function maintenanceText(actions) {
    return (actions || []).map(item => {
      const verbs = {install: t("Установить"), repair: t("Восстановить"), remove: t("Удалить компоненты")};
      const module = state.config.modules.find(x => x.id === item.module);
      const name = module ? L.moduleInfo(module).name : item.module;
      return " " + verbs[item.action] + ": " + name + ".";
    }).join("");
  }

  function invalidate() {
    state.preview = null;
    state.installed = null;
    state.chromeResult = null; state.chromeCheck = null; state.verifyResult = null;
    $("preview-results").classList.add("hidden");
    $("installed").classList.add("hidden");
    $("confirm-box").classList.remove("hidden");
    $("explicit-confirm").checked = false;
    $("replace-existing").checked = false;
    syncControls();
  }

  function syncControls() {
    if (state.busy) return;
    renderTunnelLifecycle();
    $("back").disabled = state.step === 0;
    $("next").disabled = state.step === panels.length - 1 || (state.step === 4 && !state.preview);
    $("preview").disabled = false;
    $("apply").disabled = !state.preview || !$("explicit-confirm").checked ||
      (state.preview.replaces_settings && !$("replace-existing").checked);
    $("verify").disabled = !state.installed;
    $("chrome-setup").disabled = !state.installed || !state.config?.chrome_setup_available;
    $("chrome-check").disabled = !state.installed || !state.config?.chrome_setup_available;
    // Busy control reset must not override vault-specific authorization
    // requirements (confirmation checkbox, stored status, OS availability).
    renderRuntimeKey();
    renderTunnelClient();
  }

  function goTo(next) {
    if (next < 0 || next >= panels.length || state.busy) return;
    if (next === 5 && !state.preview && !state.installed) {
      flash(t("Сначала выполни проверку на шаге 5."), true);
      return;
    }
    flash("");
    state.step = next;
    panels.forEach((panel, i) => panel.classList.toggle("hidden", i !== next));
    nav.forEach((button, i) => {
      button.classList.toggle("active", i === next);
      button.setAttribute("aria-current", i === next ? "step" : "false");
    });
    $("step-counter").textContent = `${next + 1} / ${panels.length}`;
    if (next === 4) renderSummary();
    if (next === 5) renderConfirmation();
    syncControls();
    document.querySelector(`[data-panel="${next}"] h1`).focus({preventScroll: true});
    window.scrollTo({top: 0, behavior: "smooth"});
  }

  function renderModules(list) {
    const grid = $("module-list");
    grid.replaceChildren();
    for (const module of list) {
      const row = document.createElement("label");
      row.className = `module ${module.state === "planned" ? "planned" : ""}`;
      const input = document.createElement("input");
      input.type = "checkbox";
      input.dataset.module = module.id;
      input.checked = state.selected.has(module.id);
      input.disabled = module.id === "core" || module.state !== "available";
      input.addEventListener("change", () => {
        input.checked ? state.selected.add(module.id) : state.selected.delete(module.id);
        syncPermissionFields();
        $("gui-apps-box").classList.toggle("hidden", !state.selected.has("computer-use"));
        $("blender-box").classList.toggle("hidden", !state.selected.has("blender"));
        $("reaper-box").classList.toggle("hidden", !state.selected.has("reaper"));
        $("sfx-box").classList.toggle("hidden", !state.selected.has("sfx"));
        $("mail-box").classList.toggle("hidden", !state.selected.has("mail"));
        $("linux-box").classList.toggle("hidden", !state.selected.has("linux-agent"));
        $("gateway-box").classList.toggle("hidden", !state.selected.has("gateway"));
        syncModuleMaintenance();
        invalidate();
      });
      const details = document.createElement("span");
      const title = document.createElement("strong");
      title.textContent = L.moduleInfo(module).name;
      const tag = document.createElement("span");
      tag.className = module.state === "available" ? "tag good" : "tag";
      tag.textContent = module.id === "core" ? t("ВСЕГДА") : module.state === "available" ? t("ДОСТУПЕН") : t("ПОЗЖЕ");
      title.append(" ", tag);
      const description = document.createElement("small");
      const status = {ready: t("Готов"), not_checked: t("Установлен, не проверен"), not_installed: t("Не установлен"), connected: t("Подключён"), owner_connection_required: t("Нужно подключить"), planned: t("В разработке"), error: t("Ошибка")};
      const compatibility = {dependency_access_unavailable: t("Недостаточно доступа к компоненту"), compatible: t("Совместим"), unsupported_os: t("ОС не поддерживается"), dependency_not_detected: t("Зависимость не обнаружена"), requirements_not_verified: t("Требования не проверены"), present: t("Компонент обнаружен"), not_enabled: t("Компонент не включён"), unknown: t("Не определено")};
      description.textContent = L.moduleInfo(module).description;
      const info = document.createElement("small");
      info.textContent = (module.enabled ? t("Включён") : t("Выключен")) + " · " + (status[module.health] || "") +
        (module.compatibility ? " · " + (compatibility[module.compatibility] || "") : "");
      details.append(title, description, info);
      row.append(input, details);
      const container = document.createElement("div");
      container.append(row);
      grid.append(container);
      if (module.state === "available") {
        const diagnostic = document.createElement("button");
        diagnostic.type = "button";
        diagnostic.className = "button secondary";
        diagnostic.textContent = t("Проверить");
        diagnostic.addEventListener("click", async () => {
          diagnostic.disabled = true;
          try {
            const checked = await request("/api/module-diagnose", {module: module.id});
            module.health = checked.health;
            info.textContent = (module.enabled ? t("Включён") : t("Выключен")) + " · " + (status[module.health] || module.health);
          } catch (error) { flash(error.message, true); }
          finally { diagnostic.disabled = false; }
        });
        container.append(diagnostic);
      }
    }
  }

  function renderSummary() {
    $("config-location").textContent = state.config.config_path;
    $("module-summary").textContent = [...state.selected].sort().map(id=>L.moduleInfo(state.config.modules.find(m=>m.id===id)).name).join(", ");
  }

  function renderConfirmation() {
    const preview = state.preview;
    if (!preview) return;
    $("confirm-description").textContent = preview.unchanged
      ? t("Существующие настройки уже совпадают с выбором. Подтвердим их и проверим MCP.")
      : preview.replaces_settings
        ? t("Будет обновлён существующий файл настроек Portable. Остальные файлы и службы не изменятся.")
        : t("Будет создан только новый файл настроек Portable. Службы и агенты не затрагиваются.");
    $("confirm-description").textContent += maintenanceText(preview.module_actions);
    if (state.selected.has("chrome")) $("confirm-description").textContent += t(" Chrome: после сохранения подключи существующий профиль одной кнопкой мастера.");
    if (preview.browser_setup && preview.browser_action !== "repair") $("confirm-description").textContent += t(" Будет подготовлен отдельный браузер. Вход в аккаунты выполняется вручную.");
    if (state.selected.has("chrome") && preview.chrome_file_access === "user_files") $("confirm-description").textContent += " " + t("Chrome: все обычные файлы на доступных дисках");
    if ((preview.allowed_roots || []).length) $("confirm-description").textContent += t(" Разрешённые папки: ") + preview.allowed_roots.join("; ");
    if ((preview.gui_apps || []).length) $("confirm-description").textContent += t(" Разрешённые приложения: ") + preview.gui_apps.join("; ");
    if (preview.blender) $("confirm-description").textContent += " Blender: " + preview.blender.exe + " | " + preview.blender.root + " | GPU: " + (preview.blender.allow_gpu === true);
    if (preview.reaper) $("confirm-description").textContent += " REAPER: " + (preview.reaper.server || "") + " | " + (preview.reaper.editor?.root || "") + " | " + (preview.reaper.editor?.exe || "") + " | " + (preview.reaper.editor?.ffmpeg || "");
    if (preview.sfx) $("confirm-description").textContent += " SFX: " + preview.sfx.exe + " | " + preview.sfx.root + (preview.sfx.neural ? " | Neural: " + preview.sfx.neural.main + " | " + preview.sfx.neural.models : "");
    if (preview.mail) $("confirm-description").textContent += " Mail: " + preview.mail.exe + " | " + preview.mail.accounts.join("; ");
    if (preview.linux_agent) $("confirm-description").textContent += " Linux: 127.0.0.1:" + preview.linux_agent.port + " | " + preview.linux_agent.roots.join("; ") + " | Bash: " + preview.linux_agent.allow_commands;
    if (preview.gateway) $("confirm-description").textContent += " Gateway: 127.0.0.1:" + preview.gateway.port + " | " + preview.gateway.public_url;
    $("replace-label").classList.toggle("hidden", !preview.replaces_settings);
    syncControls();
  }

  function renderPreview(preview) {
      $("tool-count").textContent = String(preview.tool_count);
      $("preview-description").textContent = preview.changes.map(t).join(" ") + maintenanceText(preview.module_actions) + (preview.browser_setup && preview.browser_action !== "repair" ? t(" Браузер: подготовим отдельный рабочий профиль и закреплённые зависимости. В автономной сборке загрузка npm-пакетов не нужна.") : "");
      if (state.selected.has("chrome") && preview.chrome_file_access === "user_files") $("preview-description").textContent += " " + t("Chrome: все обычные файлы на доступных дисках");
      if ((preview.allowed_roots || []).length) $("preview-description").textContent += t(" Разрешённые папки: ") + preview.allowed_roots.join("; ");
      $("tool-list").replaceChildren();
      for (const name of preview.tools) {
        const item = document.createElement("li");
        item.textContent = name;
        $("tool-list").append(item);
      }
      $("preview-results").classList.remove("hidden");
  }

  async function preflight() {
    setBusy(true);
    flash("");
    invalidate();
    try {
      const maintenance = $("module-maintenance");
      const [module, action] = maintenance.value.split(":");
      const preview = await request("/api/preview", {selection: selection(), revision: state.revision,
        module_maintenance: maintenance.value && !maintenance.disabled ? {module, action} : null});
      state.preview = preview;
      renderPreview(preview);
      flash(t("Настройки и фактический MCP-каталог прошли проверку. Теперь можно продолжать."));
    } catch (error) {
      flash(error.message, true);
    } finally {
      setBusy(false);
    }
  }

  function renderTunnelClient() {
    renderNextGuide();
    const status=state.tunnelClientStatus;
    const label=$("tunnel-client-status");
    const options=$("tunnel-client-install-options");
    const available=Boolean(status?.installed);
    options.classList.toggle("hidden",available || status?.can_install===false);
    $("install-tunnel-client-system").disabled=state.busy || !$("tunnel-admin-confirm").checked;
    if (!status) {
      label.textContent=state.tunnelInstallError
        ? t("Не удалось проверить tunnel-client: ") + state.tunnelInstallError
        : t("Проверка ещё не выполнялась.");
      return;
    }
    label.textContent=available
      ? t("Готово: tunnel-client найден. Версия: ") + (status.version || t("установлена отдельно")) +
        (status.scope==="system" ? ". "+t("Установлен для всех пользователей.") : ".")
      : status.action==="OPEN_MANUAL"
        ? t("Автоустановка для этой системы недоступна. Открой официальный сайт OpenAI.")
        : t("tunnel-client не найден. Нажми «Установить для меня». UAC не потребуется.");
  }

  async function checkTunnelClient({manual = false} = {}) {
    const feedback=$("tunnel-client-install-result");
    if (!state.config?.configured) {
      feedback.textContent=t("Сначала сохрани настройки BLAZAR кнопкой «Применить».");
      return;
    }
    if (manual) {
      feedback.textContent=t("Проверяю официальный tunnel-client...");
      $("check-tunnel-client").disabled=true;
    }
    try {
      const status=await request("/api/tunnel-client-status",{revision:state.revision});
      state.tunnelClientStatus=status;
      state.tunnelInstallError=null;
      renderTunnelClient();
      if (manual) {
        const message=status.installed
          ? t("Проверено: официальный tunnel-client установлен. Повторная установка не требуется.")
          : t("Проверка завершена: tunnel-client не установлен. Нажми «Установить для меня».");
        state.clientChecks=(state.clientChecks || 0)+1;
        feedback.textContent=message+" "+t("Проверка №")+state.clientChecks+".";
      }
    } catch (error) {
      state.tunnelClientStatus=null;
      state.tunnelInstallError=error.message;
      renderTunnelClient();
      feedback.textContent=t("Проверка tunnel-client завершилась ошибкой: ")+error.message;
    } finally {
      if (manual) $("check-tunnel-client").disabled=false;
    }
  }

  async function installTunnelClient(scope) {
    if (state.tunnelClientStatus?.installed) {
      $("tunnel-client-install-result").textContent=
        t("Официальный tunnel-client уже установлен. Дополнительная установка не нужна.");
      return;
    }
    if (!state.installed) {
      $("tunnel-client-install-result").textContent=
        t("Сначала сохрани настройки BLAZAR кнопкой «Применить».");
      return;
    }
    if (scope==="system" && !$("tunnel-admin-confirm").checked) return;
    setBusy(true);flash("");
    const message=scope==="system"
      ? t("Windows откроет окно UAC. Подтверди или отмени системную установку.")
      : t("Скачиваю официальный tunnel-client OpenAI и проверяю SHA-256.");
    $("tunnel-client-install-result").textContent=message;
    try {
      const status=await request("/api/tunnel-client-install",{
        revision:state.revision,scope,
        confirmation:scope==="system"
          ? "install-official-tunnel-client-for-all-users"
          : "install-official-tunnel-client"
      });
      if (status.state==="cancelled"||status.state==="denied") {
        $("tunnel-client-install-result").textContent=t("Запрос администратора отменён. Ничего не установлено.");
      } else if (status.state==="outcome_unknown") {
        $("tunnel-client-install-result").textContent=t("Результат не подтверждён. Нажми «Проверить наличие»; не повторяй установку вслепую.");
      } else if (status.state==="admin_required") {
        $("tunnel-client-install-result").textContent=t("Для этой папки нужны права администратора. Открой «Установить для всех», согласись с условиями и подтверди Windows UAC.");
        $("tunnel-install-admin-options").open=true;
      } else if (status.state==="requires_bundle") {
        $("tunnel-client-install-result").textContent=t("Для системной установки открой готовую сборку BLAZAR Portable, не исходники.");
      } else if (status.installed||status.ok) {
        $("tunnel-client-install-result").textContent=t("Готово: официальный tunnel-client установлен. Ничего повторно устанавливать не нужно.");
      } else {
        $("tunnel-client-install-result").textContent=t("Windows не подтвердила установку. Проверь результат.");
      }
      state.chatgptPlan=null;
      state.chatgptError=null;
      await checkTunnelClient();
      renderChatGPTPlan();
    } catch (error) {
      $("tunnel-client-install-result").textContent=t("Установка не завершена: ") + error.message;
      flash(error.message,true);
      // The service might have finished after a network interruption:
      // status is safe to query, but never repeat an install automatically.
      await checkTunnelClient();
    } finally {setBusy(false);renderTunnelClient();}
  }

  // One actionable hint, derived only from the existing local status checks.
  function renderNextGuide() {
    const tid = $("chatgpt-tunnel-id").value.trim();
    const result = window.BLAZAR_ONBOARDING.next({
      busy: state.busy, installed: Boolean(state.installed),
      lifecycle: state.tunnelLifecycle, client: state.tunnelClientStatus,
      key: state.runtimeKeyStatus, tunnelId: tid,
      planChecked: state.chatgptPlan?.local_tool_call === "PASS" &&
        state.lastCheckedTunnelId === tid
    });
    const hints = {
      busy: "Операция выполняется. Дождись результата в мастере.",
      save: "Сохрани выбранные настройки BLAZAR.",
      model: "Туннель готов. Открой ChatGPT и выполни проверочный запрос portable_status. Только ответ инструмента подтверждает связь с ИИ.",
      starting: "Туннель запускается. Проверь его состояние.",
      inspect: "Нужна проверка существующего профиля или процесса. Не удаляй настройки и не повторяй установку.",
      check_client: "Проверь наличие официального tunnel-client.",
      install_client: "Установи официальный tunnel-client для своего пользователя. Системная установка необязательна.",
      manual_client: "Автоустановка недоступна. Следуй официальной инструкции, не скачивай программу из случайных источников.",
      id: "Вставь Tunnel ID из OpenAI Platform. Это не секретный ключ.",
      check_key: "Проверь, сохранён ли runtime-ключ в системном хранилище.",
      vault: "Хранилище ключа недоступно или требует проверки. Не создавай второй ключ поверх него.",
      enroll_key: "Введи runtime-ключ только в отдельном системном окне.",
      unhealthy: "Связь не готова. Проверь состояние и указанную причину перед переподключением.",
      verify: "Проверь BLAZAR для введённого Tunnel ID.",
      connect: "Нажми «Подключить туннель». После READY добавь или обнови BLAZAR в ChatGPT."
    };
    $("setup-next-message").textContent = t(hints[result.key]);
    state.nextGuideTarget = result.target;
    $("setup-next-button").disabled = !result.target;
  }

  function renderTunnelLifecycle() {
    renderNextGuide();
    renderRecovery();
    const result = state.tunnelLifecycle;
    const active = ["READY", "STARTING", "UNHEALTHY"].includes(result?.state);
    $("tunnel-status").disabled = state.busy || !state.installed;
    $("tunnel-connect").disabled = state.busy || !state.installed || active;
    $("tunnel-reconnect").disabled = state.busy || !result?.saved;
    $("tunnel-disconnect").disabled = state.busy || !active;
    const labels = {
      READY: "Туннель готов (READY).", STARTING: "Туннель запускается (STARTING). Нажми «Проверить туннель».",
      DISCONNECTED: "Туннель отключён (DISCONNECTED).", UNHEALTHY: "Туннель не готов (UNHEALTHY). Проверь сеть и ключ, затем переподключи.",
      ERROR: "Действие остановлено (ERROR). Проверь установку, ключ и сохранённые настройки. При ошибке владения не удаляй файлы состояния: нужна локальная проверка процесса."
    };
    $("tunnel-lifecycle-status").textContent = result
      ? t(labels[result.state] || labels.ERROR) + (result.reason ? " [" + result.reason + "]" : "")
      : t("Локальный туннель ещё не проверен.");
  }

  async function tunnelAction(operation) {
    if (!state.installed || state.busy) return;
    const payload={revision:state.revision};
    if (operation !== "status") payload.confirmation="tunnel-"+operation;
    if (operation === "connect") {
      const tid=$("chatgpt-tunnel-id").value.trim();
      if (!/^tunnel_[A-Za-z0-9_-]{16,128}$/.test(tid)) {
        const hint=t("Вставь правильный Tunnel ID из OpenAI Platform (tunnel_...). Пустое поле нельзя подключить.");
        $("chatgpt-setup-status").textContent=hint;
        flash(hint,true);
        $("chatgpt-tunnel-id").focus();
        return;
      }
      payload.tunnel_id=tid;
    }
    setBusy(true); flash("");
    try {
      state.tunnelLifecycle=await request("/api/tunnel-"+operation,payload);
      await checkRecovery();
      if (state.tunnelLifecycle?.state==="ERROR") {
        const explanation={
          RUNTIME_KEY_REQUIRED:"Ключ не найден в защищённом хранилище. Проверь ключ выше.",
          VERIFIED_CLIENT_REQUIRED:"Официальный tunnel-client не подтверждён. Нажми «Проверить наличие».",
          PROFILE_INIT_FAILED:"Не удалось создать профиль туннеля. Профиль не пересоздавай, нужен журнал диагностики.",
          SAVED_PROFILE_MISMATCH:"Tunnel ID не совпадает с уже сохранённым профилем. Сверь ID без удаления данных.",
          PROFILE_CHANGED:"Настройки профиля изменены вне Portable. Нужна проверка владельца.",
          OWNERSHIP_UNCERTAIN:"Нельзя подтвердить принадлежность процесса. Не удаляй его вручную.",
          LOCAL_STATE_UNAVAILABLE:"Внутренняя ошибка локального состояния. Проверь журнал диагностики.",
          ACTION_IN_PROGRESS:"Другая операция ещё выполняется. Повтори проверку состояния."
        };
        const hint=explanation[state.tunnelLifecycle.reason] ||
          "Действие не завершено. Проверяй указанный код, не переустанавливай клиент вслепую.";
        flash(t(hint)+" ["+(state.tunnelLifecycle.reason||"ERROR")+"]",true);
      }
    } catch (error) {
      state.tunnelLifecycle={state:"ERROR"};
      flash(error.message,true);
    } finally {setBusy(false);renderTunnelLifecycle();}
  }

  function renderRecovery() {
    const result = state.recovery;
    $("tunnel-recovery-toggle").disabled = state.busy || !state.installed;
    $("tunnel-recovery-toggle").value = result?.enabled ? "on" : "off";
    const labels = {
      OFF: "Автоподключение выключено.",
      PENDING: "Автоподключение включено, ожидает подготовки (PENDING).",
      READY: "Туннель готов; автоподключение включено (READY).",
      OFFLINE: "Нет связи. Повторная попытка будет позже (OFFLINE).",
      PAUSED: "Восстановление на паузе до Подключить или Переподключить (PAUSED).",
      AUTH_REQUIRED: "Для восстановления нужен ключ в системном хранилище (AUTH_REQUIRED).",
      ERROR: "Не удалось настроить восстановление. Проверь сохранённые настройки."
    };
    $("tunnel-recovery-status").textContent = t(labels[result?.state || "OFF"] || labels.ERROR);
    $("tunnel-recovery-help").textContent = result?.reason === "WINDOWED_LAUNCHER_REQUIRED"
      ? t("Для Windows нужен отдельный фоновый компонент без консольного окна. В этой сборке автозапуск пока недоступен.")
      : result?.state === "PENDING" ? t("Сначала подключи туннель кнопкой Подключить и сохрани актуальные настройки.") : "";
  }

  async function checkRecovery() {
    if (!state.installed) return;
    try { state.recovery = await request("/api/tunnel-recovery-status", {revision: state.revision}); }
    catch { state.recovery = {...state.recovery, state: "ERROR"}; }
    renderRecovery();
  }

  async function setRecovery() {
    if (!state.installed || state.busy) return;
    const enabled = $("tunnel-recovery-toggle").value === "on";
    setBusy(true);
    try {
      state.recovery = await request("/api/tunnel-recovery-set", {
        revision: state.revision, enabled, confirmation: "tunnel-recovery-set"
      });
    } catch (error) {
      await checkRecovery();
      flash(error.message, true);
    } finally { setBusy(false); renderRecovery(); }
  }

  function renderRuntimeKey() {
    renderNextGuide();
    const status=state.runtimeKeyStatus;
    const message=status?.enrolled
      ? t("Ключ сохранён в защищённом хранилище этого пользователя.")
      : !status?.available && status?.next_action==="INSTALL_SECRET_STORE"
      ? t("На Linux нет Secret Service. Установи libsecret-tools и войди в графический сеанс.")
      : !status?.available
      ? t("Защищённое хранилище на этом устройстве недоступно.")
      : status?.next_action==="REPAIR_VAULT"
      ? t("Закрытое хранилище недоступно или повреждено. Не сохраняй второй ключ поверх него.")
      : t("Ключ ещё не сохранён. Нажми «Ввести ключ в системном окне».");
    $("tunnel-key-status").textContent=message;
    $("enroll-tunnel-key").disabled=state.busy || !status?.available ||
      status?.enrolled || status?.next_action==="REPAIR_VAULT";
    $("revoke-tunnel-key").disabled=state.busy || !$("tunnel-key-revoke-confirm").checked ||
      !status?.enrolled;
  }

  async function checkRuntimeKey({manual = false} = {}) {
    const feedback=$("tunnel-key-action-result");
    if (!state.config?.configured) {
      feedback.textContent=t("Сначала сохрани настройки BLAZAR кнопкой «Применить».");
      return;
    }
    if (manual) {
      feedback.textContent=t("Проверяю ключ в защищённом хранилище системы...");
      $("check-tunnel-key").disabled=true;
    }
    try {
      const result=await request("/api/tunnel-key-status",{revision:state.revision});
      state.runtimeKeyStatus=result;
      if (manual) {
        const message=result.enrolled
          ? t("Проверено: ключ сохранён и доступен в защищённом хранилище. Это ещё не проверка доступа к OpenAI. Далее нажми «Проверить BLAZAR», а затем «Подключить туннель».")
          : result.next_action==="REPAIR_VAULT"
          ? t("Проверка завершена: хранилище ключа повреждено или недоступно. Нужна проверка на этом компьютере.")
          : t("Проверка завершена: runtime-ключ не найден. Нажми «Ввести ключ в системном окне».");
        state.keyChecks=(state.keyChecks || 0)+1;
        feedback.textContent=message+" "+t("Проверка №")+state.keyChecks+".";
      }
    } catch (error) {
      state.runtimeKeyStatus={available:false,enrolled:false};
      feedback.textContent=t("Ключ не удалось проверить: ")+error.message;
    } finally {
      renderRuntimeKey();
      if (manual) $("check-tunnel-key").disabled=false;
    }
  }

  async function enrollRuntimeKey() {
    if (!state.installed) return;
    setBusy(true);flash("");
    $("tunnel-key-action-result").textContent=t("На компьютере откроется отдельное окно для ключа. Здесь пароль вводить не нужно.");
    try {
      const result=await request("/api/tunnel-key-enroll",{
        revision:state.revision,confirmation:"open-native-runtime-key-dialog"
      });
      $("tunnel-key-action-result").textContent=result.cancelled
        ? t("Ввод отменён. Никаких изменений.")
        : t("Ключ сохранён. Теперь нажми «Проверить BLAZAR» для обновления doctor.");
      state.chatgptPlan=null;
      state.chatgptError=null;
      renderChatGPTPlan();
    } catch (error) {
      $("tunnel-key-action-result").textContent=t("Не удалось сохранить ключ: ")+error.message;
      flash(error.message,true);
    } finally {
      setBusy(false);
      await checkRuntimeKey();
    }
  }

  async function revokeRuntimeKey() {
    if (!state.installed || !$("tunnel-key-revoke-confirm").checked) return;
    setBusy(true);flash("");
    try {
      const result=await request("/api/tunnel-key-revoke",{
        revision:state.revision,confirmation:"revoke-local-tunnel-runtime-key"
      });
      $("tunnel-key-action-result").textContent=result.revoked
        ? t("Локальная копия ключа удалена. При необходимости отзови API key также в OpenAI Platform.")
        : t("Локального ключа уже не было.");
      state.chatgptPlan=null;
      state.chatgptError=null;
      $("tunnel-key-revoke-confirm").checked=false;
      renderChatGPTPlan();
    } catch (error) {
      $("tunnel-key-action-result").textContent=t("Отзыв не завершён: ")+error.message;
      flash(error.message,true);
    } finally {
      setBusy(false);
      await checkRuntimeKey();
    }
  }

  function renderChatGPTPlan() {
    renderNextGuide();
    $("chatgpt-test-prompt").value=t("Вызови инструмент portable_status и покажи его фактический ответ.");
    const plan=state.chatgptPlan;
    const saved=Boolean(state.config?.configured);
    $("chatgpt-local-ready").textContent=saved
      ? t("Готово: настройки BLAZAR сохранены.")
      : t("Сначала сохрани настройки BLAZAR кнопкой «Применить».");
    $("chatgpt-setup-result").classList.toggle("hidden", !plan);
    $("chatgpt-step-3").classList.toggle("step-complete", plan?.local_tool_call==="PASS");
    $("chatgpt-remote-proof").textContent=t("ChatGPT пока не проверен: нужен реальный ответ инструмента из чата.");
    if (!plan) {
      $("chatgpt-setup-status").textContent=state.chatgptError
        ? t("Ошибка проверки: ") + state.chatgptError
        : t("Ещё не проверено. Сначала вставь Tunnel ID из шага 2.");
      $("chatgpt-profile-commands").value="";
      $("chatgpt-profile-proof").textContent=t("Профиль туннеля ещё не проверен.");
      return;
    }
    const profile=plan.profile_check || {};
    const profileMessage=profile.state==="DOCTOR_PASS"
      ? t("Профиль найден. Проверка doctor пройдена. Сверь Tunnel ID и настрой плагин в ChatGPT.")
      : profile.state==="NEEDS_RUNTIME_KEY"
      ? t("Профиль найден, но tunnel-client пока не получил runtime-ключ. Введи его на компьютере с tunnel-client, не в ChatGPT.")
      : profile.state==="PROFILE_MISSING"
      ? t("Профиль BLAZAR не найден. Если туннель ещё не настроен, администратор создаёт профиль один раз.")
      : profile.state==="DOCTOR_FAILED"
      ? t("Профиль найден, но проверка doctor не прошла. Администратор должен проверить настройки.")
      : profile.state==="DOCTOR_UNAVAILABLE" || profile.state==="DISCOVERY_FAILED"
      ? t("Не удалось подтвердить профиль. Проверь установленный tunnel-client и повтори чтение.")
      : profile.state==="CLIENT_UNVERIFIED"
      ? t("Найден неизвестный tunnel-client. Проверь подлинность программы или установи официальную версию.")
      : profile.state==="CLIENT_MISSING"
      ? t("tunnel-client ещё не установлен. Вернись к шагу 2.")
      : t("Профиль пока не проверен. Дистанционное подключение не подтверждено.");
    $("chatgpt-profile-proof").textContent=profileMessage;
    const next=plan.next_action==="INSTALL_PORTABLE"
      ? t("Следующее действие: установи готовую версию Portable, затем повтори проверку.")
      : plan.next_action==="INSTALL_TUNNEL_CLIENT"
      ? t("Следующее действие: установи tunnel-client по официальной инструкции OpenAI.")
      : plan.next_action==="PROVIDE_RUNTIME_KEY"
      ? t("Следующее действие: настрой runtime-ключ на устройстве с tunnel-client и повтори проверку.")
      : plan.next_action==="CHECK_EXISTING_PROFILE"
      ? t("Следующее действие: открой диагностику готового профиля. Повторно init выполнять нельзя.")
      : plan.next_action==="VERIFY_EXISTING_TUNNEL_ID"
      ? t("Следующее действие: сверь Tunnel ID профиля с выбранным в ChatGPT, затем проверь настоящий вызов инструмента.")
      : t("Следующее действие: запусти ранее настроенный tunnel-client или попроси администратора проверить его через doctor.");
    $("chatgpt-setup-status").textContent=t("Локальная проверка: PASS. Дальше выполни действие ниже.");
    $("chatgpt-local-proof").textContent=t("BLAZAR ответил: инструмент portable_status вызван локально.");
    const external=plan.external_catalog||{};
    $("chatgpt-external-proof").classList.toggle("hidden",external.state!=="PASS"&&external.state!=="NO_PUBLISHED_TOOLS");
    $("chatgpt-external-proof").textContent=external.state==="PASS"
      ? t("Внешние MCP доступны локальному клиенту. Инструментов: ")+external.count
      : t("Внешние инструменты ещё не опубликованы. Открой раздел «Внешние MCP».");
    $("chatgpt-next-action").textContent=next;
    $("chatgpt-admin-steps").classList.toggle("hidden", !plan.profile_commands);
    $("chatgpt-profile-commands").value=plan.profile_commands
      ? [plan.profile_commands.init, plan.profile_commands.doctor,
         plan.profile_commands.run].filter(Boolean).join("\n\n") : "";
  }

  async function prepareChatGPT() {
    if (!state.installed) {
      flash(t("Сначала сохрани настройки BLAZAR кнопкой «Применить»."),true);
      return;
    }
    const tid=$("chatgpt-tunnel-id").value.trim();
    if (!/^tunnel_[A-Za-z0-9_-]{16,128}$/.test(tid)) {
      state.chatgptPlan=null;
      state.chatgptError=t("Вставь правильный Tunnel ID из OpenAI Platform (tunnel_...). Пустое поле нельзя подключить.");
      renderChatGPTPlan();
      flash(state.chatgptError,true);
      $("chatgpt-tunnel-id").focus();
      return;
    }
    setBusy(true);flash("");
    try {
      const result=await request("/api/chatgpt-prepare",{
        revision:state.revision,tunnel_id:tid
      });
      state.chatgptPlan=result;
      state.lastCheckedTunnelId=tid;
      state.chatgptError=null;
      renderChatGPTPlan();
    } catch (error) {
      state.chatgptPlan=null;
      state.chatgptError=error.message;
      renderChatGPTPlan();
      flash(error.message,true);
    } finally {setBusy(false);}
  }

  function commandFor(result) {
    const windows = state.config.platform === "Windows";
    const quote = value => windows
      ? `'${value.replaceAll("'", "''")}'`
      : `'${value.replaceAll("'", "'\"'\"'")}'`;
    const launcher = state.config.launch;
    const args = [...launcher.args_prefix, "--config", result.config_path, "mcp"];
    return {command: launcher.command, args, cwd: launcher.cwd,
            shell: `${windows ? "& " : ""}${quote(launcher.command)} ${args.map(quote).join(" ")}`,
            cd: windows ? `Set-Location -LiteralPath ${quote(launcher.cwd)}`
                        : `cd -- ${quote(launcher.cwd)}`};
  }

  function renderInstalled(result) {
    checkRecovery();
    const launch = commandFor(result);
    $("launch-command").value = `${launch.cd}\n${launch.shell}`;
    $("client-config").value = JSON.stringify({mcpServers: {"blazar-portable": {
      command: launch.command, args: launch.args, cwd: launch.cwd
    }}}, null, 2);
    $("installed-note").textContent = result.unchanged
      ? t("Существующая конфигурация проверена.")
      : t("Конфигурация сохранена, локальный реестр MCP проверен.");
    for (const item of result.module_results || []) {
      if (item.action === "install") continue;
      $("installed-note").textContent += item.action === "repair" ? t(" Компоненты восстановлены, профиль сохранён.") : t(" Компоненты удалены, профиль сохранён.");
      if (item.retained) $("installed-note").textContent += t(" Изменённые файлы сохранены отдельно: ") + item.retained;
    }
    $("confirm-box").classList.add("hidden");
    $("installed").classList.remove("hidden");
    $("chrome-onboarding").classList.toggle("hidden", !result.modules.includes("chrome"));
    $("chrome-setup-result").classList.toggle("hidden", !state.chromeResult);
    $("chrome-folder").value = state.chromeResult?.extension_folder || "";
    renderChromeCheck();
    $("chrome-setup-hint").textContent = state.config.chrome_setup_available
      ? t("Один раз подготовь подключение. Твои вкладки, профиль и аккаунты останутся на месте.")
      : t("Для подключения обычного Chrome используй готовую Windows-сборку BLAZAR, а не запуск из исходников.");
    renderVerify();
    renderChatGPTPlan();
    // Both checks are read-only; never trigger native password dialogs.
    checkRuntimeKey();
    checkTunnelClient();
  }

  async function apply() {
    if (!state.preview || !$("explicit-confirm").checked) return;
    setBusy(true);
    flash("");
    try {
      const result = await request("/api/apply", {
        ticket: state.preview.ticket,
        confirmation: "create-portable-local-settings",
        replace_existing: $("replace-existing").checked
      });
      state.installed = result;
      state.chromeResult = null; state.chromeCheck = null; state.verifyResult = null; state.chatgptPlan = null; state.chatgptError=null;
      state.revision = result.revision;
      state.config.configured = true;
      state.config.settings.enabled_modules = result.modules;
      if (result.permissions) state.config.settings.permissions = result.permissions;
      const compat = Object.fromEntries(state.config.modules.map(x => [x.id, x.compatibility]));
      state.config.modules = (result.module_states || state.config.modules).map(x => ({...x, compatibility: compat[x.id]}));
      renderModules(state.config.modules);
      syncModuleMaintenance();
      renderInstalled(result);
      flash(t("Локальные настройки Portable готовы. Никакие службы не изменены."));
    } catch (error) {
      state.preview = null;
      flash(L.message(error.message) + " " + t("Вернись к проверке и повтори её."), true);
    } finally {
      setBusy(false);
    }
  }

  async function connectChrome() {
    if (!state.installed || !state.config.chrome_setup_available) return;
    setBusy(true);
    flash("");
    try {
      const result = await request("/api/chrome-connect", {revision: state.revision});
      state.chromeResult = result; state.chromeCheck = {prepared:true};
      $("chrome-folder").value = result.extension_folder;
      $("chrome-setup-result").classList.remove("hidden");
      renderChromeCheck();
    } catch (error) {
      flash(error.message, true);
    } finally { setBusy(false); }
  }

  async function checkChrome() {
    setBusy(true);
    try {
      const result = await request("/api/chrome-check", {revision: state.revision});
      state.chromeCheck = result;
      renderChromeCheck();
    } catch (error) {
      state.chromeCheck = {error:error.message};
      renderChromeCheck();
    } finally { setBusy(false); }
  }

  async function verify() {
    setBusy(true);
    try {
      const result = await request("/api/verify", {});
      state.verifyResult = result;
      renderVerify();
    } catch (error) {
      flash(error.message, true);
    } finally {
      setBusy(false);
    }
  }

  async function copyValue(id) {
    try {
      await navigator.clipboard.writeText($(id).value);
      flash(t("Скопировано в буфер обмена."));
    } catch {
      $(id).focus();
      $(id).select();
      flash(t("Выделил текст. Скопируй Ctrl+C."));
    }
  }

  function renderQuickDescription() {
      $("quick-description").textContent = state.config.configured
        ? t("Текущие функции сохранятся. Можно изменить выбор.")
        : state.config.chrome_setup_available
          ? t("Рекомендуемый набор: базовое подключение, диагностика и обычный Chrome.")
          : t("Рекомендуемый набор: базовое подключение и диагностика.");
  }

  async function init() {
    try {
      const response = await fetch("/api/state", {credentials: "same-origin"});
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || t("Ошибка загрузки настроек"));
      state.config = result;
      state.csrf = result.csrf;
      state.revision = result.revision;
      state.selected = new Set(result.settings.enabled_modules);
      // Restored only from our locally HMAC-authenticated Portable profile.
      // Tunnel ID is not a credential. Never store runtime keys in the browser.
      if (/^tunnel_[A-Za-z0-9_-]{16,128}$/.test(result.saved_tunnel_id || "")) {
        $("chatgpt-tunnel-id").value = result.saved_tunnel_id;
      }
      renderQuickDescription();
      renderWorkspaceSuggestions();
      $("workspace-roots").value = result.settings.permissions.allowed_roots.join("\n");
      $("chrome-user-files").checked = result.settings.permissions.chrome_file_access === "user_files";
      $("gui-apps").value = (result.settings.permissions.gui_apps || []).join("\n");
      $("blender-exe").value = result.settings.permissions.blender?.exe || "";
      $("blender-root").value = result.settings.permissions.blender?.root || "";
      $("blender-gpu").checked = result.settings.permissions.blender?.allow_gpu === true;
      $("reaper-python").value = result.settings.permissions.reaper?.python || "";
      $("reaper-server").value = result.settings.permissions.reaper?.server || "";
      $("reaper-exe").value = result.settings.permissions.reaper?.editor?.exe || "";
      $("reaper-root").value = result.settings.permissions.reaper?.editor?.root || "";
      $("reaper-ffmpeg").value = result.settings.permissions.reaper?.editor?.ffmpeg || "";
      $("sfx-exe").value = result.settings.permissions.sfx?.exe || "";
      $("sfx-root").value = result.settings.permissions.sfx?.root || "";
      $("sfx-python").value = result.settings.permissions.sfx?.neural?.python || "";
      $("sfx-main").value = result.settings.permissions.sfx?.neural?.main || "";
      $("sfx-models").value = result.settings.permissions.sfx?.neural?.models || "";
      $("mail-exe").value = result.settings.permissions.mail?.exe || "";
      $("mail-accounts").value = (result.settings.permissions.mail?.accounts || []).join("\n");
      $("linux-port").value = result.settings.permissions["linux-agent"]?.port || 7100;
      $("linux-roots").value = (result.settings.permissions["linux-agent"]?.roots || []).join("\n");
      $("linux-commands").checked = result.settings.permissions["linux-agent"]?.allow_commands === true;
      $("gateway-port").value = result.settings.permissions.gateway?.port || 8766;
      $("gateway-url").value = result.settings.permissions.gateway?.public_url || "";
      syncPermissionFields();
        $("gui-apps-box").classList.toggle("hidden", !state.selected.has("computer-use"));
        $("blender-box").classList.toggle("hidden", !state.selected.has("blender"));
        $("reaper-box").classList.toggle("hidden", !state.selected.has("reaper"));
        $("sfx-box").classList.toggle("hidden", !state.selected.has("sfx"));
        $("mail-box").classList.toggle("hidden", !state.selected.has("mail"));
        $("linux-box").classList.toggle("hidden", !state.selected.has("linux-agent"));
        $("gateway-box").classList.toggle("hidden", !state.selected.has("gateway"));
      renderModules(result.modules);
      syncModuleMaintenance();
      request("/api/inventory", {}).then(result => {
        state.inventory = result.hardware;
        $("machine-details").textContent = machineText();
        for (const item of state.config.modules) item.compatibility = result.compatibility[item.id];
        renderModules(state.config.modules);
        // Do not reset a maintenance selection while the user is configuring it.
      }).catch(() => {});
      $("host-status").textContent = `${result.platform} · Python ${result.python}`;
      $("app-version").textContent = result.version;
      $("machine-details").textContent = machineText();

      $("loading").classList.add("hidden");
      $("wizard").classList.remove("hidden");
      if (result.existing_install?.installed) {
        // Read-only resume. Configuration and OS vault are never rewritten.
        state.installed = result.existing_install;
        renderInstalled(state.installed);
        goTo(5);
        // Refresh the actual Portable tunnel state; do not imply ChatGPT E2E.
        void tunnelAction("status");
        flash(t("Существующая конфигурация Portable проверена. Подключение ChatGPT доступно ниже."));
      } else {
        if (result.configured) flash(t("Нашёл существующую конфигурацию Portable. Проверь её или измени выбор модулей."));
        goTo(0);
      }
    } catch (error) {
      $("loading").textContent = t("Не удалось открыть мастер.");
      flash(error.message, true);
    }
  }


  function machineText() {
    const result=state.config;
    let value = L.lang === "en" ? "OS: " + result.platform + ". Settings: " + result.config_path
      : "Обнаружена ОС: " + result.platform + ". Файл своих настроек: " + result.config_path;
    const hardware=state.inventory;
    if (hardware) value += " | CPU: " + (hardware.cpu || hardware.architecture || "?") +
      " | RAM: " + (hardware.memory_bytes ? Math.round(hardware.memory_bytes/1073741824)+" GiB" : "?") +
      " | GPU: " + ((hardware.gpus || []).join(", ") || "?");
    return value;
  }
  function formatVerify(result) {
    return "PASS: " + result.tool_count + (L.lang === "en" ? " MCP tools" : " MCP-инструмент(а)") +
      " (" + result.tools.join(", ") + "). MODEL_E2E: " + result.model_e2e + ".";
  }
  function renderVerify() {
    $("verify-result").textContent=state.verifyResult ? formatVerify(state.verifyResult) :
      t("Реальный вызов из ИИ-клиента пока не выполнялся (MODEL_E2E: NOT_RUN).");
  }
  function renderChromeCheck() {
    const result=state.chromeCheck;
    $("chrome-check-result").textContent=!result ? "" : result.error ? L.message(result.error) :
      result.prepared ? t("Подготовлено. Осталось один раз подключить расширение в Chrome.") :
      t("Chrome подключён · ") + (result.version || "");
  }
  $("language").addEventListener("change", () => {
    L.apply($("language").value,true);
    if (!state.config) return;
    renderQuickDescription(); renderWorkspaceSuggestions();
    renderModules(state.config.modules); syncModuleMaintenance();
    $("machine-details").textContent=machineText();
    if(state.preview){renderSummary();renderPreview(state.preview);renderConfirmation();}
    if(state.installed)renderInstalled(state.installed);
    renderChatGPTPlan();
    renderTunnelClient();
    renderRuntimeKey();
    flash(""); syncControls();
    renderTunnelLifecycle();
  });

  nav.forEach(button => button.addEventListener("click", () => goTo(Number(button.dataset.step))));
  $("back").addEventListener("click", () => goTo(state.step - 1));
  $("next").addEventListener("click", () => goTo(state.step + 1));
  $("preview").addEventListener("click", preflight);
  $("apply").addEventListener("click", apply);
  $("verify").addEventListener("click", verify);
  $("prepare-chatgpt").addEventListener("click", prepareChatGPT);
  for (const operation of ["connect", "status", "reconnect", "disconnect"])
    $("tunnel-" + operation).addEventListener("click", () => tunnelAction(operation));
  $("tunnel-recovery-toggle").addEventListener("change", setRecovery);
  $("chatgpt-tunnel-id").addEventListener("input", renderNextGuide);
  $("setup-next-button").addEventListener("click", () => {
    const node = state.nextGuideTarget && $(state.nextGuideTarget);
    if (!node) return;
    node.scrollIntoView({block:"center", behavior:"smooth"});
    if (node.matches("button,input,textarea,select") && !node.disabled) node.focus({preventScroll:true});
  });
  $("check-tunnel-key").addEventListener("click", () => checkRuntimeKey({manual:true}));
  $("enroll-tunnel-key").addEventListener("click", enrollRuntimeKey);
  $("revoke-tunnel-key").addEventListener("click", revokeRuntimeKey);
  $("tunnel-key-revoke-confirm").addEventListener("change", renderRuntimeKey);
  $("check-tunnel-client").addEventListener("click", () => checkTunnelClient({manual:true}));
  $("install-tunnel-client").addEventListener("click", () => installTunnelClient("user"));
  $("install-tunnel-client-system").addEventListener("click", () => installTunnelClient("system"));
  $("tunnel-admin-confirm").addEventListener("change", () => {
    $("install-tunnel-client-system").disabled=state.busy || !$("tunnel-admin-confirm").checked;
  });
  $("copy-chatgpt-commands").addEventListener("click", () => copyValue("chatgpt-profile-commands"));
  $("copy-chatgpt-prompt").addEventListener("click", () => copyValue("chatgpt-test-prompt"));
  $("chatgpt-tunnel-id").addEventListener("input", () => {state.chatgptPlan=null;state.chatgptError=null;renderChatGPTPlan();});
  $("quick-start").addEventListener("click", quickStart);
  $("choose-modules").addEventListener("click", () => goTo(2));
  $("chrome-setup").addEventListener("click", connectChrome);
  $("chrome-check").addEventListener("click", checkChrome);
  $("copy-chrome-folder").addEventListener("click", () => copyValue("chrome-folder"));
  $("workspace-roots").addEventListener("input", invalidate);
  $("chrome-user-files").addEventListener("change", () => {syncPermissionFields();invalidate();});
  $("gui-apps").addEventListener("input", invalidate);
  $("blender-exe").addEventListener("input", invalidate);
  $("blender-root").addEventListener("input", invalidate);
  $("blender-gpu").addEventListener("change", invalidate);
  for (const id of ["reaper-python","reaper-server","reaper-exe","reaper-root","reaper-ffmpeg","sfx-exe","sfx-root","sfx-python","sfx-main","sfx-models","mail-exe","mail-accounts"]) $(id).addEventListener("input", invalidate);
  for (const id of ["linux-port","linux-roots","linux-commands","gateway-port","gateway-url"]) $(id).addEventListener("input", invalidate);
  $("module-maintenance").addEventListener("change", invalidate);
  $("explicit-confirm").addEventListener("change", syncControls);
  $("replace-existing").addEventListener("change", syncControls);
  $("copy-command").addEventListener("click", () => copyValue("launch-command"));
  $("copy-json").addEventListener("click", () => copyValue("client-config"));
  // The key entry MUST be visible as soon as the saved Portable profile is
  // opened; it is not conditional on a successful doctor / Tunnel ID check.
  // This only moves a DOM node inside the local wizard, no vault side effects.
  const keyBox = $("tunnel-runtime-vault");
  const doctorResult = $("chatgpt-setup-result");
  doctorResult.parentElement.insertBefore(keyBox, doctorResult);
  init();
})();
