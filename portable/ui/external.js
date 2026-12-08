"use strict";
(() => {
  const $ = id => document.getElementById(id);
  let csrf = "", busy = false, configured = false, discovered = false, offerUrl = "", flows = {}, polling = false, cuAvailable = false, cuEnrolled = false;
  const fields = ["ext-transport","ext-program","ext-argv","ext-cwd","ext-review-files","ext-env-names","ext-alias","ext-url","ext-auth","ext-header","ext-discover","ext-add","ext-issuer","ext-prm","ext-asm","ext-scopes","ext-port"];
  const messages = {
    LOCKED:"Подключение занято. Дождись завершения текущего действия и обнови состояние.",
    EXTERNAL_LEGACY_LOCK:"Обнаружена старая блокировка. Останови предыдущую версию менеджера и проверь состояние операции.",
    EXTERNAL_LOCAL_OPERATION_FAILED:"Не удалось завершить локальную операцию. Проверь настройки.",
    OAUTH_CANCELLED:"Авторизация отменена.",
    OAUTH_HTTP_429:"Сервер ограничил регистрацию новых клиентов. Запрос не повторён. Проверь условия регистрации у провайдера.",
    OAUTH_PREVIOUS_OPERATION_UNRESOLVED:"Предыдущая операция не подтверждена. Проверь состояние у провайдера; при необходимости явно сбрось локальные данные.",
    OAUTH_CALLBACK_TIMEOUT:"Авторизация не завершена. Закрой старое окно и выбери «Подключить / авторизовать» снова.",
    OAUTH_DENIED:"Доступ не предоставлен. Подключение не авторизовано.",
    OAUTH_CALLBACK_PORT_UNAVAILABLE:"Порт callback занят. Используй другой порт при новой регистрации.",
    OAUTH_RESOURCE_METADATA_NOT_FOUND:"Сервер не предоставил данные OAuth. Проверь URL и способ авторизации."
  };
  function message(text, error=false) {
    $("external-message").textContent=messages[text]||text;
    $("external-message").classList.toggle("danger",error);
  }
  async function api(action,payload) {
    const response=await fetch("/api/external/"+action,{method:"POST",credentials:"same-origin",
      headers:{"Content-Type":"application/json","X-Blazar-CSRF":csrf},body:JSON.stringify(payload)});
    const result=await response.json();
    if(!response.ok) throw new Error(result.error||"Ошибка HTTP "+response.status);
    return result;
  }
  function sync() {
    const local=$("ext-transport").value==="stdio";
    const oauth=!local&&$("ext-auth").value==="oauth";
    $("ext-local-fields").classList.toggle("hidden",!local);
    $("ext-http-fields").classList.toggle("hidden",local);
    $("ext-oauth-fields").classList.toggle("hidden",!oauth);
    $("ext-header-box").classList.toggle("hidden",$("ext-auth").value!=="api_key");
    fields.forEach(id=>$(id).disabled=busy||!configured);
    $("ext-add").disabled=busy||!configured||(oauth&&!discovered);
    $("external-list").querySelectorAll("button,input,select").forEach(el=>el.disabled=busy);
    $("computer-use-setup").classList.toggle("hidden",!cuAvailable);
    $("cu-prepare").disabled=busy||!configured||cuEnrolled;
    $("cu-status").textContent=cuEnrolled?"Подключение cu уже существует; управляй им ниже. / Manage the existing cu connection below.":"";
  }
  function elem(tag,text,cls) {
    const el=document.createElement(tag); if(text!==undefined)el.textContent=text;
    if(cls)el.className=cls; return el;
  }
  function actionButton(parent,label,action,row,extra={},confirmText) {
    const b=elem("button",label,"button secondary"); b.type="button";
    b.addEventListener("click",()=>perform(async()=>{
      if(confirmText&&!window.confirm(confirmText)) return null;
      const body=await api(action,{confirm:action,id:row.id,...extra});
      return body.cancelled?"Действие отменено.":body.tool_count!==undefined?("Опубликовано инструментов: "+body.tool_count):body.file_count!==undefined?("Подключено файлов Skill: "+body.file_count):"Действие завершено.";
    },action==="authorize-start"?"Подготавливаю ссылку авторизации…": "Выполняю "+label+"…"));
    parent.append(b);return b;
  }
  function render(rows) {
    const list=$("external-list"); list.replaceChildren();
    if(!rows.length)list.append(elem("p","Подключений пока нет. Добавь первый MCP выше.","small-meta"));
    for(const row of rows) {
      const card=elem("article",undefined,"connect-step");
      const local=row.transport==="stdio";
      card.append(elem("h2",row.alias),elem("p",local?row.program:row.endpoint,"external-url"));
      const auth=row.authorization||{}, ready=!!auth.token_present&&!auth.pending&&!auth.unavailable;
      const status=!row.enabled?"Отключён":local&&!row.launch_verified?"Программа изменилась или недоступна":local&&!ready?"Нужны переменные окружения":local?"Локальный запуск проверен":auth.pending?"Требуется проверка предыдущей операции: "+auth.pending:auth.unavailable?"Хранилище недоступно":ready?"Авторизация сохранена":"Не авторизован";
      card.append(elem("p",(local?"STDIO":row.auth)+" · "+status+" · инструментов: "+row.tools.length,"small-meta"));
      const buttons=elem("div",undefined,"quick-actions");
      const flow=flows[row.id], active=flow&&["starting","browser","cancelling"].includes(flow.state);
      if(active){
        card.append(elem("p",flow.state==="starting"?"Подготавливаю авторизацию…":flow.state==="cancelling"?"Отменяю…":"Войди в аккаунт и разреши доступ."));
        if(flow.url&&flow.state==="browser"){
          const link=elem("a","Открыть страницу авторизации","button primary");
          link.href=flow.url;link.target="_blank";link.rel="noopener noreferrer";
          buttons.append(link);
        }
        if(flow.state!=="cancelling")actionButton(buttons,"Отменить авторизацию","authorize-cancel",row);
        card.append(buttons);list.append(card);continue;
      }
      if(flow&&flow.error)card.append(elem("p",messages[flow.error]||flow.error,"small-meta"));
      if(row.auth==="oauth"&&row.enabled&&!auth.pending)actionButton(buttons,ready?"Переподключить":"Подключить / авторизовать","authorize-start",row);
      if(["bearer","api_key"].includes(row.auth)&&row.enabled)actionButton(buttons,"Ввести / заменить ключ","secret",row);
      if(row.enabled&&(!local||row.launch_verified)&&(ready||(!local&&row.auth==="none")))actionButton(buttons,"Обновить и опубликовать инструменты","refresh",row);
      if(local&&row.enabled)for(const name of row.env_names||[])actionButton(buttons,"Ввести "+name,"set-stdio-env",row,{name});
      if(local&&!row.launch_verified){
        card.append(elem("p","Проверь новую версию программы. После подтверждения снова опубликуй инструменты.","small-meta"));
        actionButton(buttons,"Подтвердить обновлённую программу","review-stdio",row,{},"Проверил обновлённые файлы и разрешаю запуск этой версии?");
      }
      actionButton(buttons,row.enabled?"Отключить":"Включить",row.enabled?"disable":"enable",row);
      if(row.auth==="oauth"&&auth.token_present&&!auth.pending)actionButton(buttons,"Отозвать OAuth","revoke",row,{},"Отозвать токены на сервере провайдера?");
      if(row.auth==="oauth"&&(auth.pending||auth.client_enrolled||auth.token_present))actionButton(buttons,"Сбросить локальную авторизацию","forget",row,{},"Локальный сброс не отзывает доступ у провайдера. Удалить сохранённые данные?");
      actionButton(buttons,"Удалить MCP","remove",row,{},"Удалить подключение и локальные данные? Это не отзывает токены на сервере провайдера.");
      card.append(buttons);
      if(row.auth==="oauth"&&row.enabled&&!auth.client_enrolled&&(!auth.pending||auth.pending==="registration")) {
        const d=elem("details");d.append(elem("summary","У меня есть собственный OAuth Client ID"));
        const input=elem("input");input.placeholder="Client ID, выданный для BLAZAR";input.autocomplete="off";
        const method=elem("select");
        for(const [value,title] of [["none","Публичный клиент · без секрета"],["client_secret_basic","Client secret · Basic"],["client_secret_post","Client secret · POST"]]){
          const option=elem("option",title);option.value=value;method.append(option);
        }
        const b=elem("button","Сохранить собственный Client ID","button secondary");
        b.addEventListener("click",()=>perform(async()=>{
          if(!window.confirm("Это Client ID, официально выданный для BLAZAR? Не используй идентификатор другого приложения."))return null;
          const r=await api("enroll-client",{confirm:"enroll-client",id:row.id,client_id:input.value,auth_method:method.value});
          return r.cancelled?"Действие отменено.":"Client ID сохранён.";
        }));
        d.append(input,method,b);card.append(d);
      }
      const skill=elem("details");skill.append(elem("summary","Skill · файлов: "+(row.skill_files||0)));
      const path=elem("input");path.placeholder="Полный путь к папке с SKILL.md";path.autocomplete="off";
      const attach=elem("button","Подключить полный Skill","button secondary");
      attach.addEventListener("click",()=>perform(async()=>{const r=await api("attach-skill",{confirm:"attach-skill",id:row.id,path:path.value});return "Подключено файлов: "+r.file_count;}));
      skill.append(path,attach);card.append(skill);
      if(row.tools.length) {
        const details=elem("details");details.append(elem("summary","Инструменты ("+row.tools.length+")"));
        const ul=elem("ul");for(const t of row.tools)ul.append(elem("li",t.name));
        details.append(ul);card.append(details);
      }
      list.append(card);
    }
  }
  async function load() {
    const response=await fetch("/api/external/state",{credentials:"same-origin",cache:"no-store"});
    const state=await response.json();if(!response.ok)throw new Error(state.error||"Не удалось прочитать подключения");
    csrf=state.csrf;configured=state.configured;flows=state.flows||{};
    cuAvailable=!!state.computer_use_available;cuEnrolled=state.connections.some(c=>c.alias==="cu");
    render(state.connections);
    if(Object.values(flows).some(f=>["starting","browser","cancelling"].includes(f.state)))schedulePoll();
    return !configured?"Сначала сохрани настройки Portable.":!state.vault?"Хранилище OAuth/ключей недоступно. MCP без авторизации доступны.":"Хранилище: "+state.vault+".";
  }
  function schedulePoll(){
    if(polling)return;polling=true;
    setTimeout(async()=>{
      polling=false;
      if(busy){schedulePoll();return;}
      try{await load();sync();}catch(e){message(e.message,true);}
    },1000);
  }
  async function perform(fn,pending="Выполняю операцию…") {
    if(busy)return; busy=true;sync();message(pending);
    try {const result=await fn();const status=await load();message(result||status);}
    catch(e){try{await load();}catch(_){} message(e.message,true);}
    finally{busy=false;sync();}
  }
  $("ext-url").addEventListener("input",()=>{discovered=false;$("ext-details").classList.add("hidden");$("ext-offer").textContent="Проверь OAuth для нового URL.";sync();});
  $("ext-auth").addEventListener("change",sync);
  $("ext-transport").addEventListener("change",sync);
  $("ext-discover").addEventListener("click",()=>perform(async()=>{
    const url=$("ext-url").value.trim();
    const r=await api("discover",{endpoint:url});
    $("ext-issuer").value=r.issuer;$("ext-prm").value=r.resource_metadata;$("ext-asm").value=r.authorization_metadata;$("ext-scopes").value=r.scopes.join(" ");
    $("ext-offer").textContent="Сервер авторизации: "+r.issuer+". "+(r.dcr_advertised?"Регистрация заявлена сервером.":"Нужен собственный OAuth Client ID.");
    $("ext-details").classList.remove("hidden");discovered=true;offerUrl=url;
    return "OAuth обнаружен. Проверь разрешения и нажми «Добавить MCP».";
  },"Проверяю OAuth…"));
  $("cu-prepare").addEventListener("click",()=>perform(async()=>{
    if(!window.confirm("Скачать и подготовить Computer Use 0.9.1 в папке этого профиля? Доступ к рабочему столу пока не предоставляется. / Prepare the pinned component for this profile? No desktop access is granted yet."))return null;
    const r=await api("prepare-computer-use",{confirm:"prepare-computer-use"});
    const d=r.descriptor;
    $("ext-transport").value="stdio";
    $("ext-alias").value=d.alias;
    $("ext-program").value=d.program;
    $("ext-argv").value=JSON.stringify(d.argv);
    $("ext-cwd").value=d.cwd;
    $("ext-review-files").value=d.review_files.join("\n");
    $("ext-env-names").value="";
    sync();
    $("ext-add").scrollIntoView({block:"center"});
    return "Computer Use подготовлен. Нажми «Добавить MCP», затем «Обновить и опубликовать инструменты». / Prepared. Add MCP, then refresh and publish its tools.";
  },"Скачиваю и проверяю закреплённые зависимости / Preparing pinned dependencies…"));
  $("ext-add").addEventListener("click",()=>perform(async()=>{
    if($("ext-transport").value==="stdio"){
      const argv=JSON.parse($("ext-argv").value);
      if(!Array.isArray(argv)||!argv.every(x=>typeof x==="string"))throw new Error("Аргументы должны быть JSON-массивом строк.");
      if(!window.confirm("Разрешить указанной программе выполняться с правами твоего пользователя?"))return null;
      const lines=id=>$(id).value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
      await api("add-stdio",{confirm:"add-stdio",alias:$("ext-alias").value.trim(),
        program:$("ext-program").value.trim(),argv,cwd:$("ext-cwd").value.trim(),
        review_files:lines("ext-review-files"),env_names:lines("ext-env-names")});
      return "Локальный MCP добавлен. Введи необходимые ключи, затем опубликуй инструменты.";
    }
    const endpoint=$("ext-url").value.trim(),auth=$("ext-auth").value;
    const body={confirm:"add",alias:$("ext-alias").value.trim(),endpoint,auth};
    if(auth==="oauth"){
      if(!discovered||endpoint!==offerUrl)throw new Error("Сначала проверь OAuth.");
      Object.assign(body,{issuer:$("ext-issuer").value.trim(),resource_metadata:$("ext-prm").value.trim(),authorization_metadata:$("ext-asm").value.trim(),scopes:$("ext-scopes").value.trim().split(/\s+/).filter(Boolean),callback_port:Number($("ext-port").value)});
    }
    if(auth==="api_key")body.header=$("ext-header").value.trim();
    await api("add",body);return "MCP добавлен. Теперь подключи и опубликуй его инструменты.";
  }));
  perform(load,"Читаю подключения…");
})();
