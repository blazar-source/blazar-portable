"use strict";
/*
 * BLAZAR Sprint 4G — Playwright Chromium Browser Worker
 * Separate localhost-only, challenge-authenticated owned child process.
 * No CDP attachment, no personal Chrome profile, no arbitrary evaluate/upload.
 */
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const network = require("./worker_network.cjs");
const profiles = require("./profile_policy.cjs");
const uploads = require("./upload_grants.cjs");
const {chromium} = require("playwright-core");
const {createWorkerAuth} = require("./worker_auth.cjs");

// An inherited variable alone must never widen production network policy.
const TEST = process.argv.includes("--test-profile") && process.env.BLAZAR_BROWSER_TEST_MODE === "1";
const PORT = Number(process.env.BLAZAR_BROWSER_PORT || 7400);
const CAPTURE_DIR = path.resolve(process.env.BLAZAR_BROWSER_CAPTURE_DIR || path.join(__dirname, "captures"));
const CHROME = process.env.BLAZAR_BROWSER_EXECUTABLE || "";
const VERSION = "0.4.3";
const UPLOAD_ROOT=process.env.BLAZAR_BROWSER_UPLOAD_ROOT || "";
const PROFILE_ROOT=process.env.BLAZAR_BROWSER_PROFILE_ROOT || "";
const profileReservations=new Set();
const MAX_SESSIONS = 2;
const MAX_BODY = 20_000;
const MAX_TEXT = 48_000;
const DEFAULT_TTL_MINUTES = 15;
const MAX_TTL_MINUTES = 1440;
const DEFAULT_ACTION_TIMEOUT_MS = 10_000;
const MAX_ACTION_TIMEOUT_MS = 120_000;
function boundedInt(value, fallback, min, max, name) {
  if (value == null) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) fail("invalid " + name);
  return value;
}
function sessionOptions(body) {
  const mode = body.mode == null ? "headless" : body.mode;
  if (mode !== "headless" && mode !== "headed") fail("invalid browser mode");
  if(body.stream_uploads!=null&&typeof body.stream_uploads!=="boolean")fail("invalid stream_uploads");
  return {
    mode,streamUploads:body.stream_uploads===true,
    ttlMs: boundedInt(body.ttl_minutes, DEFAULT_TTL_MINUTES, 1, MAX_TTL_MINUTES, "ttl_minutes") * 60_000,
    actionTimeout: boundedInt(body.action_timeout_ms, DEFAULT_ACTION_TIMEOUT_MS, 1000, MAX_ACTION_TIMEOUT_MS, "action_timeout_ms"),
  };
}
const sessions = new Map();
// Includes pending starts and closing contexts, not just published ready sessions.
// A Map entry is reserved synchronously before the first await and deleted once.
const sessionSlots = new Map();
const allowedActions = new Set(["click","fill","hover","press","check","uncheck","select",
  "double_click","right_click","scroll","focus","clear","wait_for","back","forward","reload",
  "tab_list","tab_new","tab_switch","tab_close","tab_wait","read_text","read_attribute","upload_granted"]);
const keyRegex = /^(Enter|Tab|Escape|Backspace|Delete|Space|ArrowDown|ArrowUp|ArrowLeft|ArrowRight|Control\+a)$/;
const browsers = new Map();
const browserLaunches = new Map();
const browserProxies = new Set();
let workerStopping = false;
let workerShutdown = null;

function fail(message) {
  const e = new Error(message);
  e.isPolicy = true;
  throw e;
}
function checkDomain(host) {
  return network.checkDomain(host, TEST);
}
function normalizeUrl(value) {
  const target=network.normalizeUrl(value, TEST);
  if(network.ownerAuthHost(target.host))fail("Google sign-in requires owner-operated native browser");
  return target;
}
function session(id) {
  if (typeof id !== "string" || !/^s4g-[a-f0-9]{24}$/.test(id)) fail("invalid session id");
  const s = sessions.get(id);
  if (!s) fail("session not found");
  s.lastUsed = Date.now();
  return s;
}
function send(res, status, payload) {
  const bytes = Buffer.from(JSON.stringify(payload), "utf8");
  const authentication = res.blazarNonce ? workerAuth.signResponse(res.blazarNonce, status, bytes) : {};
  res.writeHead(status, {"Content-Type":"application/json; charset=utf-8",
                         "Content-Length":bytes.length, "Cache-Control":"no-store", ...authentication});
  res.end(bytes);
}
function hostAllowed(url, hosts, testOrigin = null) {
  try {
    const u = new URL(url);
    if (u.protocol === "data:" || u.protocol === "blob:") return true;
    const norm = normalizeUrl(u.href);
    if (norm.protocol === "http:" && norm.origin !== testOrigin) return false;
    return hosts === null || hosts.includes(norm.host);
  } catch(_) { return false; }
}
function visibleUrl(value){
  try{const u=new URL(value);return (u.protocol==="https:"||u.protocol==="http:")?u.origin+u.pathname:"non-web-page";}catch(_){return "unknown";}
}
function textCap(value) {
  return String(value ?? "").slice(0, MAX_TEXT);
}
async function launch(mode) {
  const existing = browsers.get(mode);
  if (existing && existing.isConnected()) return existing;
  if (browserLaunches.has(mode)) return browserLaunches.get(mode);
  const pending = (async () => {
    // Background/default browser traffic has no allowlist. Each actual browsing
    // context receives its own proxy; neither layer has a DIRECT fallback.
    const defaultProxy = await network.createEgressProxy({hosts: []});
    browserProxies.add(defaultProxy);
    let launched;
    try {
      launched = await chromium.launch({
        executablePath: CHROME, headless: mode === "headless", chromiumSandbox: true,
        proxy: {server: defaultProxy.server, bypass: defaultProxy.bypass},
        args: ["--no-first-run", "--disable-background-networking",
          "--proxy-bypass-list=<-loopback>", "--disable-quic", "--disable-http2",
          "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"],
        timeout: 15_000,
      });
      browsers.set(mode, launched);
      launched.on("disconnected", () => {
        if (browsers.get(mode) === launched) browsers.delete(mode);
        // A stale browser event must never clear another browser's sessions.
        for (const [id, s] of sessionSlots) {
          if (s.browser === launched) cleanupSession(id).catch(() => {});
        }
        defaultProxy.close().catch(() => {}).finally(() => browserProxies.delete(defaultProxy));
      });
      return launched;
    } catch (error) {
      await defaultProxy.close();
      browserProxies.delete(defaultProxy);
      throw error;
    }
  })().finally(() => {browserLaunches.delete(mode);});
  browserLaunches.set(mode, pending);
  return pending;
}
async function cleanupSession(id) {
  const s = sessionSlots.get(id);
  if (!s) return;
  if (s.cleanupPromise) return s.cleanupPromise;
  s.closed = true;
  sessions.delete(id);
  // Defer execution until cleanupPromise is assigned: context.close can emit a
  // synchronous close event. Capacity stays reserved until resources are closed.
  s.cleanupPromise = Promise.resolve().then(async () => {
    await s.acquisitionDone;
    const context = s.context || await Promise.resolve(s.contextPromise).catch(() => null);
    let closed=false;
    try { if (context) await context.close(); closed=true; } catch (_) {}
    // A failed launch may have spawned Chrome; keep the lease if uncertain.
    if(s.profileLease && closed && (context || !s.contextPromise)) {
      try{s.profileLease.release();}catch(_){}
    }
    if(closed) for(const upload of s.selectedUploads) upload.release();
    try { if (s.proxy) await s.proxy.close(); } catch (_) {}
  }).finally(() => {
    sessionSlots.delete(id);
    if(s.profile) profileReservations.delete(s.profile.name);
  });
  return s.cleanupPromise;
}
function shutdownOwnedResources() {
  if (workerShutdown) return workerShutdown;
  workerStopping = true;
  workerShutdown = (async () => {
    // Pending starts retain their reservation until acquisition finishes. Mark
    // each closed now, then await its resource release before browser shutdown.
    await Promise.all([...sessionSlots.keys()].map(id => cleanupSession(id)));
    await Promise.allSettled([...browserLaunches.values()]);
    await Promise.allSettled([...browsers.values()].map(b => b.close()));
    browsers.clear();
    await Promise.all([...browserProxies].map(proxy => proxy.close().catch(() => {})));
    browserProxies.clear();
  })();
  return workerShutdown;
}
// Return fixed diagnostic stages and recognized Chromium errors only.
// Raw Playwright exceptions may contain private paths or URLs.
function browserStartFailure(stage, error) {
  const message=String(error?.message || "");
  const networkCodes=["ERR_TUNNEL_CONNECTION_FAILED","ERR_PROXY_CONNECTION_FAILED",
    "ERR_NAME_NOT_RESOLVED","ERR_CONNECTION_RESET","ERR_CONNECTION_REFUSED",
    "ERR_CONNECTION_TIMED_OUT","ERR_TIMED_OUT","ERR_CERT_AUTHORITY_INVALID",
    "ERR_CERT_COMMON_NAME_INVALID","ERR_CERT_DATE_INVALID","ERR_SSL_PROTOCOL_ERROR",
    "ERR_BLOCKED_BY_CLIENT","ERR_CONNECTION_CLOSED","ERR_NETWORK_CHANGED",
    "ERR_INTERNET_DISCONNECTED","ERR_ABORTED","ERR_HTTP2_PROTOCOL_ERROR"];
  const known=networkCodes.find(code=>message.includes("net::"+code));
  const reason=known || (error?.name==="TimeoutError" ? "timeout" :
    message.includes("Target page, context or browser has been closed") ? "browser_closed" :
    /access is denied|permission denied/i.test(message) ? "access_denied" : "operation_failed");
  fail("browser start failed: "+stage+" ("+reason+")");
}
async function start(body) {
  const trace={stage:"request_validation"};
  try { return await startSession(body,trace); }
  catch(error) {
    if(error?.isPolicy) throw error;
    browserStartFailure(trace.stage,error);
  }
}
async function startSession(body,trace) {
  if (workerStopping) fail("browser worker stopping");
  if (sessionSlots.size >= MAX_SESSIONS) fail("browser session limit reached");
  const options = sessionOptions(body);
  const target = normalizeUrl(body.url);
  const additional = body.allowed_hosts == null ? [] : body.allowed_hosts;
  if (!Array.isArray(additional) || additional.length > 3) fail("at most three additional domains");
  const hosts = [target.host];
  for (const raw of additional) {
    const h=checkDomain(raw);
    if (!hosts.includes(h)) hosts.push(h);
  }
  let profile=null;
  if(body.profile != null){
    if(options.mode!=="headed" && !TEST) fail("persistent workspaces require headed mode");
    trace.stage="profile_validation";
    profile=profiles.profile(PROFILE_ROOT,body.profile,target,additional,TEST);
    if(profileReservations.has(profile.name)) fail("workspace profile already in use");
  }
  const effectiveHosts=profile?profile.hosts:hosts;
  if(options.streamUploads&&(!Array.isArray(effectiveHosts)||!effectiveHosts.length)&&profile?.scope!=="public_https")fail("stream uploads require exact permitted hosts or an owner-approved public workspace");
  const id = "s4g-" + crypto.randomBytes(12).toString("hex");
  const testOrigin = TEST && target.protocol === "http:" ? target.origin : null;
  const s = {id, hosts:effectiveHosts, testOrigin, lastUsed: Date.now(), closed: false, ...options, profile, tabs: new Map(), activeCalls:0, selectedUploads:[]};
  s.acquisitionDone = new Promise(resolve => {s.finishAcquisition = resolve;});
  sessionSlots.set(id, s);
  if(profile) profileReservations.add(profile.name);
  try {
    trace.stage="profile_lease";
    if(profile)s.profileLease=profiles.acquire(profile.data);
    trace.stage="egress_proxy";
    s.proxy = await network.createEgressProxy({hosts:effectiveHosts, testProfile: TEST, testOrigin});
    if (s.closed) fail("browser session closed");
    const contextOptions={
      acceptDownloads:false,serviceWorkers:"block",
      permissions:[],viewport:{width:1280,height:800},
      proxy:{server:s.proxy.server,bypass:s.proxy.bypass},
    };
    trace.stage="chromium_launch";
    if(profile){
      // A dedicated process through Playwright's private transport, never personal Chrome.
      s.contextPromise=chromium.launchPersistentContext(profile.data,{
        ...contextOptions,executablePath:CHROME,headless:s.mode==="headless",
        chromiumSandbox:true,timeout:15_000,
        args:["--no-first-run","--disable-background-networking","--disable-sync",
          "--proxy-bypass-list=<-loopback>","--disable-quic","--disable-http2",
          "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"]
      });
    } else {
      s.browser=await launch(s.mode);
      if(s.closed||!s.browser.isConnected()) fail("browser session closed");
      s.contextPromise=s.browser.newContext(contextOptions);
    }
    const context = s.context = await s.contextPromise;
    s.finishAcquisition();
    if (s.closed) fail("browser session closed");
    trace.stage="context_setup";
    context.on("close", () => cleanupSession(id).catch(() => {}));
    context.setDefaultTimeout(s.actionTimeout);
    // Routing is defense in depth. Redirect requests are enforced at the actual
    // proxy connection even when Playwright does not dispatch a second route.
    // Large file streaming avoids CDP request-body interception. Egress remains
    // mandatory through the DNS-pinned public-address proxy; no private network access.
    if(!s.streamUploads) await context.route("**/*", async route => {
      if (hostAllowed(route.request().url(), effectiveHosts, testOrigin)) {
        await route.continue().catch(() => {});
      } else {
        await route.abort("blockedbyclient").catch(() => {});
      }
    });
    // Pinned Playwright supports this. Fail closed rather than silently allowing WS.
    if (typeof context.routeWebSocket !== "function") fail("WebSocket blocking unavailable");
    await context.routeWebSocket("**/*", ws => ws.close());
    const restored=profile?context.pages():[];
    context.on("page", page => registerTab(s, page));
    trace.stage="new_page";
    const page = s.page = await context.newPage();
    registerTab(s, page);
    for(const previous of restored) await previous.close().catch(()=>{});
    trace.stage="https_navigation";
    await page.goto(target.url,{waitUntil:"domcontentloaded",timeout:Math.max(20_000,s.actionTimeout)});
    if (!hostAllowed(page.url(), effectiveHosts, testOrigin)) fail("navigation destination denied");
    trace.stage="page_ready";
    const title = textCap(await page.title());
    if (s.closed) fail("browser session closed");
    sessions.set(id, s);
    return {session_id:id,hosts:effectiveHosts,profile:profile?profile.name:null,url:visibleUrl(page.url()),title,mode:s.mode,stream_uploads:s.streamUploads,ttl_minutes:s.ttlMs/60_000,action_timeout_ms:s.actionTimeout};
  } catch(e) {
    s.finishAcquisition();
    await cleanupSession(id);
    throw e;
  }
}
function registerTab(s, page) {
  for (const [id, item] of s.tabs) if (item === page) return id;
  if(s.tabs.size>=10){ page.close().catch(()=>{}); return null; }
  const id = crypto.randomBytes(8).toString("hex");
  s.tabs.set(id, page);
  page.on("dialog", dialog => dialog.dismiss().catch(() => {}));
  page.on("close", () => {
    s.tabs.delete(id);
    if (s.page === page) s.page = [...s.tabs.values()].find(p => !p.isClosed()) || null;
  });
  return id;
}
function activePage(s) {
  if (!s.page || s.page.isClosed()) fail("no active tab; use tab_new");
  if (!hostAllowed(s.page.url(), s.hosts, s.testOrigin)) fail("active tab outside permitted domains");
  return s.page;
}
async function tabAction(s, body) {
  const kind = body.action;
  if(kind==="tab_wait"){
    const target=normalizeUrl(body.value);
    const origin=new URL(target.url).origin;
    if(!hostAllowed(target.url,s.hosts,s.testOrigin))fail("domain denied in session");
    const timeout=boundedInt(body.timeout_ms,s.actionTimeout,1000,MAX_ACTION_TIMEOUT_MS,"timeout_ms");
    const deadline=Date.now()+timeout;
    while(Date.now()<deadline){
      if(s.closed)fail("browser session closed");
      for(const [id,p] of s.tabs){
        if(p!==s.page&&!p.isClosed()&&hostAllowed(p.url(),s.hosts,s.testOrigin)&&new URL(p.url()).origin===origin)
          return {session_id:s.id,action:kind,tab_id:id,url:visibleUrl(p.url())};
      }
      await new Promise(resolve=>setTimeout(resolve,100));
    }
    fail("matching popup not found");
  }
  if (kind === "tab_list") {
    return {session_id:s.id, action:kind, tabs:[...s.tabs].map(([id,p]) => ({
      tab_id:id, active:p===s.page,
      url:hostAllowed(p.url(),s.hosts,s.testOrigin) ? visibleUrl(p.url()) : "pending-or-denied"
    }))};
  }
  if (kind === "tab_new") {
    const target = normalizeUrl(body.value);
    if (!hostAllowed(target.url,s.hosts,s.testOrigin)) fail("domain denied in session");
    if (s.tabs.size >= 10) fail("tab limit reached");
    const page = await s.context.newPage();
    const id = registerTab(s,page);
    try {
      await page.goto(target.url,{waitUntil:"domcontentloaded",timeout:Math.max(20_000,s.actionTimeout)});
      if (!hostAllowed(page.url(),s.hosts,s.testOrigin)) fail("navigation destination denied");
      s.page=page;
      return {session_id:s.id,action:kind,tab_id:id,url:visibleUrl(page.url())};
    } catch (error) { await page.close().catch(()=>{}); throw error; }
  }
  const page=s.tabs.get(body.value);
  if(!page || page.isClosed()) fail("tab not found");
  if(kind==="tab_switch") {
    if(!hostAllowed(page.url(),s.hosts,s.testOrigin)) fail("tab outside permitted domains");
    s.page=page;
    await page.bringToFront();
  } else await page.close();
  return {session_id:s.id,action:kind,tab_id:body.value};
}
async function navigate(body) {
  const s = session(body.session_id);
  activePage(s);
  const target=normalizeUrl(body.url);
  if(!hostAllowed(target.url, s.hosts, s.testOrigin)) fail("domain denied in session");
  await s.page.goto(target.url,{waitUntil:"domcontentloaded",timeout:Math.max(20_000,s.actionTimeout)});
  if(!hostAllowed(s.page.url(), s.hosts, s.testOrigin)) fail("navigation destination denied");
  return {session_id:s.id,url:visibleUrl(s.page.url()),title:textCap(await s.page.title())};
}
async function snapshot(body) {
  const s = session(body.session_id);
  const page=activePage(s);
  const title=textCap(await page.title());
  const url=visibleUrl(page.url());
  let accessibility="";
  try {accessibility = await page.locator("body").ariaSnapshot({timeout:8000});}
  catch(e) {accessibility="accessibility snapshot unavailable: " + String(e).slice(0,100);}
  const text=textCap(await page.locator("body").innerText({timeout:8000}).catch(()=> ""));
  return {session_id:s.id,url,title,accessibility:textCap(accessibility),text};
}
async function action(body) {
  const s = session(body.session_id);
  const kind=body.action;
  if (!allowedActions.has(kind)) fail("unsupported action");
  if (kind.startsWith("tab_")) return tabAction(s,body);
  if(kind==="upload_granted"){
    const page=activePage(s);
    if(typeof body.selector!=="string"||!/^#[A-Za-z][A-Za-z0-9_-]{0,79}$/.test(body.selector))fail("upload requires an exact file-input ID selector");
    const tab=[...s.tabs].find(([,p])=>p===page);
    if(!tab)fail("active tab not registered");
    const origin=new URL(page.url()).origin;
    const timeout=boundedInt(body.timeout_ms,s.actionTimeout,1000,MAX_ACTION_TIMEOUT_MS,"timeout_ms");
    const loc=page.locator(body.selector);
    if(await loc.count()!==1)fail("upload input not unique");
    const el=await loc.elementHandle({timeout});
    if(!el)fail("upload input not found");
    try{
      if(await el.getAttribute("type")!=="file"||await el.ownerFrame()!==page.mainFrame())fail("upload requires main-frame file input");
      if(new URL(page.url()).origin!==origin||s.page!==page||s.closed)fail("upload destination changed");
      const payload=uploads.consume(UPLOAD_ROOT,body.value,{session_id:s.id,tab_id:tab[0],origin,selector:body.selector},s.streamUploads?uploads.MAX_BYTES:128*1024*1024);
      s.selectedUploads.push(payload);
      if(new URL(page.url()).origin!==origin||s.page!==page||s.closed)fail("upload destination changed; grant consumed");
      // Local Playwright uses an on-disk file path instead of a serialized buffer.
      await el.setInputFiles(payload.file,{timeout});
      return {session_id:s.id,action:kind,tab_id:tab[0],origin,name:payload.name,bytes:payload.bytes,sha256:payload.sha256,grant_consumed:true,transfer_status:"selected; verify site completion"};
    }finally{await el.dispose().catch(()=>{});}
  }
  const page=activePage(s);
  const timeout = boundedInt(body.timeout_ms, s.actionTimeout, 1000, MAX_ACTION_TIMEOUT_MS, "timeout_ms");
  if (kind==="back" || kind==="forward" || kind==="reload") {
    const method = {back:"goBack",forward:"goForward",reload:"reload"}[kind];
    await page[method]({waitUntil:"domcontentloaded",timeout});
    activePage(s);
  } else if(kind === "press"){
    if(!keyRegex.test(body.value||"")) fail("key denied");
    await s.page.keyboard.press(body.value);
  } else {
    if(typeof body.selector!=="string" || body.selector.length<1 ||
       body.selector.length>200 || /[\x00-\x1f]/.test(body.selector)) fail("invalid selector");
    const loc=page.locator(body.selector).first();
    if(kind==="fill"){
      if(typeof body.value!=="string" || body.value.length>2000) fail("fill value denied");
      await loc.fill(body.value,{timeout});
    } else if(kind==="click"){
      await loc.click({timeout});
    } else if(kind==="hover"){
      await loc.hover({timeout});
    } else if(kind==="check"){
      await loc.check({timeout});
    } else if(kind==="uncheck"){
      await loc.uncheck({timeout});
    } else if(kind==="double_click"){
      await loc.dblclick({timeout});
    } else if(kind==="right_click"){
      await loc.click({button:"right",timeout});
    } else if(kind==="scroll"){
      await loc.scrollIntoViewIfNeeded({timeout});
    } else if(kind==="focus"){
      await loc.focus({timeout});
    } else if(kind==="clear"){
      await loc.fill("",{timeout});
    } else if(kind==="wait_for"){
      await loc.waitFor({state:"visible",timeout});
    } else if(kind==="read_text"){
      return {session_id:s.id,action:kind,text:textCap(await loc.innerText({timeout}))};
    } else if(kind==="read_attribute"){
      const permitted=new Set(["role","aria-label","alt","title","placeholder"]);
      if(!permitted.has(body.value)) fail("attribute denied");
      return {session_id:s.id,action:kind,text:textCap(await loc.getAttribute(body.value,{timeout}))};
    } else if(kind==="select"){
      if(typeof body.value!=="string" || body.value.length>150) fail("select value denied");
      await loc.selectOption(body.value,{timeout});
    }
  }
  return {session_id:s.id,action:kind,url:visibleUrl(s.page.url())};
}
async function screenshot(body){
  const s=session(body.session_id);
  activePage(s);
  fs.mkdirSync(CAPTURE_DIR,{recursive:true});
  const name=s.id+"-"+crypto.randomBytes(4).toString("hex")+".png";
  const target=path.join(CAPTURE_DIR,name);
  const buffer=await s.page.screenshot({path:target,type:"png",timeout:15_000,
                                        animations:"disabled"});
  if(buffer.length>15_000_000){
    try{fs.unlinkSync(target)}catch(_){}
    fail("screenshot too large");
  }
  return {session_id:s.id,path:target,sha256:crypto.createHash("sha256").update(buffer).digest("hex"),bytes:buffer.length};
}
async function close(body){
  const s=session(body.session_id);
  await cleanupSession(s.id);
  return {closed:s.id};
}
async function handle(req,res){
  const declared=Number(req.headers["content-length"]||0);
  if(!Number.isInteger(declared) || declared<0 || declared>MAX_BODY){
    return send(res,413,{ok:false,error:"request too large"});
  }
  const chunks=[];
  let size=0;
  for await (const chunk of req){
    size+=chunk.length;
    if(size>MAX_BODY)return send(res,413,{ok:false,error:"request too large"});
    chunks.push(chunk);
  }
  const rawBody=Buffer.concat(chunks);
  const authentication=workerAuth.verifyRequest(req,rawBody);
  if(!authentication.ok){
    return send(res,401,{ok:false,error:"unauthorized"});
  }
  // Only an authenticated, never-before-used request nonce can sign a reply.
  res.blazarNonce=authentication.nonce;
  if(req.method==="GET" && req.url==="/health"){
    return send(res,200,{ok:true,worker:"blazar-browser",version:VERSION,executable_path:CHROME,sessions:sessions.size});
  }
  if(req.method==="GET" && req.url==="/browser/sessions"){
    return send(res,200,{ok:true,sessions:[...sessions.values()].map(s=>({
      session_id:s.id,hosts:s.hosts,profile:s.profile?s.profile.name:null,last_used:s.lastUsed,mode:s.mode,ttl_minutes:s.ttlMs/60_000,tab_count:s.tabs.size
    }))});
  }
  if(req.method==="POST" && req.url==="/browser/shutdown"){
    await shutdownOwnedResources();
    send(res,200,{ok:true,shutdown:true});
    server.close(()=>process.exit(0));
    return;
  }
  const handlers={
    "/browser/start":start,
    "/browser/navigate":navigate,
    "/browser/snapshot":snapshot,
    "/browser/action":action,
    "/browser/screenshot":screenshot,
    "/browser/close":close
  };
  if(req.method!=="POST" || !handlers[req.url])return send(res,404,{ok:false,error:"unknown route"});
  let body={};
  try {
    body=JSON.parse(rawBody.toString("utf8"));
    if(body===null || typeof body!=="object" || Array.isArray(body))throw new Error("object required");
  }catch(_){return send(res,400,{ok:false,error:"invalid JSON object"});}
  const active = typeof body.session_id === "string" ? sessions.get(body.session_id) : null;
  if(active) active.activeCalls++;
  try {
    const data=await handlers[req.url](body);
    return send(res,200,{ok:true,data});
  } catch(e){
    const msg=e&&e.isPolicy ? e.message : "browser operation failed; inspect owner-visible browser or use native sign-in mode";
    return send(res,200,{ok:false,error:msg});
  } finally {
    if(active){ active.activeCalls--; active.lastUsed=Date.now(); }
  }
}
let workerAuth;
try {workerAuth=createWorkerAuth({key:process.env.BLAZAR_BROWSER_KEY || ""});}
catch(_){process.stderr.write("missing or invalid ephemeral browser key\n");process.exit(3);}
// Keep the key in this worker only; Chromium and later children must not inherit it.
delete process.env.BLAZAR_BROWSER_KEY;
if(!CHROME || !path.isAbsolute(CHROME)){process.stderr.write("missing explicit browser executable\n");process.exit(3);}
const server=http.createServer((req,res)=>{handle(req,res).catch(()=>send(res,500,{ok:false,error:"worker error"}));});
server.listen(PORT,"127.0.0.1",()=>{
  const address=server.address();
  process.stdout.write(JSON.stringify({ready:true,port:address.port,version:VERSION})+"\n");
});
setInterval(()=>{
  const now=Date.now();
  for(const [id,s] of sessions){
    if(!s.activeCalls && now-s.lastUsed>s.ttlMs)cleanupSession(id).catch(()=>{});
  }
},60_000).unref();
process.on("SIGTERM",()=>{
  // Close only resources created by this worker, never another PID or listener.
  shutdownOwnedResources().finally(()=>{
    server.close();
    server.closeIdleConnections();
  }).catch(()=>{});
});

