"use strict";
const HOST="com.blazar.chrome_bridge";
const ORIGINS=["https://*/*"];
const MAX_UPLOAD=128*1024*1024;
const CHUNK=128*1024;
const TRANSFER_ID=/^[0-9a-f]{32}$/;
const DOWNLOAD_NAME=/^payload\.(?:png|jpg|jpeg|webp|gif|bmp|tiff|avif|mp4|mov|webm|mkv|wav|mp3|ogg|flac|aac|m4a|pdf|txt|glb|gltf|obj|fbx|stl|zip)$/;
const AUTH_HOSTS=new Set(["accounts.google.com","login.microsoftonline.com","login.live.com","appleid.apple.com","id.apple.com"]);
function target(raw){
  if(typeof raw!=="string"||raw.length>2048)throw Error("Invalid URL");
  const u=new URL(raw),h=u.hostname.toLowerCase().replace(/\.$/,"");
  if(u.protocol!=="https:"||u.port||u.username||u.password||!h.includes(".")||/^[\d.]+$/.test(h)||h.includes(":")||/\.(localhost|local|internal|lan|home|test|invalid)$/.test(h)||AUTH_HOSTS.has(h))
    throw Error("Use public HTTPS; sign-in and local pages remain owner-only");
  if(/(?:^|\/)(?:login|signin|sign-in|oauth|authorize|password|reset-password|mfa|2fa)(?:\/|$)/i.test(u.pathname)||[...u.searchParams.keys()].some(k=>/^(?:access_token|id_token|refresh_token|code|password|otp|client_secret)$/i.test(k)))
    throw Error("Authentication page is owner-only");
  return u;
}
function safeUrl(raw){try{const u=target(raw);return u.origin+u.pathname;}catch{return null;}}
async function enabled(){return (await chrome.storage.local.get("enabled")).enabled===true&&await chrome.permissions.contains({origins:ORIGINS});}
function tabId(value){if(!Number.isInteger(value)||value<0)throw Error("Invalid tab ID");return value;}
async function getTab(id){
  const t=await chrome.tabs.get(tabId(id));
  if(t.incognito||!safeUrl(t.url)||t.pendingUrl)throw Error("Tab is not ready or is owner-only");
  return t;
}
// This function is shipped with the extension, not supplied by the model.
// It runs in the main frame isolated world, and never reads storage/input values.
function domOperation(expected,op,selector,value,exportReceipt){
  if(location.href!==expected)throw Error("Navigation changed; inspect again");
  const sensitive=e=>e&&(
    e.matches('input[type=password],input[autocomplete*="password"],input[autocomplete*="one-time-code"],input[autocomplete^="cc-"]')||
    /password|passcode|secret|otp|verification.code|credit.card|cvv|cvc|api.key|token/i.test([e.id,e.name,e.getAttribute("aria-label"),e.getAttribute("placeholder"),e.getAttribute("autocomplete"),e.getAttribute("title"),e.getAttribute("alt")].join(" "))
  );
  if([...document.querySelectorAll("input")].some(e=>e.getClientRects().length&&sensitive(e)))throw Error("Sensitive form requires owner");
  if(op==="snapshot"){
    // References stay in the isolated main-frame world. Do not return raw
    // href/src, DOM serialization, hidden values or credentials. The exact
    // DOM object, page URL, parent and fingerprint are checked on every use.
    const visibleNode=e=>e.getClientRects().length&&getComputedStyle(e).visibility!=="hidden"&&!e.closest("[hidden],[aria-hidden=true],[inert]");
    const control='button,a,input,textarea,select,[role=button],[role=link],[role=tab],[role=menuitem],[role=option],[role=checkbox],[role=radio],[role=switch],[contenteditable],[tabindex]:not([tabindex="-1"])';
    const clean=v=>String(v||"").trim().replace(/\s+/g," ");
    const labelFor=e=>{
      const direct=e.getAttribute("aria-label")||e.getAttribute("placeholder")||e.getAttribute("title")||e.getAttribute("alt");
      if(direct)return clean(direct).slice(0,180);
      const ids=(e.getAttribute("aria-labelledby")||"").split(/\s+/).filter(Boolean).slice(0,4);
      const labels=ids.map(id=>document.getElementById(id)).filter(x=>x&&visibleNode(x)&&!sensitive(x)&&!x.matches("input,textarea,select,[contenteditable]")).map(x=>clean(x.innerText)).filter(Boolean);
      if(labels.length)return labels.join(" ").slice(0,180);
      if(e.matches("input,textarea,select,[contenteditable]"))return "";
      const own=clean(e.innerText);
      if(own)return own.slice(0,180);
      return [...e.querySelectorAll("img[alt]")].filter(visibleNode).slice(0,3).map(x=>clean(x.getAttribute("alt"))).filter(Boolean).join(" ").slice(0,180);
    };
    const fingerprint=e=>JSON.stringify([e.tagName,e.id,e.name,e.type,e.getAttribute("role"),e.getAttribute("title"),e.getAttribute("aria-label"),e.getAttribute("aria-labelledby"),e.getAttribute("href"),e.getAttribute("src"),e.getAttribute("alt"),e.getAttribute("aria-disabled"),e.getAttribute("accept"),!!e.disabled,!!e.webkitdirectory,!!e.multiple,labelFor(e)]);
    const generation=crypto.randomUUID(),expires=Date.now()+240000,records=new Map();
    const rect=e=>{
      const r=e.getBoundingClientRect(),x=Math.max(0,r.left),y=Math.max(0,r.top),right=Math.min(innerWidth,r.right),bottom=Math.min(innerHeight,r.bottom);
      if(right<=x||bottom<=y)return null;
      return {x:Math.round(x),y:Math.round(y),w:Math.round(right-x),h:Math.round(bottom-y)};
    };
    const visualAction=e=>{
      if(!e.matches("img,[role=img]"))return false;
      if(getComputedStyle(e).cursor!=="pointer"&&!e.closest("[onclick]"))return false;
      const r=rect(e);
      if(!r||r.w<24||r.h<24)return false;
      const hit=document.elementFromPoint(r.x+r.w/2,r.y+r.h/2);
      return hit===e||e.contains(hit);
    };
    const register=(e,visual=false)=>{
      const ref="ref:"+generation+":"+records.size;
      records.set(ref,{el:e,parent:e.parentElement,key:fingerprint(e),visual,rect:visual?rect(e):null});
      return ref;
    };
    // A newer snapshot invalidates the entire prior reference set. A
    // replacement/recycled DOM element never inherits the reference.
    globalThis.__blazarResolveSnapshotRefV1=ref=>{
      const entry=records.get(ref);
      if(Date.now()>expires||location.href!==expected||!entry||!entry.el.isConnected||entry.el.ownerDocument!==document||entry.el.parentElement!==entry.parent||fingerprint(entry.el)!==entry.key||sensitive(entry.el))throw Error("Snapshot reference stale; inspect again");
      if(entry.visual&&(!visualAction(entry.el)||JSON.stringify(rect(entry.el))!==JSON.stringify(entry.rect)))throw Error("Visual element moved or obscured; inspect again");
      return entry.el;
    };
    const visible=[...document.body.querySelectorAll("h1,h2,h3,h4,p,li,td,th,button,a,label,[role=button],[role=heading],span,div")].filter(e=>visibleNode(e)&&!e.closest("input,textarea,select,[contenteditable]")&&e.children.length===0);
    const text=visible.slice(0,2500).map(e=>(e.innerText||"").trim()).filter(Boolean).join("\n").slice(0,32000);
    const candidates=[...document.querySelectorAll(control)].filter(e=>visibleNode(e)&&!sensitive(e)&&!e.matches("input[type=hidden],input[type=file]"));
    // Keep ordinary controls in their original list. Unlabelled pointer
    // thumbnails in the viewport get a separate bounded list.
    const visuals=[...document.querySelectorAll("img,[role=img]")].slice(0,800).filter(e=>visibleNode(e)&&!sensitive(e)&&!e.closest(control)&&visualAction(e)).slice(0,40);
    candidates.push(...visuals.filter(e=>labelFor(e)));
    const visual_candidates=visuals.filter(e=>!labelFor(e)).map(e=>({tag:e.tagName.toLowerCase(),label:"",ref:register(e,true),rect:rect(e)}));
    // Keep the frame/element budgets, but select exposed active surfaces
    // before background catalogue controls. Stable DOM order breaks ties.
    // The rank is advisory snapshot metadata only: it never authorizes an
    // action, relaxes sensitive checks, or changes exact-node ref semantics.
    const surfaceCache=new WeakMap();
    const topLayerSelectors=[":modal",":popover-open"].filter(s=>CSS.supports("selector("+s+")")).join(",");
    const surface=e=>{
      const chain=[];let p=e;
      while(p&&!surfaceCache.has(p)){chain.push(p);p=p.parentElement;}
      let rank=p?surfaceCache.get(p):0;
      for(let i=chain.length-1;i>=0;i--){
        const node=chain[i];
        if(rank<3&&topLayerSelectors&&node.matches(topLayerSelectors))rank=3;
        if(rank<2&&node.matches('dialog[open],[role="dialog"],[role="alertdialog"],[aria-modal="true"],[role="menu"],[role="listbox"]'))rank=2;
        if(rank<1&&node!==document.body&&node!==document.documentElement){
          const style=getComputedStyle(node);
          if(style.position==="fixed"||(style.position==="absolute"&&style.zIndex!=="auto"))rank=1;
        }
        surfaceCache.set(node,rank);
      }
      return rank;
    };
    const exposed=(e,r)=>{
      // A clipped scroll container or an overlay can cover a geometrically
      // on-screen control. Try the centre plus inset corners, never scroll.
      if(!r||r.w<=0||r.h<=0)return false;
      for(const [fx,fy] of [[.5,.5],[.2,.2],[.8,.2],[.2,.8],[.8,.8]]){
        const x=Math.min(innerWidth-.01,r.x+r.w*fx),y=Math.min(innerHeight-.01,r.y+r.h*fy);
        const hit=document.elementFromPoint(x,y);
        if(hit&&(hit===e||e.contains(hit)))return true;
      }
      return false;
    };
    const ranked=candidates.map((e,index)=>{
      const r=rect(e);
      return {e,index,r,rank:!r?0:exposed(e,r)?2+surface(e):1};
    }).sort((a,b)=>b.rank-a.rank||a.index-b.index);
    const elements=ranked.slice(0,120).map(({e,r})=>({tag:e.tagName.toLowerCase(),id:(e.id||"").slice(0,120),role:(e.getAttribute("role")||"").slice(0,60),label:labelFor(e),ref:register(e,visuals.includes(e)),disabled:!!e.disabled||e.getAttribute("aria-disabled")==="true",rect:r}));
    const file_inputs=[...document.querySelectorAll('input[type=file]')].filter(e=>!e.disabled&&!sensitive(e)).slice(0,24).map(e=>{
      const selector=e.id?"#"+CSS.escape(e.id):e.name?'input[type=file][name="'+CSS.escape(e.name)+'"]':"input[type=file]";
      return {selector:selector.length<=200&&document.querySelectorAll(selector).length===1?selector:null,ref:register(e),label:labelFor(e),accept:(e.accept||"").slice(0,180),multiple:e.multiple,directory:!!e.webkitdirectory};
    });
    const result={text,elements,file_inputs,visual_candidates,viewport:{width:innerWidth,height:innerHeight,device_pixel_ratio:devicePixelRatio,scroll_x:Math.round(scrollX),scroll_y:Math.round(scrollY)},title:document.title.slice(0,200)};
    // Preserve the Native Messaging frame budget on large international pages.
    // The native host re-encodes with Python ensure_ascii=True. Count that
    // representation, including both surrogate halves of non-BMP characters.
    const size=()=>JSON.stringify(result).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0")).length;
    if(size()>180000)result.text=result.text.slice(0,16000);
    while(size()>180000&&result.visual_candidates.length)records.delete(result.visual_candidates.pop().ref);
    while(size()>180000&&result.elements.length)records.delete(result.elements.pop().ref);
    while(size()>180000&&result.file_inputs.length)records.delete(result.file_inputs.pop().ref);
    return result;
  }
  if(op==="scroll"){const n=Number(value);if(!Number.isInteger(n)||Math.abs(n)>5000)throw Error("Invalid scroll");window.scrollBy(0,n);return {done:true};}
  if(typeof selector!=="string"||!selector||selector.length>200||/[\x00-\x1f]/.test(selector))throw Error("Invalid CSS selector");
  const matches=selector.startsWith("ref:")?[globalThis.__blazarResolveSnapshotRefV1?.(selector)].filter(Boolean):document.querySelectorAll(selector);
  if(matches.length!==1)throw Error("Selector must identify one element; inspect again");
  const el=matches[0];
  if(!el.getClientRects().length||getComputedStyle(el).visibility==="hidden"||el.closest("[hidden],[aria-hidden=true],[inert]")||el.disabled||el.getAttribute("aria-disabled")==="true"||el.matches("input[type=file]")||sensitive(el))throw Error("Element unavailable or owner-only");
  // Never manipulate credential/security controls.
  if(op==="click"||op==="export_click"||op==="export_arm"){
    if(/password|passcode|sign.in|log.in|verify.identity|two.factor|security.key/i.test((el.innerText||"")+" "+(el.getAttribute("aria-label")||"")))throw Error("Owner must handle sign-in");
    if((op==="export_click"||op==="export_arm")&&(!selector.startsWith("ref:")||!el.matches("button,[role=button],a[href]")||!/download|export|save file|\u0441\u043a\u0430\u0447\u0430\u0442\u044c|\u044d\u043a\u0441\u043f\u043e\u0440\u0442|\u4e0b\u8f7d|\u5bfc\u51fa/i.test([el.innerText,el.getAttribute("aria-label"),el.getAttribute("title")].join(" "))))throw Error("Choose one explicitly labelled export control");
    if(op==="export_click"||op==="export_arm"){
      const r=exportReceipt,now=Date.now();
      if(!r||!/^[0-9a-f]{32}$/.test(r.id||"")||!/^payload\.(?:png|jpg|jpeg|webp|gif|bmp|tiff|avif|mp4|mov|webm|mkv|wav|mp3|ogg|flac|aac|m4a|pdf|txt|glb|gltf|obj|fbx|stl|zip)$/.test(r.name||"")||!Number.isSafeInteger(r.expires)||r.expires<=now||r.expires>now+60000)throw Error("Invalid export witness receipt");
      // Only our isolated world can access this bounded receipt. A listener
      // observes connected anchors; it never patches page globals or records
      // page code, Blob contents, credentials, or arbitrary navigation.
      globalThis.__blazarExportWitnessV1?.dispose?.();
      const w={id:r.id,name:r.name,expected,expires:r.expires,retain_until:r.expires+180000,
        events:0,blob_url:null,observed_at:null,ambiguous:false,closed:false};
      let listenTimer=null,retainTimer=null;
      const stop=()=>{
        if(w.closed)return;
        w.closed=true;
        document.removeEventListener("click",observe,true);
        clearTimeout(listenTimer);
      };
      const dispose=()=>{
        stop();clearTimeout(retainTimer);
        if(globalThis.__blazarExportWitnessV1===w)delete globalThis.__blazarExportWitnessV1;
      };
      const observe=event=>{
        const time=Date.now();
        if(time>w.expires||location.href!==expected){stop();return;}
        const anchor=event.composedPath().find(node=>node instanceof HTMLAnchorElement&&node.hasAttribute("download"));
        if(!anchor||!anchor.isConnected||anchor.ownerDocument!==document)return;
        const raw=anchor.href;
        if(typeof raw!=="string"||!raw.startsWith("blob:"))return;
        // Count events, not distinct URLs. A repeated click on the same Blob
        // remains ambiguous even if Chrome coalesces its download events.
        w.events=Math.min(2,w.events+1);
        if(w.events!==1){w.ambiguous=true;w.blob_url=null;stop();return;}
        const prefix="blob:"+location.origin+"/",name=anchor.download;
        if(raw.length>4096||!raw.startsWith(prefix)||!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(raw.slice(prefix.length))||typeof name!=="string"||!name||name.length>255||/[\\/\x00-\x1f]/.test(name)||!name.toLowerCase().endsWith(r.name.slice(7))||event.defaultPrevented){
          w.ambiguous=true;stop();return;
        }
        w.blob_url=raw;w.observed_at=time;
        // Later page handlers may cancel the anchor's default action.
        queueMicrotask(()=>{if(event.defaultPrevented){w.ambiguous=true;w.blob_url=null;}});
      };
      w.stop=stop;w.dispose=dispose;
      globalThis.__blazarExportWitnessV1=w;
      document.addEventListener("click",observe,true);
      listenTimer=setTimeout(stop,Math.max(0,w.expires-Date.now()));
      retainTimer=setTimeout(dispose,Math.max(0,w.retain_until-Date.now()));
    }
    if(op!=="export_arm")el.click();
  }
  else if(op==="fill"){
    if(typeof value!=="string"||value.length>2000||!(el instanceof HTMLInputElement||el instanceof HTMLTextAreaElement)||el.readOnly||!["text","search","email","url","number","tel"].includes(el.type)&&!(el instanceof HTMLTextAreaElement))throw Error("Unsupported field");
    const setter=Object.getOwnPropertyDescriptor(el instanceof HTMLTextAreaElement?HTMLTextAreaElement.prototype:HTMLInputElement.prototype,"value").set;
    setter.call(el,value);el.dispatchEvent(new Event("input",{bubbles:true}));el.dispatchEvent(new Event("change",{bubbles:true}));
  }else if(op==="select"){
    if(!(el instanceof HTMLSelectElement)||typeof value!=="string"||!Array.from(el.options).some(o=>o.value===value))throw Error("Unsupported option");
    el.value=value;el.dispatchEvent(new Event("change",{bubbles:true}));
  }else throw Error("Unsupported action");
  return {done:true};
}
// Fixed readout of the isolated-world witness. Its URL never crosses the
// Native Messaging result boundary; only the background worker consumes it.
function domExportWitness(expected,id){
  const w=globalThis.__blazarExportWitnessV1,now=Date.now();
  if(location.href!==expected||!/^[0-9a-f]{32}$/.test(id||"")||!w||w.id!==id||w.expected!==expected||now>w.retain_until)return {available:false};
  if(now>=w.expires)w.stop();
  return {available:true,id:w.id,name:w.name,expires:w.expires,events:w.events,
    blob_url:w.blob_url,observed_at:w.observed_at,ambiguous:w.ambiguous,
    window_closed:now>=w.expires};
}
// Fixed isolated-world transfer routine. Chunks stay in the extension world,
// not in the page DOM, until the exact file input is selected once.
function domUpload(expected,op,id,meta){
  if(location.href!==expected)throw Error("Navigation changed");
  const bag=globalThis.__blazarUploadV2||(globalThis.__blazarUploadV2=new Map());
  function check(selector){
    if(typeof selector!=="string"||!selector||selector.length>200||/[\x00-\x1f]/.test(selector))throw Error("Invalid selector");
    const sensitive=e=>e.matches('input[type=password],input[autocomplete*="password"],input[autocomplete*="one-time-code"],input[autocomplete^="cc-"]')||/password|passcode|secret|otp|verification.code|credit.card|cvv|cvc|api.key|token/i.test([e.id,e.name,e.getAttribute("aria-label"),e.getAttribute("placeholder"),e.getAttribute("autocomplete")].join(" "));
    if([...document.querySelectorAll("input")].some(e=>e.getClientRects().length&&sensitive(e)))throw Error("Owner-only form");
    const matches=selector.startsWith("ref:")?[globalThis.__blazarResolveSnapshotRefV1?.(selector)].filter(Boolean):document.querySelectorAll(selector);
    if(matches.length!==1||!matches[0].matches("input[type=file]")||matches[0].disabled||matches[0].webkitdirectory||sensitive(matches[0]))throw Error("File input unavailable");
    return matches[0];
  }
  if(op==="abort"){bag.delete(id);return {aborted:true};}
  if(op==="begin"){
    if(bag.size||!Number.isSafeInteger(meta.size)||meta.size<1||meta.size>128*1024*1024||typeof meta.name!=="string"||!meta.name||/[\\/\x00-\x1f]/.test(meta.name))throw Error("Invalid upload metadata");
    const el=check(meta.selector);
    bag.set(id,{el,selector:meta.selector,name:meta.name,mime:meta.mime,size:meta.size,parts:[],received:0,seq:0,expires:Date.now()+180000});
    setTimeout(()=>bag.delete(id),180000);
    return {ready:true};
  }
  const state=bag.get(id);
  if(!state||Date.now()>=state.expires||check(state.selector)!==state.el)throw Error("Upload input changed");
  if(op==="chunk"){
    if(meta.seq!==state.seq||typeof meta.data!=="string"||meta.data.length>180000)throw Error("Invalid chunk");
    const raw=atob(meta.data),bytes=new Uint8Array(raw.length);
    if(!raw.length||raw.length>128*1024||state.received+raw.length>state.size)throw Error("Chunk limit");
    for(let i=0;i<raw.length;i++)bytes[i]=raw.charCodeAt(i);
    state.parts.push(bytes);state.received+=bytes.length;state.seq++;
    return {received:state.received};
  }
  if(op==="commit"){
    if(state.received!==state.size)throw Error("Incomplete file");
    const file=new File(state.parts,state.name,{type:state.mime});
    const transfer=new DataTransfer();transfer.items.add(file);
    bag.delete(id); // Consume before events which may immediately upload.
    state.el.files=transfer.files;
    state.el.dispatchEvent(new Event("input",{bubbles:true}));
    state.el.dispatchEvent(new Event("change",{bubbles:true}));
    return {state:"selected",bytes:file.size,selection_only:true};
  }
  throw Error("Invalid transfer operation");
}
function domDownloadLink(expected,selector){
  if(location.href!==expected)throw Error("Navigation changed");
  if(typeof selector!=="string"||!selector||selector.length>200||/[\x00-\x1f]/.test(selector))throw Error("Invalid selector");
  if([...document.querySelectorAll("input")].some(e=>e.getClientRects().length&&(e.matches('input[type=password],input[autocomplete*="password"],input[autocomplete*="one-time-code"],input[autocomplete^="cc-"]')||/password|passcode|secret|otp|verification.code|credit.card|cvv|cvc|api.key|token/i.test([e.id,e.name,e.getAttribute("aria-label"),e.getAttribute("placeholder"),e.getAttribute("autocomplete")].join(" ")))))throw Error("Owner-only form");
  const matches=selector.startsWith("ref:")?[globalThis.__blazarResolveSnapshotRefV1?.(selector)].filter(Boolean):document.querySelectorAll(selector);
  if(matches.length!==1)throw Error("Select one visible download control");
  const el=matches[0];
  if(!el.getClientRects().length||getComputedStyle(el).visibility==="hidden"||el.closest("[hidden],[aria-hidden=true],[inert]")||el.disabled||el.getAttribute("aria-disabled")==="true")throw Error("Download control unavailable");
  if(el.matches("a[href]")&&/^https:/i.test(el.href))return {href:el.href};
  // Models often receive a plain snapshot ref, not the historical click:
  // prefix. Classify only the exact, explicitly labelled export control;
  // never turn a CSS selector or a rejected direct URL into a click.
  const label=[el.innerText,el.getAttribute("aria-label"),el.getAttribute("title")].join(" ");
  if(selector.startsWith("ref:")&&el.matches("button,[role=button],a[href]")&&
      /download|export|save file|\u0441\u043a\u0430\u0447\u0430\u0442\u044c|\u044d\u043a\u0441\u043f\u043e\u0440\u0442|\u4e0b\u8f7d|\u5bfc\u51fa/i.test(label)&&
      !/password|passcode|sign.in|log.in|verify.identity|two.factor|security.key/i.test(label))
    return {export:true};
  if(el.matches("a[href]"))return {href:el.href};
  throw Error("Select one direct HTTPS link or an exact labelled export reference");
}
function transferIdentity(b){
  if(!TRANSFER_ID.test(b.transfer_id||"")||!DOWNLOAD_NAME.test(b.name||""))throw Error("Invalid transfer receipt");
}
async function downloadPermission(){
  return chrome.permissions.contains({permissions:["downloads"]});
}
// Browser-originated downloads do not expose a tab ID. Bind one explicitly
// requested export to a unique exact origin tab, source evidence, a
// matching format and a bounded observation window. Chrome's Blob URL
// embeds the origin even when a detached anchor produces no DOM witness.
// HTTPS CDN downloads may use a page or origin-only referrer. A connected
// Blob witness remains stronger evidence; conflicting/multiple events
// are never silently selected. This correlation is not proof of causality.
const EXPORT_KEY="blazarExportArmV1",EXPORT_RECEIPT="blazarExportReceiptV1:",DIRECT_RECEIPT="blazarDirectReceiptV1:";
let exportQueue=Promise.resolve();
function exportSerial(fn){
  const result=exportQueue.then(fn,fn);
  exportQueue=result.catch(()=>{});
  return result;
}
async function exportArm(){return (await chrome.storage.session.get(EXPORT_KEY))[EXPORT_KEY]||null;}
async function setExportArm(arm){
  await chrome.storage.session.set({[EXPORT_KEY]:arm,[EXPORT_RECEIPT+arm.id]:arm});
}
async function abortExport(){
  const a=await exportArm();
  if(a&&["armed","matched"].includes(a.state)&&Date.now()<a.expires){a.state="aborted";await setExportArm(a);}
}
async function pruneExportReceipts(){
  const values=await chrome.storage.session.get(null),old=[];
  for(const [key,v] of Object.entries(values))if((key.startsWith(EXPORT_RECEIPT)||key.startsWith(DIRECT_RECEIPT))&&(!v||Date.now()>v.expires+86400000))old.push(key);
  if(old.length)await chrome.storage.session.remove(old);
}
// These URLs are evidence from Chrome's completed download operation,
// never a new navigation or an MCP output. Signed CDN query strings remain
// inside the extension. Apply the public-host/path policy, not the page
// login-query policy, to already initiated HTTPS media downloads.
function httpsExportUrl(raw){
  try{
    if(typeof raw!=="string"||raw.length>4096)return false;
    const u=new URL(raw);
    if(u.protocol!=="https:"||u.username||u.password||u.port)return false;
    return target(u.origin+u.pathname).origin===u.origin;
  }catch{return false;}
}
function referrerEvidence(raw,a){
  if(!raw)return "none";
  if(exactReferrer(raw,a.url))return "page";
  try{
    const u=new URL(raw);
    if(u.origin===a.origin&&u.pathname==="/"&&!u.search&&!u.hash)return "origin";
  }catch{}
  return "foreign";
}
function exportEvidence(item,a){
  const ref=referrerEvidence(item.referrer,a),url=item.url,final=item.finalUrl||url;
  if(ref==="foreign")return null;
  if(typeof url==="string"&&url.startsWith("blob:")){
    return blobExportUrl(url,a.origin)&&final===url?"blob-origin":null;
  }
  if(!httpsExportUrl(url)||!httpsExportUrl(final))return null;
  return ref==="page"||ref==="origin"?"https-"+ref:null;
}
function exactReferrer(raw,url){
  try{const a=new URL(raw),b=new URL(url);a.hash="";b.hash="";return a.href===b.href;}catch{return false;}
}
function blobExportUrl(raw,origin){
  const prefix="blob:"+origin+"/";
  return typeof raw==="string"&&raw.length<=4096&&raw.startsWith(prefix)&&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(raw.slice(prefix.length));
}
async function readExportWitness(arm){
  try{
    const result=await chrome.scripting.executeScript({target:{tabId:arm.tab_id,frameIds:[0]},
      func:domExportWitness,args:[arm.url,arm.id]});
    return result[0]?.result||null;
  }catch{return null;}
}
function matchingBlobWitness(w,arm,url,closed=false){
  return !!w&&w.available===true&&w.id===arm.id&&w.name===arm.name&&
    w.expires===arm.expires&&w.events===1&&w.ambiguous===false&&
    w.blob_url===url&&blobExportUrl(url,arm.origin)&&
    Number.isSafeInteger(w.observed_at)&&w.observed_at>=arm.started_at&&w.observed_at<=arm.expires&&
    (!closed||w.window_closed===true);
}
async function updateExportReceipt(arm){
  // A late status query for an older receipt must not overwrite a newer arm.
  const updates={[EXPORT_RECEIPT+arm.id]:arm},current=await exportArm();
  if(current?.id===arm.id)updates[EXPORT_KEY]=arm;
  await chrome.storage.session.set(updates);
}
async function uniqueExportTab(arm){
  const tabs=await chrome.tabs.query({});
  const same=tabs.filter(t=>!t.incognito&&safeUrl(t.url)&&new URL(t.url).origin===arm.origin);
  // DOM execution is already bound to the exact tab ID and URL.
  // Desktop/window focus is not provenance and must not interrupt
  // unattended work when the owner uses another application.
  return same.length===1&&same[0].id===arm.tab_id&&same[0].url===arm.url&&!same[0].pendingUrl;
}
async function exportSourceKey(item){
  // Bind the exact URL pair without retaining signed CDN query strings.
  const bytes=new TextEncoder().encode(JSON.stringify([item.url,item.finalUrl||item.url]));
  const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
  return Array.from(digest,x=>x.toString(16).padStart(2,"0")).join("");
}
function startedDuring(item,receipt){
  const time=Date.parse(item.startTime);
  return Number.isFinite(time)&&time>=receipt.started_at&&time<=receipt.expires;
}
// A filename listener overrides the filename option of downloads.download.
// Preserve our explicit path only for a locally recorded, extension-created
// download. A same-URL download from a page never qualifies.
async function considerDirectDownload(item){
  if(item.byExtensionId!==chrome.runtime.id||item.incognito)return null;
  const values=await chrome.storage.session.get(null);
  const matches=Object.entries(values).filter(([key,r])=>key.startsWith(DIRECT_RECEIPT)&&r&&
    TRANSFER_ID.test(r.id)&&DOWNLOAD_NAME.test(r.name)&&r.url===item.url&&
    Date.now()<=r.expires&&startedDuring(item,r)&&
    (r.download_id===null||r.download_id===item.id));
  if(matches.length!==1)return null;
  const [key,r]=matches[0];
  r.download_id=item.id;
  await chrome.storage.session.set({[key]:r});
  return {filename:"BLAZAR-Transfers/"+r.id+"/"+r.name,conflictAction:"uniquify"};
}
async function startDirectDownload(url,b){
  const key=DIRECT_RECEIPT+b.transfer_id,started_at=Date.now();
  await exportSerial(async()=>{
    await pruneExportReceipts();
    await chrome.storage.session.set({[key]:{
      id:b.transfer_id,name:b.name,url:url.href,download_id:null,
      started_at,expires:started_at+180000
    }});
  });
  const download_id=await chrome.downloads.download({
    url:url.href,filename:"BLAZAR-Transfers/"+b.transfer_id+"/"+b.name,
    conflictAction:"uniquify",saveAs:false
  });
  await exportSerial(async()=>{
    const r=(await chrome.storage.session.get(key))[key];
    if(r){r.download_id=download_id;await chrome.storage.session.set({[key]:r});}
  });
  return {download_id,state:"downloading"};
}
async function ignoreExportEvidence(a,reason){
  // Diagnostic categories only: no URL, filename, content or other tab data.
  a.ignored_events=(a.ignored_events||0)+1;
  a.last_evidence_gap=reason;
  await setExportArm(a);
  return null;
}
async function considerExport(item){
  const a=await exportArm();
  if(!a||!["armed","matched"].includes(a.state)||Date.now()>a.expires)return null;
  if(!await enabled()||!await downloadPermission()){a.state="aborted";await setExportArm(a);return null;}
  if(item.incognito||item.byExtensionId||!startedDuring(item,a))return null;
  const evidence=exportEvidence(item,a);
  if(!evidence){
    const ref=referrerEvidence(item.referrer,a);
    const reason=ref==="foreign"?"foreign-referrer":
      String(item.url||"").startsWith("blob:")?"blob-origin-mismatch":
      ref==="none"&&httpsExportUrl(item.url)?"missing-https-referrer":"unsupported-source";
    return ignoreExportEvidence(a,reason);
  }
  const blob=evidence==="blob-origin";
  if(!await uniqueExportTab(a)){a.state="ambiguous";await setExportArm(a);return null;}
  if(!String(item.filename||"").toLowerCase().endsWith(a.name.slice(7))){a.state="ambiguous";await setExportArm(a);return null;}
  let blobMode=null;
  if(blob){
    const witness=await readExportWitness(a);
    if(!witness?.available)return ignoreExportEvidence(a,"witness-unavailable");
    if(witness.ambiguous||witness.events>=2){a.state="ambiguous";await setExportArm(a);return null;}
    if(matchingBlobWitness(witness,a,item.url))blobMode="connected-anchor";
    else if(witness.events===0&&witness.id===a.id&&witness.name===a.name&&witness.expires===a.expires)blobMode="origin-only";
    else{a.state="ambiguous";await setExportArm(a);return null;}
  }
  const sourceKey=await exportSourceKey(item);
  if(a.state==="matched"&&(a.download_id!==item.id||a.evidence!==evidence||a.source_key!==sourceKey||a.blob_mode!==blobMode)){
    a.state="ambiguous";await setExportArm(a);return null;
  }
  a.state="matched";a.download_id=item.id;
  a.evidence=evidence;a.source_key=sourceKey;a.blob_mode=blobMode;
  if(blob){a.blob_url=item.url;a.blob_witness_sealed=false;}
  await setExportArm(a);
  return {filename:"BLAZAR-Transfers/"+a.id+"/"+a.name,conflictAction:"uniquify"};
}
function exportFilenameListener(item,suggest){
  exportSerial(()=>item.byExtensionId===chrome.runtime.id?considerDirectDownload(item):considerExport(item)).then(v=>v?suggest(v):suggest(),()=>suggest());
  return true;
}
function ensureExportListener(){
  const event=chrome.downloads?.onDeterminingFilename;
  if(!event)return false;
  if(!event.hasListener(exportFilenameListener))event.addListener(exportFilenameListener);
  return true;
}
ensureExportListener();
async function startExport(t,b){
  const armOnly=b.selector.startsWith("arm:ref:");
  if(!armOnly&&!b.selector.startsWith("click:ref:"))throw Error("Export mode requires an exact snapshot reference");
  if(!ensureExportListener())return {ok:false,error:"Chrome download event API unavailable",execution_state:"not_submitted"};
  await pruneExportReceipts();
  const started_at=Date.now();
  const a={id:b.transfer_id,name:b.name,tab_id:t.id,url:t.url,origin:b.expected_origin,state:"armed",started_at,expires:started_at+(armOnly?60000:15000)};
  const prior=await exportArm();
  if(prior&&["armed","matched"].includes(prior.state)&&Date.now()<prior.expires)return {ok:false,error:"Another export is awaiting attribution; inspect its receipt",error_code:"export_busy",execution_state:"not_submitted"};
  if(!await uniqueExportTab(a))return {ok:false,error:"Export target changed or multiple tabs of this site are open; inspect the target",execution_state:"not_submitted"};
  await setExportArm(a);
  try{
    if(!await enabled()||!await downloadPermission()||!await uniqueExportTab(a))throw Error("Export target changed before click");
    const r=await chrome.scripting.executeScript({target:{tabId:t.id,frameIds:[0]},func:domOperation,args:[t.url,armOnly?"export_arm":"export_click",b.selector.slice(armOnly?4:6),"",{id:a.id,name:a.name,expires:a.expires}]});
    if(!r[0]?.result?.done)throw Error("Export click unavailable");
    // The existing native host stores this sentinel as a receipt. A later
    // status call resolves it to a uniquely attributed Chrome download ID.
    return {download_id:-1,state:"awaiting_download",armed_only:armOnly,expires:a.expires};
  }catch(e){
    const current=await exportArm();
    if(current?.id===a.id&&current.state==="armed"){current.state="aborted";await setExportArm(current);}
    return {ok:false,error:"Export click outcome unknown; inspect page before retrying",state:"outcome_unknown",retry_safe:false};
  }
}
async function exportDownloadId(b){
  const key=EXPORT_RECEIPT+b.transfer_id;
  const a=(await chrome.storage.session.get(key))[key];
  if(!a||a.id!==b.transfer_id||a.name!==b.name)return {ok:false,state:"outcome_unknown",retry_safe:false,error:"Export receipt expired or missing; inspect Chrome downloads"};
  if(a.state==="ambiguous"||a.state==="aborted")return {ok:false,state:"outcome_unknown",retry_safe:false,error:"Export attribution uncertain; inspect Chrome downloads"};
  if(a.state==="armed"){
    if(Date.now()>a.expires)return {ok:false,state:"outcome_unknown",retry_safe:false,
      error:"No attributable export observed; "+(a.ignored_events?"ignored events="+a.ignored_events+", reason="+a.last_evidence_gap:"no qualifying filename event")+"; inspect page and downloads"};
    return {state:"awaiting_download"};
  }
  // Wait through the attribution window so a second matching event cannot
  // cause a premature file copy. This is independent of download duration.
  if(Date.now()<a.expires)return {state:"awaiting_download"};
  if(a.blob_url&&!a.blob_witness_sealed){
    const witness=await readExportWitness(a);
    const originOnly=a.blob_mode==="origin-only"&&witness?.available===true&&witness.id===a.id&&
      witness.name===a.name&&witness.expires===a.expires&&witness.events===0&&
      witness.ambiguous===false&&witness.window_closed===true;
    const sealed=a.blob_mode==="origin-only"?originOnly:
      a.blob_mode==="connected-anchor"&&matchingBlobWitness(witness,a,a.blob_url,true);
    if(!sealed){
      a.state="ambiguous";await updateExportReceipt(a);
      return {ok:false,state:"outcome_unknown",retry_safe:false,error:"Blob export evidence changed or ambiguous; inspect Chrome downloads"};
    }
    // Seal once after the observation window. A large download may finish
    // later without retaining the page listener or its temporary witness.
    a.blob_witness_sealed=true;a.blob_witness_observed_at=witness.observed_at||null;
    await updateExportReceipt(a);
  }
  return {id:a.download_id,arm:a};
}

// Optional, explicitly requested visible-tab preview. No desktop, no CDP.
const CAPTURE_ORIGINS=["<all_urls>"];
async function capturePermission(){return chrome.permissions.contains({origins:CAPTURE_ORIGINS});}
function captureGuard(expected){
  if(location.href!==expected||document.visibilityState!=="visible")throw Error("Page not stable or visible");
  const sensitive=e=>e.matches('input[type=password],input[autocomplete*="password"],input[autocomplete*="one-time-code"],input[autocomplete^="cc-"]')||
    /password|passcode|secret|otp|verification.code|credit.card|cvv|cvc|api.key|token/i.test([e.id,e.name,e.getAttribute("aria-label"),e.getAttribute("placeholder"),e.getAttribute("autocomplete"),e.getAttribute("title")].join(" "));
  const visible=e=>{
    const rect=e.getBoundingClientRect(),win=e.ownerDocument.defaultView;
    return e.getClientRects().length&&win.getComputedStyle(e).visibility!=="hidden"&&rect.right>0&&rect.bottom>0&&rect.left<win.innerWidth&&rect.top<win.innerHeight;
  };
  let inspected=0;
  function inspect(root,depth=0){
    if(depth>12||++inspected>128)throw Error("Page frame scope exceeds capture limit");
    if([...root.querySelectorAll("input,textarea,[contenteditable]")].some(e=>visible(e)&&sensitive(e)))throw Error("Sensitive form requires owner");
    for(const frame of root.querySelectorAll("iframe,frame")){
      if(!visible(frame))continue;
      let doc,u;try{doc=frame.contentDocument;u=new URL(doc.location.href);}catch{throw Error("Visible frame cannot be verified");}
      if(!doc||!/^(https:|about:)$/.test(u.protocol)||/^(?:accounts\.google\.com|login\.microsoftonline\.com|login\.live\.com|appleid\.apple\.com|id\.apple\.com)$/i.test(u.hostname)||
        /(?:^|\/)(?:login|signin|sign-in|oauth|authorize|password|mfa|2fa)(?:\/|$)/i.test(u.pathname))throw Error("Sensitive or unverified frame requires owner");
      inspect(doc,depth+1);
    }
    for(const e of root.querySelectorAll("*")){
      if(e.shadowRoot&&visible(e))inspect(e.shadowRoot,depth+1);
    }
  }
  inspect(document);
  // Content scripts execute in an isolated world, not the host page's JS.
  // A secret document-scoped marker survives repeated executeScript calls for
  // the SAME Document, but changes after a real document replacement. This
  // supplements Chrome's sometimes-omitted InjectionResult.documentId.
  let state=globalThis.__blazarCaptureDocStateV1;
  if(!state||state.document!==document||typeof state.token!=="string"){
    state={document,token:crypto.randomUUID()};
    Object.defineProperty(globalThis,"__blazarCaptureDocStateV1",{value:state,writable:true,configurable:true});
  }
  return {document_token:state.token};
}
function verifiedCaptureIdentity(rows){
  if(!Array.isArray(rows)||rows.length!==1||rows[0]?.frameId!==0)throw Error("Page identity unavailable");
  const one=rows[0],result=one.result;
  if(!result||typeof result!=="object"||typeof result.document_token!=="string"||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(result.document_token))
    throw Error("Page identity unavailable");
  const raw=one.documentId;
  if(raw!==undefined&&raw!==null&&typeof raw!=="string")throw Error("Page identity unavailable");
  return {token:result.document_token,chrome_id:typeof raw==="string"&&raw.length>0?raw:null};
}
function sameCaptureIdentity(a,b){
  return a.token===b.token&&(!a.chrome_id||!b.chrome_id||a.chrome_id===b.chrome_id);
}

async function encodeCapture(url,maxWidth){
  if(typeof url!=="string"||!url.startsWith("data:image/png;base64,")||url.length>22000000)throw Error("Capture image invalid or too large");
  const bitmap=await createImageBitmap(await(await fetch(url)).blob());
  try{
    if(bitmap.width<1||bitmap.height<1||bitmap.width*bitmap.height>20000000)throw Error("Capture dimensions invalid");
    let scale=Math.min(1,maxWidth/bitmap.width,1600/bitmap.height);
    for(let i=0;i<5;i++){
      const width=Math.max(1,Math.round(bitmap.width*scale)),height=Math.max(1,Math.round(bitmap.height*scale));
      const canvas=new OffscreenCanvas(width,height),ctx=canvas.getContext("2d",{alpha:false});
      ctx.drawImage(bitmap,0,0,width,height);
      let blob=await canvas.convertToBlob({type:"image/png"});
      if(blob.size>175000)blob=await canvas.convertToBlob({type:"image/jpeg",quality:0.86-i*0.08});
      if(blob.size<=175000&&blob.size>=64){
        const bytes=new Uint8Array(await blob.arrayBuffer());
        let str="";for(let j=0;j<bytes.length;j+=8192)str+=String.fromCharCode(...bytes.subarray(j,j+8192));
        const sha256=[...new Uint8Array(await crypto.subtle.digest("SHA-256",bytes))].map(x=>x.toString(16).padStart(2,"0")).join("");
        // Report content quality; do not pretend a uniform viewport shows a model.
        const sx=Math.floor(width/5),sy=Math.floor(height/4),sw=Math.max(1,Math.floor(width*3/5)),sh=Math.max(1,Math.floor(height*11/20));
        const p=ctx.getImageData(sx,sy,sw,sh).data,counts=new Map();let total=0,max=0,mode=0;
        for(let y=0;y<64;y++)for(let x=0;x<64;x++){
          const k=(Math.min(sh-1,Math.floor(y*sh/64))*sw+Math.min(sw-1,Math.floor(x*sw/64)))*4;
          const n=(p[k]>>4)*256+(p[k+1]>>4)*16+(p[k+2]>>4),c=(counts.get(n)||0)+1;
          counts.set(n,c);total++;if(c>max){max=c;mode=n;}
        }
        const rgb=[mode>>8,(mode>>4)&15,mode&15];
        const fraction=max/total,gray=Math.max(...rgb)-Math.min(...rgb)<=1;
        if(fraction>=0.985&&gray)throw Error("Browser capture center appears blank; visual content unverified");
        return {ok:true,source:"chrome_tab",format:blob.type==="image/png"?"png":"jpeg",mime_type:blob.type,width,height,source_width:bitmap.width,source_height:bitmap.height,bytes:bytes.length,sha256,data:btoa(str),center_dominant_fraction:fraction};
      }
      scale*=0.82;
    }
    throw Error("Image exceeds Native Messaging limit");
  }finally{bitmap.close();}
}
async function captureTab(b){
  if(!await capturePermission())return {ok:false,error_code:"capture_permission_required",error:"Enable tab screenshots once in BLAZAR Browser"};
  const t=await getTab(b.tab_id),width=b.max_width??1280;
  if(!Number.isInteger(width)||width<640||width>1600||!t.active||target(t.url).origin!==b.expected_origin)throw Error("Capture requires exact active HTTPS tab and origin");
  let changed=false;
  const activated=i=>{if(i.windowId===t.windowId)changed=true;};
  const updated=(id,c)=>{if(id===t.id&&(c.url||c.status==="loading"||c.discarded))changed=true;};
  const removed=id=>{if(id===t.id)changed=true;};
  const replaced=(added,old)=>{if(added===t.id||old===t.id)changed=true;};
  const paused=(c,area)=>{if(area==="local"&&c.enabled)changed=true;};
  const revoked=()=>{changed=true;};
  const events=[[chrome.tabs.onActivated,activated],[chrome.tabs.onUpdated,updated],[chrome.tabs.onRemoved,removed],[chrome.tabs.onReplaced,replaced],[chrome.tabs.onDetached,removed],[chrome.tabs.onAttached,removed],[chrome.storage.onChanged,paused],[chrome.permissions.onRemoved,revoked]];
  events.forEach(([e,f])=>e.addListener(f));
  async function check(){
    const now=await getTab(t.id),active=await chrome.tabs.query({active:true,windowId:t.windowId});
    if(changed||!await enabled()||!await capturePermission()||!now.active||now.windowId!==t.windowId||now.url!==t.url||active.length!==1||active[0].id!==t.id)throw Error("Tab changed during capture");
    const r=await chrome.scripting.executeScript({target:{tabId:t.id,frameIds:[0]},func:captureGuard,args:[t.url]});
    if(changed)throw Error("Tab changed during capture");
    return verifiedCaptureIdentity(r);
  }
  try{
    const before=await check();
    const png=await chrome.tabs.captureVisibleTab(t.windowId,{format:"png"});
    const after=await check();
    if(changed||!sameCaptureIdentity(before,after))throw Error("Page changed during capture");
    const result=await encodeCapture(png,width);
    const final=await check();
    if(changed||!sameCaptureIdentity(before,final)||!sameCaptureIdentity(after,final))throw Error("Page changed during encoding");
    return {...result,tab_id:t.id,identity_method:before.chrome_id&&after.chrome_id&&final.chrome_id?"chrome_document_id":"isolated_document_token"};
  }finally{events.forEach(([e,f])=>e.removeListener(f));}
}

const LAST_VIEW_DIAGNOSTIC="blazarLastViewDiagnosticV1";
const LAST_VIEW_IDENTITY_METHOD="blazarLastViewIdentityMethodV1";
function captureErrorCode(e){
  const msg=typeof e?.message==="string"?e.message:"";
  if(msg==="Visible frame cannot be verified"||msg==="Sensitive or unverified frame requires owner")return "unverified_visible_frame";
  if(msg==="Page frame scope exceeds capture limit")return "frame_scope_limit";
  if(msg==="Sensitive form requires owner")return "sensitive_form";
  if(msg==="Page not stable or visible")return "document_not_visible";
  if(msg==="Browser capture center appears blank; visual content unverified")return "blank_viewport";
  if(msg==="Image exceeds Native Messaging limit")return "image_size_limit";
  if(msg==="Page identity unavailable")return "document_identity";
  if(msg==="Capture requires exact active HTTPS tab and origin")return "inactive_or_wrong_tab";
  if(msg==="Tab changed during capture"||msg==="Page changed during capture"||msg==="Page changed during encoding")return "tab_changed";
  if(msg==="Capture image invalid or too large"||msg==="Capture dimensions invalid")return "invalid_image";
  return "browser_capture_failed";
}
async function captureChecked(b){
  try{
    const result=await captureTab(b);
    if(result.ok===false)return result;
    const {identity_method,...image}=result;
    await chrome.storage.session.set({[LAST_VIEW_DIAGNOSTIC]:"ok",[LAST_VIEW_IDENTITY_METHOD]:identity_method});
    return image;
  }catch(e){
    const code=captureErrorCode(e);
    await chrome.storage.session.set({[LAST_VIEW_DIAGNOSTIC]:code,[LAST_VIEW_IDENTITY_METHOD]:"unverified"});
    return {ok:false,error_code:code,error:"Chrome image not captured: "+code};
  }
}

// An ordinary Chrome file chooser is a browser/OS action, not an
// injected File. Observe only a trusted selection on the exact armed input.
// No bytes, local paths, file-input values, debugger or new permissions.
function domNativePicker(expected,op,id,meta){
  if(location.href!==expected)throw Error("Navigation changed");
  const key="__blazarNativePickerV1",now=Date.now();
  function finish(w,state){
    if(!["awaiting_picker","verifying_selection"].includes(w.state))return;
    w.state=state;
    document.removeEventListener("change",w.observe,true);
    document.removeEventListener("cancel",w.cancel,true);
    clearTimeout(w.timer);
  }
  if(op==="arm"){
    const old=globalThis[key];
    if(old&&["awaiting_picker","verifying_selection"].includes(old.state)&&old.expires>now)throw Error("Picker already armed");
    if(old)finish(old,"outcome_unknown");
    if(!/^[a-f0-9]{32}$/.test(id)||typeof meta.selector!=="string"||
       !meta.selector.startsWith("ref:")||meta.selector.length>200||
       !Number.isSafeInteger(meta.expires_ms)||
       meta.expires_ms<=now||meta.expires_ms>now+900000)
      throw Error("Invalid picker metadata");
    const batch=meta.batch;
    if(batch!==undefined){
      if(!batch||!["folder","multiple"].includes(batch.mode)||!Number.isSafeInteger(batch.count)||batch.count<1||
         !Number.isSafeInteger(batch.size)||batch.size<0||!/^([a-f0-9]{64})$/.test(batch.metadata_sha256||""))
        throw Error("Invalid batch metadata");
    }else if(typeof meta.name!=="string"||!meta.name||/[\\/\x00-\x1f]/.test(meta.name)||
             !Number.isSafeInteger(meta.size)||meta.size<0||!Number.isSafeInteger(meta.mtime_ms)){
      throw Error("Invalid file metadata");
    }
    const sensitive=e=>e.matches('input[type=password],input[autocomplete*="password"],input[autocomplete*="one-time-code"],input[autocomplete^="cc-"]')||
      /password|passcode|secret|otp|verification.code|credit.card|cvv|cvc|api.key|token/i.test([e.id,e.name,e.getAttribute("aria-label"),e.getAttribute("placeholder"),e.getAttribute("autocomplete")].join(" "));
    if([...document.querySelectorAll("input")].some(e=>e.getClientRects().length&&sensitive(e)))
      throw Error("Owner-only form");
    const el=globalThis.__blazarResolveSnapshotRefV1?.(meta.selector);
    if(!el||!el.matches("input[type=file]")||el.disabled||sensitive(el)||
       (batch?.mode==="folder"?!el.webkitdirectory:
        batch?.mode==="multiple"?(!el.multiple||el.webkitdirectory):el.webkitdirectory))
      throw Error("File input unavailable or selection mode differs");
    const w={id,el,parent:el.parentElement,expected,expires:meta.expires_ms,state:"awaiting_picker",
      name:meta.name,size:meta.size,mtime:meta.mtime_ms,batch,
      directory:!!el.webkitdirectory,multiple:!!el.multiple};
    w.valid=()=>location.href===expected&&el.ownerDocument===document&&el.isConnected&&
      el.parentElement===w.parent&&el.matches("input[type=file]")&&!el.disabled&&!sensitive(el)&&
      !!el.webkitdirectory===w.directory&&!!el.multiple===w.multiple;
    w.observe=e=>{
      if(!e.isTrusted)return;
      const chosen=e.composedPath()[0];
      if(!(chosen instanceof HTMLInputElement)||chosen.type!=="file")return;
      if(Date.now()>w.expires||chosen!==el||!w.valid()){
        finish(w,"outcome_unknown");return;
      }
      if(w.state!=="awaiting_picker"){finish(w,"outcome_unknown");return;}
      if(w.batch){
        try{
          const files=el.files,rows=[];
          if(!files||files.length!==w.batch.count){finish(w,"outcome_unknown");return;}
          let total=0;
          for(const f of files){
            const name=w.batch.mode==="folder"?f.webkitRelativePath:f.name;
            if(!name||!Number.isSafeInteger(f.size)||!Number.isSafeInteger(f.lastModified)){
              finish(w,"outcome_unknown");return;
            }
            total+=f.size;
            // Match Python json.dumps(...,ensure_ascii=True), including UTF-16
            // surrogate pairs. The resulting sorted ASCII rows are order independent.
            rows.push(JSON.stringify([name,f.size,f.lastModified]).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0")));
          }
          if(total!==w.batch.size){finish(w,"outcome_unknown");return;}
          w.state="verifying_selection";
          const bytes=new TextEncoder().encode(rows.sort().join("\n")+"\n");
          crypto.subtle.digest("SHA-256",bytes).then(buffer=>{
            const digest=Array.from(new Uint8Array(buffer),v=>v.toString(16).padStart(2,"0")).join("");
            if(w.state==="verifying_selection")finish(w,w.valid()&&Date.now()<=w.expires&&digest===w.batch.metadata_sha256?
              "selection_observed":"outcome_unknown");
          },()=>finish(w,"outcome_unknown"));
        }catch{finish(w,"outcome_unknown");}
        return;
      }
      const f=el.files?.length===1?el.files[0]:null;
      // Metadata is evidence of a matching selection, not path or content
      // proof. An unrelated file is never described in a remote receipt.
      finish(w,f&&f.name===w.name&&f.size===w.size&&f.lastModified===w.mtime
        ?"selection_observed":"outcome_unknown");
    };
    w.cancel=e=>{if(e.isTrusted&&e.composedPath()[0]===el)finish(w,Date.now()<=w.expires&&w.valid()?"picker_cancelled_or_unchanged":"outcome_unknown");};
    globalThis[key]=w;
    document.addEventListener("change",w.observe,true);
    document.addEventListener("cancel",w.cancel,true);
    w.timer=setTimeout(()=>finish(w,"outcome_unknown"),Math.max(0,w.expires-Date.now()));
    return {state:w.state};
  }
  const w=globalThis[key];
  if(op!=="status"||!w||w.id!==id||w.expected!==expected)
    return {state:"outcome_unknown"};
  if(["awaiting_picker","verifying_selection"].includes(w.state)&&(!w.valid()||now>=w.expires))finish(w,"outcome_unknown");
  return {state:w.state};
}

async function nativePicker(req){
  const b=req.args||{},arm=req.action==="picker_arm";
  try{
    if(!TRANSFER_ID.test(b.transfer_id||""))throw Error("Invalid picker ID");
    const t=await getTab(b.tab_id);
    if(target(t.url).origin!==b.expected_origin)throw Error("Picker origin changed");
    if(arm&&!t.active)throw Error("Choose active tab");
    const rows=await chrome.scripting.executeScript({target:{tabId:t.id,frameIds:[0]},
      func:domNativePicker,args:[t.url,arm?"arm":"status",b.transfer_id,arm?b:null]});
    const result=rows.length===1&&rows[0]?.frameId===0?rows[0].result:null;
    const state=result?.state;
    if(!["awaiting_picker","verifying_selection","selection_observed","picker_cancelled_or_unchanged","outcome_unknown"].includes(state))
      throw Error("Unverified picker receipt");
    if(!await enabled())throw Error("Browser paused");
    const after=await getTab(t.id);
    if(after.url!==t.url)throw Error("Picker document changed");
    return {ok:state!=="outcome_unknown",state,selection_only:true,
      provider_completion:"not_checked",path_verified:false,
      retry_safe:false};
  }catch{
    // Arming never clicks or submits. Status failure does not prove that a
    // real chooser did not select a file.
    return arm?{ok:false,state:"not_submitted",execution_state:"not_submitted",retry_safe:true}
      :{ok:false,state:"outcome_unknown",retry_safe:false};
  }
}

async function dispatch(req){
  if(!await enabled())throw Error("Browser control paused");
  const a=req.action,b=req.args||{};
  if(a==="capture")return captureChecked(b);
  if(a==="picker_arm"||a==="picker_status")return nativePicker(req);
  if(a==="status")return {last_view_diagnostic:(await chrome.storage.session.get(LAST_VIEW_DIAGNOSTIC))[LAST_VIEW_DIAGNOSTIC]||"not_checked",last_view_identity_method:(await chrome.storage.session.get(LAST_VIEW_IDENTITY_METHOD))[LAST_VIEW_IDENTITY_METHOD]||"not_checked",connected:true,mode:"normal_chrome",version:chrome.runtime.getManifest().version,file_transfers:true,native_picker:true,native_batch_picker:true,async_download_delivery:true,element_refs:true,visual_geometry:true,export_capture:true,tab_capture:await capturePermission(),downloads_permission:await downloadPermission()};
  if(a==="download_check"){
    transferIdentity(b);if(!await downloadPermission())return {ok:false,error:"Enable downloads once in the BLAZAR Browser popup",execution_state:"not_submitted"};
    if(!Number.isInteger(b.download_id)||b.download_id< -1)throw Error("Invalid download ID");
    const capture=b.download_id===-1?await exportSerial(()=>exportDownloadId(b)):null;
    if(capture&&!Number.isInteger(capture.id))return capture;
    const items=await chrome.downloads.search({id:capture?capture.id:b.download_id});
    if(items.length!==1)throw Error("Missing download");
    if(capture){
      const item=items[0],a=capture.arm;
      if(item.incognito||item.byExtensionId||!startedDuring(item,a))throw Error("Export receipt mismatch");
      if(!a.evidence||exportEvidence(item,a)!==a.evidence||
        await exportSourceKey(item)!==a.source_key)throw Error("Export receipt mismatch");
      if(a.blob_url&&(a.blob_witness_sealed!==true||item.url!==a.blob_url))throw Error("Blob export receipt mismatch");
    }else if(items[0].byExtensionId!==chrome.runtime.id)throw Error("Not our download");
    const item=items[0];
    if(item.state==="interrupted")return {state:"interrupted"};
    if(item.state!=="complete")return {state:"downloading"};
    if(!capture)target(item.finalUrl||item.url);
    if(item.danger!=="safe"&&item.danger!=="accepted")throw Error("Chrome blocked or flagged download");
    if(!item.exists||!Number.isSafeInteger(item.fileSize)||item.fileSize<0)throw Error("Download receipt mismatch");
    if(!item.filename.replace(/\\/g,"/").endsWith("/BLAZAR-Transfers/"+b.transfer_id+"/"+b.name))
      return {ok:false,state:"outcome_unknown",retry_safe:false,error:"Chrome download filename route changed; inspect the exact browser download"};
    return {state:"complete",filename:item.filename,size:item.fileSize};
  }
  if(a==="tabs"){
    const tabs=await chrome.tabs.query({});
    return {tabs:tabs.filter(t=>!t.incognito&&safeUrl(t.url)).slice(0,100).map(t=>({tab_id:t.id,url:safeUrl(t.url),active:t.active,title:(t.title||"").slice(0,160)}))};
  }
  if(a==="open"){
    const u=target(b.url);
    const t=await chrome.tabs.create({url:u.href,active:true});
    return {tab_id:t.id,url:u.origin+u.pathname,state:"navigating"};
  }
  if(a==="download_start"){
    let t,url,exportArgs=null;
    try{
      transferIdentity(b);
      if(!await downloadPermission())return {ok:false,error:"Enable downloads once in the BLAZAR Browser popup",error_code:"downloads_permission_required",execution_state:"not_submitted"};
      t=await getTab(b.tab_id);
      if(target(t.url).origin!==b.expected_origin)return {ok:false,error:"Page origin changed; take a new snapshot",error_code:"download_origin_changed",execution_state:"not_submitted"};
      if(typeof b.selector!=="string"||!b.selector||b.selector.length>200)throw Error("Invalid selector");
      if(b.selector.startsWith("click:")||b.selector.startsWith("arm:")){
        if(!b.selector.startsWith("click:ref:")&&!b.selector.startsWith("arm:ref:"))throw Error("Export requires an exact snapshot reference");
        exportArgs=b;
      }else{
        const r=await chrome.scripting.executeScript({target:{tabId:t.id,frameIds:[0]},func:domDownloadLink,args:[t.url,b.selector]});
        if(r[0]?.result?.export===true&&b.selector.startsWith("ref:"))exportArgs={...b,selector:"click:"+b.selector};
        else url=target(r[0]?.result?.href);
      }
      const again=await getTab(t.id);
      if(again.url!==t.url||!await enabled())throw Error("Page or permission changed");
      if(!ensureExportListener())return {ok:false,error:"Chrome download event API unavailable",error_code:"download_api_unavailable",execution_state:"not_submitted"};
    }catch{
      return {ok:false,error:"Download target rejected before submission. Take a fresh snapshot; select one HTTPS link or a labelled Export/Download button ref.",error_code:"download_target_rejected",execution_state:"not_submitted"};
    }
    try{
      if(exportArgs)return await exportSerial(()=>startExport(t,exportArgs));
      return await startDirectDownload(url,b);
    }catch{
      return {ok:false,error:"Download submission outcome unknown; inspect the transfer receipt and Chrome downloads before retrying",error_code:"download_outcome_unknown",state:"outcome_unknown",retry_safe:false};
    }
  }
  const t=await getTab(b.tab_id);
  if(a==="navigate"){const u=target(b.url);await chrome.tabs.update(t.id,{url:u.href});return {tab_id:t.id,state:"navigating"};}
  if(a==="activate"){await chrome.tabs.update(t.id,{active:true});return {tab_id:t.id};}
  if(a==="close"){await chrome.tabs.remove(t.id);return {tab_id:t.id,closed:true};}
  if(a==="snapshot"||a==="action"){
    const op=a==="snapshot"?"snapshot":b.kind;
    if(!["snapshot","click","fill","select","scroll"].includes(op))throw Error("Unsupported action");
    const results=await chrome.scripting.executeScript({target:{tabId:t.id,frameIds:[0]},func:domOperation,args:[t.url,op,b.selector||"",b.value??""]});
    if(!results[0]||!results[0].result)throw Error("Page operation unavailable");
    return {tab_id:t.id,...results[0].result};
  }
  throw Error("Unsupported request");
}
let port=null,timer=null,busy=false,pendingChunk=null;
function rejectChunk(){if(pendingChunk){const p=pendingChunk;pendingChunk=null;clearTimeout(p.timer);p.reject(Error("Native upload interrupted"));}}
function pullChunk(next,id,seq){
  return new Promise((resolve,reject)=>{
    if(port!==next||pendingChunk){reject(Error("Native upload unavailable"));return;}
    const timer=setTimeout(()=>rejectChunk(),10000);
    pendingChunk={id,seq,resolve,reject,timer};
    try{next.postMessage({type:"upload_next",id,seq});}catch{rejectChunk();}
  });
}
async function runUpload(next,id,b){
  let t=null,started=false,committing=false;
  async function inject(op,meta){
    const current=await getTab(b.tab_id);
    if(current.url!==t.url||!await enabled()||port!==next)throw Error("Upload target changed or paused");
    const results=await chrome.scripting.executeScript({target:{tabId:t.id,frameIds:[0]},func:domUpload,args:[t.url,op,id,meta]});
    if(!results[0]?.result)throw Error("Upload operation unavailable");
    return results[0].result;
  }
  try{
    if(!TRANSFER_ID.test(id)||!Number.isSafeInteger(b.size)||b.size<1||b.size>MAX_UPLOAD)throw Error("Invalid upload");
    t=await getTab(b.tab_id);
    if(target(t.url).origin!==b.expected_origin)throw Error("Upload page origin changed");
    const deadline=Math.min(Date.now()+170000,Number(b.expires_at)*1000);
    if(!Number.isFinite(deadline)||Date.now()>=deadline)throw Error("Upload expired");
    await inject("begin",b);started=true;
    let received=0,seq=0;
    while(received<b.size){
      if(Date.now()>=deadline)throw Error("Upload preparation expired");
      const chunk=await pullChunk(next,id,seq);
      if(chunk.type!=="upload_chunk"||chunk.id!==id||chunk.seq!==seq||typeof chunk.data!=="string")throw Error("Invalid native upload chunk");
      const result=await inject("chunk",{seq,data:chunk.data});
      const expected=Math.min(CHUNK,b.size-received);
      if(result.received!==received+expected||chunk.eof!==(result.received===b.size))throw Error("Incomplete transfer");
      received=result.received;seq++;
    }
    if(Date.now()>=deadline)throw Error("Upload expired");
    committing=true;
    return {ok:true,...await inject("commit",{})};
  }catch(e){
    if(started&&!committing)try{await inject("abort",{});}catch{}
    return {ok:false,state:committing?"outcome_unknown":"not_selected",retry_safe:!committing,error:committing?"File selection outcome unknown; inspect page before retrying":"File not selected; check tab, permissions and input"};
  }
}
function schedule(){clearTimeout(timer);timer=setTimeout(()=>{if(port&&!busy){try{port.postMessage({type:"poll"});}catch{disconnect();}}},600);}
function disconnect(){clearTimeout(timer);rejectChunk();const old=port;port=null;busy=false;if(old)try{old.disconnect();}catch{}}
async function refresh(){
  if(!await enabled()){disconnect();await chrome.storage.local.set({connection:"paused"});return;}
  if(port)return;
  const next=chrome.runtime.connectNative(HOST);port=next;
  next.onDisconnect.addListener(()=>{if(port===next){rejectChunk();port=null;busy=false;clearTimeout(timer);chrome.storage.local.set({connection:"disconnected"});}});
  next.onMessage.addListener(async msg=>{
    if(port!==next)return;
    if(msg.type==="upload_chunk"||msg.type==="upload_error"){
      const pending=pendingChunk;
      if(!pending||pending.id!==msg.id||pending.seq!==msg.seq){disconnect();return;}
      pendingChunk=null;clearTimeout(pending.timer);
      if(msg.type==="upload_error")pending.reject(Error("Upload expired"));else pending.resolve(msg);
      return;
    }
    if(msg.type==="idle"||msg.type==="ack"){await chrome.storage.local.set({connection:"connected"});schedule();return;}
    if(msg.type!=="request"||busy)return;
    busy=true;
    let result;
    try{result=msg.request?.action==="upload"?await runUpload(next,msg.id,msg.request.args):{ok:true,...await dispatch(msg.request)};}
    catch(e){result={ok:false,error:"Browser operation refused or failed; check the current page"};}
    busy=false;
    if(port===next)try{next.postMessage({type:"result",id:msg.id,result});}catch{disconnect();}
  });
  next.postMessage({type:"poll"});
}
chrome.runtime.onMessage.addListener(msg=>{if(msg.type==="refresh")refresh().catch(()=>{});});
chrome.runtime.onStartup.addListener(()=>refresh().catch(()=>{}));
chrome.runtime.onInstalled.addListener(()=>refresh().catch(()=>{}));
chrome.storage.onChanged.addListener((changes,area)=>{
  if(area==="local"&&changes.enabled){
    if(changes.enabled.newValue!==true)exportSerial(abortExport).catch(()=>{});
    refresh().catch(()=>{});
  }
});
chrome.permissions.onRemoved.addListener(()=>{exportSerial(abortExport).catch(()=>{});refresh().catch(()=>{});});
chrome.permissions.onAdded?.addListener(()=>ensureExportListener());
chrome.tabs.onUpdated?.addListener((id,change)=>{
  if(change.url)exportSerial(async()=>{
    const a=await exportArm();
    if(a?.tab_id===id&&change.url!==a.url)await abortExport();
  }).catch(()=>{});
});
chrome.tabs.onRemoved?.addListener(id=>{
  exportSerial(async()=>{const a=await exportArm();if(a?.tab_id===id)await abortExport();}).catch(()=>{});
});
chrome.alarms.onAlarm.addListener(a=>{if(a.name==="blazar-reconnect")refresh().catch(()=>{});});
chrome.alarms.create("blazar-reconnect",{periodInMinutes:0.5});
refresh().catch(()=>{});
