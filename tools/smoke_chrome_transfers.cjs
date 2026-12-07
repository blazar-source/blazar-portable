"use strict";
// Real disposable Chromium + loopback TLS fixture. Native mode exercises the
// frozen executable and Native Messaging; the legacy mode mocks chunk frames.
const {chromium}=require("playwright-core");
const fs=require("node:fs"),path=require("node:path"),os=require("node:os"),https=require("node:https"),crypto=require("node:crypto"),assert=require("node:assert/strict");
const {execFileSync,execFile}=require("node:child_process");
const nativeMode=!!process.env.BLAZAR_TRANSFER_FIXTURE_ROOT;
const root=process.env.BLAZAR_TRANSFER_FIXTURE_ROOT||fs.mkdtempSync(path.join(os.tmpdir(),"blazar-real-transfer-"));
function rpc(name,args={}){
  return new Promise((resolve,reject)=>{
    execFile(process.env.BLAZAR_TRANSFER_PYTHON,[path.join(__dirname,"smoke_chrome_transfer_rpc.py"),process.env.BLAZAR_TRANSFER_EXE,process.env.BLAZAR_TRANSFER_CONFIG,root,name,JSON.stringify(args)],{windowsHide:true,timeout:25000},(err,out,stderr)=>{
      if(err)return reject(Error("Frozen fixture RPC failed: "+stderr));
      try{resolve(JSON.parse(out))}catch(e){reject(e)}
    });
  });
}
async function pollTransfer(id,want){
  for(let i=0;i<110;i++){
    const r=await rpc("chrome_transfer_status",{transfer_id:id});
    if(r.state===want)return r;
    if(!r.ok)throw Error(JSON.stringify(r));
    await new Promise(r=>setTimeout(r,150));
  }
  throw Error("Fixture transfer did not finish");
}
const browser=process.argv[2],openssl=process.argv[3];
const host="fixture.blazar.example",cdn="cdn.blazar.example",origin="https://"+host,transferId="f".repeat(32);
const bytes=Buffer.alloc(Number(process.env.BLAZAR_TRANSFER_TEST_BYTES||1048693));for(let i=0;i<bytes.length;i++)bytes[i]=i%251;
const digest=crypto.createHash("sha256").update(bytes).digest("hex");
// Valid image content makes the visual fixture a 32/64px thumbnail, rather
// than Chrome's 18px broken-image alt-text fallback.
const fixtureImage="data:image/svg+xml,"+encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64" fill="#2389d2"/></svg>');
const pageHtml=`<!doctype html><title>Local file fixture</title>
<input id="file" type="file" hidden><a id="download" href="/download">Download fixture</a><p id="state">Waiting</p>
<button onclick="document.querySelector('#choice').textContent='A'">Choice A</button>
<button onclick="document.querySelector('#choice').textContent='B'">Choice B</button>
<button title="More actions">?</button><button aria-disabled="true">Disabled action</button>
<div role="tab" aria-label="Assets" tabindex="0">Library</div>
<div style="cursor:pointer" onclick="document.querySelector('#choice').textContent='Asset'"><img src="${fixtureImage}" alt="Fixture asset" width="32" height="32"></div>
<input type="hidden" value="hidden-fixture-marker"><input type="text" value="private-fixture-value"><p id="choice">None</p>
<img id="unlabelled-card" src="${fixtureImage}" alt="" width="64" height="64" style="cursor:pointer" onclick="document.querySelector('#choice').textContent='Unlabelled'">
<button id="dynamic-export">Export file</button>
<button id="blob-export">Export blob file</button>
<button id="detached-blob-export">Export detached blob file</button>
<button id="cdn-export">Export CDN file</button>
<button id="double-export">Export two files</button>
<button id="double-blob-export">Export two blob files</button>
<script>
globalThis.fixtureExportClicks=0;
function fixtureDownload(url,name){
  const a=document.createElement("a");a.href=url;a.download=name;document.body.append(a);a.click();a.remove();
}
document.querySelector("#dynamic-export").addEventListener("click",()=>{
  globalThis.fixtureExportClicks++;fixtureDownload("/download","dynamic.txt");
});
document.querySelector("#blob-export").addEventListener("click",async()=>{
  globalThis.fixtureExportClicks++;
  const blob=await (await fetch("/download")).blob(),url=URL.createObjectURL(blob);
  fixtureDownload(url,"blob.txt");setTimeout(()=>URL.revokeObjectURL(url),5000);
});
document.querySelector("#detached-blob-export").addEventListener("click",async()=>{
  globalThis.fixtureExportClicks++;
  const blob=await (await fetch("/download")).blob(),url=URL.createObjectURL(blob);
  const a=document.createElement("a");a.href=url;a.download="detached.txt";
  // Intentionally never attach the link: there is no document click witness.
  a.click();setTimeout(()=>URL.revokeObjectURL(url),5000);
});
document.querySelector("#cdn-export").addEventListener("click",()=>{
  globalThis.fixtureExportClicks++;
  fixtureDownload("https://${cdn}/download?token=synthetic-fixture","cdn.txt");
});
document.querySelector("#double-export").addEventListener("click",()=>{
  globalThis.fixtureExportClicks++;
  fixtureDownload("/download?part=1","one.txt");fixtureDownload("/download?part=2","two.txt");
});
document.querySelector("#double-blob-export").addEventListener("click",async()=>{
  globalThis.fixtureExportClicks++;
  const blob=await (await fetch("/download")).blob(),url=URL.createObjectURL(blob);
  // Two connected click events using one URL must still be ambiguous.
  fixtureDownload(url,"one-blob.txt");fixtureDownload(url,"two-blob.txt");
  setTimeout(()=>URL.revokeObjectURL(url),5000);
});
document.querySelector("#file").addEventListener("change",async e=>{
  const f=e.target.files[0];await fetch("/upload",{method:"POST",body:f});document.querySelector("#state").textContent="Received "+f.size;
});
</script>`;
async function main(){
 let ctx,server,received=null;
 try{
  const ext=path.join(root,"extension");fs.cpSync(path.join(__dirname,"../portable/chrome_extension"),ext,{recursive:true});
  const manifest=path.join(ext,"manifest.json"),m=JSON.parse(fs.readFileSync(manifest,"utf8"));
  m.host_permissions=m.optional_host_permissions;delete m.optional_host_permissions;
  m.permissions.push("downloads");delete m.optional_permissions;
  fs.writeFileSync(manifest,JSON.stringify(m));
  if(nativeMode){
    const worker=path.join(ext,"worker.js");
    fs.writeFileSync(worker,fs.readFileSync(worker,"utf8").replace("com.blazar.chrome_bridge",process.env.BLAZAR_TRANSFER_NATIVE_HOST));
  }
  // The shipping profile/registry/permissions are never touched.
  const profile=path.join(root,"profile"),downloads=path.join(root,"downloads");
  fs.mkdirSync(path.join(profile,"Default"),{recursive:true});fs.mkdirSync(downloads);
  fs.writeFileSync(path.join(profile,"Default","Preferences"),JSON.stringify({download:{default_directory:downloads,prompt_for_download:false,directory_upgrade:true},profile:{default_content_setting_values:{automatic_downloads:1}}}));
  const key=path.join(root,"key.pem"),cert=path.join(root,"cert.pem");
  execFileSync(openssl,["req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,"-out",cert,"-days","1","-subj","/CN="+host,"-addext","subjectAltName=DNS:"+host+",DNS:"+cdn],{stdio:"ignore",env:{...process.env,MSYS2_ARG_CONV_EXCL:"*"}});
  const certBytes=fs.readFileSync(cert);
  const spki=crypto.createHash("sha256").update(new crypto.X509Certificate(certBytes).publicKey.export({type:"spki",format:"der"})).digest("base64");
  server=https.createServer({key:fs.readFileSync(key),cert:certBytes},(req,res)=>{
    if(req.url==="/upload"&&req.method==="POST"){
      const chunks=[];req.on("data",b=>chunks.push(b));req.on("end",()=>{received=Buffer.concat(chunks);res.end("ok")});return;
    }
    if(req.url==="/download"||req.url.startsWith("/download?")){res.writeHead(200,{"Content-Type":"application/octet-stream","Content-Disposition":"attachment; filename=fixture.txt"});res.end(bytes);return;}
    res.writeHead(200,{"Content-Type":"text/html; charset=utf-8"});res.end(pageHtml);
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  const portNumber=server.address().port;
  ctx=await chromium.launchPersistentContext(profile,{executablePath:browser,headless:process.env.BLAZAR_TEST_HEADLESS==="1",acceptDownloads:true,downloadsPath:downloads,env:nativeMode?{...process.env,LOCALAPPDATA:root}:process.env,args:[
    "--disable-extensions-except="+ext,"--load-extension="+ext,"--disable-background-networking","--no-first-run","--no-proxy-server",
    "--host-resolver-rules=MAP "+host+" 127.0.0.1:"+portNumber+", MAP "+cdn+" 127.0.0.1:"+portNumber,
    "--ignore-certificate-errors-spki-list="+spki]});
  const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker",{timeout:15000});
  const page=ctx.pages()[0]||await ctx.newPage();await page.goto(origin+"/",{timeout:12000});
  const tab=await sw.evaluate(async url=>(await chrome.tabs.query({})).find(t=>t.url===url).id,origin+"/");
  // Set permission/enable state in disposable fixture only.
  await sw.evaluate(async()=>{await chrome.storage.local.set({enabled:true})});
  if(nativeMode){
    let ready;
    for(let i=0;i<20;i++){ready=await rpc("chrome_status");if(ready.ok&&ready.file_transfers)break;await new Promise(r=>setTimeout(r,300))}
    assert.equal(ready.ok,true,JSON.stringify(ready));assert.equal(ready.version,m.version);assert.equal(ready.element_refs,true);assert.equal(ready.visual_geometry,true);assert.equal(ready.export_capture,true);
    const catalog=await rpc("tools/list");assert.equal(catalog.length,13);assert.ok(catalog.includes("chrome_upload"));
    console.log("FROZEN_CHROME_CATALOG_PASS",catalog.length);
    const byLabel=(s,label)=>{const row=s.elements.find(e=>e.label===label);assert.ok(row,"missing "+label);return row;};
    const work=path.join(root,"work"),source=path.join(work,"fixture.txt"),destination=path.join(work,"saved.txt");
    let snap;
    const exportOnly=process.env.BLAZAR_EXPORT_ONLY==="1";
    if(!exportOnly){
    // Regression: a provider asset catalogue precedes a dynamically mounted
    // export drawer in DOM order. The 120-control budget must favour what
    // the owner can currently interact with, not the earliest asset cards.
    await page.evaluate(()=>{
      const catalogue=document.createElement("section");catalogue.id="priority-catalogue";
      Object.assign(catalogue.style,{position:"absolute",top:"200vh",left:"0"});
      for(let i=0;i<180;i++){
        const b=document.createElement("button");b.id="priority-asset-"+i;b.textContent="Asset "+i;catalogue.append(b);
      }
      document.body.prepend(catalogue);
      const drawer=document.createElement("section");drawer.id="priority-drawer";
      Object.assign(drawer.style,{position:"fixed",right:"12px",bottom:"12px",zIndex:"1000",background:"white",padding:"16px"});
      drawer.innerHTML='<button id="priority-export">Export selected model</button><button id="priority-format">GLB</button><input id="priority-file" type="file" hidden>';
      document.body.append(drawer);
    });
    let prioritized=await rpc("chrome_snapshot",{tab_id:tab});
    assert.equal(prioritized.ok,true);
    assert.ok(prioritized.elements.length<=120);
    const priorityById=(s,id)=>s.elements.find(e=>e.id===id);
    const exportRow=priorityById(prioritized,"priority-export");
    assert.ok(exportRow&&exportRow.rect&&exportRow.ref.startsWith("ref:"),"late export control starved by catalogue");
    assert.ok(priorityById(prioritized,"priority-format"),"late format control starved by catalogue");
    assert.ok(prioritized.file_inputs.some(e=>e.selector==="#priority-file"&&e.ref.startsWith("ref:")));
    // >120 genuinely on-screen controls: a late semantic popover must still win.
    await page.evaluate(()=>{
      const catalogue=document.querySelector("#priority-catalogue");
      Object.assign(catalogue.style,{position:"fixed",top:"0",left:"0",width:"80vw",height:"75vh",display:"grid",gridTemplateColumns:"repeat(15,1fr)",gridTemplateRows:"repeat(12,1fr)",zIndex:"10",background:"white"});
      const drawer=document.querySelector("#priority-drawer");
      drawer.setAttribute("role","dialog");drawer.setAttribute("aria-label","Export options");
      drawer.style.top="16px";drawer.style.bottom="auto";
    });
    prioritized=await rpc("chrome_snapshot",{tab_id:tab});
    const next=priorityById(prioritized,"priority-export");
    assert.ok(next&&next.rect,"late dialog starved by viewport catalogue");
    assert.equal((await rpc("chrome_action",{tab_id:tab,kind:"click",selector:exportRow.ref})).ok,false);
    // A native top-layer popover, even without a dialog role, gets priority.
    await page.evaluate(()=>{
      const drawer=document.querySelector("#priority-drawer");drawer.removeAttribute("role");
      drawer.setAttribute("popover","manual");drawer.showPopover();
      const p=document.createElement("button");p.id="priority-popover";p.textContent="Download preview";drawer.append(p);
    });
    prioritized=await rpc("chrome_snapshot",{tab_id:tab});
    assert.ok(priorityById(prioritized,"priority-popover"),"late popover control missing");
    // Frame trimming must keep the high-priority controls at the front
    // even when the lower-priority catalogue contains large CJK/emoji labels.
    await page.evaluate(()=>{
      const catalogue=document.querySelector("#priority-catalogue");
      for(const b of catalogue.querySelectorAll("button"))b.textContent="漢字🚀".repeat(45);
      const paragraph=document.createElement("p");paragraph.textContent="漢字🚀".repeat(9000);catalogue.prepend(paragraph);
    });
    prioritized=await rpc("chrome_snapshot",{tab_id:tab});
    assert.equal(prioritized.ok,true);
    assert.ok(priorityById(prioritized,"priority-popover"),"priority lost during Unicode frame trimming");
    const priorityBytes=JSON.stringify(prioritized).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0")).length;
    assert.ok(priorityBytes<200000,"priority snapshot exceeded native frame budget");
    // Sensitive forms remain owner-only regardless of ranking.
    await page.evaluate(()=>{const input=document.createElement("input");input.id="fixture-password";input.type="password";document.querySelector("#priority-drawer").append(input);});
    assert.equal((await rpc("chrome_snapshot",{tab_id:tab})).ok,false);
    await page.evaluate(()=>{document.querySelector("#priority-drawer").remove();document.querySelector("#priority-catalogue").remove();});
    console.log("FROZEN_SNAPSHOT_PRIORITY_PASS", "late_drawer,viewport_catalogue,dialog,popover,stale_ref,file_input,sensitive_form");
    if(process.env.BLAZAR_SNAPSHOT_PRIORITY_ONLY==="1")return;
    snap=await rpc("chrome_snapshot",{tab_id:tab});assert.equal(snap.file_inputs[0].selector,"#file");
    assert.ok(snap.file_inputs[0].ref.startsWith("ref:"));
    assert.ok(!JSON.stringify(snap).includes("private-fixture-value"));
    assert.ok(!JSON.stringify(snap).includes("hidden-fixture-marker"));
    assert.ok(byLabel(snap,"More actions").ref.startsWith("ref:"));
    assert.equal(byLabel(snap,"Assets").role,"tab");
    assert.equal(byLabel(snap,"Disabled action").disabled,true);
    const click=selector=>rpc("chrome_action",{tab_id:tab,kind:"click",selector});
    const previous=byLabel(snap,"Choice B").ref;
    assert.equal((await click(previous)).ok,true);
    assert.equal(await page.locator("#choice").innerText(),"B");
    assert.equal((await click(byLabel(snap,"Disabled action").ref)).ok,false);
    // Exact node replacement and same-node mutation must fail closed.
    await page.getByRole("button",{name:"Choice B",exact:true}).evaluate(e=>e.replaceWith(e.cloneNode(true)));
    assert.equal((await click(previous)).ok,false);
    const changed=byLabel(snap,"Choice A").ref;
    await page.getByRole("button",{name:"Choice A",exact:true}).evaluate(e=>{e.textContent="Changed A";});
    assert.equal((await click(changed)).ok,false);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    assert.equal((await click(previous)).ok,false);
    assert.equal((await click(byLabel(snap,"Fixture asset").ref)).ok,true);
    assert.equal(await page.locator("#choice").innerText(),"Asset");
    assert.equal((await click("button[title='More actions']")).ok,true);
    console.log("FROZEN_SNAPSHOT_REFS_PASS exact_node,replacement,mutation,renewal,aria_disabled,thumbnail,legacy_css");
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    assert.ok(snap.viewport.width>0&&snap.viewport.height>0);
    const candidate=snap.visual_candidates.find(e=>e.tag==="img"&&!e.label&&e.rect.w===64);
    assert.ok(candidate,"unlabelled visual target missing");
    assert.equal((await click(candidate.ref)).ok,true);
    assert.equal(await page.locator("#choice").innerText(),"Unlabelled");
    await page.locator("#unlabelled-card").evaluate(e=>{e.style.marginLeft="20px"});
    assert.equal((await click(candidate.ref)).ok,false);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const moved=snap.visual_candidates.find(e=>e.tag==="img"&&!e.label&&e.rect.w===64);
    assert.ok(moved);
    await page.locator("#unlabelled-card").evaluate(e=>{
      const r=e.getBoundingClientRect(),cover=document.createElement("div");cover.id="fixture-cover";
      Object.assign(cover.style,{position:"fixed",left:r.x+"px",top:r.y+"px",width:r.width+"px",height:r.height+"px",zIndex:"99",background:"black"});document.body.append(cover);
    });
    assert.equal((await click(moved.ref)).ok,false);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    assert.equal(snap.visual_candidates.some(e=>e.tag==="img"&&!e.label&&e.rect.w===64),false);
    await page.locator("#fixture-cover").evaluate(e=>e.remove());
    console.log("FROZEN_VISUAL_GEOMETRY_PASS unlabelled_card,viewport,stale_geometry,occlusion");
    // Exercise the real Native Messaging boundary with CJK + surrogate pairs:
    // Python serializes these as ASCII escapes, larger than UTF-8 JSON.
    await page.evaluate(()=>{
      const box=document.createElement("div");box.id="fixture-international";
      const text=document.createElement("p");text.textContent="\u6f22\u5b57\ud83d\ude80".repeat(9000);box.append(text);
      for(let i=0;i<120;i++){const b=document.createElement("button");b.textContent="\u6f22\u5b57\ud83d\ude80".repeat(45);box.append(b);}
      const input=document.createElement("input");input.type="file";input.hidden=true;input.id="fixture-long-"+ "x".repeat(3000);box.append(input);
      document.body.append(box);
    });
    const international=await rpc("chrome_snapshot",{tab_id:tab});
    assert.equal(international.ok,true,"International snapshot failed to cross Native Messaging");
    assert.ok(international.elements.length<=120);
    assert.ok(international.file_inputs[1].ref.startsWith("ref:"));
    assert.equal(international.file_inputs[1].selector,null);
    const asciiBytes=JSON.stringify(international).replace(/[\u007f-\uffff]/g,c=>"\\u"+c.charCodeAt(0).toString(16).padStart(4,"0")).length;
    assert.ok(asciiBytes<200000,"Native ASCII snapshot too large: "+asciiBytes);
    await page.locator("#fixture-international").evaluate(e=>e.remove());
    console.log("FROZEN_INTERNATIONAL_FRAME_PASS",asciiBytes,"CJK,surrogates,bounded_selectors");
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    fs.writeFileSync(source,bytes);
    const queued=await rpc("chrome_upload",{tab_id:tab,selector:snap.file_inputs[0].ref,path:source,expected_origin:origin});
    assert.equal(queued.ok,true,JSON.stringify(queued));
    const selected=await pollTransfer(queued.transfer_id,"selected");assert.equal(selected.bytes,bytes.length);
    await page.waitForFunction(size=>document.querySelector("#state").textContent==="Received "+size,bytes.length,{timeout:15000});
    assert.equal(crypto.createHash("sha256").update(received).digest("hex"),digest);
    console.log("FROZEN_NATIVE_UPLOAD_SHA256_PASS",bytes.length,digest);
    const cdp=await ctx.newCDPSession(page);await cdp.send("Browser.setDownloadBehavior",{behavior:"default"});
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const dl=await rpc("chrome_download",{tab_id:tab,selector:byLabel(snap,"Download fixture").ref,destination,expected_origin:origin});
    assert.equal(dl.ok,true,JSON.stringify(dl));
    let saved;
    try{saved=await pollTransfer(dl.transfer_id,"saved");}
    catch(e){
      const details=await sw.evaluate(async transferId=>{
        const items=await chrome.downloads.search({});
        let check;
        try{check=await dispatch({action:"download_check",args:{transfer_id:transferId,name:"payload.txt",download_id:items[0]?.id}});}
        catch(err){check={error:err.message};}
        return {check,extension_id:chrome.runtime.id,downloads:items.map(({id,filename,referrer,url,finalUrl,state,danger,exists,fileSize,byExtensionId})=>({id,filename,referrer,url,finalUrl,state,danger,exists,fileSize,byExtensionId}))};
      },dl.transfer_id);
      console.log("DIRECT_FIXTURE_ONLY_METADATA",JSON.stringify(details));throw e;
    }
    assert.equal(saved.bytes,bytes.length);assert.equal(saved.sha256,digest);
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(destination)).digest("hex"),digest);
    console.log("FROZEN_NATIVE_DOWNLOAD_SAVED_SHA256_PASS",saved.bytes,saved.sha256);
    }else{
      const cdp=await ctx.newCDPSession(page);await cdp.send("Browser.setDownloadBehavior",{behavior:"default"});
    }
    await page.bringToFront();
    await sw.evaluate(async id=>{const t=await chrome.tabs.get(id);await chrome.windows.update(t.windowId,{focused:true});},tab);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    // A second tab of this origin must prevent clicking or claiming a download.
    const duplicate=await ctx.newPage();await duplicate.goto(origin+"/other");
    await page.bringToFront();
    await sw.evaluate(async id=>{const t=await chrome.tabs.get(id);await chrome.windows.update(t.windowId,{focused:true});},tab);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const blocked=await rpc("chrome_download",{tab_id:tab,selector:"click:"+byLabel(snap,"Export file").ref,destination:path.join(work,"blocked.txt"),expected_origin:origin});
    assert.equal(blocked.ok,false,JSON.stringify(blocked));assert.equal(blocked.execution_state,"not_submitted");
    assert.equal(await page.evaluate(()=>globalThis.fixtureExportClicks),0);
    assert.equal(fs.existsSync(path.join(work,"blocked.txt")),false);
    await duplicate.close();await page.bringToFront();
    await sw.evaluate(async id=>{const t=await chrome.tabs.get(id);await chrome.windows.update(t.windowId,{focused:true});},tab);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    console.log("FROZEN_EXPORT_DUPLICATE_ORIGIN_REFUSED_PASS no_click,no_file");
    const ex=byLabel(snap,"Export file");
    const clicksBefore=await page.evaluate(()=>globalThis.fixtureExportClicks);
    const invalid=await rpc("chrome_download",{tab_id:tab,selector:"#dynamic-export",destination:path.join(work,"css-refused.txt"),expected_origin:origin});
    assert.equal(invalid.ok,false);assert.equal(invalid.execution_state,"not_submitted");
    assert.match(invalid.transfer_id,/^[0-9a-f]{32}$/);
    assert.equal(await page.evaluate(()=>globalThis.fixtureExportClicks),clicksBefore);
    console.log("NATIVE_CSS_BUTTON_REFUSAL_WITH_RECEIPT_PASS");
    const dynamic=await rpc("chrome_download",{tab_id:tab,selector:ex.ref,destination:path.join(work,"dynamic.txt"),expected_origin:origin});
    console.log("DYNAMIC_EXPORT_START",JSON.stringify(dynamic));
    assert.equal(dynamic.ok,true,JSON.stringify(dynamic));
    let dynamicSaved;
    try{dynamicSaved=await pollTransfer(dynamic.transfer_id,"saved");}
    catch(e){
      const items=await sw.evaluate(async()=>({downloads:(await chrome.downloads.search({})).map(({filename,referrer,url,finalUrl,state,danger,byExtensionId})=>({filename,referrer,url,finalUrl,state,danger,byExtensionId})),arm:(await chrome.storage.session.get("blazarExportArmV1")).blazarExportArmV1}));
      console.log("DYNAMIC_FIXTURE_ONLY_METADATA",JSON.stringify(items));throw e;
    }
    assert.equal(dynamicSaved.bytes,bytes.length);assert.equal(dynamicSaved.sha256,digest);
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(work,"dynamic.txt"))).digest("hex"),digest);
    console.log("FROZEN_CLICK_EXPORT_SHA256_PASS",dynamicSaved.bytes,dynamicSaved.sha256);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const trustedBefore=await page.evaluate(()=>globalThis.fixtureExportClicks);
    const trusted=await rpc("chrome_download",{tab_id:tab,selector:"arm:"+byLabel(snap,"Export file").ref,
      destination:path.join(work,"trusted-click.txt"),expected_origin:origin});
    assert.equal(trusted.ok,true,JSON.stringify(trusted));
    assert.equal(trusted.state,"awaiting_download");
    assert.equal(await page.evaluate(()=>globalThis.fixtureExportClicks),trustedBefore,"arm-only must not synthesize a click");
    await page.getByRole("button",{name:"Export file",exact:true}).click();
    assert.equal(await page.evaluate(()=>globalThis.fixtureExportClicks),trustedBefore+1);
    let trustedSaved;
    try{trustedSaved=await pollTransfer(trusted.transfer_id,"saved");}
    catch(e){
      const details=await sw.evaluate(async()=>({downloads:(await chrome.downloads.search({})).map(({filename,referrer,state,byExtensionId})=>({filename,hasReferrer:!!referrer,state,byExtensionId})),
        arm:(await chrome.storage.session.get("blazarExportArmV1")).blazarExportArmV1}));
      console.log("TRUSTED_FIXTURE_METADATA",JSON.stringify(details));throw e;
    }
    assert.equal(trustedSaved.sha256,digest);
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(work,"trusted-click.txt"))).digest("hex"),digest);
    console.log("FROZEN_ARM_THEN_REAL_CLICK_SHA256_PASS",trustedSaved.bytes,trustedSaved.sha256);
    // After a long trusted export, MV3 may reconnect. Retry only the harmless
    // snapshot read; never repeat the click, transfer or any paid action.
    assert.equal(page.url(),origin+"/","Trusted export unexpectedly navigated the fixture");
    let snapshotAttempts=0,readFailures=[];
    for(;snapshotAttempts<8;snapshotAttempts++){
      snap=await rpc("chrome_snapshot",{tab_id:tab});
      if(snap?.ok===true&&Array.isArray(snap.elements))break;
      readFailures.push({ok:snap?.ok===true,error_code:String(snap?.error_code||"unknown").slice(0,65),
        state:String(snap?.state||"unknown").slice(0,65)});
      await new Promise(r=>setTimeout(r,400));
    }
    assert.ok(snap?.ok===true&&Array.isArray(snap.elements),
      "Trusted export saved but DOM read did not recover: "+JSON.stringify(readFailures.slice(-4)));
    console.log("FROZEN_POST_TRUSTED_EXPORT_READ_PASS attempts",snapshotAttempts+1);
    const blob=await rpc("chrome_download",{tab_id:tab,selector:"click:"+byLabel(snap,"Export blob file").ref,destination:path.join(work,"blob.txt"),expected_origin:origin});
    assert.equal(blob.ok,true,JSON.stringify(blob));
    let blobSaved;
    try{blobSaved=await pollTransfer(blob.transfer_id,"saved");}
    catch(e){
      const details=await sw.evaluate(async()=>({downloads:(await chrome.downloads.search({})).map(({filename,referrer,url,finalUrl,state,danger,byExtensionId})=>({filename,referrer,url,finalUrl,state,danger,byExtensionId})),arm:(await chrome.storage.session.get("blazarExportArmV1")).blazarExportArmV1}));
      console.log("BLOB_FIXTURE_ONLY_METADATA",JSON.stringify(details));throw e;
    }
    assert.equal(blobSaved.bytes,bytes.length);assert.equal(blobSaved.sha256,digest);
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(work,"blob.txt"))).digest("hex"),digest);
    console.log("FROZEN_BLOB_EXPORT_SHA256_PASS",blobSaved.bytes,blobSaved.sha256);
    const beforeDetached=await sw.evaluate(async()=>(await chrome.downloads.search({})).map(x=>x.id));
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const detached=await rpc("chrome_download",{tab_id:tab,selector:byLabel(snap,"Export detached blob file").ref,destination:path.join(work,"detached.txt"),expected_origin:origin});
    assert.equal(detached.ok,true,JSON.stringify(detached));
    const detachedSaved=await pollTransfer(detached.transfer_id,"saved");
    assert.equal(detachedSaved.bytes,bytes.length);assert.equal(detachedSaved.sha256,digest);
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(work,"detached.txt"))).digest("hex"),digest);
    const detachedDownloads=await sw.evaluate(async before=>(await chrome.downloads.search({})).filter(x=>!before.includes(x.id)),beforeDetached);
    assert.equal(detachedDownloads.length,1);
    assert.ok(detachedDownloads[0].url.startsWith("blob:"+origin+"/"));
    assert.equal(detachedDownloads[0].referrer,"");assert.equal(detachedDownloads[0].state,"complete");
    assert.ok(detachedDownloads[0].filename.replace(/\\/g,"/").includes("/BLAZAR-Transfers/"));
    console.log("FROZEN_DETACHED_BLOB_ORIGIN_EXPORT_PASS",detachedSaved.bytes,detachedSaved.sha256);
    // The owner may be using another tab/app: exact target provenance,
    // not the desktop foreground, must control browser export.
    const unrelated=await ctx.newPage();await unrelated.goto("about:blank");await unrelated.bringToFront();
    assert.equal(await sw.evaluate(async id=>(await chrome.tabs.get(id)).active,tab),false);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const cdnExport=await rpc("chrome_download",{tab_id:tab,selector:"click:"+byLabel(snap,"Export CDN file").ref,destination:path.join(work,"cdn.txt"),expected_origin:origin});
    assert.equal(cdnExport.ok,true,JSON.stringify(cdnExport));
    let cdnSaved;
    try{cdnSaved=await pollTransfer(cdnExport.transfer_id,"saved");}
    catch(e){
      const details=await sw.evaluate(async()=>({downloads:(await chrome.downloads.search({})).map(({filename,referrer,url,finalUrl,state,danger,byExtensionId})=>({filename,referrer,url,finalUrl,state,danger,byExtensionId})),arm:(await chrome.storage.session.get("blazarExportArmV1")).blazarExportArmV1}));
      console.log("CDN_FIXTURE_ONLY_METADATA",JSON.stringify(details));throw e;
    }
    assert.equal(cdnSaved.bytes,bytes.length);assert.equal(cdnSaved.sha256,digest);
    assert.equal(crypto.createHash("sha256").update(fs.readFileSync(path.join(work,"cdn.txt"))).digest("hex"),digest);
    console.log("FROZEN_CDN_ORIGIN_REFERRER_EXPORT_PASS",cdnSaved.bytes,cdnSaved.sha256);
    console.log("FROZEN_BACKGROUND_TAB_EXPORT_PASS");
    await unrelated.close();await page.bringToFront();
    // Only this disposable profile permits automatic multiple downloads so
    // the real Chrome event stream can exercise ambiguous attribution.
    const beforeDouble=await sw.evaluate(async()=>(await chrome.downloads.search({})).length);
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const double=await rpc("chrome_download",{tab_id:tab,selector:"click:"+byLabel(snap,"Export two files").ref,destination:path.join(work,"ambiguous.txt"),expected_origin:origin});
    assert.equal(double.ok,true,JSON.stringify(double));
    let uncertain;
    for(let i=0;i<20;i++){
      uncertain=await rpc("chrome_transfer_status",{transfer_id:double.transfer_id});
      if(!uncertain.ok)break;
      await new Promise(r=>setTimeout(r,150));
    }
    assert.equal(uncertain.ok,false,JSON.stringify(uncertain));assert.equal(uncertain.state,"outcome_unknown");assert.equal(uncertain.retry_safe,false);
    assert.equal(fs.existsSync(path.join(work,"ambiguous.txt")),false);
    assert.equal((await sw.evaluate(async()=>(await chrome.downloads.search({})).length))-beforeDouble,2);
    console.log("FROZEN_EXPORT_AMBIGUOUS_REFUSED_PASS two_real_downloads,no_file,no_replay");
    const beforeDoubleBlob=await sw.evaluate(async()=>(await chrome.downloads.search({})).map(x=>x.id));
    snap=await rpc("chrome_snapshot",{tab_id:tab});
    const doubleBlob=await rpc("chrome_download",{tab_id:tab,selector:"click:"+byLabel(snap,"Export two blob files").ref,destination:path.join(work,"ambiguous-blob.txt"),expected_origin:origin});
    assert.equal(doubleBlob.ok,true,JSON.stringify(doubleBlob));
    let ambiguousBlob;
    for(let i=0;i<20;i++){
      ambiguousBlob=await rpc("chrome_transfer_status",{transfer_id:doubleBlob.transfer_id});
      if(!ambiguousBlob.ok)break;
      await new Promise(r=>setTimeout(r,150));
    }
    assert.equal(ambiguousBlob.ok,false,JSON.stringify(ambiguousBlob));assert.equal(ambiguousBlob.state,"outcome_unknown");assert.equal(ambiguousBlob.retry_safe,false);
    assert.equal(fs.existsSync(path.join(work,"ambiguous-blob.txt")),false);
    const doubleBlobDownloads=await sw.evaluate(async before=>(await chrome.downloads.search({})).filter(x=>!before.includes(x.id)),beforeDoubleBlob);
    assert.ok(doubleBlobDownloads.length>=1&&doubleBlobDownloads.length<=2);
    assert.ok(doubleBlobDownloads.every(x=>x.url.startsWith("blob:"+origin+"/")));
    console.log("FROZEN_BLOB_AMBIGUOUS_REFUSED_PASS two_connected_clicks,same_blob_url,no_file,no_replay");
    return;
  }
  const snap=await sw.evaluate(async tab_id=>dispatch({action:"snapshot",args:{tab_id}}),tab);
  assert.equal(snap.file_inputs[0].selector,"#file");
  const testChunks=[];for(let i=0;i<bytes.length;i+=128*1024)testChunks.push(bytes.subarray(i,i+128*1024).toString("base64"));
  const result=await sw.evaluate(async({tab,id,origin,size,chunks})=>{
    // Close only the test extension's failed native connection. Supply real
    // chunk frames to runUpload; the actual page injection path is unchanged.
    disconnect();
    const fake={postMessage(msg){if(msg.type!=="upload_next")throw Error("unexpected fixture frame");const p=pendingChunk;pendingChunk=null;clearTimeout(p.timer);p.resolve({type:"upload_chunk",id:msg.id,seq:msg.seq,data:chunks[msg.seq],eof:msg.seq===chunks.length-1});},disconnect(){}};
    port=fake;
    try{return await runUpload(fake,id,{tab_id:tab,selector:"#file",expected_origin:origin,name:"fixture.txt",mime:"text/plain",size,expires_at:Date.now()/1000+180});}
    finally{disconnect();}
  },{tab,id:"e".repeat(32),origin,size:bytes.length,chunks:testChunks});
  assert.equal(result.ok,true,JSON.stringify(result));assert.equal(result.state,"selected");
  await page.waitForFunction(size=>document.querySelector("#state").textContent==="Received "+size,bytes.length,{timeout:15000});
  assert.equal(crypto.createHash("sha256").update(received).digest("hex"),digest);
  console.log("REAL_CHROME_UPLOAD_SHA256_PASS",bytes.length,digest);
  // Disable Playwright's download filename override for this fixture. Keep
  // the disposable profile's own download directory and Chrome's native API.
  const cdp=await ctx.newCDPSession(page);
  await cdp.send("Browser.setDownloadBehavior",{behavior:"default"});
  const dl=await sw.evaluate(async({tab,id,origin})=>dispatch({action:"download_start",args:{tab_id:tab,selector:"#download",transfer_id:id,name:"payload.txt",expected_origin:origin}}),{tab,id:transferId,origin});
  let status;
  for(let i=0;i<40;i++){
    try{status=await sw.evaluate(async({id,dl})=>dispatch({action:"download_check",args:{transfer_id:id,name:"payload.txt",download_id:dl}}),{id:transferId,dl:dl.download_id});}
    catch(e){const items=await sw.evaluate(id=>chrome.downloads.search({id}),dl.download_id);console.log("FIXTURE_DOWNLOAD_METADATA",JSON.stringify(items.map(({filename,exists,fileSize,state,danger,byExtensionId})=>({filename,exists,fileSize,state,danger,byExtensionId}))));throw e;}
    if(status.state==="complete")break;
    await new Promise(r=>setTimeout(r,250));
  }
  assert.equal(status.state,"complete",JSON.stringify(status));
  assert.equal(status.size,bytes.length);
  assert.ok(path.resolve(status.filename).startsWith(path.resolve(downloads)+path.sep),"not inside disposable fixture");
  assert.equal(crypto.createHash("sha256").update(fs.readFileSync(status.filename)).digest("hex"),digest);
  console.log("REAL_CHROME_DOWNLOAD_SHA256_PASS",status.size,digest);
 }finally{
  if(ctx)await ctx.close();
  if(server)await new Promise(resolve=>server.close(resolve));
  if(!nativeMode)fs.rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:200});
 }
}
main().catch(e=>{console.error(e.stack);process.exitCode=1});
