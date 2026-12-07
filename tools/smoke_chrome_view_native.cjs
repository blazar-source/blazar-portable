"use strict";
const {chromium}=require("playwright-core"),fs=require("fs"),path=require("path"),assert=require("node:assert/strict");
const {execFile}=require("node:child_process");
const root=process.env.BLAZAR_VIEW_FIXTURE_ROOT,exe=process.env.BLAZAR_VIEW_EXE,cfg=process.env.BLAZAR_VIEW_CONFIG,python=process.env.BLAZAR_VIEW_PYTHON;
const host=process.env.BLAZAR_VIEW_NATIVE_HOST,origin="https://example.org",sleep=ms=>new Promise(r=>setTimeout(r,ms));
function rpc(name,args={}){
  return new Promise((resolve,reject)=>{
    execFile(python,[path.join(__dirname,"smoke_chrome_view_rpc.py"),exe,cfg,root,name,JSON.stringify(args)],
      {windowsHide:true,timeout:30000},(err,out,stderr)=>{
        if(err)return reject(Error("Fixture MCP call failed: "+stderr));try{resolve(JSON.parse(out))}catch(e){reject(e);}
      });
  });
}
const gl='<!doctype html><title>Fixture</title><body style="margin:0;background:#412b78"><h1 style="color:white">BLAZAR synthetic fixture only</h1><canvas width="800" height="420" id="c"></canvas><script>const g=c.getContext("webgl",{preserveDrawingBuffer:true});if(g){g.enable(g.SCISSOR_TEST);for(let i=0;i<4;i++){g.scissor(i*200,0,200,420);g.clearColor(i===0?1:0,i===1?1:0,i===2?1:0,1);g.clear(g.COLOR_BUFFER_BIT);}document.body.dataset.gl="yes";}else document.body.dataset.gl="no";</script>';
const noise='<body style="margin:0"><canvas width="1920" height="1080" id="c"></canvas><script>const ctx=c.getContext("2d"),im=ctx.createImageData(c.width,c.height);let n=1;for(let i=0;i<im.data.length;i+=4){n=(Math.imul(n,1664525)+1013904223)|0;im.data[i]=n&255;im.data[i+1]=(n>>>8)&255;im.data[i+2]=(n>>>16)&255;im.data[i+3]=255;}ctx.putImageData(im,0,0);</script>';
async function fixture(label,grant){
  const ext=path.join(root,label+"-ext"),bundled=process.env.BLAZAR_VIEW_EXTENSION_SRC||path.join(path.dirname(exe),"_internal","portable","chrome_extension");
  fs.cpSync(bundled,ext,{recursive:true});
  const m=JSON.parse(fs.readFileSync(path.join(ext,"manifest.json")));
  assert.equal(m.version,"0.3.8");
  m.host_permissions=grant?["<all_urls>"]:["https://*/*"]; if(grant)m.permissions.push("downloads");
  fs.writeFileSync(path.join(ext,"manifest.json"),JSON.stringify(m));
  const wp=path.join(ext,"worker.js");
  let worker=fs.readFileSync(wp,"utf8").replace('const HOST="com.blazar.chrome_bridge";','const HOST='+JSON.stringify(host)+';');
  if(process.env.BLAZAR_TEST_MISSING_DOCID==="1"){
    const marker="return verifiedCaptureIdentity(r);";
    assert.equal(worker.split(marker).length,2,"candidate identity marker changed");
    // Fixture only: emulate Chrome dropping InjectionResult.documentId.
    worker=worker.replace(marker,"return verifiedCaptureIdentity(r.map(({documentId,...entry})=>entry));");
  }
  fs.writeFileSync(wp,worker);
  const ctx=await chromium.launchPersistentContext(path.join(root,label+"-profile"),{channel:"chromium",headless:process.env.BLAZAR_VIEW_HEADED!=="1",
    viewport:{width:960,height:640},args:["--disable-extensions-except="+ext,"--load-extension="+ext,"--disable-background-networking","--no-first-run","--use-angle=swiftshader","--enable-unsafe-swiftshader"],
    env:{...process.env,LOCALAPPDATA:root}});
  try{
    await ctx.route("https://example.org/**",r=>r.fulfill({contentType:"text/html",body:r.request().url().endsWith("/frame")?"<p>Same-origin fixture frame</p>":gl}));
    await ctx.route("https://example.com/**",r=>r.fulfill({contentType:"text/html",body:"<p>Cross-origin fixture frame</p>"}));
    const page=ctx.pages()[0]||await ctx.newPage();await page.goto(origin+"/");await page.bringToFront();
    await page.waitForFunction(()=>document.body.dataset.gl==="yes",{},{timeout:10000});
    const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker",{timeout:10000});
    await sw.evaluate(async()=>chrome.storage.local.set({enabled:true}));
    let status;
    for(let i=0;i<20;i++){status=await rpc("chrome_status");if(status.ok&&status.connected)break;await sleep(400);}
    assert.ok(status?.ok&&status?.connected,JSON.stringify(status));
    assert.equal(status.tab_capture,grant); assert.equal(status.downloads_permission,grant);assert.equal(status.last_view_identity_method,"not_checked");
    const tabs=(await rpc("chrome_tabs")).tabs;const tab=tabs.find(t=>t.active&&t.url===origin+"/");
    assert.ok(tab,JSON.stringify(tabs));const args={tab_id:tab.tab_id,expected_origin:origin,max_width:960};
    const view=async(more={})=>{await sleep(550);return rpc("chrome_view",{...args,...more});};
    if(!grant){
      const denied=await view();assert.equal(denied.ok,false);assert.equal(denied.error_code,"capture_permission_required");
      assert.ok((await rpc("chrome_snapshot",{tab_id:tab.tab_id})).ok);
      console.log("PASS missing optional grant; DOM remains available");return;
    }
    const cat=await rpc("tools/list");assert.equal(cat.length,13);assert.ok(cat.some(t=>t.name==="chrome_view"&&t.output===null));
    const image=await view();assert.equal(image.type,"image",JSON.stringify(image));assert.equal(image.width,960);assert.equal(image.height,640);
    assert.deepEqual(image.pixels,[[255,0,0],[0,255,0],[0,0,255],[0,0,0]]);assert.ok(image.bytes<=175000);
    console.log("PASS genuine WebGL through frozen host and MCP ImageContent",JSON.stringify(image));
    let checked=await rpc("chrome_status");
    assert.equal(checked.last_view_diagnostic,"ok");
    assert.ok(["chrome_document_id","isolated_document_token"].includes(checked.last_view_identity_method));
    if(process.env.BLAZAR_TEST_MISSING_DOCID==="1")assert.equal(checked.last_view_identity_method,"isolated_document_token");
    // History API is same document; URLs, origin and identity must remain consistent
    // across independently requested captures. A real page reload replaces Document.
    for(let i=0;i<4;i++){
      await page.evaluate(i=>history.pushState({iteration:i},"","#frame"+i),i);
      const next=await view();
      assert.equal(next.type,"image",JSON.stringify(next));
      assert.deepEqual(next.pixels,[[255,0,0],[0,255,0],[0,0,255],[0,0,0]]);
    }
    await page.reload();
    await page.waitForFunction(()=>document.body.dataset.gl==="yes",{},{timeout:6000});
    const afterReload=await view();
    assert.equal(afterReload.type,"image",JSON.stringify(afterReload));
    console.log("PASS repeated WebGL capture across SPA and new document");

    assert.equal((await view({expected_origin:"https://example.com"})).ok,false);console.log("PASS wrong origin denied");
    await page.setContent('<input type="password"><p>Fixture only</p>');assert.equal((await view()).ok,false);console.log("PASS sensitive form denied");
    await page.setContent('<div id="s"></div><script>s.attachShadow({mode:"open"}).innerHTML="<input type=password>";</script>');
    assert.equal((await view()).ok,false);console.log("PASS shadow form denied");
    await page.setContent('<iframe src="https://example.com/frame"></iframe>');await page.locator("iframe").waitFor();
    assert.equal((await view()).ok,false);console.log("PASS unverified visible cross-origin iframe denied");
    await page.setContent('<body style="background:#777"></body>');assert.equal((await view()).ok,false);console.log("PASS grey frame denied");
    await page.reload();await page.waitForFunction(()=>document.body.dataset.gl==="yes",{},{timeout:5000});
    // A real tab switch must refuse the requested inactive tab.
    const other=await ctx.newPage();await other.goto(origin+"/other");await other.bringToFront();
    assert.equal((await view()).ok,false);console.log("PASS inactive tab denied");await other.close();await page.bringToFront();
    // High-entropy preview must fit existing Native Messaging frame.
    await page.setViewportSize({width:1920,height:1080});await page.setContent(noise);
    const large=await view({max_width:1600});assert.equal(large.type,"image",JSON.stringify(large));assert.ok(large.bytes<=175000&&large.width<=1600);
    console.log("PASS bounded high-entropy preview",JSON.stringify(large));
    await sw.evaluate(async()=>chrome.storage.local.set({enabled:false}));
    await sleep(900);assert.equal((await view()).ok,false);console.log("PASS owner Pause denied");
  }finally{await ctx.close();}
}
(async()=>{assert.ok(root&&exe&&cfg&&python&&host);await fixture("no-grant",false);await fixture("granted",true);})()
.catch(e=>{console.error(e.stack);process.exitCode=1;});
