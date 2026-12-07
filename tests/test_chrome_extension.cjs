"use strict";
const assert=require("node:assert/strict"),test=require("node:test"),fs=require("fs"),vm=require("vm"),path=require("path");
const src=fs.readFileSync(path.join(__dirname,"../portable/chrome_extension/worker.js"),"utf8");
function fixture(){
 let flag=true,created=[],injected=[],session={},witness=null,downloadTarget=null,tabs=[{id:7,url:"https://example.org/work?code=fixture",title:"Auth callback"},{id:8,url:"https://example.org/project",title:"Project",active:false},{id:9,url:"https://accounts.google.com/",title:"Sign in"},{id:10,url:"chrome://settings/",title:"Settings"}];
 const event={addListener(){},removeListener(){},hasListener(){return true;}};
 const clone=v=>JSON.parse(JSON.stringify(v));
 const chrome={storage:{local:{get:async()=>({enabled:flag}),set:async()=>{}},session:{get:async k=>k===null?clone(session):session[k]?{[k]:clone(session[k])}:{},set:async values=>Object.assign(session,clone(values)),remove:async keys=>keys.forEach(k=>delete session[k])},onChanged:event},permissions:{contains:async()=>true,onRemoved:event},
 runtime:{getManifest:()=>JSON.parse(fs.readFileSync(path.join(__dirname,"../portable/chrome_extension/manifest.json"),"utf8")),connectNative(){throw Error("not connected in fixture")},onMessage:event,onStartup:event,onInstalled:event},
 alarms:{onAlarm:event,create(){}},tabs:{query:async()=>tabs,get:async id=>tabs.find(t=>t.id===id),create:async x=>{created.push(x);return {id:11};},update:async()=>{},remove:async()=>{}},
 windows:{get:async()=>({focused:false})},downloads:{onDeterminingFilename:event,download:async()=>41},
 scripting:{executeScript:async x=>{injected.push(x);return [{result:x.func?.name==="domExportWitness"?witness:x.func?.name==="domDownloadLink"?downloadTarget:{done:true}}]}}};
 const sandbox={chrome,URL,Set,setTimeout,clearTimeout,console,TextEncoder,crypto:require("node:crypto").webcrypto};vm.createContext(sandbox);
 vm.runInContext(src+"\n;globalThis.testDispatch=dispatch;globalThis.testTarget=target;globalThis.testExportEvidence=exportEvidence;globalThis.testSetExportArm=setExportArm;globalThis.testExportArm=exportArm;globalThis.testConsiderExport=considerExport;globalThis.testExportDownloadId=exportDownloadId;globalThis.testCaptureErrorCode=captureErrorCode;globalThis.testVerifiedCaptureIdentity=verifiedCaptureIdentity;globalThis.testSameCaptureIdentity=sameCaptureIdentity;globalThis.testCaptureTab=captureTab;",sandbox);
 return {chrome,context:sandbox,capture:sandbox.testCaptureTab,dispatch:sandbox.testDispatch,target:sandbox.testTarget,exportEvidence:sandbox.testExportEvidence,setArm:sandbox.testSetExportArm,arm:sandbox.testExportArm,consider:sandbox.testConsiderExport,resolve:sandbox.testExportDownloadId,witness:v=>witness=v,downloadTarget:v=>downloadTarget=v,created,injected,captureFault:sandbox.testCaptureErrorCode,verifyIdentity:sandbox.testVerifiedCaptureIdentity,sameIdentity:sandbox.testSameCaptureIdentity,pause:()=>flag=false};
}
test("ordinary HTTPS tabs without pre-enrolled host list; auth/internal tabs denied",async()=>{
 const f=fixture();const status=await f.dispatch({action:"status"});assert.equal(status.version,JSON.parse(fs.readFileSync(path.join(__dirname,"../portable/chrome_extension/manifest.json"),"utf8")).version);const r=await f.dispatch({action:"tabs"});
 assert.equal(r.tabs.length,1);assert.equal(r.tabs[0].tab_id,8);
 await f.dispatch({action:"open",args:{url:"https://example.com/"}});
 assert.equal(f.created[0].url,"https://example.com/");
 for(const url of ["https://accounts.google.com/","https://127.0.0.1/","https://example.com/oauth","file:///C:/test","https://example.org/?access_token=fixture"]){
   await assert.rejects(f.dispatch({action:"open",args:{url}}));
 }
 await assert.rejects(f.dispatch({action:"snapshot",args:{tab_id:9}}));
});
test("fixed DOM operation only, owner pause revokes access",async()=>{
 const f=fixture();
 await f.dispatch({action:"action",args:{tab_id:8,kind:"click",selector:"#fixture"}});
 assert.equal(f.injected.length,1);assert.equal(f.injected[0].target.tabId,8);
 assert.equal(f.injected[0].args[1],"click");
 await assert.rejects(f.dispatch({action:"action",args:{tab_id:8,kind:"eval",value:"alert(1)"}}));
 f.pause();await assert.rejects(f.dispatch({action:"tabs"}));
});

test("export evidence accepts origin-bound Blob and public signed CDN, rejects unrelated or unsafe sources",()=>{
 const f=fixture(),a={url:"https://example.org/project",origin:"https://example.org"};
 const blob="blob:https://example.org/12345678-1234-1234-1234-123456789abc";
 const cdn="https://cdn.example.net/media.glb?token=synthetic";
 const evidence=(url,referrer="",finalUrl=url)=>f.exportEvidence({url,referrer,finalUrl},a);
 assert.equal(evidence(blob),"blob-origin");
 assert.equal(evidence(blob,"https://other.example.net/"),null);
 assert.equal(evidence(blob.replace("example.org","other.example.net")),null);
 assert.equal(evidence(blob,"","https://example.org/file.glb"),null);
 assert.equal(evidence(cdn,a.url),"https-page");
 assert.equal(evidence(cdn,a.origin+"/"),"https-origin");
 assert.equal(evidence(cdn,a.origin+"/different-page"),null);
 assert.equal(evidence(cdn,""),null);
 assert.equal(evidence(cdn,a.origin+"/","https://127.0.0.1/file.glb"),null);
 assert.equal(evidence("https://accounts.google.com/file.glb",a.url),null);
 assert.equal(evidence("https://user:pass@cdn.example.net/file.glb",a.url),null);
});

test("origin-only Blob evidence binds one ID and does not silently select two downloads",async()=>{
 const f=fixture(),now=Date.now(),a={id:"a".repeat(32),name:"payload.glb",tab_id:8,url:"https://example.org/project",origin:"https://example.org",state:"armed",started_at:now-1000,expires:now+30000};
 const url="blob:https://example.org/12345678-1234-1234-1234-123456789abc";
 const item={id:71,startTime:new Date(now).toISOString(),url,finalUrl:url,referrer:"",filename:"asset.glb"};
 await f.setArm(a);
 f.witness({available:true,id:a.id,name:a.name,expires:a.expires,events:0,ambiguous:false});
 const suggest=await f.consider(item);
 assert.equal(suggest.filename,"BLAZAR-Transfers/"+a.id+"/payload.glb");
 const matched=await f.arm();
 assert.equal(matched.blob_mode,"origin-only");
 assert.match(matched.source_key,/^[0-9a-f]{64}$/);
 assert.equal(await f.consider({...item,id:72}),null);
 assert.equal((await f.arm()).state,"ambiguous");
});
test("origin-only Blob cannot change into a connected witness after attribution",async()=>{
 const f=fixture(),now=Date.now(),a={id:"b".repeat(32),name:"payload.glb",tab_id:8,url:"https://example.org/project",origin:"https://example.org",state:"matched",started_at:now-20000,expires:now-1,download_id:81,blob_mode:"origin-only",blob_url:"blob:https://example.org/12345678-1234-1234-1234-123456789abc"};
 await f.setArm(a);
 f.witness({available:true,id:a.id,name:a.name,expires:a.expires,events:1,ambiguous:false,blob_url:a.blob_url,observed_at:now-1000,window_closed:true});
 const result=await f.resolve({transfer_id:a.id,name:a.name});
 assert.equal(result.ok,false);assert.equal(result.retry_safe,false);
 assert.equal((await f.arm()).state,"ambiguous");
});

test("plain export ref arms the same receipt and clicks once; direct anchor stays direct",async()=>{
 const f=fixture(),args={tab_id:8,selector:"ref:fixture:1",transfer_id:"c".repeat(32),name:"payload.glb",expected_origin:"https://example.org"};
 f.downloadTarget({export:true});
 const started=await f.dispatch({action:"download_start",args});
 assert.equal(started.download_id,-1);assert.equal(started.state,"awaiting_download");
 assert.equal((await f.arm()).id,args.transfer_id);
 assert.equal(f.injected.filter(x=>x.args[1]==="export_click").length,1);
 assert.equal(f.injected.find(x=>x.args[1]==="export_click").args[2],args.selector);
 const direct=fixture();direct.downloadTarget({href:"https://example.org/model.glb"});
 assert.equal((await direct.dispatch({action:"download_start",args})).download_id,41);
 assert.equal(direct.injected.filter(x=>x.args[1]==="export_click").length,0);
});
test("failed selector/origin preflight has not_submitted and does not click",async()=>{
 const f=fixture(),args={tab_id:8,selector:"button.export",transfer_id:"d".repeat(32),name:"payload.glb",expected_origin:"https://example.org"};
 f.downloadTarget({export:true});
 const rejected=await f.dispatch({action:"download_start",args});
 assert.equal(rejected.execution_state,"not_submitted");assert.equal(rejected.error_code,"download_target_rejected");
 assert.equal(f.injected.filter(x=>x.args[1]==="export_click").length,0);
 assert.equal((await f.dispatch({action:"download_start",args:{...args,expected_origin:"https://other.example.net"}})).error_code,"download_origin_changed");
});

test("owner may arm one exact final Export reference without synthetic click",async()=>{
 const f=fixture(),args={tab_id:8,selector:"arm:ref:fixture:13",transfer_id:"e".repeat(32),name:"payload.glb",expected_origin:"https://example.org"};
 const result=await f.dispatch({action:"download_start",args});
 assert.equal(result.download_id,-1);assert.equal(result.armed_only,true);
 const arm=await f.arm();assert.equal(arm.id,args.transfer_id);
 assert.equal(arm.expires-arm.started_at,60000);
 assert.equal(f.injected.filter(x=>x.args[1]==="export_click").length,0);
 const injection=f.injected.find(x=>x.args[1]==="export_arm");
 assert.ok(injection);assert.equal(injection.args[2],"ref:fixture:13");
 const denied=await f.dispatch({action:"download_start",args:{...args,transfer_id:"f".repeat(32)}});
 assert.equal(denied.error_code,"export_busy");assert.equal(denied.execution_state,"not_submitted");
});
test("capture failure codes do not leak URLs, fields or browser exception strings",async()=>{
 const f=fixture();
 const cases=[
 ["Visible frame cannot be verified","unverified_visible_frame"],
 ["Sensitive form requires owner","sensitive_form"],
 ["Page not stable or visible","document_not_visible"],
 ["Browser capture center appears blank; visual content unverified","blank_viewport"],
 ["Tab changed during capture","tab_changed"],
 ["Image exceeds Native Messaging limit","image_size_limit"],
 ["https://secrets.invalid/?token=password","browser_capture_failed"]];
 for(const [msg,expected] of cases){
   assert.equal(f.captureFault(new Error(msg)),expected);
 }
 const rejected=await f.dispatch({action:"capture",args:{tab_id:8,expected_origin:"https://example.org",max_width:1280}});
 assert.equal(rejected.ok,false);assert.equal(rejected.error_code,"inactive_or_wrong_tab");
 assert.equal((await f.dispatch({action:"status"})).last_view_diagnostic,"inactive_or_wrong_tab");
});


test("Chrome capture identity accepts isolated-world proof when documentId is omitted",()=>{
 const f=fixture();
 const doc="17d15809-642e-4bf9-b548-2896bd175f4d";
 const other="77715809-642e-4bf9-b548-2896bd175f4d";
 const row=(token,chromeId)=>[{frameId:0,result:{document_token:token},...(chromeId===undefined?{}:{documentId:chromeId})}];
 const missing=f.verifyIdentity(row(doc));
 const normal=f.verifyIdentity(row(doc,"chrome-1"));
 assert.equal(missing.token,doc);assert.equal(missing.chrome_id,null);
 assert.equal(normal.chrome_id,"chrome-1");
 assert.equal(f.sameIdentity(normal,missing),true);
 assert.equal(f.sameIdentity(missing,normal),true);
 assert.equal(f.sameIdentity(missing,f.verifyIdentity(row(doc))),true);
 assert.equal(f.sameIdentity(normal,f.verifyIdentity(row(doc,"chrome-2"))),false);
 assert.equal(f.sameIdentity(normal,f.verifyIdentity(row(other,"chrome-1"))),false);
 assert.equal(f.sameIdentity(missing,f.verifyIdentity(row(other))),false);
 for(const bad of [[],[{},{}],[{result:{document_token:doc}}],
   [{frameId:1,result:{document_token:doc}}],
   [{frameId:0,result:true}],
   [{frameId:0,result:{document_token:"attacker-chosen"}}],
   [{frameId:0,result:{document_token:doc},documentId:99}]]){
   assert.throws(()=>f.verifyIdentity(bad),/Page identity unavailable/);
 }
});

test("new status field is privacy-safe and preserves old screenshot diagnostics",async()=>{
 const f=fixture(),s=await f.dispatch({action:"status"});
 assert.equal(s.last_view_identity_method,"not_checked");
 assert.equal(s.last_view_diagnostic,"not_checked");
 assert.equal(s.version,"0.3.8");
 assert.equal(JSON.stringify(s).includes("document_token"),false);
});


test("capture rejects changed document, changed Chrome documentId, and revoked access",async()=>{
 const valid="17d15809-642e-4bf9-b548-2896bd175f4d",replacement="77715809-642e-4bf9-b548-2896bd175f4d";
 const execute=async(rows,onCapture)=>{
   const f=fixture(),t={id:8,active:true,incognito:false,url:"https://example.org/project",windowId:9};
   const event={addListener(){},removeListener(){}};
   Object.assign(f.chrome.tabs,{get:async()=>t,query:async q=>q?.active?[t]:[t],
     onActivated:event,onUpdated:event,onRemoved:event,onReplaced:event,onDetached:event,onAttached:event,
     captureVisibleTab:async()=>{if(onCapture)await onCapture(f);return "png-stub";}});
   f.chrome.scripting.executeScript=async()=>[rows.shift()];
   f.context.encodeCapture=async()=>({ok:true,source:"chrome_tab",format:"png"});
   return f.capture({tab_id:8,max_width:960,expected_origin:"https://example.org"});
 };
 const row=(token,id)=>({frameId:0,result:{document_token:token},...(id?{documentId:id}:{})});
 const both=await execute([row(valid,"browser-id"),row(valid),row(valid,"browser-id")]);
 assert.equal(both.identity_method,"isolated_document_token");
 const full=await execute([row(valid,"browser-id"),row(valid,"browser-id"),row(valid,"browser-id")]);
 assert.equal(full.identity_method,"chrome_document_id");
 await assert.rejects(execute([row(valid),row(replacement)],null),/Page changed during capture/);
 await assert.rejects(execute([row(valid,"browser-id"),row(valid,"browser-new")],null),/Page changed during capture/);
 await assert.rejects(execute([row(valid),row(valid),row(replacement)],null),/Page changed during encoding/);
 const f=fixture(),t={id:8,active:true,incognito:false,url:"https://example.org/project",windowId:9};
 const event={addListener(){},removeListener(){}};
 Object.assign(f.chrome.tabs,{get:async()=>t,query:async q=>q?.active?[t]:[t],
  onActivated:event,onUpdated:event,onRemoved:event,onReplaced:event,onDetached:event,onAttached:event,
  captureVisibleTab:async()=>{f.chrome.permissions.contains=async()=>false;return "png-stub";}});
 f.chrome.scripting.executeScript=async()=>[row(valid)];
 f.context.encodeCapture=async()=>({ok:true});
 await assert.rejects(f.capture({tab_id:8,max_width:960,expected_origin:"https://example.org"}),/Tab changed during capture/);
});
