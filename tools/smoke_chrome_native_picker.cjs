"use strict";
// Native-path browser acceptance, disposable Chromium and synthetic files only.
// No personal profile, debugging endpoint, external provider or live data.
const { chromium } = require(process.env.BLAZAR_PICKER_PLAYWRIGHT);
const assert = require("node:assert/strict");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const vm = require("node:vm");
const crypto = require("node:crypto");

async function main(){
 const fixture = await fsp.mkdtemp(path.join(os.tmpdir(),"blazar-picker-native-"));
 let browser,server;
 try{
  const size=2*1024**3+65537,filename=path.join(fixture,"fixture.rpp");
  const file=await fsp.open(filename,"wx");
  try{
   await file.truncate(size);
   await file.write(Buffer.from("BEGIN"),0,5,0);
   await file.write(Buffer.from("END"),0,3,size-3);
   await file.sync();
  }finally{await file.close();}
  const st=await fsp.stat(filename);
  let uploaded=0,receivedDigest=null,uploadComplete=false;
  server=http.createServer((req,res)=>{
   if(req.method==="POST"&&req.url==="/upload"){
    const hash=crypto.createHash("sha256");
    req.on("data",chunk=>{uploaded+=chunk.length;hash.update(chunk);});
    req.on("end",()=>{receivedDigest=hash.digest("hex");uploadComplete=true;res.writeHead(200);res.end("ok");});
    return;
   }
   res.writeHead(200,{"content-type":"text/html; charset=utf-8"});
   res.end('<!doctype html><title>Native picker fixture</title><input id="file" type="file"><input id="other" type="file"><p id="result">waiting</p><script>window.sendSelected=async()=>{const f=document.querySelector("#file").files[0]; const r=await fetch("/upload",{method:"POST",body:f}); document.querySelector("#result").textContent=String(r.status);};</script>');
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  const address="http://127.0.0.1:"+server.address().port+"/";
  browser=await chromium.launch({executablePath:process.env.BLAZAR_PICKER_CHROMIUM,headless:true});
  const page=await browser.newPage();
  const worker=fs.readFileSync(path.join(__dirname,"../portable/chrome_extension/worker.js"),"utf8");
  const a=worker.indexOf("function domNativePicker("),b=worker.indexOf("\nasync function nativePicker(",a);
  assert.ok(a>=0&&b>a);
  const witness=vm.runInNewContext("("+worker.slice(a,b).trim()+")");
  // Exercise the exact shipped isolated-world function in a real disposable
  // document. The test resolver stands in for the existing snapshot resolver.
  async function prepare(){
   await page.goto(address);
   await page.evaluate(()=>{globalThis.__blazarResolveSnapshotRefV1=ref=>document.querySelector(ref==="ref:fixture:1"?"#file":"#other");});
  }
  async function invoke(op,id,meta=null){return page.evaluate(({source,address,op,id,meta})=>(0,eval)("("+source+")")(address,op,id,meta),{source:witness.toString(),address,op,id,meta});}
  const id="a".repeat(32);
  const meta={selector:"ref:fixture:1",name:path.basename(filename),size,
   mtime_ms:Math.trunc(st.mtimeMs),expires_ms:Date.now()+600000};
  await prepare();
  assert.equal((await invoke("arm",id,meta)).state,"awaiting_picker");
  // A scripted change event cannot satisfy the real chooser witness.
  await page.evaluate(()=>document.querySelector("#file").dispatchEvent(new Event("change",{bubbles:true})));
  assert.equal((await invoke("status",id)).state,"awaiting_picker");
  const [chooser]=await Promise.all([page.waitForEvent("filechooser"),page.locator("#file").click()]);
  await chooser.setFiles(filename);
  const selected=await invoke("status",id);
  assert.equal(selected.state,"selection_observed");
  assert.deepEqual(await page.locator("#file").evaluate(el=>({name:el.files[0].name,size:el.files[0].size,mtime:el.files[0].lastModified})),
   {name:path.basename(filename),size,mtime:Math.trunc(st.mtimeMs)});
  console.log(JSON.stringify({result:"REAL_BROWSER_NATIVE_PATH_SELECTION_PASS",bytes:size,synthetic_change_ignored:true,selected_state:selected.state}));
  // Actual native File streaming over a local fixture HTTP endpoint.
  // Never serialize the File into JavaScript or Native Messaging buffers.
  await page.evaluate(()=>window.sendSelected());
  assert.equal(await page.locator("#result").textContent(),"200");
  assert.equal(uploadComplete,true);assert.equal(uploaded,size);
  const expected=crypto.createHash("sha256");
  for await(const chunk of fs.createReadStream(filename))expected.update(chunk);
  assert.equal(receivedDigest,expected.digest("hex"));
  console.log(JSON.stringify({result:"REAL_BROWSER_FILE_STREAM_PASS",bytes:uploaded,sha256:receivedDigest,provider:"local_fixture_only"}));
  await prepare();
  const wrong="b".repeat(32);
  await invoke("arm",wrong,{...meta,expires_ms:Date.now()+600000});
  const [wrongChooser]=await Promise.all([page.waitForEvent("filechooser"),page.locator("#other").click()]);
  await wrongChooser.setFiles(filename);
  assert.equal((await invoke("status",wrong)).state,"outcome_unknown");
  await prepare();
  const reload="c".repeat(32);
  await invoke("arm",reload,{...meta,expires_ms:Date.now()+600000});
  await prepare();
  assert.equal((await invoke("status",reload)).state,"outcome_unknown");
  console.log(JSON.stringify({result:"NATIVE_PICKER_NEGATIVE_ACCEPTANCE_PASS",wrong_input:"unknown",reload:"unknown"}));
 }finally{
  if(browser)await browser.close();
  if(server)await new Promise(resolve=>server.close(resolve));
  await fsp.rm(fixture,{recursive:true,force:true});
 }
}
main().catch(e=>{console.error(e.stack||e);process.exitCode=1;});
