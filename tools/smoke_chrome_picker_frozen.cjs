"use strict";
// Disposable real Chromium, packaged extension, frozen MCP/Native Messaging.
// Test-only alias, local HTTPS, synthetic files; never use the owner's profile.
const {chromium}=require("playwright-core");
const assert=require("node:assert/strict"),fs=require("node:fs"),fsp=require("node:fs/promises");
const path=require("node:path"),https=require("node:https"),crypto=require("node:crypto");
const {execFile,execFileSync}=require("node:child_process");
const root=process.env.BLAZAR_PICKER_FIXTURE_ROOT;
const appdata=process.env.BLAZAR_PICKER_APPDATA;
if(!root||!appdata||!process.env.BLAZAR_PICKER_NATIVE_ALIAS)throw Error("Isolated fixture environment required");
const host="picker.blazar.example",origin="https://"+host;
const size=2*1024**3+65537;
const source=path.join(root,"work","fixture.rpp");
const wait=ms=>new Promise(r=>setTimeout(r,ms));
function rpc(name,args={}){
 return new Promise((resolve,reject)=>{
  execFile(process.env.BLAZAR_PICKER_PYTHON,
   [path.join(__dirname,"smoke_chrome_transfer_rpc.py"),process.env.BLAZAR_PICKER_EXE,
    process.env.BLAZAR_PICKER_CONFIG,appdata,name,JSON.stringify(args)],
   {windowsHide:true,timeout:30000},(err,out,stderr)=>{
    if(err)return reject(Error("Frozen picker RPC failed: "+stderr));
    try{resolve(JSON.parse(out))}catch(e){reject(e)}
   });
 });
}
async function hashFile(file){
 const h=crypto.createHash("sha256");
 for await(const b of fs.createReadStream(file))h.update(b);
 return h.digest("hex");
}
async function main(){
 let ctx,server;
 try{
  const f=await fsp.open(source,"wx");
  try{
   await f.truncate(size);
   await f.write(Buffer.from("PICKER-BEGIN"),0,12,0);
   await f.write(Buffer.from("END"),0,3,size-3);
   await f.sync();
  }finally{await f.close();}
  // Byte stream has no relation to the owner's actual archive.
  const sourceHash=await hashFile(source);
  const ext=path.join(root,"extension");
  fs.cpSync(process.env.BLAZAR_PICKER_EXTENSION,ext,{recursive:true});
  const mp=path.join(ext,"manifest.json"),m=JSON.parse(fs.readFileSync(mp,"utf8"));
  assert.equal(m.version,process.env.BLAZAR_PICKER_VERSION||"0.3.7");
  m.host_permissions=m.optional_host_permissions;delete m.optional_host_permissions;
  m.permissions.push("downloads");delete m.optional_permissions;
  fs.writeFileSync(mp,JSON.stringify(m));
  const worker=path.join(ext,"worker.js");
  const code=fs.readFileSync(worker,"utf8");
  assert.ok(code.includes("com.blazar.chrome_bridge"));
  fs.writeFileSync(worker,code.replace("com.blazar.chrome_bridge",process.env.BLAZAR_PICKER_NATIVE_ALIAS));
  const key=path.join(root,"key.pem"),cert=path.join(root,"cert.pem");
  execFileSync(process.argv[3],["req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,"-out",cert,"-days","1","-subj","/CN="+host,"-addext","subjectAltName=DNS:"+host],
   {stdio:"ignore",env:{...process.env,MSYS2_ARG_CONV_EXCL:"*"}});
  const spki=crypto.createHash("sha256").update(new crypto.X509Certificate(fs.readFileSync(cert)).publicKey.export({type:"spki",format:"der"})).digest("base64");
  let received=null,requests=0;
  server=https.createServer({key:fs.readFileSync(key),cert:fs.readFileSync(cert)},(req,res)=>{
   if(req.method==="POST"&&req.url==="/upload"){
    requests++;let count=0;const digest=crypto.createHash("sha256");
    req.on("data",b=>{count+=b.length;digest.update(b)});
    req.on("end",()=>{received={bytes:count,sha256:digest.digest("hex")};res.end("ok")});
    return;
   }
   res.writeHead(200,{"content-type":"text/html; charset=utf-8"});
   res.end('<!doctype html><title>BLAZAR frozen picker QA</title><h1>Local synthetic file fixture</h1><input id="file" type="file"><input id="other" type="file"><button id="submit">Upload selected file</button><p id="state">Waiting</p><script>document.querySelector("#submit").onclick=async()=>{const f=document.querySelector("#file").files[0];if(!f)return;const r=await fetch("/upload",{method:"POST",body:f});document.querySelector("#state").textContent="Received "+f.size+" "+r.status;};</script>');
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  ctx=await chromium.launchPersistentContext(path.join(root,"profile"),{
   executablePath:process.argv[2],headless:true,
   env:{...process.env,LOCALAPPDATA:appdata},
   args:["--disable-extensions-except="+ext,"--load-extension="+ext,"--disable-background-networking",
    "--no-first-run","--no-proxy-server",
    "--host-resolver-rules=MAP "+host+" 127.0.0.1:"+server.address().port,
    "--ignore-certificate-errors-spki-list="+spki]});
  const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker",{timeout:20000});
  const page=ctx.pages()[0]||await ctx.newPage();
  await page.goto(origin+"/",{timeout:15000});
  await page.bringToFront();
  const tab=await sw.evaluate(async u=>(await chrome.tabs.query({})).find(t=>t.url===u).id,origin+"/");
  await sw.evaluate(async()=>{await chrome.storage.local.set({enabled:true})});
  let ready;
  for(let i=0;i<20;i++){ready=await rpc("chrome_status");if(ready.ok&&ready.native_picker)break;await wait(300)}
  assert.equal(ready.ok,true,JSON.stringify(ready));assert.equal(ready.version,process.env.BLAZAR_PICKER_VERSION||"0.3.7");
  assert.equal(ready.native_picker,true);
  const tools=await rpc("tools/list");
  assert.equal(tools.length,13);assert.ok(tools.includes("chrome_upload"));
  console.log("FROZEN_PICKER_CATALOG_PASS",tools.length);
  async function arm(){
   const snap=await rpc("chrome_snapshot",{tab_id:tab});
   assert.equal(snap.ok,true,JSON.stringify(snap));
   const ref=snap.file_inputs.find(x=>x.selector==="#file")?.ref;
   assert.ok(ref?.startsWith("ref:"));
   const result=await rpc("chrome_upload",{tab_id:tab,selector:ref,path:source,expected_origin:origin});
   assert.equal(result.ok,true,JSON.stringify(result));assert.equal(result.state,"awaiting_picker");
   assert.equal(result.size,size);assert.equal(result.transport,"native_file_picker");
   return result.transfer_id;
  }
  async function status(transfer_id){return rpc("chrome_transfer_status",{transfer_id})}
  const id=await arm();
  assert.equal((await status(id)).state,"awaiting_picker");
  await page.locator("#file").evaluate(el=>el.dispatchEvent(new Event("change",{bubbles:true})));
  assert.equal((await status(id)).state,"awaiting_picker");
  const [chooser]=await Promise.all([page.waitForEvent("filechooser"),page.locator("#file").click()]);
  await chooser.setFiles(source);
  const selected=await status(id);
  assert.equal(selected.state,"selection_observed",JSON.stringify(selected));
  assert.equal(selected.bytes,size);assert.equal(selected.path_verified,false);
  assert.equal(selected.provider_completion,"not_checked");assert.equal(requests,0);
  assert.deepEqual(await status(id),selected);
  console.log("FROZEN_PICKER_SELECTION_PASS",size,"no_provider_submission");
  await page.locator("#submit").click();
  await page.waitForFunction(n=>document.querySelector("#state").textContent==="Received "+n+" 200",size,{timeout:120000});
  assert.equal(requests,1);assert.deepEqual(received,{bytes:size,sha256:sourceHash});
  console.log("FROZEN_PICKER_HTTPS_STREAM_PASS",size,sourceHash);
  await page.reload();await page.bringToFront();
  const wrong=await arm();
  const [other]=await Promise.all([page.waitForEvent("filechooser"),page.locator("#other").click()]);
  await other.setFiles(source);
  const unknown=await status(wrong);
  assert.equal(unknown.state,"outcome_unknown",JSON.stringify(unknown));assert.equal(unknown.retry_safe,false);
  await page.reload();await page.bringToFront();
  const reload=await arm();
  await page.reload();
  const lost=await status(reload);
  assert.equal(lost.state,"outcome_unknown",JSON.stringify(lost));assert.equal(lost.retry_safe,false);
  assert.equal(requests,1);
  console.log("FROZEN_PICKER_NEGATIVE_PASS synthetic_event wrong_input reload no_replay");
 }finally{
  if(ctx)await ctx.close();
  if(server)await new Promise(resolve=>server.close(resolve));
 }
}
main().catch(e=>{console.error(e.stack||e);process.exitCode=1});
