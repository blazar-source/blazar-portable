"use strict";
// Frozen host + packaged extension + real FileChooser, synthetic HTTPS only.
// The browser fixture supports ordinary multiple and directory file inputs.
const {chromium}=require("playwright-core");
const assert=require("node:assert/strict"),fs=require("node:fs"),fsp=require("node:fs/promises");
const path=require("node:path"),https=require("node:https"),crypto=require("node:crypto");
const {execFile,execFileSync}=require("node:child_process");
const root=process.env.BLAZAR_PICKER_FIXTURE_ROOT,appdata=process.env.BLAZAR_PICKER_APPDATA;
if(!root||!appdata||!process.env.BLAZAR_PICKER_NATIVE_ALIAS)throw Error("Isolated fixture environment required");
const host="batch-picker.blazar.example",origin="https://"+host,version="0.3.8";
const wait=ms=>new Promise(r=>setTimeout(r,ms));
function rpc(name,args={}){
 return new Promise((resolve,reject)=>{
  execFile(process.env.BLAZAR_PICKER_PYTHON,
   [path.join(__dirname,"smoke_chrome_transfer_rpc.py"),process.env.BLAZAR_PICKER_EXE,
    process.env.BLAZAR_PICKER_CONFIG,appdata,name,JSON.stringify(args)],
   {windowsHide:true,timeout:30000},(err,out,stderr)=>{
    if(err)return reject(Error("Frozen batch RPC failed: "+stderr));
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
  const work=path.join(root,"work"),folder=path.join(work,"Audio");
  await fsp.mkdir(path.join(folder,"nested"),{recursive:true});
  await fsp.mkdir(path.join(folder,"empty"));
  const small=path.join(folder,"session.rpp");
  const zero=path.join(folder,"nested","музыка-🎵.wav");
  const large=path.join(folder,"nested","archive.7z");
  await fsp.writeFile(small,Buffer.from("synthetic REAPER project"));
  await fsp.writeFile(zero,Buffer.alloc(0));
  const f=await fsp.open(large,"wx");
  try{
   await f.truncate(128*1024**2+65537);
   await f.write(Buffer.from("BEGIN"),0,5,0);
   await f.write(Buffer.from("END"),0,3,128*1024**2+65534);
   await f.sync();
  }finally{await f.close()}
  // Millisecond-aligned fixture times permit an exact cross-language digest.
  for(const name of [small,zero,large])await fsp.utimes(name,1796167000,1796167000);
  const items=[];
  for(const file of [small,zero,large]){
   const st=await fsp.stat(file);
   items.push({name:path.basename(file),relative:"Audio/"+path.relative(folder,file).split(path.sep).join("/"),
    size:st.size,sha256:await hashFile(file)});
  }
  const total=items.reduce((sum,row)=>sum+row.size,0);
  const ext=path.join(root,"extension");
  fs.cpSync(process.env.BLAZAR_PICKER_EXTENSION,ext,{recursive:true});
  const mp=path.join(ext,"manifest.json"),m=JSON.parse(fs.readFileSync(mp,"utf8"));
  assert.equal(m.version,version);
  m.host_permissions=m.optional_host_permissions;delete m.optional_host_permissions;
  m.permissions.push("downloads");delete m.optional_permissions;
  fs.writeFileSync(mp,JSON.stringify(m));
  const worker=path.join(ext,"worker.js");
  fs.writeFileSync(worker,fs.readFileSync(worker,"utf8").replace("com.blazar.chrome_bridge",process.env.BLAZAR_PICKER_NATIVE_ALIAS));
  const key=path.join(root,"key.pem"),cert=path.join(root,"cert.pem");
  execFileSync(process.argv[3],["req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,"-out",cert,"-days","1","-subj","/CN="+host,"-addext","subjectAltName=DNS:"+host],
   {stdio:"ignore",env:{...process.env,MSYS2_ARG_CONV_EXCL:"*"}});
  const spki=crypto.createHash("sha256").update(new crypto.X509Certificate(fs.readFileSync(cert)).publicKey.export({type:"spki",format:"der"})).digest("base64");
  const received=[];
  server=https.createServer({key:fs.readFileSync(key),cert:fs.readFileSync(cert)},(req,res)=>{
   const u=new URL(req.url,origin);
   if(req.method==="POST"&&u.pathname==="/upload"){
    let bytes=0;const digest=crypto.createHash("sha256");
    req.on("data",b=>{bytes+=b.length;digest.update(b)});
    req.on("end",()=>{received.push({mode:u.searchParams.get("mode"),name:u.searchParams.get("name"),size:bytes,sha256:digest.digest("hex")});res.end("ok")});
    return;
   }
   res.writeHead(200,{"content-type":"text/html; charset=utf-8"});
   res.end('<!doctype html><meta charset=utf-8><title>BLAZAR batch picker QA</title><input id="multiple" type="file" multiple><input id="folder" type="file" webkitdirectory multiple><input id="single" type="file"><button id="submitMultiple">Send multiple</button><button id="submitFolder">Send folder</button><p id="state">Waiting</p><script>async function send(mode){const files=document.querySelector("#"+mode).files;for(const f of files){const name=mode==="folder"?f.webkitRelativePath:f.name;const r=await fetch("/upload?"+new URLSearchParams({mode,name}),{method:"POST",body:f});if(!r.ok)throw Error("Fixture upload failed")}document.querySelector("#state").textContent=mode+" received "+files.length}document.querySelector("#submitMultiple").onclick=()=>send("multiple");document.querySelector("#submitFolder").onclick=()=>send("folder");</script>');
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
  const page=ctx.pages()[0]||await ctx.newPage();await page.goto(origin+"/",{timeout:15000});
  await page.bringToFront();
  const tab=await sw.evaluate(async u=>(await chrome.tabs.query({})).find(t=>t.url===u).id,origin+"/");
  await sw.evaluate(async()=>{await chrome.storage.local.set({enabled:true})});
  let ready;
  for(let i=0;i<20;i++){ready=await rpc("chrome_status");if(ready.ok&&ready.native_batch_picker)break;await wait(300)}
  assert.equal(ready.ok,true,JSON.stringify(ready));assert.equal(ready.version,version);
  assert.equal(ready.native_batch_picker,true);assert.equal(ready.async_download_delivery,true);
  const tools=await rpc("tools/list");assert.equal(tools.length,13);
  async function snapshot(selector){
   const snap=await rpc("chrome_snapshot",{tab_id:tab});
   assert.equal(snap.ok,true,JSON.stringify(snap));
   const row=snap.file_inputs.find(x=>x.selector===selector);
   assert.ok(row?.ref.startsWith("ref:"),JSON.stringify(snap.file_inputs));
   assert.equal(row.directory,selector==="#folder");
   assert.equal(row.multiple,selector!=="#single");
   return row.ref;
  }
  async function status(transfer_id){return rpc("chrome_transfer_status",{transfer_id})}
  async function until(id,want){
   const deadline=Date.now()+90000;
   while(Date.now()<deadline){
    const row=await status(id);
    if(row.state===want)return row;
    if(!row.ok)throw Error(JSON.stringify(row));
    await wait(200);
   }
   throw Error("Batch receipt timeout "+want);
  }
  async function prepare(mode,value,selector="#"+mode){
   const ref=await snapshot(selector);
   const started=await rpc("chrome_upload",{tab_id:tab,selector:ref,path:value,expected_origin:origin});
   assert.equal(started.ok,true,JSON.stringify(started));assert.equal(started.state,"preparing_batch");
   const summary=await until(started.transfer_id,"batch_ready");
   assert.equal(summary.files,3);assert.equal(summary.size,total);assert.equal(summary.selection_mode,mode);
   assert.equal(summary.next_path,"batch:"+started.transfer_id);
   const fresh=await snapshot(selector);
   const armed=await rpc("chrome_upload",{tab_id:tab,selector:fresh,path:summary.next_path,expected_origin:origin});
   assert.equal(armed.ok,true,JSON.stringify(armed));assert.equal(armed.state,"awaiting_picker");
   return started.transfer_id;
  }
  const multiple=await prepare("multiple",JSON.stringify([large,small,zero]));
  const [multiChooser]=await Promise.all([page.waitForEvent("filechooser"),page.locator("#multiple").click()]);
  await multiChooser.setFiles([zero,small,large]);
  const mResult=await until(multiple,"selection_observed");
  assert.equal(mResult.files,3);assert.equal(mResult.bytes,total);assert.equal(mResult.source_unchanged,true);
  assert.equal(mResult.path_verified,false);assert.equal(received.length,0);
  await page.locator("#submitMultiple").click();
  await page.waitForFunction(()=>document.querySelector("#state").textContent==="multiple received 3",null,{timeout:120000});
  const expectedMulti=items.map(x=>({mode:"multiple",name:x.name,size:x.size,sha256:x.sha256})).sort((a,b)=>a.name.localeCompare(b.name));
  assert.deepEqual(received.slice().sort((a,b)=>a.name.localeCompare(b.name)),expectedMulti);
  console.log("FROZEN_MULTIPLE_PICKER_PASS",3,total,"exact_file_hashes");
  await page.reload();await page.bringToFront();
  const directory=await prepare("folder",folder);
  const [dirChooser]=await Promise.all([page.waitForEvent("filechooser"),page.locator("#folder").click()]);
  await dirChooser.setFiles(folder);
  const dResult=await until(directory,"selection_observed");
  assert.equal(dResult.files,3);assert.equal(dResult.bytes,total);assert.equal(dResult.source_unchanged,true);
  assert.equal(received.length,3);
  assert.deepEqual(await status(directory),dResult);
  await page.locator("#submitFolder").click();
  await page.waitForFunction(()=>document.querySelector("#state").textContent==="folder received 3",null,{timeout:120000});
  const expectedDir=items.map(x=>({mode:"folder",name:x.relative,size:x.size,sha256:x.sha256})).sort((a,b)=>a.name.localeCompare(b.name));
  assert.deepEqual(received.slice(3).sort((a,b)=>a.name.localeCompare(b.name)),expectedDir);
  console.log("FROZEN_FOLDER_PICKER_PASS",3,total,"relative_paths_unicode_zero_size_hashes");
  // A partial or differently selected batch must not receive a success receipt.
  await page.reload();await page.bringToFront();
  const wrong=await prepare("multiple",JSON.stringify([small,zero,large]));
  const [wrongChooser]=await Promise.all([page.waitForEvent("filechooser"),page.locator("#multiple").click()]);
  await wrongChooser.setFiles([small]);
  const uncertain=await status(wrong);
  assert.equal(uncertain.state,"outcome_unknown",JSON.stringify(uncertain));assert.equal(uncertain.retry_safe,false);
  assert.equal(received.length,6);
  console.log("FROZEN_BATCH_NEGATIVE_PASS no_replay");
  console.log(JSON.stringify({result:"FROZEN_BATCH_PICKER_E2E_PASS",files:3,bytes_per_selection:total,verified_uploads:received.length,production_changed:false}));
 }finally{
  if(ctx)await ctx.close();
  if(server)await new Promise(resolve=>server.close(resolve));
 }
}
main().catch(e=>{console.error(e.stack||e);process.exitCode=1});
