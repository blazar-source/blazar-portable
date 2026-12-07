"use strict";
// Real frozen Native Host and disposable Chrome. A single browser download
// is followed by automatic disk delivery, without MCP status polling.
const {chromium}=require("playwright-core");
const assert=require("node:assert/strict"),fs=require("node:fs"),fsp=require("node:fs/promises");
const path=require("node:path"),https=require("node:https"),crypto=require("node:crypto");
const {execFile,execFileSync}=require("node:child_process");
const root=process.env.BLAZAR_PICKER_FIXTURE_ROOT,appdata=process.env.BLAZAR_PICKER_APPDATA;
if(!root||!appdata||!process.env.BLAZAR_PICKER_NATIVE_ALIAS)throw Error("Isolated fixture environment required");
const host="delivery.blazar.example",origin="https://"+host,size=2*1024**3+65537;
const source=path.join(root,"work","fixture.bin"),destination=path.join(root,"work","saved.zip");
const wait=ms=>new Promise(r=>setTimeout(r,ms));
function rpc(name,args={}){
 return new Promise((resolve,reject)=>{
  execFile(process.env.BLAZAR_PICKER_PYTHON,
   [path.join(__dirname,"smoke_chrome_transfer_rpc.py"),process.env.BLAZAR_PICKER_EXE,
    process.env.BLAZAR_PICKER_CONFIG,appdata,name,JSON.stringify(args)],
   {windowsHide:true,timeout:30000},(err,out,stderr)=>{
    if(err)return reject(Error("Frozen delivery RPC failed: "+stderr));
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
   await f.truncate(size);await f.write(Buffer.from("DELIVERY-BEGIN"),0,14,0);
   await f.write(Buffer.from("END"),0,3,size-3);await f.sync();
  }finally{await f.close()}
  const sourceHash=await hashFile(source);
  console.log("DELIVERY_FIXTURE_SOURCE_HASH_PASS",size,sourceHash);
  const ext=path.join(root,"extension");
  fs.cpSync(process.env.BLAZAR_PICKER_EXTENSION,ext,{recursive:true});
  const mp=path.join(ext,"manifest.json"),m=JSON.parse(fs.readFileSync(mp,"utf8"));
  assert.equal(m.version,process.env.BLAZAR_PICKER_VERSION||"0.3.7");
  m.host_permissions=m.optional_host_permissions;delete m.optional_host_permissions;
  m.permissions.push("downloads");delete m.optional_permissions;
  fs.writeFileSync(mp,JSON.stringify(m));
  const worker=path.join(ext,"worker.js");
  fs.writeFileSync(worker,fs.readFileSync(worker,"utf8").replace("com.blazar.chrome_bridge",process.env.BLAZAR_PICKER_NATIVE_ALIAS));
  const key=path.join(root,"key.pem"),cert=path.join(root,"cert.pem");
  execFileSync(process.argv[3],["req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,"-out",cert,"-days","1","-subj","/CN="+host,"-addext","subjectAltName=DNS:"+host],
   {stdio:"ignore",env:{...process.env,MSYS2_ARG_CONV_EXCL:"*"}});
  const spki=crypto.createHash("sha256").update(new crypto.X509Certificate(fs.readFileSync(cert)).publicKey.export({type:"spki",format:"der"})).digest("base64");
  let requests=0;
  server=https.createServer({key:fs.readFileSync(key),cert:fs.readFileSync(cert)},(req,res)=>{
   if(req.method==="GET"&&req.url==="/file"){
    requests++;res.writeHead(200,{"content-type":"application/octet-stream","content-length":size,
      "content-disposition":"attachment; filename=fixture.zip"});
    const input=fs.createReadStream(source);
    res.on("close",()=>input.destroy());input.pipe(res);return;
   }
   res.writeHead(200,{"content-type":"text/html; charset=utf-8"});
   res.end('<!doctype html><title>BLAZAR download delivery QA</title><a id="download" href="/file">Download synthetic file</a><p>Local fixture only</p>');
  });
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));
  const profile=path.join(root,"profile"),downloads=path.join(root,"downloads");
  fs.mkdirSync(path.join(profile,"Default"),{recursive:true});fs.mkdirSync(downloads);
  fs.writeFileSync(path.join(profile,"Default","Preferences"),JSON.stringify({
    download:{default_directory:downloads,prompt_for_download:false,directory_upgrade:true},
    profile:{default_content_setting_values:{automatic_downloads:1}}}));
  ctx=await chromium.launchPersistentContext(profile,{executablePath:process.argv[2],headless:true,
   acceptDownloads:true,downloadsPath:downloads,env:{...process.env,LOCALAPPDATA:appdata},
   args:["--disable-extensions-except="+ext,"--load-extension="+ext,"--disable-background-networking",
    "--no-first-run","--no-proxy-server",
    "--host-resolver-rules=MAP "+host+" 127.0.0.1:"+server.address().port,
    "--ignore-certificate-errors-spki-list="+spki]});
  const sw=ctx.serviceWorkers()[0]||await ctx.waitForEvent("serviceworker",{timeout:20000});
  const page=ctx.pages()[0]||await ctx.newPage();await page.goto(origin+"/",{timeout:15000});
  // Let Chrome own the normal download path rather than Playwright's
  // GUID-named download interception.
  const cdp=await ctx.newCDPSession(page);await cdp.send("Browser.setDownloadBehavior",{behavior:"default"});
  const tab=await sw.evaluate(async u=>(await chrome.tabs.query({})).find(t=>t.url===u).id,origin+"/");
  await sw.evaluate(async()=>{await chrome.storage.local.set({enabled:true})});
  let ready;
  for(let i=0;i<20;i++){ready=await rpc("chrome_status");if(ready.ok&&ready.file_transfers)break;await wait(300)}
  assert.equal(ready.ok,true,JSON.stringify(ready));
  const tools=await rpc("tools/list");assert.equal(tools.length,13);
  const snapshot=await rpc("chrome_snapshot",{tab_id:tab});
  const ref=snapshot.elements.find(x=>x.label==="Download synthetic file")?.ref;
  assert.ok(ref?.startsWith("ref:"));
  const start=await rpc("chrome_download",{tab_id:tab,selector:ref,destination,expected_origin:origin});
  assert.equal(start.ok,true,JSON.stringify(start));assert.match(start.transfer_id,/^[0-9a-f]{32}$/);
  console.log("LARGE_DOWNLOAD_SUBMITTED",start.transfer_id,size);
  const transferFolder=path.join(appdata,"Blazar","ChromeBridge","transfers","req-"+start.transfer_id);
  const resultPath=path.join(transferFolder,"result.json");
  let result,checks=0,foregroundOK=0;
  const deadline=Date.now()+600000; // test deadline only, not a product transfer cap
  while(Date.now()<deadline){
   if(fs.existsSync(resultPath)){
    result=JSON.parse(fs.readFileSync(resultPath,"utf8"));break;
   }
   // Ordinary foreground requests are allowed while downloading/saving.
   // Do not call chrome_transfer_status until the worker has finished.
   if(checks++%8===0){const s=await rpc("chrome_status");if(s.ok)foregroundOK++}
   await wait(350);
  }
  assert.ok(result,"Delivery worker did not publish a terminal receipt");
  assert.equal(result.state,"saved",JSON.stringify(result));assert.equal(result.bytes,size);
  assert.equal(result.sha256,sourceHash);
  assert.equal(requests,1);
  assert.ok(foregroundOK>0,"No responsive foreground command during transfer");
  console.log("DELIVERY_LOCAL_RECEIPT_PASS",result.bytes,result.sha256);
  const receipt=JSON.parse(fs.readFileSync(path.join(transferFolder,"delivery.json"),"utf8"));
  assert.equal(fs.statSync(receipt.source).size,size);
  assert.equal(await hashFile(destination),sourceHash);
  console.log("DELIVERY_FINAL_DISK_HASH_PASS",size,sourceHash);
  const verified=await rpc("chrome_transfer_status",{transfer_id:start.transfer_id});
  assert.equal(verified.state,"saved");assert.equal(verified.sha256,sourceHash);
  assert.deepEqual(await rpc("chrome_transfer_status",{transfer_id:start.transfer_id}),verified);
  console.log(JSON.stringify({result:"FROZEN_LARGE_DOWNLOAD_DELIVERY_PASS",bytes:size,sha256:sourceHash,
    browser_requests:requests,chat_status_polls_before_completion:0,foreground_ok:foregroundOK,
    original_preserved:true,provider:"local_fixture_only"}));
 }finally{
  if(ctx)await ctx.close();
  if(server)await new Promise(resolve=>server.close(resolve));
 }
}
main().catch(e=>{console.error(e.stack||e);process.exitCode=1});
