"use strict";
const {spawn}=require("child_process");
const crypto=require("crypto");
const http=require("http");
const fs=require("fs");
const path=require("path");
const os=require("os");
const {createRequestHeaders,verifyResponse}=require("./worker_auth.cjs");

const HTML = '<!DOCTYPE html><html><head><title>BLAZAR Browser Worker Test</title></head><body>' +
 '<h1>BLAZAR E2E</h1><input id="name" placeholder="Name">' +
 '<button id="go" onclick="document.querySelector(\'#result\').textContent=\'Hello \'+document.querySelector(\'#name\').value">Greet</button>' +
 '<p id="result">Not clicked</p><a href="http://10.0.0.1/">Blocked network</a></body></html>';
function check(condition,label){
 if(!condition)throw new Error("FAIL "+label);
 console.log("PASS "+label);
}
async function closeServer(s){
 if(!s.listening)return;
 await new Promise(r=>s.close(r));
}
async function run(){
 const executable=process.env.BLAZAR_BROWSER_EXECUTABLE;
 if(!executable || !path.isAbsolute(executable))throw new Error("Set BLAZAR_BROWSER_EXECUTABLE to the exact test Chrome path before this opt-in E2E");
 let uploaded=false,expectedBytes=0,expectedHash="",receivedBytes=0,startedRequests=0;
 const fixture=http.createServer((req,res)=>{
   if(req.url==="/favicon.ico"){res.writeHead(404);res.end();return;}
   if(req.url==="/upload"&&req.method==="POST"){
     startedRequests++;const hash=crypto.createHash("sha256");let bytes=0;
     req.on("data",chunk=>{hash.update(chunk);bytes+=chunk.length;receivedBytes=bytes;});
     req.on("aborted",()=>console.log("FIXTURE_ABORTED bytes="+bytes));
     req.on("end",()=>{receivedBytes=bytes;uploaded=bytes===expectedBytes&&hash.digest("hex")===expectedHash;res.end(uploaded?"accepted":"bad");});
     return;
   }
   const persisted=(req.headers.cookie||"").includes("fixture_state=accepted");
   const headers={"Content-Type":"text/html; charset=utf-8"};
   if(req.url==="/set-state") headers["Set-Cookie"]="fixture_state=accepted; Max-Age=3600; Path=/; SameSite=Lax; HttpOnly";
   res.writeHead(200,headers);
   const extra='<input id="file" type="file"><p id="upload-state">Not uploaded</p><a id="oauth" target="_blank" href="/callback?code=fixture-only-code">Open login</a><script>document.querySelector("#file").onchange=async e=>{const f=e.target.files[0];await new Promise(r=>setTimeout(r,200));try{const r=await fetch("/upload",{method:"POST",body:f});document.querySelector("#upload-state").textContent=await r.text();}catch(e){document.querySelector("#upload-state").textContent=String(e);}};</script>';
   res.end(HTML.replace("</body>",extra+'<p id="persisted">'+(persisted?"Fixture state saved":"Fixture state absent")+'</p></body>'));
 });
 await new Promise(r=>fixture.listen(0,"127.0.0.1",r));
 const key=crypto.randomBytes(32).toString("hex");
 const capture=fs.mkdtempSync(path.join(os.tmpdir(),"blazar-worker-e2e-"));
 const uploadRoot=path.join(capture,"grants");fs.mkdirSync(uploadRoot);
 const profileRoot=path.join(capture,"profiles");
 const folder=path.join(profileRoot,"fixture");
 fs.mkdirSync(path.join(folder,"chrome-data"),{recursive:true});
 fs.writeFileSync(path.join(folder,"profile.json"),JSON.stringify({version:1,enabled:true,name:"fixture",hosts:["127.0.0.1"]}));
 const child=spawn(process.execPath,[path.join(__dirname,"server.cjs"),"--test-profile"],{
   cwd:__dirname, env:{...process.env,
     BLAZAR_BROWSER_KEY:key,
     BLAZAR_BROWSER_PORT:"0",
     BLAZAR_BROWSER_TEST_MODE:"1",
     BLAZAR_BROWSER_EXECUTABLE:executable,
     BLAZAR_BROWSER_CAPTURE_DIR:capture,
     BLAZAR_BROWSER_PROFILE_ROOT:profileRoot,
     BLAZAR_BROWSER_UPLOAD_ROOT:uploadRoot,
   },
   windowsHide:true,stdio:["ignore","pipe","pipe"]
 });
 let port=0;
 let stderr="";
 child.stderr.setEncoding("utf8");
 child.stderr.on("data",d=>{stderr+=(d+"").slice(0,2000)});
 try {
   const firstLine=await Promise.race([
     new Promise((resolve,reject)=>{
       let buf="";
       child.stdout.setEncoding("utf8");
       child.stdout.on("data", d=>{
         buf+=d;
         const index=buf.indexOf("\n");
         if(index!==-1)resolve(buf.slice(0,index));
       });
       child.on("exit",code=>reject(new Error("worker exited "+code+" "+stderr)));
     }),
     new Promise((_,reject)=>setTimeout(()=>reject(new Error("worker launch timeout "+stderr)),10000))
   ]);
   const ready=JSON.parse(firstLine);
   check(ready.ready===true&&ready.port>0,"worker localhost launched");
   port=ready.port;
   const url="http://127.0.0.1:"+port;
   async function query(method,endpoint,data,authorized=true){
     const headers={"Content-Type":"application/json","Connection":"close"};
     const rawBody=Buffer.from(data===undefined?"":JSON.stringify(data),"utf8");
     if(authorized)Object.assign(headers,createRequestHeaders({key,method,route:endpoint,body:rawBody}));
     const response=await fetch(url+endpoint,{
       method,headers,body:data===undefined?undefined:rawBody,
       signal:AbortSignal.timeout(25000)
     });
     const bytes=Buffer.from(await response.arrayBuffer());
     if(authorized && !verifyResponse({key,nonce:headers["X-Blazar-Nonce"],status:response.status,
                                      body:bytes,headers:response.headers})){
       throw new Error("worker response authentication failed");
     }
     return {status:response.status,body:JSON.parse(bytes.toString("utf8"))};
   }
   const denied=await query("GET","/health",undefined,false);
   check(denied.status===401,"unauthorized denied");
   const health=await query("GET","/health");
   check(health.body.ok===true && health.body.worker==="blazar-browser","authenticated health");
   const target="http://127.0.0.1:"+fixture.address().port+"/";
   const begin=await query("POST","/browser/start",{url:target,mode:"headless",ttl_minutes:60,action_timeout_ms:20000,stream_uploads:Number(process.env.BLAZAR_E2E_UPLOAD_MIB||0)>128});
   if(!begin.body.ok)throw new Error("start error "+begin.body.error);
   const sid=begin.body.data.session_id;
   check(/^s4g-[a-f0-9]{24}$/.test(sid),"isolated browser session");
   check(begin.body.data.ttl_minutes===60&&begin.body.data.action_timeout_ms===20000,"session settings propagated");
   const snapshot=await query("POST","/browser/snapshot",{session_id:sid});
   check(snapshot.body.ok && snapshot.body.data.text.includes("Not clicked"),"browser reads DOM");
   const filled=await query("POST","/browser/action",{session_id:sid,action:"fill",selector:"#name",value:"Sample"});
   check(filled.body.ok,"fill input");
   const clicked=await query("POST","/browser/action",{session_id:sid,action:"click",selector:"#go"});
   check(clicked.body.ok,"click button");
   const after=await query("POST","/browser/snapshot",{session_id:sid});
   check(after.body.ok && after.body.data.text.includes("Hello Sample"),"DOM updated after click");
   const read=await query("POST","/browser/action",{session_id:sid,action:"read_text",selector:"#result"});
   check(read.body.ok && read.body.data.text==="Hello Sample","bounded DOM text read");
   const tabs=await query("POST","/browser/action",{session_id:sid,action:"tab_list"});
   check(tabs.body.ok && tabs.body.data.tabs.length===1,"initial tab listing");
   const firstTab=tabs.body.data.tabs[0].tab_id;
   const newTab=await query("POST","/browser/action",{session_id:sid,action:"tab_new",value:target+"second"});
   check(newTab.body.ok && newTab.body.data.tab_id!==firstTab,"open separate tab");
   const switched=await query("POST","/browser/action",{session_id:sid,action:"tab_switch",value:firstTab});
   check(switched.body.ok,"switch tab");
   const closeTab=await query("POST","/browser/action",{session_id:sid,action:"tab_close",value:newTab.body.data.tab_id});
   check(closeTab.body.ok,"close separate tab");
   const deniedTab=await query("POST","/browser/action",{session_id:sid,action:"tab_new",value:"http://10.0.0.1/"});
   check(!deniedTab.body.ok,"tab navigation still rejects private networks");
   const grantId=crypto.randomBytes(16).toString("hex");
   const grantDir=path.join(uploadRoot,grantId);fs.mkdirSync(grantDir);
   const sizeMiB=Number(process.env.BLAZAR_E2E_UPLOAD_MIB||0);
   if(!Number.isInteger(sizeMiB)||sizeMiB<0||sizeMiB>2048)throw new Error("invalid fixture size");
   const data=sizeMiB?Buffer.alloc(1024*1024,0x5a):Buffer.from("BLAZAR-fixture-media");
   const copies=sizeMiB||1,hash=crypto.createHash("sha256");
   const fd=await fs.promises.open(path.join(grantDir,"payload.bin"),"wx");
   try{for(let i=0;i<copies;i++){await fd.writeFile(data);hash.update(data);}}finally{await fd.close();}
   expectedBytes=data.length*copies;expectedHash=hash.digest("hex");
   const filename=sizeMiB?"fixture.mp4":"fixture.png";
   fs.writeFileSync(path.join(grantDir,"grant.json"),JSON.stringify({version:1,grant_id:grantId,session_id:sid,tab_id:firstTab,origin:new URL(target).origin,selector:"#file",name:filename,bytes:expectedBytes,sha256:expectedHash,expires_ms:Date.now()+60000}));
   const invalidUpload=await query("POST","/browser/action",{session_id:sid,action:"upload_granted",selector:"#file",value:"C:/secret.png"});
   check(!invalidUpload.body.ok,"arbitrary file path denied");
   const upload=await query("POST","/browser/action",{session_id:sid,action:"upload_granted",selector:"#file",value:grantId});
   if(!upload.body.ok)throw new Error("upload error "+upload.body.error);
   for(let i=0;i<300&&!uploaded;i++)await new Promise(r=>setTimeout(r,100));
   if(!uploaded){const diagnostic=await query("POST","/browser/action",{session_id:sid,action:"read_text",selector:"#upload-state"});console.log("FIXTURE_DIAGNOSTIC",JSON.stringify({startedRequests,receivedBytes,state:diagnostic.body}));}
   check(uploaded&&upload.body.data.grant_consumed&&receivedBytes===expectedBytes,"actual browser file upload reaches fixture: "+receivedBytes+" bytes SHA-256 matched");
   check(fs.existsSync(path.join(grantDir,"selected",filename)),"staged file retained for delayed browser read");
   const replay=await query("POST","/browser/action",{session_id:sid,action:"upload_granted",selector:"#file",value:grantId});
   check(!replay.body.ok,"upload grant replay denied");
   const popup=await query("POST","/browser/action",{session_id:sid,action:"click",selector:"#oauth"});
   check(popup.body.ok,"login-like popup opened");
   const found=await query("POST","/browser/action",{session_id:sid,action:"tab_wait",value:target,timeout_ms:10000});
   check(found.body.ok&&found.body.data.url.endsWith("/callback")&&!found.body.data.url.includes("fixture-only-code"),"popup detected without exposing query");
   const popid=found.body.data.tab_id;
   check((await query("POST","/browser/action",{session_id:sid,action:"tab_switch",value:popid})).body.ok,"popup selected");
   const popshot=await query("POST","/browser/snapshot",{session_id:sid});
   check(popshot.body.ok&&!popshot.body.data.url.includes("fixture-only-code"),"callback query redacted from snapshot URL");
   check((await query("POST","/browser/action",{session_id:sid,action:"tab_switch",value:firstTab})).body.ok,"return to original tab");
   check((await query("POST","/browser/action",{session_id:sid,action:"tab_close",value:popid})).body.ok,"popup closed");
   const shot=await query("POST","/browser/screenshot",{session_id:sid});
   check(shot.body.ok&&shot.body.data.bytes>1000&&shot.body.data.sha256.length===64,"screenshot PNG and SHA");
   const invalid=await query("POST","/browser/action",{session_id:sid,action:"eval",selector:"window"});
   check(!invalid.body.ok,"arbitrary eval denied");
   const privateNav=await query("POST","/browser/navigate",{session_id:sid,url:"http://10.0.0.1/"});
   check(!privateNav.body.ok,"private IP navigation denied");
   const list=await query("GET","/browser/sessions");
   check(list.body.ok&&list.body.sessions.length===1,"session listing");
   const closed=await query("POST","/browser/close",{session_id:sid});
   check(closed.body.ok,"isolated context closed");
   check(!fs.existsSync(path.join(grantDir,"selected",filename)),"selected file released after session closes");
   const unprovisioned=await query("POST","/browser/start",{url:target,profile:"unknown"});
   check(!unprovisioned.body.ok,"unprovisioned workspace rejected");
   const wrongDomain=await query("POST","/browser/start",{url:"https://example.com/",profile:"fixture"});
   check(!wrongDomain.body.ok,"workspace destination outside fixed scope rejected");
   const mode=process.env.BLAZAR_E2E_HEADED==="1"?"headed":"headless";
   // Native Chrome without a debugging transport seeds ONLY a synthetic
   // test application session. Never exercise real OAuth or read cookie files.
   const nativeLease=path.join(folder,"profile-use.lock");
   fs.writeFileSync(nativeLease,"owner:fixture",{flag:"wx"});
   const native=spawn(executable,["--headless","--dump-dom","--user-data-dir="+path.join(folder,"chrome-data"),target+"set-state"],{stdio:"ignore",windowsHide:true});
   try{
     await new Promise((resolve,reject)=>{
       const timer=setTimeout(()=>{native.kill();reject(Error("native fixture timed out"));},30000);
       native.once("error",e=>{clearTimeout(timer);reject(e)});
       native.once("exit",code=>{clearTimeout(timer);code===0?resolve():reject(Error("native fixture exit "+code));});
     });
   }finally{fs.unlinkSync(nativeLease);}
   const work=await query("POST","/browser/start",{url:target,profile:"fixture",mode});
   if(!work.body.ok)throw new Error("workspace start error "+work.body.error);
   const workId=work.body.data.session_id;
     const google=await query("POST","/browser/navigate",{session_id:workId,url:"https://accounts.google.com/"});
     check(!google.body.ok,"Google OAuth is owner-only");

   check(work.body.data.profile==="fixture","dedicated persistent workspace started");
   const nativeState=await query("POST","/browser/snapshot",{session_id:workId});
   check(nativeState.body.ok&&nativeState.body.data.text.includes("Fixture state saved"),"native-to-worker synthetic application session preserved");

   const busy=await query("POST","/browser/start",{url:target,profile:"fixture",mode});
   check(!busy.body.ok,"second concurrent profile owner rejected");
   check((await query("POST","/browser/close",{session_id:workId})).body.ok,"persistent context closed");
     const lease=path.join(folder,"profile-use.lock");
     check(!fs.existsSync(lease),"worker released cross-mode lease");
     fs.writeFileSync(lease,"owner:fixture",{flag:"wx"});
     const ownerBusy=await query("POST","/browser/start",{url:target,profile:"fixture",mode});
     check(!ownerBusy.body.ok,"owner-native lease prevents automation");
     fs.unlinkSync(lease);

   const reopened=await query("POST","/browser/start",{url:target,profile:"fixture",mode});
   if(!reopened.body.ok)throw new Error("workspace reopen error "+reopened.body.error);
   const state=await query("POST","/browser/snapshot",{session_id:reopened.body.data.session_id});
   check(state.body.ok&&state.body.data.text.includes("Fixture state saved"),"test session state survives browser restart");
   check((await query("POST","/browser/close",{session_id:reopened.body.data.session_id})).body.ok,"persistent workspace released");
   const shutdown=await query("POST","/browser/shutdown",{});
   check(shutdown.body.ok,"test worker stopped");
   console.log("PLAYWRIGHT_WORKER_E2E_PASS");
 } catch(e) {
   console.error("WORKER_DIAGNOSTIC",JSON.stringify({exitCode:child.exitCode,signalCode:child.signalCode,stderr,cause:String(e.cause||"")}));
   throw e;
 } finally {
   try{child.kill()}catch(_){}
   await closeServer(fixture);
   fs.rmSync(capture,{recursive:true,force:true});
 }
}
run().catch(e=>{console.error("PLAYWRIGHT_WORKER_E2E_FAIL",String(e));process.exitCode=1});

