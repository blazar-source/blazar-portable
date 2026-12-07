"use strict";
// Opt-in public HTTPS smoke; no login, personal Chrome data or uploads.
const {spawn}=require("child_process"),crypto=require("crypto"),fs=require("fs"),path=require("path"),os=require("os");
const {createRequestHeaders,verifyResponse}=require("./worker_auth.cjs");
async function run(){
 const chrome=process.env.BLAZAR_BROWSER_EXECUTABLE;
 if(!chrome||!path.isAbsolute(chrome))throw Error("explicit Chrome executable required");
 const root=fs.mkdtempSync(path.join(os.tmpdir(),"blazar-default-profile-"));
 const profile=path.join(root,"default");fs.mkdirSync(path.join(profile,"chrome-data"),{recursive:true});
 fs.writeFileSync(path.join(profile,"profile.json"),JSON.stringify({version:2,enabled:true,name:"default",scope:"public_https",hosts:null}));
 const key=crypto.randomBytes(32).toString("hex");
 const child=spawn(process.execPath,[path.join(__dirname,"server.cjs")],{cwd:__dirname,
  env:{...process.env,BLAZAR_BROWSER_KEY:key,BLAZAR_BROWSER_PORT:"0",BLAZAR_BROWSER_PROFILE_ROOT:root,BLAZAR_BROWSER_CAPTURE_DIR:path.join(root,"captures"),BLAZAR_BROWSER_UPLOAD_ROOT:path.join(root,"grants")},
  windowsHide:true,stdio:["ignore","pipe","pipe"]});
 let port=0,session=null;
 const ready=await new Promise((resolve,reject)=>{
  let buf="";const t=setTimeout(()=>reject(Error("worker launch timeout")),10000);
  child.stdout.on("data",d=>{buf+=d;if(buf.includes("\n")){clearTimeout(t);resolve(JSON.parse(buf.split("\n")[0]));}});
  child.once("exit",c=>{clearTimeout(t);reject(Error("worker exit "+c));});
 });
 port=ready.port;
 async function query(route,data){
  const method="POST",raw=Buffer.from(JSON.stringify(data));
  const headers={...createRequestHeaders({key,method,route,body:raw}),"Content-Type":"application/json","Connection":"close"};
  const r=await fetch("http://127.0.0.1:"+port+route,{method,headers,body:raw,signal:AbortSignal.timeout(40000)});
  const b=Buffer.from(await r.arrayBuffer());
  if(!verifyResponse({key,nonce:headers["X-Blazar-Nonce"],status:r.status,body:b,headers:r.headers}))throw Error("response authentication failed");
  return JSON.parse(b);
 }
 function check(x,label){if(!x)throw Error("FAIL "+label);console.log("PASS "+label);}
 try{
  const s=await query("/browser/start",{url:"https://example.org/",mode:"headed",profile:"default",stream_uploads:true,ttl_minutes:60});
  if(!s.ok)throw Error(s.error);
  session=s.data.session_id;
  check(s.data.hosts===null&&s.data.profile==="default"&&s.data.stream_uploads,"public default headed streaming session");
  const other=await query("/browser/action",{session_id:session,action:"tab_new",value:"https://example.com/"});
  check(other.ok,"second HTTPS domain in same workspace");
  const list=await query("/browser/action",{session_id:session,action:"tab_list"});
  check(list.ok&&list.data.tabs.length===2,"two domains, same persistent context");
  const blocked=await query("/browser/action",{session_id:session,action:"tab_new",value:"http://127.0.0.1/"});
  check(!blocked.ok,"private network denied");
  const blockedHttps=await query("/browser/action",{session_id:session,action:"tab_new",value:"https://localhost/"});
  check(!blockedHttps.ok,"local HTTPS hostname denied");
  check((await query("/browser/close",{session_id:session})).ok,"context closed");session=null;
  const again=await query("/browser/start",{url:"https://example.com/",mode:"headed",profile:"default"});
  check(again.ok&&again.data.profile==="default","same default workspace reopened");session=again.data.session_id;
  check((await query("/browser/close",{session_id:session})).ok,"reopened context closed");session=null;
  check((await query("/browser/shutdown",{})).ok,"isolated worker shutdown");
 }finally{
  if(session)await query("/browser/close",{session_id:session}).catch(()=>{});
  if(child.exitCode===null){child.kill();await new Promise(r=>setTimeout(r,500));}
  fs.rmSync(root,{recursive:true,force:true});
 }
}
run().catch(e=>{console.error(String(e));process.exitCode=1;});
