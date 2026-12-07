"use strict";
const fs=require("fs"),path=require("path"),crypto=require("crypto");
const MAX_BYTES=2*1024*1024*1024;
const CHUNK_BYTES=1024*1024;
const MIME={".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".webp":"image/webp",
 ".gif":"image/gif",".mp4":"video/mp4",".mov":"video/quicktime",".webm":"video/webm",
 ".wav":"audio/wav",".mp3":"audio/mpeg",".ogg":"audio/ogg",".flac":"audio/flac",
 ".glb":"model/gltf-binary",".pdf":"application/pdf"};
function deny(){throw new Error("upload grant missing, invalid, expired or denied");}
function exact(p,dir){
 const st=fs.lstatSync(p);
 if(st.isSymbolicLink()||(dir?!st.isDirectory():!st.isFile()||st.nlink!==1))deny();
 const normalize=x=>process.platform==="win32"?path.resolve(x).toLowerCase():path.resolve(x);
 if(normalize(fs.realpathSync.native(p))!==normalize(p))deny();
 return st;
}
function regular(p,max){
 const before=exact(p,false);
 if(before.size<1||before.size>max)deny();
 const fd=fs.openSync(p,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
 try{
  const st=fs.fstatSync(fd);
  if(!st.isFile()||st.nlink!==1||st.size!==before.size||st.ino!==before.ino||st.dev!==before.dev)deny();
  const bytes=Buffer.alloc(st.size);
  let n=0;
  while(n<bytes.length){const k=fs.readSync(fd,bytes,n,bytes.length-n,null);if(!k)deny();n+=k;}
  const after=fs.fstatSync(fd);
  if(after.size!==st.size||after.mtimeMs!==st.mtimeMs)deny();
  return bytes;
 }finally{fs.closeSync(fd);}
}
function hashRegular(p,expectedBytes){
 const before=exact(p,false);
 if(before.size!==expectedBytes||before.size<1||before.size>MAX_BYTES)deny();
 const fd=fs.openSync(p,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
 try{
  const st=fs.fstatSync(fd);
  if(!st.isFile()||st.nlink!==1||st.size!==before.size||st.ino!==before.ino||st.dev!==before.dev)deny();
  const chunk=Buffer.alloc(CHUNK_BYTES),hash=crypto.createHash("sha256");
  let total=0;
  while(total<st.size){
   const n=fs.readSync(fd,chunk,0,Math.min(chunk.length,st.size-total),null);
   if(!n)deny();
   hash.update(chunk.subarray(0,n));total+=n;
  }
  const after=fs.fstatSync(fd);
  if(after.size!==st.size||after.mtimeMs!==st.mtimeMs||after.ctimeMs!==st.ctimeMs)deny();
  return {sha256:hash.digest("hex"),stat:st};
 }finally{fs.closeSync(fd);}
}
function consume(root,id,binding,maxBytes=MAX_BYTES){
 try{
  if(!root||!path.isAbsolute(root)||typeof id!=="string"||! /^[a-f0-9]{32}$/.test(id))deny();
  const base=path.resolve(root);exact(base,true);
  const dir=path.join(base,id);exact(dir,true);
  const ready=path.join(dir,"grant.json"),used=path.join(dir,"consumed.json");
  if(fs.existsSync(used))deny();
  const m=JSON.parse(regular(ready,8192).toString("utf8"));
  const now=Date.now();
  if(m.version!==1||m.grant_id!==id||m.session_id!==binding.session_id||
     m.tab_id!==binding.tab_id||m.origin!==binding.origin||m.selector!==binding.selector||
     !Number.isSafeInteger(m.expires_ms)||m.expires_ms<=now||m.expires_ms>now+15*60_000||
     typeof m.name!=="string"||m.name.length>180||!/^[^\\/:*?"<>|\x00-\x1f]+$/.test(m.name)||
     m.name.endsWith(".")||m.name.endsWith(" ")||/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(m.name)||
     !Number.isSafeInteger(m.bytes)||m.bytes<1||m.bytes>MAX_BYTES||
     !/^[a-f0-9]{64}$/.test(m.sha256))deny();
  const mimeType=MIME[path.extname(m.name).toLowerCase()];if(!mimeType)deny();
  if(m.bytes>maxBytes){const error=new Error("file exceeds ordinary session limit; start a scoped stream_uploads session and issue a new grant");error.streamingRequired=true;throw error;}
  const staged=path.join(dir,"payload.bin");
  const verified=hashRegular(staged,m.bytes);
  if(verified.sha256!==m.sha256||m.expires_ms<=Date.now())deny();
  const fd=fs.openSync(used,"wx");fs.closeSync(fd);
  // Same-volume rename: Chromium gets the genuine basename, no full-file buffer.
  // Keep the selected file until context closure because a web app may read it later.
  const selected=path.join(dir,"selected");fs.mkdirSync(selected);
  const file=path.join(selected,m.name);
  fs.renameSync(staged,file);
  const identity=exact(file,false);
  if(identity.ino!==verified.stat.ino||identity.dev!==verified.stat.dev||
     identity.size!==verified.stat.size||identity.mtimeMs!==verified.stat.mtimeMs)deny();
  return {name:m.name,mimeType,file,bytes:m.bytes,sha256:m.sha256,release(){
   try{
    exact(selected,true);
    const current=exact(file,false);
    if(current.ino!==identity.ino||current.dev!==identity.dev)return false;
    fs.unlinkSync(file);fs.rmdirSync(selected);return true;
   }catch(_){return false;}
  }};
 }catch(error){if(error.streamingRequired)throw error;deny();}
}
module.exports={consume,MAX_BYTES};
