"use strict";
const fs=require("fs");
const path=require("path");
const crypto=require("crypto");
const network=require("./worker_network.cjs");
const NAME=/^[a-z][a-z0-9-]{0,31}$/;
function deny(){throw new Error("workspace profile not provisioned or policy denied");}
function exact(p,dir){
  const stat=fs.lstatSync(p);
  if(stat.isSymbolicLink() || (dir ? !stat.isDirectory() : (!stat.isFile() || stat.nlink!==1))) deny();
  const resolved=fs.realpathSync.native(p);
  const normalize=x=>process.platform==="win32"?path.resolve(x).toLowerCase():path.resolve(x);
  if(normalize(resolved)!==normalize(p)) deny();
  return stat;
}
function profile(root,name,target,requested,test=false){
  try{
    if(typeof name!=="string" || !NAME.test(name) || !root || !path.isAbsolute(root)) deny();
    const base=path.resolve(root);
    exact(base,true);
    const folder=path.join(base,name);
    exact(folder,true);
    const manifest=path.join(folder,"profile.json");
    if(exact(manifest,false).size>16000) deny();
    const policy=JSON.parse(fs.readFileSync(manifest,"utf8"));
    if(policy.enabled!==true || policy.name!==name) deny();
    const data=path.join(folder,"chrome-data");
    exact(data,true);
    if(requested!==null && (!Array.isArray(requested) || requested.length>3)) deny();
    // Public scope is an explicit LOCAL owner choice, not a remote wildcard.
    // Only the universal default profile may opt in. Legacy manifests stay scoped.
    if(policy.version===2 && policy.scope==="public_https"){
      if(name!=="default" || policy.hosts!==null || target.protocol!=="https:") deny();
      const initial=network.checkDomain(target.host,false);
      const narrowed=requested&&requested.length?[...new Set([initial,...requested.map(h=>network.checkDomain(h,false))])]:null;
      return {name,hosts:narrowed,data,scope:"public_https"};
    }
    if(policy.version!==1 || !Array.isArray(policy.hosts) || !policy.hosts.length || policy.hosts.length>4) deny();
    const hosts=[...new Set(policy.hosts.map(h=>network.checkDomain(h,test)))];
    if(!hosts.includes(target.host)) deny();
    if(requested!==null && requested.some(h=>!hosts.includes(network.checkDomain(h,test)))) deny();
    // Never expose the directory or its stored authentication material through MCP.
    return {name,hosts:requested&&requested.length?[...new Set([target.host,...requested.map(h=>network.checkDomain(h,test))])]:hosts,data,scope:"restricted"};
  }catch(_){deny();}
}
// Exclusive marker shared with the owner-only native Chrome launcher.
function acquire(data){
  const file=path.join(path.dirname(data),"profile-use.lock");
  const token="worker:"+process.pid+":"+crypto.randomBytes(16).toString("hex");
  let fd;
  try{fd=fs.openSync(file,"wx",0o600);fs.writeFileSync(fd,token);fs.fsyncSync(fd);}
  catch(e){throw new Error("workspace reserved; close owner Chrome or recover stale lease locally");}
  finally{if(fd!==undefined)fs.closeSync(fd);}
  return {release(){
    exact(file,false);
    if(fs.readFileSync(file,"utf8")!==token)throw new Error("workspace lease changed");
    fs.unlinkSync(file);
  }};
}
module.exports={profile,acquire};
