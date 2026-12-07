"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("fs"),path=require("path"),os=require("os");
const {profile}=require("./profile_policy.cjs");
function fixture(t){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),"blazar-profile-policy-"));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const folder=path.join(root,"creative");
 const data=path.join(folder,"chrome-data");
 fs.mkdirSync(data,{recursive:true});
 const manifest=path.join(folder,"profile.json");
 const policy={version:1,enabled:true,name:"creative",hosts:["example.org","assets.example.org"]};
 fs.writeFileSync(manifest,JSON.stringify(policy));
 return {root,folder,data,manifest,policy};
}
test("named profiles enforce owner-defined domains and optional narrower scope",t=>{
 const f=fixture(t), target={host:"example.org"};
 assert.deepEqual(profile(f.root,"creative",target,null).hosts,f.policy.hosts);
 assert.deepEqual(profile(f.root,"creative",target,["example.org"]).hosts,["example.org"]);
 assert.throws(()=>profile(f.root,"creative",{host:"other.example"},null),/denied/);
 assert.throws(()=>profile(f.root,"creative",target,["other.example"]),/denied/);
});
test("unknown, traversal and disabled profiles denied",t=>{
 const f=fixture(t),target={host:"example.org"};
 for(const name of ["missing","../creative","C:/Users/user","CREATIVE","creative/"]) assert.throws(()=>profile(f.root,name,target,null),/denied/);
 fs.writeFileSync(f.manifest,JSON.stringify({...f.policy,enabled:false}));
 assert.throws(()=>profile(f.root,"creative",target,null),/denied/);
});
test("junction or symlink to external Chrome data denied",t=>{
 const f=fixture(t),target={host:"example.org"};
 fs.rmdirSync(f.data);
 const other=path.join(f.root,"unrelated");
 fs.mkdirSync(other);
 fs.symlinkSync(other,f.data,process.platform==="win32"?"junction":"dir");
 assert.throws(()=>profile(f.root,"creative",target,null),/denied/);
});
test("private IP cannot be declared in a production profile",t=>{
 const f=fixture(t);
 fs.writeFileSync(f.manifest,JSON.stringify({...f.policy,hosts:["127.0.0.1"]}));
 assert.throws(()=>profile(f.root,"creative",{host:"127.0.0.1"},null),/denied/);
});

test("one owner-approved default profile spans public HTTPS domains",t=>{
 const f=fixture(t);
 const folder=path.join(f.root,"default");fs.renameSync(f.folder,folder);
 fs.writeFileSync(path.join(folder,"profile.json"),JSON.stringify({version:2,enabled:true,name:"default",scope:"public_https",hosts:null}));
 const a={host:"example.org",protocol:"https:"},b={host:"example.com",protocol:"https:"};
 const one=profile(f.root,"default",a,null),two=profile(f.root,"default",b,[]);
 assert.equal(one.hosts,null);assert.equal(two.hosts,null);assert.equal(one.data,two.data);
 assert.deepEqual(profile(f.root,"default",a,["assets.example.org"]).hosts,["example.org","assets.example.org"]);
 for(const bad of [{host:"127.0.0.1",protocol:"https:"},{host:"localhost",protocol:"https:"},{host:"example.org",protocol:"http:"}]){
  assert.throws(()=>profile(f.root,"default",bad,null),/denied/);
 }
 assert.throws(()=>profile(f.root,"default",a,["*"]),/denied/);
});
test("public scope requires explicit default manifest, never an implicit wildcard",t=>{
 const f=fixture(t);
 const a={host:"example.org",protocol:"https:"};
 fs.writeFileSync(f.manifest,JSON.stringify({version:2,enabled:true,name:"creative",scope:"public_https",hosts:null}));
 assert.throws(()=>profile(f.root,"creative",a,null),/denied/);
 fs.writeFileSync(f.manifest,JSON.stringify({...f.policy,hosts:["*"]}));
 assert.throws(()=>profile(f.root,"creative",a,null),/denied/);
});
