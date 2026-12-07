"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("fs"),path=require("path"),os=require("os"),crypto=require("crypto");
const {consume,MAX_BYTES}=require("./upload_grants.cjs");
const binding={session_id:"s4g-"+"a".repeat(24),tab_id:"b".repeat(16),origin:"https://example.org",selector:"#file"};
function fixture(t,changes={}){
 const root=fs.mkdtempSync(path.join(os.tmpdir(),"blazar-upload-"));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const id=crypto.randomBytes(16).toString("hex"),dir=path.join(root,id);
 fs.mkdirSync(dir);
 const data=Buffer.from("synthetic image payload");
 fs.writeFileSync(path.join(dir,"payload.bin"),data);
 const m={version:1,grant_id:id,...binding,name:"fixture.png",bytes:data.length,sha256:crypto.createHash("sha256").update(data).digest("hex"),expires_ms:Date.now()+60000,...changes};
 fs.writeFileSync(path.join(dir,"grant.json"),JSON.stringify(m));return {root,id,dir,m,data};
}
test("one-use file grant binds bytes, session, tab, origin and selector",t=>{
 const f=fixture(t);
 const result=consume(f.root,f.id,binding);
 assert.equal(result.name,"fixture.png");
 assert.equal(result.buffer,undefined);
 assert.equal(path.basename(result.file),"fixture.png");
 assert.deepEqual(fs.readFileSync(result.file),f.data);
 assert.equal(result.bytes,f.data.length);
 assert.equal(fs.existsSync(path.join(f.dir,"payload.bin")),false);
 assert.throws(()=>consume(f.root,f.id,binding),/denied/);
 assert.equal(result.release(),true);
 assert.equal(fs.existsSync(result.file),false);
 assert.throws(()=>consume(f.root,f.id,binding),/denied/);
});
test("wrong binding does not consume the grant",t=>{
 const f=fixture(t);
 for(const key of Object.keys(binding)) assert.throws(()=>consume(f.root,f.id,{...binding,[key]:"wrong"}),/denied/);
 assert.equal(fs.existsSync(path.join(f.dir,"consumed.json")),false);
 assert.equal(consume(f.root,f.id,binding).sha256,f.m.sha256);
});
test("expired grant, hash mutation, unsupported extension and traversal denied",t=>{
 const expired=fixture(t,{expires_ms:Date.now()-1000});
 assert.throws(()=>consume(expired.root,expired.id,binding),/denied/);
 const changed=fixture(t);fs.writeFileSync(path.join(changed.dir,"payload.bin"),"changed bytes");
 assert.throws(()=>consume(changed.root,changed.id,binding),/denied/);
 const bad=fixture(t,{name:"secret.env"});assert.throws(()=>consume(bad.root,bad.id,binding),/denied/);
 assert.throws(()=>consume(bad.root,"../bad",binding),/denied/);
});
test("hardlinked staged payload denied",t=>{
 const f=fixture(t);fs.linkSync(path.join(f.dir,"payload.bin"),path.join(f.dir,"alias.bin"));
 assert.throws(()=>consume(f.root,f.id,binding),/denied/);
});

test("2 GiB limit rejects oversize metadata before reading file",t=>{
 assert.equal(MAX_BYTES,2147483648);
 const f=fixture(t,{bytes:MAX_BYTES+1});
 assert.throws(()=>consume(f.root,f.id,binding),/denied/);
});
test("selected file is retained until release and keeps original basename",t=>{
 const f=fixture(t,{name:"production clip.mp4"});
 const r=consume(f.root,f.id,binding);
 assert.equal(path.basename(r.file),"production clip.mp4");
 assert.equal(fs.existsSync(r.file),true);
 assert.equal(r.release(),true);
 assert.equal(fs.existsSync(r.file),false);
});

test("ordinary session size limit does not consume grant",t=>{
 const f=fixture(t,{bytes:129*1024*1024});
 assert.throws(()=>consume(f.root,f.id,binding,128*1024*1024),/ordinary session limit/);
 assert.equal(fs.existsSync(path.join(f.dir,"consumed.json")),false);
});
