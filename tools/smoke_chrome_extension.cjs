"use strict";
// Actual unpacked extension in a disposable Chromium browser only.
// Fixture copy grants host permission for the test; production still asks owner.
const {chromium}=require("playwright-core");
const fs=require("fs"),path=require("path");
const assert=require("node:assert/strict");
const {spawn}=require("child_process");
const root=process.argv[2],extension=process.argv[3],chrome=process.argv[4],python=process.argv[5],project=process.argv[6];
function command(action,args={}){
  return new Promise((resolve,reject)=>{
    const child=spawn(python,["-c","import json,sys;from pathlib import Path;from portable.chrome_native import call;print(json.dumps(call(Path(sys.argv[1]),Path(sys.argv[2]),sys.argv[3],**json.loads(sys.argv[4]))))",path.join(root,"Blazar","ChromeBridge"),path.join(root,"settings.json"),action,JSON.stringify(args)],{cwd:project,windowsHide:true});
    let out="",err="";child.stdout.on("data",x=>out+=x);child.stderr.on("data",x=>err+=x);
    child.on("error",reject);child.on("exit",c=>{if(c!==0)return reject(Error("Fixture command failed "+err));try{resolve(JSON.parse(out));}catch(e){reject(e);}});
  });
}
async function main(){
  const ctx=await chromium.launchPersistentContext(path.join(root,"test-profile"),{executablePath:chrome,headless:false,
    args:["--disable-extensions-except="+extension,"--load-extension="+extension,"--disable-background-networking","--no-first-run"],
    env:{...process.env,LOCALAPPDATA:root}});
  try{
    await ctx.route("https://example.org/**",r=>r.fulfill({status:200,contentType:"text/html",body:'<!doctype html><title>Fixture</title><h1>Fixture page</h1><input id="name" type="text"><button id="go" onclick="document.getElementById(\'result\').textContent=\'Hello \'+document.getElementById(\'name\').value">Greet</button><p id="result">Waiting</p>'}));
    await ctx.route("https://example.com/**",r=>r.fulfill({status:200,contentType:"text/html",body:"<!doctype html><title>Second fixture</title><h1>Second site</h1>"}));
    let sw=ctx.serviceWorkers()[0];if(!sw)sw=await ctx.waitForEvent("serviceworker",{timeout:30000});
    console.log("REAL_EXTENSION_LOADED",new URL(sw.url()).host);
    await sw.evaluate(async()=>{await chrome.storage.local.set({enabled:true});});
    let ready;
    for(let i=0;i<30;i++){ready=await command("status");if(ready.ok)break;await new Promise(r=>setTimeout(r,500));}
    assert.equal(ready.ok,true,JSON.stringify(ready));console.log("REAL_CHROME_NATIVE_MESSAGING_PASS");
    const opened=await command("open",{url:"https://example.org/"});
    assert.equal(opened.ok,true,JSON.stringify(opened));
    const page=ctx.pages().find(x=>x.url().startsWith("https://example.org/"))||await ctx.waitForEvent("page");
    await page.waitForURL("https://example.org/");
    // Browser-created tabs may not be routed on their initial request.
    // Always install the synthetic form explicitly in the disposable page.
    await page.setContent('<!doctype html><title>Fixture</title><h1>Fixture page</h1><input id="name" type="text"><button id="go" onclick="document.getElementById(\'result\').textContent=\'Hello \'+document.getElementById(\'name\').value">Greet</button><p id="result">Waiting</p>');
    await page.locator("#name").waitFor();
    const snap=await command("snapshot",{tab_id:opened.tab_id});assert.equal(snap.ok,true,JSON.stringify(snap));assert.match(snap.text,/Fixture page/);
    assert.equal((await command("action",{tab_id:opened.tab_id,kind:"fill",selector:"#name",value:"Blazar"})).ok,true);
    assert.equal((await command("action",{tab_id:opened.tab_id,kind:"click",selector:"#go"})).ok,true);
    assert.equal(await page.locator("#result").innerText(),"Hello Blazar");
    console.log("REAL_CHROME_DOM_FILL_CLICK_PASS");
    await page.setContent('<input id="pw" type="password"><h1>Owner sign-in fixture</h1>');
    assert.equal((await command("snapshot",{tab_id:opened.tab_id})).ok,false);
    assert.equal((await command("action",{tab_id:opened.tab_id,kind:"fill",selector:"#pw",value:"fixture"})).ok,false);
    assert.equal((await command("open",{url:"https://accounts.google.com/"})).ok,false);
    console.log("REAL_CHROME_AUTH_FORM_DENIAL_PASS");
    const second=await command("open",{url:"https://example.com/"});assert.equal(second.ok,true,JSON.stringify(second));
    // chrome_open explicitly returns navigating. Wait for the new tab
    // to settle before asking the adapter to perform operations on it.
    let readyTab=false;
    for(let i=0;i<30;i++){
      readyTab=await sw.evaluate(async id=>{const t=await chrome.tabs.get(id);return !t.pendingUrl&&t.url?.startsWith("https://example.com/");},second.tab_id);
      if(readyTab)break;
      await new Promise(r=>setTimeout(r,250));
    }
    assert.equal(readyTab,true,"Second tab did not finish navigating");
    assert.equal((await command("tabs")).ok,true);
    const activated=await command("activate",{tab_id:second.tab_id});
    assert.equal(activated.ok,true,JSON.stringify(activated));
    const closed=await command("close",{tab_id:second.tab_id});
    assert.equal(closed.ok,true,JSON.stringify(closed));
    console.log("REAL_CHROME_TAB_CONTROL_PASS");
    await sw.evaluate(async()=>{await chrome.storage.local.set({enabled:false});});
    await new Promise(r=>setTimeout(r,1200));
    assert.equal((await command("status")).ok,false);
    console.log("REAL_CHROME_OWNER_PAUSE_PASS");
  }finally{await ctx.close();}
}
main().catch(e=>{console.error(e.stack);process.exitCode=1});
