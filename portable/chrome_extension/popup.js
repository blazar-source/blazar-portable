"use strict";
const show=async()=>{const s=await chrome.storage.local.get(["enabled","connection"]);document.querySelector("#status").textContent=s.enabled?(s.connection==="connected"?"Connected":"Enabled - waiting for local Bridge"):"Paused";};
document.querySelector("#enable").onclick=async()=>{if(await chrome.permissions.request({origins:["https://*/*"]})){await chrome.storage.local.set({enabled:true});await chrome.runtime.sendMessage({type:"refresh"}).catch(()=>{});}await show();};
document.querySelector("#disable").onclick=async()=>{await chrome.storage.local.set({enabled:false,connection:"paused"});await chrome.runtime.sendMessage({type:"refresh"}).catch(()=>{});await show();};
chrome.storage.onChanged.addListener(show);show();

document.querySelector("#files").onclick=async()=>{const ok=await chrome.permissions.request({permissions:["downloads"]});document.querySelector("#files").textContent=ok?"Downloads enabled":"Enable downloads";};
chrome.permissions.contains({permissions:["downloads"]}).then(ok=>{if(ok)document.querySelector("#files").textContent="Downloads enabled";});

const captureButton=document.querySelector("#capture");
const captureOrigins=["<all_urls>"];
async function captureLabel(){captureButton.textContent=await chrome.permissions.contains({origins:captureOrigins})?"Tab screenshots enabled":"Enable tab screenshots";}
captureButton.onclick=async()=>{await chrome.permissions.request({origins:captureOrigins});await captureLabel();};
captureLabel();
