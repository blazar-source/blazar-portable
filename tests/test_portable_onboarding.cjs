const assert = require("node:assert/strict");
const {test} = require("node:test");
const {next, validID} = require("../portable/ui/onboarding.js");
const id="tunnel_0123456789abcdef0123456789abcdef";
const ready={installed:true,client:{installed:true},tunnelId:id,key:{available:true,enrolled:true},planChecked:true};
test("read-only guidance for first install",()=>{
  assert.equal(next({}).key,"save");
  assert.equal(next({installed:true}).key,"check_client");
  assert.equal(next({installed:true,client:{installed:false}}).key,"install_client");
  assert.equal(next({installed:true,client:{installed:false,can_install:false}}).key,"manual_client");
  assert.equal(next({...ready,tunnelId:""}).key,"id");
  assert.equal(next({...ready,key:null}).key,"check_key");
  assert.equal(next({...ready,key:{available:true,enrolled:false}}).key,"enroll_key");
  assert.equal(next({...ready,key:{available:true,next_action:"REPAIR_VAULT"}}).key,"vault");
  assert.equal(next({...ready,planChecked:false}).key,"verify");
  assert.equal(next(ready).target,"tunnel-connect");
});
test("truthful readiness and failed ownership",()=>{
  assert.equal(next({installed:true,lifecycle:{state:"READY"}}).key,"model");
  assert.equal(next({...ready,lifecycle:{state:"STARTING"}}).key,"starting");
  assert.equal(next({...ready,lifecycle:{state:"UNHEALTHY"}}).key,"unhealthy");
  for(const reason of ["OWNERSHIP_UNCERTAIN","PROFILE_CHANGED","SAVED_PROFILE_MISMATCH","ACTION_IN_PROGRESS"])
    assert.equal(next({...ready,lifecycle:{state:"ERROR",reason}}).key,"inspect");
  assert.equal(next({...ready,busy:true}).target,null);
});
test("same Tunnel ID format as server",()=>{
  assert.equal(validID(id),true);
  assert.equal(validID("tunnel_ABCDEF0123456789_-"),true);
  for(const invalid of ["","tunnel_x","tunnel_bad!0123456789","https://example.com","tunnel_"+ "a".repeat(129)])
    assert.equal(validID(invalid),false);
});
