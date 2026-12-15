// Test-only integration: exact backend handler, synthetic SQLite, no network.
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {createHash} from "node:crypto";
import {writeFileSync} from "node:fs";
import {resolve} from "node:path";
import {pathToFileURL} from "node:url";
const {handlePdaManagerRelay}=await import(pathToFileURL(resolve(process.argv[2])).href);
const db=new DatabaseSync(":memory:");
const q={exec(sql,...args){
  const stmt=db.prepare(sql);
  if(/^\s*SELECT/i.test(sql))return {toArray:()=>stmt.all(...args)};
  stmt.run(...args);return {toArray:()=>[]};
}};
const state={storage:{sql:q,transactionSync(fn){
  db.exec("BEGIN IMMEDIATE");try{const out=fn();db.exec("COMMIT");return out;}catch(e){db.exec("ROLLBACK");throw e;}
}}};
db.exec("CREATE TABLE users(employee_code TEXT,display_name TEXT,contractor_name TEXT,status TEXT,role TEXT,user_id TEXT,role_override TEXT); CREATE TABLE app_config(key TEXT PRIMARY KEY,value_json TEXT)");
db.exec("INSERT INTO users(employee_code,display_name,contractor_name,status,role,user_id) VALUES('NV001','Synthetic A','Test','ACTIVE','PICKER','picker-test'),('tamnv2','Synthetic Owner','Test','ACTIVE','ROOT','owner-test')");
const key="a".repeat(64),oldToken="c".repeat(64),newToken="d".repeat(64);
const digest=t=>createHash("sha256").update(t).digest("hex");
const identity=()=>db.prepare("INSERT INTO app_config VALUES(?,?)").run("pda_registry:"+key,JSON.stringify({serial_normalized:"SYNTHETIC-a",model:"TEST"}));
identity();
const manager="11111111-1111-4111-8111-111111111111";
async function call(kind,op,body,headers,expected=200){
  const response=await handlePdaManagerRelay(state,new Request("https://inventory-core.internal/pda-manager/v1/"+kind+"/"+op,{method:"POST",headers:{"content-type":"application/json",...headers},body:JSON.stringify(body)}));
  const value=await response.json();assert.equal(response.status,expected,kind+"/"+op+" "+(value.error??""));return value;
}
const auth=await call("auth","create",{},{"x-pdam-actor":"owner-test"});
const a=(op,body={},status=200)=>call("admin",op,{client_id:manager,...body},{"x-pdam-actor":"owner-test","x-pdam-maintenance-auth":digest(auth.token)},status);
const d=(op,body={},token=oldToken,status=200)=>call("device",op,body,{"x-pdam-device":key,"x-pdam-token":token},status);
const caps={reapproval_v1:true,delete_v1:true,reapproval_local_idle:true,delete_local_idle:true};
await a("register");await a("enroll",{device_key:key,credential_hash:digest(oldToken)});
await d("sync",{...caps,telemetry_v1:{battery_pct:86,charging:false}});
const telemetryPage=await a("sync",{state_cursor:0,policy_rev:-1,delete_v1:true});
assert.equal(telemetryPage.devices[0].telemetry_v1.battery_pct,86);
assert.equal(telemetryPage.devices[0].telemetry_v1.charging,false);
const loan=await d("borrow",{employee_code:"NV001",expected_revision:0});
const request=()=>({device_key:key,serial:"SYNTHETIC-a",expected_revision:db.prepare("SELECT state_rev FROM pdam_device WHERE device_key=?").get(key).state_rev});
assert.equal((await a("delete-device",request(),409)).error,"PDA_NOT_IDLE");
await a("return",{device_key:key,session:loan.session,expected_revision:1});
await d("return-ack",{session:loan.session,expected_revision:1});
const pageBefore=await a("sync",{state_cursor:0,policy_rev:-1,delete_v1:true});
const requested=await a("delete-device",request());
const pending=await d("sync",caps);
assert.equal(pending.delete_pending,true);assert.equal(pending.reapproval_revision,requested.revision);
const incomplete=await d("sync",{...caps,delete_local_idle:false,reapproval_ack:requested.revision});
assert.equal(incomplete.deleted,undefined);
const receipt=await d("sync",{...caps,reapproval_ack:requested.revision});
assert.deepEqual(receipt,{device_key:key,deleted:true,delete_revision:requested.revision});
assert.deepEqual(await d("sync",{delete_v1:true}),receipt);
assert.equal((await d("borrow",{employee_code:"NV001",expected_revision:2},oldToken,401)).error,"DEVICE_AUTH_FAILED");
assert.equal((await a("sync",{state_cursor:pageBefore.state_cursor},409)).error,"PDA_MANAGER_UPGRADE_REQUIRED");
const pageDeleted=await a("sync",{state_cursor:pageBefore.state_cursor,policy_rev:pageBefore.policy_rev,delete_v1:true});
assert.equal(pageDeleted.devices.length,1);assert.equal(pageDeleted.devices[0].deleted,true);
identity();
assert.equal((await call("setup","request",{device_key:key,device_token:oldToken},{},409)).error,"PDA_CREDENTIAL_REVOKED");
assert.equal((await call("setup","request",{device_key:key,device_token:newToken},{})).approved,false);
await a("approve-device",{device_key:key,credential_hash:digest(newToken)});
const fresh=await d("sync",{policy_rev:-1},newToken);
assert.equal(fresh.loan_rev,2);assert.equal(fresh.session,"");assert.ok(Array.isArray(fresh.policy));
await d("borrow",{employee_code:"NV001",expected_revision:2},newToken);
const pageFresh=await a("sync",{state_cursor:pageDeleted.state_cursor,policy_rev:pageDeleted.policy_rev,delete_v1:true});
assert.equal(pageFresh.devices.length,1);assert.equal(pageFresh.events.at(-1).event.revision,3);
// Only journal fields; do not persist credentials or fleet secrets.
const journal=Object.fromEntries(["device_key","session","employee_code","loan_rev","return_pending","policy_rev","policy","conflict_session","conflict_discard"].map(k=>[k,fresh[k]]));
writeFileSync(process.argv[3],JSON.stringify({backend_sha:"e290e885081395a85d2715c8dce051ebfb8ce729",pending,receipt,fresh:journal,pages:[pageBefore,pageDeleted,pageFresh]}));
db.close();
console.log("PDAM_REAL_BACKEND_SYNTHETIC_WIRE_PASS");
