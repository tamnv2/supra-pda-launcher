// Test-only integration: exact backend handler, synthetic SQLite, no network.
import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";
import {createHash} from "node:crypto";
import {execFileSync} from "node:child_process";
import {writeFileSync} from "node:fs";
import {dirname,resolve} from "node:path";
import {pathToFileURL} from "node:url";
const relayPath=resolve(process.argv[2]);
const outPath=process.argv[3];
const candidateMode=process.argv.includes("--candidate");
const candidateIdx=process.argv.indexOf("--candidate");
const explicitSha=candidateMode&&process.argv[candidateIdx+1]&&!process.argv[candidateIdx+1].startsWith("-")?process.argv[candidateIdx+1]:"";
const {handlePdaManagerRelay}=await import(pathToFileURL(relayPath).href);
const db=new DatabaseSync(":memory:");
const q={exec(sql,...args){
  if(candidateMode&&/^\s*(SAVEPOINT|RELEASE|ROLLBACK\s+TO)\b/i.test(sql))throw new Error("DO_SQLITE_FORBIDS_TRANSACTION_SQL");
  const stmt=db.prepare(sql);
  if(/^\s*(SELECT|PRAGMA)/i.test(sql))return {toArray:()=>stmt.all(...args)};
  stmt.run(...args);return {toArray:()=>[]};
}};
const state={storage:{sql:q,transactionSync(fn){
  db.exec("BEGIN IMMEDIATE");try{const out=fn();db.exec("COMMIT");return out;}catch(e){db.exec("ROLLBACK");throw e;}
}}};
db.exec("CREATE TABLE users(employee_code TEXT,display_name TEXT,contractor_name TEXT,status TEXT,role TEXT,user_id TEXT,role_override TEXT,firebase_uid TEXT,android_session_device_id TEXT,android_session_generation INTEGER DEFAULT 0); CREATE TABLE app_config(key TEXT PRIMARY KEY,value_json TEXT)");
db.exec("INSERT INTO users(employee_code,display_name,contractor_name,status,role,user_id,firebase_uid,android_session_device_id,android_session_generation) VALUES('NV001','Synthetic A','Test','ACTIVE','PICKER','picker-test','uid-nv001','dev-nv001',1),('tamnv2','Synthetic Owner','Test','ACTIVE','ROOT','owner-test','uid-owner','',0)");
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
if(candidateMode){
  const backendSha=explicitSha||execFileSync("git",["-C",dirname(relayPath),"rev-parse","HEAD"],{encoding:"utf8"}).trim();
  assert.match(backendSha,/^[0-9a-f]{40}$/,"candidate backend_sha must be a 40-char git SHA");
  await a("register");await a("enroll",{device_key:key,credential_hash:digest(oldToken)});
  await d("sync",{launcher_version:"0.4.15",timed_lock_v1:true,notice_v1:true,telemetry_v1:{battery_pct:88,charging:true}});
  // 1. Permanent lock blocked (SECURITY_LOCK & LOCK_DEVICE, single & batch) + timed-lock 15m/0m
  const secBlocked=await a("command-send",{device_key:key,command_type:"SECURITY_LOCK",reason:"candidate sec",idempotency_key:"cand-sec-01"},409);
  assert.equal(secBlocked.error,"PERMANENT_LOCK_DISABLED");
  const lockDevBlocked=await a("command-send",{device_key:key,command_type:"LOCK_DEVICE",reason:"candidate lock",idempotency_key:"cand-lock-01"},409);
  assert.equal(lockDevBlocked.error,"PERMANENT_LOCK_DISABLED");
  const batchLockBlocked=await a("batch",{operation:"lock",device_keys:[key],lock_mode:"CONDITIONAL",reason:"candidate batch lock"});
  assert.equal(batchLockBlocked.success_count,0);assert.equal(batchLockBlocked.failure_count,1);assert.equal(batchLockBlocked.results[0].error,"PERMANENT_LOCK_DISABLED");
  const timedLock=await a("timed-lock",{device_keys:[key],minutes:15});
  assert.equal(timedLock.revisions[key],1);
  const devLocked=await d("sync",{launcher_version:"0.4.15",timed_lock_v1:true,timed_lock_received:1,timed_lock_applied:1});
  assert.equal(devLocked.timed_lock.revision,1);assert.ok(devLocked.timed_lock.until_ms>Date.now());
  const timedUnlock=await a("timed-lock",{device_keys:[key],minutes:0});
  assert.equal(timedUnlock.revisions[key],2);
  const devUnlocked=await d("sync",{launcher_version:"0.4.15",timed_lock_v1:true,timed_lock_received:2,timed_lock_applied:2});
  assert.equal(devUnlocked.timed_lock.revision,2);assert.equal(devUnlocked.timed_lock.until_ms,0);
  // 2. Recall ACK/RESULT + idempotent replays + no Picker revoke outbox
  const loan=await d("borrow",{employee_code:"NV001",expected_revision:0});
  const pageBeforeRecall=await a("sync",{state_cursor:0,policy_rev:-1,delete_v1:true});
  const recallSent=await a("command-send",{device_key:key,command_type:"RECALL_LOAN",reason:"candidate recall",expected_loan_session_id:loan.session,expected_revision:loan.loan_rev,idempotency_key:"cand-recall-01"});
  const cid=recallSent.command.command_id;
  const devCmdSync=await d("sync",{launcher_version:"0.4.15"});
  assert.equal(devCmdSync.commands.length,1);assert.equal(devCmdSync.commands[0].command_id,cid);
  const recallAck=await d("command-ack",{command_id:cid,stage:"ACK",observed_loan_session_id:loan.session,observed_revision:loan.loan_rev});
  assert.equal(recallAck.state,"ACKED");assert.equal(recallAck.execute_allowed,true);
  const recallAckReplay=await d("command-ack",{command_id:cid,stage:"ACK",observed_loan_session_id:loan.session,observed_revision:loan.loan_rev});
  assert.equal(recallAckReplay.duplicate,true);assert.equal(recallAckReplay.execute_allowed,true);
  const recallRes=await d("command-ack",{command_id:cid,stage:"RESULT",outcome:"EXECUTED",observed_loan_session_id:loan.session,observed_revision:loan.loan_rev});
  assert.equal(recallRes.state,"EXECUTED");
  const recallResReplay=await d("command-ack",{command_id:cid,stage:"RESULT",outcome:"EXECUTED",observed_loan_session_id:loan.session,observed_revision:loan.loan_rev});
  assert.equal(recallResReplay.duplicate,true);assert.equal(recallResReplay.state,"EXECUTED");
  assert.equal(db.prepare("SELECT count(*) n FROM pdam_picker_revoke_outbox").get().n,0);
  const pageAfterRecall=await a("sync",{state_cursor:pageBeforeRecall.state_cursor,policy_rev:pageBeforeRecall.policy_rev,delete_v1:true});
  // 3. Policy batch PREVIEW -> APPLY -> retry + device sync readback
  const sftCert="b".repeat(64);
  await d("apps",{app_hash:"1".repeat(64),apps:[{package_name:"com.supra.sft",label:"SFT",cert_hash:sftCert,version_name:"1.0",version_code:1,system:false}]});
  const policyPreview=await a("policy/batch",{phase:"PREVIEW",targets:[{device_key:key,rules:[{package_name:"com.supra.sft",cert_hash:sftCert,allowed:true}],package_deny:["com.example.game"]}]});
  assert.equal(policyPreview.results[0].status,"READY");
  const policyApply=await a("policy/batch",{phase:"APPLY",preview_id:policyPreview.preview_id,request_id:"cand-policy-01"});
  assert.equal(policyApply.results[0].status,"UPDATED");assert.equal(policyApply.results[0].device_policy_revision,1);
  const policyRetry=await a("policy/batch",{phase:"APPLY",preview_id:policyPreview.preview_id,request_id:"cand-policy-01"});
  assert.equal(policyRetry.idempotent_replay,true);
  const devPolicySync=await d("sync",{launcher_version:"0.4.15",policy_rev:-1});
  assert.ok(devPolicySync.policy.some(r=>r.package_name==="com.supra.sft"&&r.allowed===1));
  assert.deepEqual(devPolicySync.package_deny,["com.example.game"]);
  const pageAfterPolicy=await a("sync",{state_cursor:pageAfterRecall.state_cursor,policy_rev:pageAfterRecall.policy_rev,delete_v1:true});
  // 4. Fallback notice distinct from displayed -> overlay displayed -> dismissed
  const noticeSent=await a("notice-send",{message_id:"55555555-5555-4555-8555-555555555555",device_keys:[key],text:"Candidate fallback notice",ttl_minutes:10});
  const mid=noticeSent.message_id;
  const devNoticeSync=await d("sync",{launcher_version:"0.4.15",notice_v1:true});
  assert.equal(devNoticeSync.notices.length,1);assert.equal(devNoticeSync.notices[0].message_id,mid);
  await d("notice-ack",{message_id:mid,stage:"fallback_notified"});
  const statusAfterFallback=await a("notice-status",{message_id:mid});
  const tFallback=statusAfterFallback.targets[0];
  assert.ok(tFallback.fallback_notified_at>0);assert.equal(tFallback.displayed_at,0);assert.equal(tFallback.dismissed_at,0);
  await d("notice-ack",{message_id:mid,stage:"displayed"});
  await d("notice-ack",{message_id:mid,stage:"dismissed"});
  const statusAfterDismiss=await a("notice-status",{message_id:mid});
  assert.ok(statusAfterDismiss.targets[0].displayed_at>0);assert.ok(statusAfterDismiss.targets[0].dismissed_at>0);
  writeFileSync(outPath,JSON.stringify({
    contract_kind:"pack1-candidate",
    backend_sha:backendSha,
    lock:{sec_blocked:secBlocked,lock_device_blocked:lockDevBlocked,batch_lock_blocked:batchLockBlocked,timed_lock:timedLock,dev_locked:devLocked.timed_lock,timed_unlock:timedUnlock,dev_unlocked:devUnlocked.timed_lock},
    recall:{command:recallSent.command,ack:recallAck,ack_replay:recallAckReplay,result:recallRes,result_replay:recallResReplay},
    policy_batch:{preview:policyPreview,apply:policyApply,retry:policyRetry,device_policy_rev:devPolicySync.device_policy_revision,package_deny:devPolicySync.package_deny},
    notice:{message_id:mid,device_sync_notices:devNoticeSync.notices,after_fallback:tFallback,after_dismiss:statusAfterDismiss.targets[0]},
    pages:[pageBeforeRecall,pageAfterRecall,pageAfterPolicy],
  }));
  db.close();
  console.log("PDAM_CANDIDATE_BACKEND_WIRE_PASS");
  process.exit(0);
}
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
writeFileSync(process.argv[3],JSON.stringify({backend_sha:"ea19c6371e01a19356ac8d2a86ccb7ea95ff783d",pending,receipt,fresh:journal,pages:[pageBefore,pageDeleted,pageFresh]}));
db.close();
console.log("PDAM_REAL_BACKEND_SYNTHETIC_WIRE_PASS");
