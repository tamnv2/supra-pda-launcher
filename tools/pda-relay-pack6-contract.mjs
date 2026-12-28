// PACK 6 G3C backend wire contract generator (synthetic SQLite only, zero network).
// Usage: node tools/pda-relay-pack6-contract.mjs <relay.ts> <out.json> <expected-40-char-sha>
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const relayArg = process.argv[2];
const outArg = process.argv[3];
const expectedSha = process.argv[4] || "";
if (!relayArg || !outArg) {
  throw new Error("Usage: node tools/pda-relay-pack6-contract.mjs <relay.ts> <out.json> <expected-40-char-sha>");
}
assert.match(expectedSha, /^[0-9a-f]{40}$/, "expected backend SHA must be 40 lowercase hex chars");

const relayPath = resolve(relayArg);
const outPath = resolve(outArg);
const { handlePdaManagerRelay } = await import(pathToFileURL(relayPath).href);
assert.equal(typeof handlePdaManagerRelay, "function", "handlePdaManagerRelay export missing");

const db = new DatabaseSync(":memory:");
const sql = {
  exec(q, ...args) {
    if (/^\s*(SAVEPOINT|RELEASE|ROLLBACK\s+TO)\b/i.test(q)) {
      throw new Error("DO_SQLITE_FORBIDS_TRANSACTION_SQL");
    }
    const stmt = db.prepare(q);
    if (/^\s*(SELECT|PRAGMA)/i.test(q)) return { toArray: () => stmt.all(...args) };
    stmt.run(...args);
    return { toArray: () => [] };
  },
};
const state = {
  storage: {
    sql,
    transactionSync(fn) {
      db.exec("BEGIN IMMEDIATE");
      try { const o = fn(); db.exec("COMMIT"); return o; }
      catch (e) { db.exec("ROLLBACK"); throw e; }
    },
  },
};

db.exec("CREATE TABLE users(employee_code TEXT,display_name TEXT,contractor_name TEXT,status TEXT,role TEXT,user_id TEXT,role_override TEXT,firebase_uid TEXT,android_session_device_id TEXT,android_session_generation INTEGER DEFAULT 0); CREATE TABLE app_config(key TEXT PRIMARY KEY,value_json TEXT)");
const insUser = db.prepare("INSERT INTO users(employee_code,display_name,contractor_name,status,role,user_id,firebase_uid,android_session_device_id,android_session_generation) VALUES(?,?,?,?,?,?,?,?,?)");
insUser.run("00123", "Synthetic LeadZero", "SUPRA", "ACTIVE", "PICKER", "u-00123", "uid-00123", "dev-00123", 1);
insUser.run("NV002", "Synthetic Two", "SUPRA", "ACTIVE", "PICKER", "u-nv002", "uid-nv002", "dev-nv002", 1);
insUser.run("NV003", "Synthetic Three", "SUPRA", "ACTIVE", "PICKER", "u-nv003", "uid-nv003", "dev-nv003", 1);
insUser.run("NV004", "Synthetic Four", "SUPRA", "ACTIVE", "PICKER", "u-nv004", "uid-nv004", "dev-nv004", 1);
insUser.run("tamnv2", "Synthetic Owner", "SUPRA", "ACTIVE", "ROOT", "owner-test", "uid-owner", "", 0);

const digest = (t) => createHash("sha256").update(t).digest("hex");
const kA = "a".repeat(64), kB = "b".repeat(64), kC = "c".repeat(64), kD = "d".repeat(64), kE = "e".repeat(64), kOld = "f".repeat(64);
const tA = "1".repeat(64), tB = "2".repeat(64), tC = "3".repeat(64), tD = "4".repeat(64), tE = "5".repeat(64), tOld = "6".repeat(64);
for (const [k, s] of [[kA, "SYN-A"], [kB, "SYN-B"], [kC, "SYN-C"], [kD, "SYN-D"], [kE, "SYN-E"], [kOld, "SYN-OLD"]]) {
  db.prepare("INSERT INTO app_config VALUES(?,?)").run("pda_registry:" + k, JSON.stringify({ serial_normalized: s, model: "DT50" }));
}

const managerId = "11111111-1111-4111-8111-111111111111";
const realNow = Date.now;
let fakeNow = Date.parse("2026-12-27T16:30:00Z"); // 2026-12-27 23:30 VN
Date.now = () => fakeNow;

async function call(kind, op, body, headers, expected = 200) {
  const res = await handlePdaManagerRelay(
    state,
    new Request("https://inventory-core.internal/pda-manager/v1/" + kind + "/" + op, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    })
  );
  const text = await res.text();
  const value = text ? JSON.parse(text) : {};
  assert.equal(res.status, expected, `${kind}/${op} got ${res.status} (${value.error ?? text.slice(0, 120)})`);
  return { status: res.status, value };
}

try {
  const auth = (await call("auth", "create", {}, { "x-pdam-actor": "owner-test" })).value;
  const a = (op, body = {}, status = 200) =>
    call("admin", op, { client_id: managerId, ...body }, { "x-pdam-actor": "owner-test", "x-pdam-maintenance-auth": digest(auth.token) }, status);
  const d = (key, tok, op, body = {}, status = 200) =>
    call("device", op, body, { "x-pdam-device": key, "x-pdam-token": tok }, status);

  await a("register");
  for (const [k, t] of [[kA, tA], [kB, tB], [kC, tC], [kD, tD], [kE, tE], [kOld, tOld]]) {
    await a("enroll", { device_key: k, credential_hash: digest(t) });
  }
  await a("limit", { employee_code: "00123", max_devices: 3 });

  // 1. Capabilities
  const mgrCap = (await a("sync", { state_cursor: 0, policy_rev: -1, delete_v1: true })).value;
  assert.equal(mgrCap.shift_v1, true);
  assert.deepEqual(mgrCap.shift_codes, ["CA_1", "CA_2", "CA_HC"]);
  assert.equal(mgrCap.permission_report_v1, true);
  assert.equal(mgrCap.notice_display_v1, true);
  const devCap = (await d(kA, tA, "sync", { launcher_version: "0.4.21", notice_v1: true })).value;
  assert.equal(devCap.shift_v1, true);
  assert.equal(devCap.permission_report_v1, true);
  assert.equal(devCap.notice_display_v1, true);

  // 2. Preview/cancel (no shift) -> first-time select leading-zero 00123 -> switch PDA keeps shift
  const prevA = (await d(kA, tA, "employee-preview", { employee_code: "00123", shift_v1: true })).value;
  assert.equal(prevA.shift_preview.business_date, "2026-12-27");
  assert.equal(prevA.shift_preview.selection_required, true);
  assert.equal(db.prepare("SELECT count(*) n FROM pdam_employee_shift").get().n, 0);
  const errReq = (await d(kA, tA, "borrow", { employee_code: "00123", expected_revision: 0, shift_v1: true, preview_business_date: "2026-12-27" }, 409)).value;
  assert.equal(errReq.error, "SHIFT_REQUIRED");
  const borrowA = (await d(kA, tA, "borrow", { employee_code: "00123", expected_revision: 0, shift_v1: true, preview_business_date: "2026-12-27", shift_code: "CA_1" })).value;
  assert.equal(borrowA.shift_code, "CA_1");
  const loanARevBefore = borrowA.loan_rev;
  const errOverride = (await d(kB, tB, "borrow", { employee_code: "00123", expected_revision: 0, shift_v1: true, preview_business_date: "2026-12-27", shift_code: "CA_2" }, 409)).value;
  assert.equal(errOverride.error, "SHIFT_ALREADY_ASSIGNED");
  const borrowB = (await d(kB, tB, "borrow", { employee_code: "00123", expected_revision: 0, shift_v1: true, preview_business_date: "2026-12-27" })).value;
  assert.equal(borrowB.shift_code, "CA_1");

  // 3. NV002 active on 2026-12-28 (CA_HC), legacy NV003 borrows without shift_v1 then selects once
  fakeNow = Date.parse("2026-12-27T17:05:00Z"); // 2026-12-28 00:05 VN
  const borrowC = (await d(kC, tC, "borrow", { employee_code: "NV002", expected_revision: 0, shift_v1: true, preview_business_date: "2026-12-28", shift_code: "CA_HC" })).value;
  assert.equal(borrowC.shift_code, "CA_HC");
  const legacyBorrow = (await d(kOld, tOld, "borrow", { employee_code: "NV003", expected_revision: 0 })).value;
  assert.equal(legacyBorrow.shift_status, "PENDING_SELECTION");
  const selOnce = (await d(kOld, tOld, "shift-select", { session: legacyBorrow.session, shift_code: "CA_1", expected_business_date: "2026-12-28" })).value;
  assert.equal(selOnce.shift_code, "CA_1");
  const selDup = (await d(kOld, tOld, "shift-select", { session: legacyBorrow.session, shift_code: "CA_2", expected_business_date: "2026-12-28" }, 409)).value;
  assert.equal(selDup.error, "SHIFT_ALREADY_ASSIGNED");

  // 4. Offline unverified exit -> online preview 00:10 & borrow 00:15 -> PENDING_SHIFT_VERIFICATION (business_date: null)
  fakeNow = Date.parse("2026-12-27T16:40:00Z"); // 23:40 VN
  const offBorrow = (await d(kD, tD, "offline-borrow", { employee_code: "NV004", session: "offline:4000000000000004", expected_revision: 0, borrowed_at: fakeNow, time_trusted: true, shift_code: "CA_1" })).value;
  assert.equal(offBorrow.shift_status, "PENDING_SHIFT_VERIFICATION");
  fakeNow = Date.parse("2026-12-27T16:55:00Z"); // 23:55 VN
  await d(kD, tD, "offline-journal", {
    entries: [{ entry_id: "pack6-off-exit", sequence: 1, entry_type: "EXIT", session: offBorrow.session, employee_code: "NV004", expected_revision: offBorrow.loan_rev, at: fakeNow, time_trusted: true }],
  });
  fakeNow = Date.parse("2026-12-27T17:10:00Z"); // 00:10 VN
  const prevUnver = (await d(kE, tE, "employee-preview", { employee_code: "NV004", shift_v1: true })).value;
  assert.equal(prevUnver.shift_preview.shift_status, "PENDING_SHIFT_VERIFICATION");
  assert.equal(prevUnver.shift_preview.business_date, null);
  assert.equal(prevUnver.shift_preview.selection_required, false);
  fakeNow = Date.parse("2026-12-27T17:15:00Z"); // 00:15 VN
  const borrowUnver = (await d(kE, tE, "borrow", { employee_code: "NV004", expected_revision: 0, shift_v1: true })).value;
  assert.equal(borrowUnver.shift_status, "PENDING_SHIFT_VERIFICATION");
  assert.equal(borrowUnver.shift_business_date, null);
  const selUnver = (await d(kE, tE, "shift-select", { session: borrowUnver.session, shift_code: "CA_2", expected_business_date: "2026-12-28" }, 409)).value;
  assert.equal(selUnver.error, "SHIFT_TIME_UNVERIFIED");

  // 5. Manager shift-preview (extra_device_keys + resolve_business_date) -> batch shift-change -> idempotency + stale skip + narrowed retry
  const batchPreview = (await a("shift-preview", { device_keys: [kA, kC, kE], resolve_business_date: "2026-12-28" })).value;
  assert.equal(batchPreview.groups.length, 3);
  const g00123 = batchPreview.groups.find((g) => g.employee_code === "00123");
  assert.ok(g00123.extra_device_keys.includes(kB));
  const g004 = batchPreview.groups.find((g) => g.employee_code === "NV004");
  assert.ok(g004.unresolved_device_keys.includes(kE));
  const toGroup = (g) => {
    const out = {
      employee_code: g.employee_code,
      business_date: g.business_date,
      expected_shift_revision: g.current_shift_revision,
      expected_device_keys: g.all_device_keys,
      expected_sessions: g.all_sessions,
    };
    if (g.unresolved_device_keys?.length) out.resolve_device_keys = g.unresolved_device_keys;
    return out;
  };
  const chgPayload = {
    shift_code: "CA_2",
    groups: batchPreview.groups.map(toGroup),
    reason: "CI pack6 batch + resolve",
    idempotency_key: "ci-pack6-batch-001",
  };
  const chgRes = (await a("shift-change", chgPayload)).value;
  assert.equal(chgRes.updated_groups.length, 3);
  assert.equal(chgRes.skipped_groups.length, 0);
  const chgReplay = (await a("shift-change", chgPayload)).value;
  assert.equal(chgReplay.idempotent_replay, true);
  const chgConflict = (await a("shift-change", { ...chgPayload, shift_code: "CA_HC" }, 409)).value;
  assert.equal(chgConflict.error, "IDEMPOTENCY_CONFLICT");
  const devAAfter = (await d(kA, tA, "sync", { launcher_version: "0.4.21", notice_v1: true })).value;
  assert.equal(devAAfter.shift_code, "CA_2");
  assert.equal(devAAfter.loan_rev, loanARevBefore);
  const staleRes = (await a("shift-change", { shift_code: "CA_HC", groups: [toGroup(g00123)], reason: "stale", idempotency_key: "ci-pack6-stale-001" })).value;
  assert.equal(staleRes.skipped_groups.length, 1);
  assert.equal(staleRes.skipped_groups[0].reason, "SHIFT_REVISION_CONFLICT");
  const retryPrev = (await a("shift-preview", { device_keys: [kA] })).value;
  const retryRes = (await a("shift-change", { shift_code: "CA_HC", groups: retryPrev.groups.map(toGroup), reason: "retry", idempotency_key: "ci-pack6-retry-001" })).value;
  assert.equal(retryRes.updated_groups.length, 1);

  // 6. Permission report + dedup
  const permBody = {
    mode: "DEVICE_OWNER",
    missing_badge_count: 1,
    notice_last_reason: "overlay_permission_missing",
    items: [
      { key: "overlay", category: "SPECIAL_ACCESS", granted: false, badge: true, reason: "overlay_permission_missing", control_level: "MISSING_PERMISSION" },
      { key: "battery_saver", category: "OS_OR_ROM_LIMITED", granted: true, badge: false, reason: "os_restricted_write_secure_settings", control_level: "ROM_OR_API_LIMITED" },
    ],
    exceptions: { ringer: "VIBRATE", volumes: { RING: 8 }, toggles: { BLUETOOTH: true } },
  };
  const p1 = (await d(kA, tA, "permission-report", permBody)).value;
  const p2 = (await d(kA, tA, "permission-report", permBody)).value;
  assert.equal(p1.changed, true);
  assert.equal(p2.changed, false);

  // 7. Notice lifecycle: early dismiss 409, deferred -> displayed -> dismissed monotonic, revoke pending -> confirmed
  const m1 = "77777777-7777-4777-8777-777777777777";
  await a("notice-send", { message_id: m1, device_keys: [kA], text: "CI synthetic notice", ttl_minutes: 30 });
  await d(kA, tA, "sync", { launcher_version: "0.4.21", notice_v1: true });
  const earlyDis = (await d(kA, tA, "notice-ack", { message_id: m1, stage: "dismissed" }, 409)).value;
  assert.equal(earlyDis.error, "NOTICE_NOT_DISPLAYED");
  const ackDef = (await d(kA, tA, "notice-ack", { message_id: m1, stage: "deferred", reason: "overlay_permission_missing", surface: "DEFERRED_NO_PERMISSION" })).value;
  assert.equal(ackDef.display_status, "DEFERRED_BLOCKED");
  const ackDisp = (await d(kA, tA, "notice-ack", { message_id: m1, stage: "displayed", reason: "shown_overlay", surface: "OVERLAY" })).value;
  assert.equal(ackDisp.display_status, "DISPLAYED");
  const ackDefLate = (await d(kA, tA, "notice-ack", { message_id: m1, stage: "deferred", reason: "overlay_permission_missing", surface: "DEFERRED_NO_PERMISSION" })).value;
  assert.equal(ackDefLate.display_status, "DISPLAYED");
  const ackDis = (await d(kA, tA, "notice-ack", { message_id: m1, stage: "dismissed" })).value;
  assert.equal(ackDis.display_status, "DISMISSED");

  const m2 = "88888888-8888-4888-8888-888888888888";
  await a("notice-send", { message_id: m2, device_keys: [kA], text: "CI revoke notice", ttl_minutes: 30 });
  await d(kA, tA, "sync", { launcher_version: "0.4.21", notice_v1: true });
  await d(kA, tA, "notice-ack", { message_id: m2, stage: "deferred", reason: "locked", surface: "SUPPRESSED_LOCK_OR_MAINTENANCE" });
  await a("notice-revoke", { message_id: m2, device_keys: [kA], reason: "CI revoke", idempotency_key: "ci-pack6-rev-001" });
  const revPending = (await a("notice-status", { message_id: m2 })).value;
  assert.equal(revPending.targets[0].display_status, "REVOKED_PENDING");
  const revAck = (await d(kA, tA, "notice-ack", { message_id: m2, stage: "revoked_ack" })).value;
  assert.equal(revAck.status, "revoked_ack");
  const revDone = (await a("notice-status", { message_id: m2 })).value;
  assert.equal(revDone.targets[0].display_status, "REVOKED_CONFIRMED");

  const finalAdminSync = (await a("sync", { state_cursor: 0, policy_rev: -1, delete_v1: true })).value;
  const finalNoticeList = (await a("notice-list", { scope: "all", limit: 50, offset: 0 })).value;
  writeFileSync(outPath, JSON.stringify({
    contract_kind: "pack6-g3c",
    backend_sha: expectedSha,
    device_kA: kA,
    device_kB: kB,
    device_kE: kE,
    device_kOld: kOld,
    loan_rev_before_shift: loanARevBefore,
    device_a_sync_after_shift: devAAfter,
    pending_verification_preview: prevUnver.shift_preview,
    pending_verification_borrow: borrowUnver,
    errors: { shift_required: errReq.error, shift_already_assigned: errOverride.error, shift_time_unverified: selUnver.error, idempotency_conflict: chgConflict.error, early_dismiss: earlyDis.error },
    stale_skip_reason: staleRes.skipped_groups[0].reason,
    batch_preview: batchPreview,
    admin_sync: finalAdminSync,
    notice_list: finalNoticeList,
    notice_status_revoked: revDone,
    notice_acks: { deferred: ackDef.display_status, displayed: ackDisp.display_status, deferred_after_displayed: ackDefLate.display_status, dismissed: ackDis.display_status, revoke_pending: revPending.targets[0].display_status, revoke_confirmed: revDone.targets[0].display_status },
  }));
  console.log("PDAM_PACK6_BACKEND_WIRE_PASS");
} finally {
  Date.now = realNow;
  db.close();
}
