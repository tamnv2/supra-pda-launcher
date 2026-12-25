#!/usr/bin/env node
/*
 * V2.1 fixture generator + validator (STEP 1A, item 4).
 * Emits success + error fixtures for every endpoint schema under fixtures/,
 * then re-validates each fixture against its schema (request|response).
 * Values are realistic: 64-hex device_key = sha256(label), correct enums.
 */
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");

const ROOT = __dirname; // contracts/pda-v21
const SCHEMAS = path.join(ROOT, "schemas");
const FIXDIR = path.join(ROOT, "fixtures");

function sha256hex(label) {
  return crypto.createHash("sha256").update(label, "utf8").digest("hex");
}
const DEVICE_KEY = sha256hex("vn.supra.pdalauncher|SN-TEST-0001"); // 64 hex
const DEVICE_KEY_B = sha256hex("vn.supra.pdalauncher|SN-TEST-0002");

// ---- tiny resolver: inline common.json $defs for leaf checks ------------
const common = JSON.parse(fs.readFileSync(path.join(SCHEMAS, "common.json"), "utf8"));
const DEFS = common.$defs;
function resolveRef(ref) {
  // ref like "common.json#/$defs/error_code"
  const name = ref.split("/$defs/")[1];
  return DEFS[name];
}
function typeOk(value, type) {
  if (Array.isArray(type)) return type.some((t) => typeOk(value, t));
  switch (type) {
    case "string": return typeof value === "string";
    case "integer": return Number.isInteger(value);
    case "number": return typeof value === "number";
    case "boolean": return typeof value === "boolean";
    case "object": return value !== null && typeof value === "object" && !Array.isArray(value);
    case "array": return Array.isArray(value);
    case "null": return value === null;
    default: return true;
  }
}
// Check one node against a schema fragment (enough for our fixtures).
function check(value, schema, ctx, errors, p) {
  if (schema.$ref) {
    const def = resolveRef(schema.$ref);
    if (def) return check(value, def, ctx, errors, p);
    return;
  }
  if (schema.anyOf) {
    let ok = false;
    for (const sub of schema.anyOf) {
      const e2 = [];
      check(value, sub, ctx, e2, p);
      if (!e2.length) { ok = true; break; }
    }
    if (!ok) errors.push(`${p}: not matching anyOf`);
    return;
  }
  if (schema.const !== undefined && value !== schema.const)
    errors.push(`${p}: expected const ${schema.const}, got ${JSON.stringify(value)}`);
  if (schema.type !== undefined && !typeOk(value, schema.type))
    errors.push(`${p}: wrong type ${schema.type} (got ${JSON.stringify(value)})`);
  if (schema.enum && !schema.enum.includes(value))
    errors.push(`${p}: ${JSON.stringify(value)} not in enum ${JSON.stringify(schema.enum)}`);
  if (schema.pattern && typeof value === "string" && !new RegExp(schema.pattern).test(value))
    errors.push(`${p}: ${value} fails pattern ${schema.pattern}`);
  if (schema.minimum !== undefined && typeof value === "number" && value < schema.minimum)
    errors.push(`${p}: ${value} < minimum ${schema.minimum}`);
  if (schema.minimum !== undefined && typeof value === "number" && schema.minimumExclusive !== undefined) {}
  if (schema.exclusiveMinimum !== undefined && typeof value === "number" && value <= schema.exclusiveMinimum)
    errors.push(`${p}: ${value} not > exclusiveMinimum ${schema.exclusiveMinimum}`);
  if (schema.items && Array.isArray(value)) {
    value.forEach((it, i) => check(it, schema.items, ctx, errors, `${p}[${i}]`));
  }
  if (schema.properties && value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const [k, sub] of Object.entries(schema.properties)) {
      if (k in value) check(value[k], sub, ctx, errors, `${p}.${k}`);
    }
    if (schema.required) for (const r of schema.required)
      if (!(r in value)) errors.push(`${p}: missing required '${r}'`);
  }
}

const load = (n) => JSON.parse(fs.readFileSync(path.join(SCHEMAS, n), "utf8"));
// Per-endpoint error envelope: built from the schema's 'errors' list + the shared
// error_envelope def. Every error fixture is validated against THIS (ok:false
// with a listed error_code + http_status), NOT the success 'response' block.
function errorEnvelope(schema) {
  const codes = (schema.errors || []).map((e) => e.error_code).filter(Boolean);
  const httpStatus = [...new Set((schema.errors || []).map((e) => e.http).filter((h) => typeof h === "number"))];
  const errorCodes = codes.length ? codes : (DEFS.error_code && DEFS.error_code.enum) || [];
  const statusCodes = httpStatus.length ? httpStatus : [400, 401, 403, 409, 412, 413, 429, 500, 502, 503];
  return {
    type: "object",
    properties: {
      ok: { const: false },
      error_code: { type: "string", enum: errorCodes },
      http_status: { type: "integer", enum: statusCodes },
      message: { type: ["string", "null"] },
      retry_after_ms: { anyOf: [{ type: "integer", minimum: 0 }, { type: "null" }] },
    },
    required: ["ok", "error_code", "http_status"],
  };
}
const schemas = {
  dashboard_snapshot: load("dashboard_snapshot.json"),
  device_sync: load("device_sync.json"),
  command_ack: load("command_ack.json"),
  command_result: load("command_result.json"),
  offline_journal: load("offline_journal.json"),
  asset_update: load("asset_update.json"),
  policy_batch: load("policy_batch.json"),
  otp_provision: load("otp_provision.json"),
  otp_provision_ack: load("otp_provision_ack.json"),
};

// ---- fixture corpus (role: request|response) -----------------------------
const FIX = [];
const add = (schemaName, role, name, payload) =>
  FIX.push({ schemaName, role, name, payload });

// dashboard_snapshot
add("dashboard_snapshot", "response", "dashboard_snapshot.success.json", {
  ok: true, server_now_ms: 1733300000000,
  kpi_v21: { available_total: 12, idle: 4, in_use: 5, damaged_at_dc: 1,
             lending_out: 2, sent_for_repair: 0, launcher_locked: 1, ota_outdated: 2 },
  recall_state: "RECALL_PENDING", as_of_ms: 1733300000000,
});
add("dashboard_snapshot", "response", "dashboard_snapshot.registry_unavailable.json", {
  ok: false, error_code: "REGISTRY_UNAVAILABLE", http_status: 503,
  message: "Máy đăng ký đang bận, vui lòng thử lại.",
});

// device_sync
add("device_sync", "request", "device_sync.request.json", {
  device_key: DEVICE_KEY, request_id: "req-abc-0001", sync_seq: 7,
  capabilities: ["v21_new_otp", "policy_preview", "trusted_time"],
  package_deny: ["com.example.badapp"],
  enforcement_health: { guard_service_running: true, guard_last_heartbeat_ms: 1733300000000,
                       boot_completed: true, launcher_is_default: true, last_update_session_active: false },
  trusted_time: { trusted_server_time: 1733299990000, elapsed_realtime_ms: 120000, trusted: true },
});
add("device_sync", "response", "device_sync.success.json", {
  ok: true, server_now_ms: 1733300000000,
  asset_state: "AVAILABLE", exterior: "GOOD", asset_revision: 3,
  recall_state: "IDLE", package_deny: ["com.example.badapp"],
  policy_rev: 5, device_policy_revision: 5,
  notices: [{ notice_id: "ntc-0001", kind: "OTA", message_vn: "Phiên bản mới khả dụng.",
              issued_at: "2026-11-03T00:00:00Z", severity: "INFO" }],
  capabilities_ack: { v21_new_otp: true, policy_preview: true, trusted_time: true },
});
add("device_sync", "response", "device_sync.protected_package_deny_forbidden.json", {
  ok: false, error_code: "PROTECTED_PACKAGE_DENY_FORBIDDEN", http_status: 409,
  message: "Gói hệ thống không được phép chặn.",
});

// command_ack
add("command_ack", "request", "command_ack.request.json", {
  command: "RECALL_LOAN", request_id: "req-rec-0001", device_key: DEVICE_KEY,
  command_seq: 12, processed_at_ms: 1733300000000,
});
add("command_ack", "response", "command_ack.success.json", {
  ok: true, request_id: "req-rec-0001", command: "RECALL_LOAN",
  accepted: true, condition_matched: true, execute_allowed: true, duplicate: false,
  remaining_ms: 45000, retry_after_ms: null, server_now_ms: 1733300000000,
});
add("command_ack", "response", "command_ack.backpressure.json", {
  ok: false, error_code: "COMMAND_BACKPRESSURE", http_status: 429,
  retry_after_ms: 1000,
});

// command_result
add("command_result", "response", "command_result.success.json", {
  ok: true, request_id: "req-lock-0001", command: "LOCK_DEVICE",
  session_revoked: false, lock_applied: true,
  asset_state: "AVAILABLE", asset_revision: 4, condition_matched: true,
  tombstone_id: null, remaining_ms: null, server_now_ms: 1733300001000,
});
add("command_result", "response", "command_result.cas_conflict.json", {
  ok: false, error_code: "CAS_CONFLICT", http_status: 409,
  message: "Phiên bản tài sản đã thay đổi, vui lòng đồng bộ lại.",
});

// offline_journal
add("offline_journal", "request", "offline_journal.request.json", {
  device_key: DEVICE_KEY, journal_batch_id: "jb-00001", loan_session_id: "loan-xyz-001",
  last_processed_command_seq: 9,
  entries: [
    { command: "RECALL_LOAN", command_seq: 10, request_id: "req-r-0001",
      local_action_ms: 120000,
      trusted_time: { trusted_server_time: 1733300000000, elapsed_realtime_ms: 120000, trusted: true } },
  ],
  device_clock_ms: 1733300000000,
});
add("offline_journal", "response", "offline_journal.success.json", {
  ok: true, journal_batch_id: "jb-00001", accepted_entries: 1, skipped_untrusted: 0,
  recall_state: "RECALL_ACK", asset_revision: 5, server_now_ms: 1733300002000,
});
add("offline_journal", "response", "offline_journal.trusted_time_required.json", {
  ok: false, error_code: "TRUSTED_TIME_REQUIRED", http_status: 412,
  message: "Không có giờ tin cậy; không thực hiện thu hồi.",
});

// asset_update
add("asset_update", "request", "asset_update.request.json", {
  device_key: DEVICE_KEY_B, request_id: "req-au-0001", expected_asset_revision: 2,
  asset_state: "AVAILABLE", exterior: "GOOD", physical_state: "INTACT",
});
add("asset_update", "response", "asset_update.success.json", {
  ok: true, request_id: "req-au-0001", applied_rule: "BACKFILL",
  asset_state: "AVAILABLE", exterior: "GOOD", recall_state: "IDLE", review_required: false,
  asset_revision: 3, loan_session_revoked: false, tombstone_id: null,
  server_now_ms: 1733300003000,
});
add("asset_update", "response", "asset_update.cas_conflict.json", {
  ok: false, error_code: "CAS_CONFLICT", http_status: 409,
  message: "Kiểm tra CAS thất bại.",
});
add("asset_update", "response", "asset_update.replay.json", {
  ok: true, request_id: "req-au-0001", applied_rule: "ASSET_UPDATE",
  asset_state: "AVAILABLE", exterior: "GOOD", recall_state: "IDLE", review_required: false,
  asset_revision: 3, loan_session_revoked: false, tombstone_id: null,
  idempotent_replay: true, server_now_ms: 1733300003000,
});
add("asset_update", "response", "asset_update.idempotency_conflict.json", {
  ok: false, error_code: "IDEMPOTENCY_CONFLICT", http_status: 409,
  message: "Mã chống trùng đã dùng cho nội dung khác; đồng bộ lại rồi thử lại.",
});
add("asset_update", "response", "asset_update.loan_active_conflict.json", {
  ok: false, error_code: "CAS_CONFLICT", reason: "LOAN_ACTIVE", http_status: 409,
  message: "Thiết bị đang cho mượn — dùng Thu hồi/Trả máy trước khi đổi trạng thái.",
});
add("asset_update", "response", "asset_update.device_mismatch.json", {
  ok: false, error_code: "DEVICE_MISMATCH", http_status: 409,
  message: "Serial và mã thiết bị không trỏ cùng một tài sản.",
});

// policy_batch
add("policy_batch", "request", "policy_batch.request.json", {
  mode: "APPLY", device_key: DEVICE_KEY, request_id: "req-pb-0001",
  expected_policy_rev: 5, preserves_package_deny: true,
  rules: [{ package: "com.example.tool", effect: "ALLOW" },
          { package: "com.example.blocked", effect: "DENY", reason_vn: "Ứng dụng gây nhiễu." }],
});
add("policy_batch", "response", "policy_batch.apply_success.json", {
  ok: true, request_id: "req-pb-0001", mode: "APPLY", unsupported_reason: null,
  preview: null, applied_rules: 2, skipped_protected: [],
  policy_rev: 6, device_policy_revision: 6, server_now_ms: 1733300004000,
});
add("policy_batch", "response", "policy_batch.preview_unsupported.json", {
  ok: false, error_code: "UNSUPPORTED", http_status: 400,
  message: "Thiết bị chưa hỗ trợ xem trước chính sách.",
});
add("policy_batch", "response", "policy_batch.protected_package_deny_forbidden.json", {
  ok: false, error_code: "PROTECTED_PACKAGE_DENY_FORBIDDEN", http_status: 409,
  message: "Không thể chặn gói hệ thống.",
});

// otp_provision
add("otp_provision", "request", "otp_provision.request.json", {
  device_key: DEVICE_KEY, request_id: "req-op-0001", otp_key_version: 0,
  serial: "SN-TEST-0001", version: 1, challenge: "c0001",
  capabilities: ["offline_otp_v2", "trusted_time"],
});
add("otp_provision", "response", "otp_provision.success.json", {
  ok: true, request_id: "req-op-0001", otp_key_version: 0, challenge: "c0001",
  totp: { secret_b64: "JBSWY3DPEHPK3PXP", algorithm: "HMAC-SHA256", digits: 6,
          period_seconds: 30, counter_window: 4, otp_key_version: 0 },
  recovery: { digits: 4, lockout_minutes: 5, challenge: "c0001", sample_recovery_code: "6392" },
  issued_at_ms: 1733300005000, server_now_ms: 1733300005000,
});
add("otp_provision", "response", "otp_provision.key_version_mismatch.json", {
  ok: false, error_code: "OTI_KEY_VERSION_MISMATCH", http_status: 409,
  message: "Phiên bản khóa không khớp.",
});

// otp_provision_ack
add("otp_provision_ack", "request", "otp_provision_ack.request.json", {
  device_key: DEVICE_KEY, request_id: "req-opa-0001", otp_key_version: 1,
  challenge: "c0001", self_test_passed: true, old_key_removed: true, dpapi_cached: true,
});
add("otp_provision_ack", "response", "otp_provision_ack.success.json", {
  ok: true, request_id: "req-opa-0001", acked_version: 1, authority: "PDA",
  audit_recorded: true, legacy_path_active: false, server_now_ms: 1733300006000,
});

const FOCUS = process.argv.includes("--asset-update-only");
const selectedFix = FOCUS ? FIX.filter((f) => f.schemaName === "asset_update") : FIX;
// ---- emit + validate ------------------------------------------------------
if (!FOCUS) {
  fs.rmSync(FIXDIR, { recursive: true, force: true });
  fs.mkdirSync(FIXDIR, { recursive: true });
}

const manifest = {
  name: "V2.1 PDA/Manager fixtures",
  generated_by: "gen-fixtures.js",
  fixtures: [],
};
let failed = 0;
for (const f of selectedFix) {
  const filePath = path.join(FIXDIR, f.name);
  fs.writeFileSync(filePath, JSON.stringify(f.payload, null, 2) + "\n");
  const schema = schemas[f.schemaName];
  const isErr = f.payload.ok === false;
  const target = isErr ? errorEnvelope(schema) : schema[f.role];
  const errors = [];
  check(f.payload, target, {}, errors, f.name);
  const valid = errors.length === 0;
  if (!valid) { failed++; console.error("INVALID " + f.name + ":\n  " + errors.join("\n  ")); }
  manifest.fixtures.push({
    file: f.name, schema: f.schemaName, role: f.role,
    case: f.payload.ok === false ? ("error:" + f.payload.error_code) : "success",
    valid,
  });
}
// device_key fixture constant for reference
fs.writeFileSync(path.join(FIXDIR, "device-keys.json"),
  JSON.stringify({ note: "Deterministic test device_keys = sha256(label).",
    primary: DEVICE_KEY, secondary: DEVICE_KEY_B }, null, 2) + "\n");

console.log(`wrote ${selectedFix.length} fixtures${FOCUS ? " (asset_update only)" : ""} + device-keys.json to ${FIXDIR}`);
console.log(failed === 0 ? "ALL FIXTURES VALID" : `VALIDATION FAILURES: ${failed}`);
process.exit(failed === 0 ? 0 : 1);
