#!/usr/bin/env node
/*
 * V2.1 Offline-OTP vector generator (L6). Deterministic; test-only secrets.
 * Usage: node gen-otp-vectors.js  -> writes otp-vectors.json
 * Implements contracts/pda-v21/otp-algorithm.md exactly. Java and Rust MUST
 * reproduce every `expected_*` byte-for-byte (100% match).
 */
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PERIOD_MS = 30_000;
const US = "\u001f"; // 0x1F unit separator (recovery preimage)

function b32Decode(b32) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = b32.replace(/=+$/g, "").replace(/\s+/g, "").toUpperCase();
  let bits = "";
  for (const c of clean) {
    const v = alphabet.indexOf(c);
    if (v < 0) throw new Error("bad base32 char: " + c);
    bits += v.toString(2).padStart(5, "0");
  }
  const out = Buffer.alloc(Math.floor(bits.length / 8));
  for (let i = 0; i + 8 <= bits.length; i += 8) out[i / 8] = parseInt(bits.slice(i, i + 8), 2);
  return out;
}

// RFC 4226 dynamic truncation over a 32-byte HMAC-SHA256.
function dynTrunc6(mac) {
  const o = mac[31] & 0x0f;
  const n = ((mac[o] & 0x7f) << 24) | (mac[o + 1] & 0xff) << 16 |
            (mac[o + 2] & 0xff) << 8 | (mac[o + 3] & 0xff);
  return n % 1000000;
}
function dynTrunc4(mac) {
  const o = mac[31] & 0x0f;
  const n = ((mac[o] & 0x7f) << 24) | (mac[o + 1] & 0xff) << 16 |
            (mac[o + 2] & 0xff) << 8 | (mac[o + 3] & 0xff);
  return n % 10000;
}
function totp6(secretB32, trustedTimeMs) {
  const secret = b32Decode(secretB32);
  const step = Math.floor(trustedTimeMs / PERIOD_MS);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step)); // big-endian 8-byte counter
  const mac = crypto.createHmac("sha256", secret).update(counter).digest();
  return String(dynTrunc6(mac)).padStart(6, "0");
}
function rec4(secretB32, version, serial, otpKeyVersion, challenge) {
  const secret = b32Decode(secretB32);
  const preimage = version + US + serial + US + otpKeyVersion + US + challenge;
  const mac = crypto.createHmac("sha256", secret).update(Buffer.from(preimage, "utf8")).digest();
  return String(dynTrunc4(mac)).padStart(4, "0");
}
function rec6(secretB32, version, serial, otpKeyVersion, challenge) {
  const secret = b32Decode(secretB32);
  const r4 = rec4(secretB32, version, serial, otpKeyVersion, challenge);
  const r4n = parseInt(r4, 10);
  const check = (r4n * 7 + version) % 100;
  return r4 + String(check).padStart(2, "0");
}

// ---- fixed test secrets (NOT production) -------------------------------
const SECRET_A = "JBSWY3DPEHPK3PXP"; // "Hello!"
const SECRET_B = "233W2PGK652JMIB3"; // "Hello World!"-ish, longer key
// A crafted secret whose 30s-step code has a leading zero at a specific step.
// (We just compute; the "leading zero" property is whatever comes out.)

// ---- TOTP vectors (normal 6-digit path) ----------------------------------
const totpVectors = [
  { id: "totp-001", secret_b32: SECRET_A, trusted_time_ms: 0, step: 0 },
  { id: "totp-002", secret_b32: SECRET_A, trusted_time_ms: 29_999, step: 0 },
  { id: "totp-003", secret_b32: SECRET_A, trusted_time_ms: 30_000, step: 1 },
  { id: "totp-004", secret_b32: SECRET_B, trusted_time_ms: 59_999_999, step: Math.floor(59_999_999 / PERIOD_MS) },
  { id: "totp-005", secret_b32: SECRET_B, trusted_time_ms: 60_000_000, step: Math.floor(60_000_000 / PERIOD_MS) },
  { id: "totp-006", secret_b32: SECRET_A, trusted_time_ms: 90_000, step: 3, note: "boundary step, tolerance check" },
];
totpVectors.forEach((v) => {
  v.algorithm = "HMAC-SHA256";
  v.digits = 6;
  v.period_seconds = 30;
  v.counter_window = 4;
  v.expected_totp6 = totp6(v.secret_b32, v.trusted_time_ms);
});

// ---- Recovery vectors (4-digit core -> 6-digit) --------------------------
const recVectors = [
  { id: "rec-001", secret_b32: SECRET_A, version: 1, serial: "SN0001", otp_key_version: 0, challenge: "c0001" },
  { id: "rec-002", secret_b32: SECRET_A, version: 1, serial: "SN0001", otp_key_version: 1, challenge: "c0002" },
  { id: "rec-003", secret_b32: SECRET_B, version: 2, serial: "A1B2C3D4", otp_key_version: 3, challenge: "zzz" },
  { id: "rec-004", secret_b32: SECRET_B, version: 2, serial: "SN-9", otp_key_version: 7, challenge: "long-challenge-abc123" },
  { id: "rec-005", secret_b32: SECRET_A, version: 3, serial: "0", otp_key_version: 0, challenge: "", note: "empty challenge edge" },
];
recVectors.forEach((v) => {
  v.algorithm = "HMAC-SHA256";
  v.digits_recovery_core = 4;
  v.digits_recovery_submitted = 6;
  v.recovery_lock_minutes = 5;
  v.preimage = v.version + US + v.serial + US + v.otp_key_version + US + v.challenge;
  v.expected_rec4 = rec4(v.secret_b32, v.version, v.serial, v.otp_key_version, v.challenge);
  v.expected_rec6 = rec6(v.secret_b32, v.version, v.serial, v.otp_key_version, v.challenge);
});

// ---- Leading-zero / padding edge cases (explicitly required) -------------
// Search for a (secret,step)/(secret,tuple) whose codes start with '0'.
const leadingZeroTotp = [];
{
  // Brute a couple of extra secrets/steps to guarantee at least one leading-zero TOTP and rec4.
  for (let i = 0; i < 4 && leadingZeroTotp.length < 1; i++) {
    const sec = b32Of("edge-sec-" + i); // deterministic base32 of a label
    const ms = 30_000 * (1000 + i);
    const code = totp6(sec, ms);
    if (code.startsWith("0")) {
      leadingZeroTotp.push({
        id: "edge-totp-lz", secret_b32: sec, trusted_time_ms: ms, step: Math.floor(ms / PERIOD_MS),
        algorithm: "HMAC-SHA256", digits: 6, period_seconds: 30, counter_window: 4,
        expected_totp6: code, note: "leading-zero TOTP (padded %06d)",
      });
    }
  }
}
const leadingZeroRec = [];
{
  for (let i = 0; i < 4 && leadingZeroRec.length < 1; i++) {
    const sec = b32Of("edge-rec-" + i);
    const r4 = rec4(sec, 5, "SZ" + i, 0, "edge");
    if (r4.startsWith("0")) {
      leadingZeroRec.push({
        id: "edge-rec-lz", secret_b32: sec, version: 5, serial: "SZ" + i, otp_key_version: 0, challenge: "edge",
        algorithm: "HMAC-SHA256", digits_recovery_core: 4, digits_recovery_submitted: 6,
        recovery_lock_minutes: 5,
        preimage: 5 + US + "SZ" + i + US + 0 + US + "edge",
        expected_rec4: r4, expected_rec6: rec6(sec, 5, "SZ" + i, 0, "edge"),
        note: "leading-zero recovery core (padded %04d)",
      });
    }
  }
}

function b32Of(label) {
  // Deterministic base32 of a UTF-8 label (test-only key material).
  const buf = Buffer.from(label, "utf8");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "", out = "";
  for (const byte of buf) bits += byte.toString(2).padStart(8, "0");
  while (bits.length < 5) bits += "0";
  for (let i = 0; i + 5 <= bits.length; i += 5) out += alphabet[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}

// ---- Assemble & write ----------------------------------------------------
const vectors = {
  $id: "https://supra.cc/contracts/pda-v21/otp-vectors.json",
  contract_version: "v2.1",
  algorithm_spec: "contracts/pda-v21/otp-algorithm.md",
  notes: [
    "Test-only secrets. Never ship production keys in this file.",
    "TOTP6: HMAC-SHA256 over 8-byte big-endian counter of (trusted_time_ms/30000); RFC 4226 dynamic truncation; %06d.",
    "REC4: HMAC-SHA256 over UTF-8 preimage (version, serial, otp_key_version, challenge) joined by 0x1F; %04d. Excludes loan_session_id/loan_rev.",
    "REC6: REC4 + check (2 digits) where check = (REC4_num*7 + version) % 100.",
    "All implementations must match 100%.",
  ],
  totp: [...totpVectors, ...leadingZeroTotp],
  recovery: [...recVectors, ...leadingZeroRec],
};
const total = vectors.totp.length + vectors.recovery.length;
if (total < 10) throw new Error("need >=10 vectors, got " + total);
// guarantee at least one leading-zero in each family
if (!vectors.totp.some((v) => v.expected_totp6.startsWith("0"))) throw new Error("no leading-zero TOTP vector");
if (!vectors.recovery.some((v) => v.expected_rec4.startsWith("0"))) throw new Error("no leading-zero REC4 vector");

const outPath = path.join(__dirname, "otp-vectors.json");
fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + "\n");
console.log(`wrote ${outPath}`);
console.log(`total vectors: ${total} (totp=${vectors.totp.length}, recovery=${vectors.recovery.length})`);
console.log(`leading-zero TOTP sample: ${vectors.totp.find((v)=>v.expected_totp6.startsWith("0")).expected_totp6}`);
console.log(`leading-zero REC4 sample: ${vectors.recovery.find((v)=>v.expected_rec4.startsWith("0")).expected_rec4}`);
