#!/usr/bin/env node
/*
 * V2.1 contract manifest generator (STEP 1A, item 4).
 * Walks contracts/pda-v21/, records the SHA-256 of every file, the
 * contract_version, and the baseline commit SHAs of BOTH repos.
 * Excludes the manifest itself from the table (cannot hash its own content).
 */
"use strict";
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");

const ROOT = __dirname; // .../supra-inventory/contracts/pda-v21
const CONTRACT_VERSION = "v2.1";

function sha256file(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}
function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}
function head(reposPath) {
  try { return execSync(`git -C ${reposPath} rev-parse HEAD`).toString().trim(); }
  catch { return "unavailable"; }
}

// Baseline: the feat/v21-contract branches + their parent/main anchors.
const INVENTORY = path.resolve(__dirname, "..", "..");        // supra-inventory
const LAUNCHER = path.resolve(INVENTORY, "..", "supra-pda-launcher");

const files = walk(ROOT).filter((f) => !/contract-manifest\.json$/.test(f));
const table = {};
for (const f of files.sort()) {
  // Forward slashes so the table keys are identical on every OS (portable manifest).
  const rel = path.relative(ROOT, f).split(path.sep).join("/");
  table[rel] = {
    sha256: sha256file(f),
    size_bytes: fs.statSync(f).size,
  };
}

const manifest = {
  name: "V2.1 PDA/Manager contract",
  contract_version: CONTRACT_VERSION,
  generated_by: "gen-manifest.js",
  contract_dir: "contracts/pda-v21/",
  baseline: {
    "supra-inventory": {
      branch: "feat/v21-contract",
      head: head(INVENTORY),
      note: "HEAD at manifest generation (this branch).",
    },
    "supra-pda-launcher": {
      branch: "feat/v21-contract",
      head: head(LAUNCHER),
      note: "HEAD at manifest generation; contracts are mirrored to this repo's contracts/pda-v21/.",
    },
  },
  layout: {
    schemas: "JSON-Schema 2020-12 request/response per endpoint + common.json shared defs.",
    "otp-algorithm.md": "Locked AdminOtp TOTP + OfflineUnlockCode byte/encoding algorithm.",
    "otp-vectors.json": "Deterministic test vectors (test-only secrets); Java/Rust must match 100%.",
    fixtures: "Success + error fixtures, machine-validated against the schemas.",
  },
  files: table,
  file_count: Object.keys(table).length,
};

const outPath = path.join(ROOT, "contract-manifest.json");
fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + "\n");
console.log(`wrote ${outPath}`);
console.log(`contract_version=${CONTRACT_VERSION}  files_in_table=${manifest.file_count}`);
console.log(`baseline supra-inventory=${manifest.baseline["supra-inventory"].head}`);
console.log(`baseline supra-pda-launcher=${manifest.baseline["supra-pda-launcher"].head}`);
