# R2 log receipt-v2 candidate

This code-only candidate keeps the existing Launcher log POST and status endpoints. Receipt-v2 is negotiated by the v2 header and `archive_receipt_v2` capability. Launcher deletes a segment only after a 2xx response has `receipt_version: 2`, `status: ARCHIVE_SYNCED`, `durable: true`, matching immutable `bundle_id` and payload `content_sha256`, a nonempty `receipt_id`, ISO-like `stored_at`, `archived: true`, and `content_verified: true`. `DRIVE_SYNCED` is never terminal for this R2 path.

Manager diagnostics use a bounded, atomic, sanitized local spool. Each item holds an immutable `MANAGER` body, a stable 64-hex bundle ID, and a payload content hash. Delivery uses only the Manager session bearer to `POST /api/pda-manager/runtime-logs`; the Worker validates the session and eligibility before archiving, and the spool item is deleted only after a complete terminal v2 receipt. It never reuses Launcher or Agent identity.

Candidate versions: Launcher `0.4.24` (code 424), Manager `1.0.29`. No release, deployment, push, or OTA action is included.
