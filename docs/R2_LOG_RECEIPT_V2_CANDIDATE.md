# R2 log receipt-v2 candidate

This code-only candidate keeps the existing Launcher log POST and status endpoints. Launcher accepts a distinct terminal v2 receipt only from a 2xx response that has `receipt_version: 2`, `status: ARCHIVE_SYNCED`, `durable: true`, matching immutable `bundle_id` and `content_sha256`, a nonempty `receipt_id`, ISO-like `stored_at`, `archived: true`, and `content_verified: true`. The established legacy terminal receipt remains only `DRIVE_SYNCED` with verified archive evidence.

Manager diagnostics use a bounded, atomic, sanitized local spool. Each item holds an immutable `/api/logs/upload`-compatible `ANDROID` body, a stable 64-hex bundle ID, and a content hash. Network delivery is intentionally disabled until a proven Manager Firebase-ID-token lifecycle is integrated. It never reuses Launcher or Agent identity.

Candidate versions: Launcher `0.4.24` (code 424), Manager `1.0.29`. No release, deployment, push, or OTA action is included.
