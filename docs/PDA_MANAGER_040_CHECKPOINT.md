# PDA Manager / Launcher 0.4.0 — implementation checkpoint

Owner decisions, 2026-12-12: use Inventory as temporary employee master (code, name, contractor); no Web Inventory UI/long-term business storage integration. Multiple authorized Rust portable EXEs, SQLite local history without retention limit; relay carries events, current coordination state and pending acknowledgments only. Administrator determines how many PDAs an employee may hold. Global app approval with per-device overrides; deny unknown apps. Offline unlock generated in EXE, per-PDA secret, until return (remote return cannot be delivered while offline). No extra OTP APK.

## Implemented on this branch
- Based on candidate/enterprise-0.3.27, not an assertion of released 0.3.27.
- Production hostname in update/password/diagnostic/registry clients; old hostname retired according to Inventory ops/project-scope.json.
- Isolated Java and Rust clock-independent HMAC response primitives with synthetic cross-language test vector; not wired into session flow. CI jobs added. Owner subsequently approved v0.4.0 ALL OPTIONAL; actual owner workflow dispatch and matching ROOT policy remain required.

- CI for f4180634c315f14c3be8a12fe0a6c6ece2ac0888: Android build and Windows Rust core both PASS, run 48976784167; no end-to-end release.
- Subsequent source: SQLite WAL local loan projection, revision gap and replay checks, unique open session per device, durable outbox and global/device policy cache with Rust tests. Authenticated relay integration and production data protection are still required.
- Subsequent source: show launchable APP icons with unapproved icons dimmed and recheck local whitelist at click. Employee-session gating is not yet implemented; no fleet rollout.

## Required remaining implementation / acceptance gates
- Authenticated Inventory read-only employee lookup with least privilege; verify actual API and active employee rules. Never reuse load-test session endpoints or embed credentials. No public employee enumeration.
- Relay protocol: authenticated device enrollment, device-specific credentials, authenticated administrator roles, idempotency IDs, monotonically versioned policies, atomic compare-and-set lending and configured employee limits; durable pending delivery until clients commit. Multiple EXEs need snapshots/bootstrap from authorized peer/backup and revision conflict resolution. Full historical records stay on authorized EXEs; define recoverable backup and offline conflict handling explicitly. No changes to Inventory Web UI or unrelated business routes.
- Rust EXE: native UI, SQLite WAL, migrations, device/employee/APP/session views, global and per-device policies, asynchronous delta sync and retries, encrypted secrets using Windows protection, operator access control, backup/restore and audit. No bundled production data.
- APK: show launchable APP icons (locked when no session); authenticated inventory report and policy changes, launch gate across Home and Accessibility/Device Owner, preserve critical system packages. Enroll before enforcement, ensure recoverable rollback and safe migration. Employee code alone identifies employee; not strong proof of identity.
- Offline unlock: per-device random 32-byte secret securely provisioned and wrapped, 16-digit random challenge, 8-digit HMAC response binds employee code and registered device key. Persist pending challenge and consume once atomically with session creation; rate limit and persist failures; no reusable bypass; log authorization and reconcile offline event. Primitives alone are not security enforcement. Require existing policy and authorized enrollment; address lost key, rotation and offline return limitations.
- Wi-Fi/time: validate Device Owner API support on Newland MT90 / Urovo DT50; Android Standard must not claim privileged operations. Trusted server time + monotonic clock for business events; verify actual system time and correct only with supported privileges. Preserve recovery access.
- Test actual service production manifest, enrollment, approval and return, offline OTP/replay/reboot, concurrent admins, offline sync retry, safety regression, signed APK upgrade and EXE Windows build. No release if any required gate is missing.
- Owner release policy: exact version, ALL/MODEL/DEVICE and REQUIRED/OPTIONAL must be approved independently; manual owner workflow and matching authenticated Inventory ROOT rollout. No scope inherited from prior version.

## Status
Partial source implementation. No signed APK, portable EXE, service deployment or end-to-end acceptance. Do not merge or deploy this checkpoint as a finished release.

## Continuation 2026-12-12
Owner reconfirmed completion and gated official release, ALL OPTIONAL unchanged. Source candidate now includes Android Keystore-backed persistent offline journal, session state/replay/rate-limit tests, employee/challenge UI, managed app gates, Device Owner Wi-Fi/time policy and Rust exact employee lookup, authenticated relay client and durable device snapshot cursor. Enrollment and actual Android relay transport still need integration; existing unmanaged installations are not automatically enrolled. Rust client core is not a Windows GUI or distributable EXE.

Exact Launcher source 1c74e44ffd3111d51cb78dd903aec3da61f7d044: Android CI workflow 48980265969 completed success. Inventory relay draft PR1020, source dbb37248f57f2e3d9ea423f48caffd21e49819cf: scoped relay 48980167252, D172 isolation 48980167261 and authority 48980167222 PASS. Global CI not all PASS; state/journal corrected in 6e57287bf4d8c30caabaebbe97c65a45b69e458a, verification pending. Historical Web version guard mismatch is not waived. No new infrastructure or deployment.

Remaining blockers: secure cross-client provisioning/revocation and key sharing; actual online lend/return, offline reconciliation and policy transport in APK; native EXE UI, Windows-protected credentials and backup/bootstrap across managers; integrated security/concurrency and real-device acceptance; exact protected signed APK/EXE publication and authenticated ROOT scope. No production release, no field/owner PASS. Do not publish partial source as final.
