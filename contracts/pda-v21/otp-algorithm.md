# V2.1 Offline-OTP — LOCKED ALGORITHM (L6)

Deterministic, cross-implementation (Java + Rust/TS) spec. The vectors in
`otp-vectors.json` MUST reproduce these exact outputs. Test-only secrets are used
in the vectors; **production keys are never committed**.

## 1. Constants (locked)

| Name | Value |
|---|---|
| `DIGITS` | `6` (TOTP) / `4` (recovery core) |
| `PERIOD_MS` | `30_000` |
| `COUNTER_WINDOW` | `4` (steps before+after; 2 min tolerance) |
| `RECOVERY_LOCK_MINUTES` | `5` (`elapsedRealtime`; reboot re-arms full 5 min) |
| `HMAC` | `HMAC-SHA256` |
| Preimage separator | `0x1F` (ASCII Unit Separator) |
| TOTP counter encoding | 8-byte **big-endian** |

## 2. Byte / encoding rules (locked)

- **UTF-8** for every string component. **Big-endian** for the 8-byte TOTP
  counter.
- The **recovery preimage** is the UTF-8 string:
  ```
  version + 0x1F + serial + 0x1F + otp_key_version + 0x1F + challenge
  ```
  where `version` and `otp_key_version` are their decimal strings.
  It contains **ONLY** `(version, serial, otp_key_version, challenge)` —
  **never** `loan_session_id` or `loan_rev` (that would drift while the PDA is
  offline).

## 3. TOTP6 (time-based, normal path)

```
T   = floor(trusted_time_ms / PERIOD_MS)
bin = T as 8 bytes, big-endian
mac = HMAC_SHA256(secret, bin)                 // 32 bytes
o   = mac[31] & 0x0F                            // RFC 4226 dynamic truncation
code = ( (mac[o] & 0x7F) << 24 | (mac[o+1]&0xFF)<<16 |
         (mac[o+2]&0xFF)<<8  | (mac[o+3]&0xFF) ) % 10**6
totp6 = code formatted %06d                     // leading zeros kept
```
Allowed window: `T ∈ [current_step-4, current_step+4]`.
**Skew note:** offline means no trusted time; TOTP is only valid when
`trusted_time.trusted == true` (L8). Offline → use the recovery path below.

## 4. REC4 (time-independent recovery core)

```
preimage = UTF8(version, serial, otp_key_version, challenge)   // §2
mac      = HMAC_SHA256(secret, preimage)
o        = mac[31] & 0x0F
r4       = ( (mac[o]&0x7F)<<24 | (mac[o+1]&0xFF)<<16 |
             (mac[o+2]&0xFF)<<8 | (mac[o+3]&0xFF) ) % 10000
rec4     = r4 formatted %04d                               // leading zeros kept
```

## 5. REC4 → REC6 (the "4 số → 6 số" expansion, locked)

The 4-digit recovery is promoted to a 6-digit **submission** code purely as a
function of the same `(version, serial, otp_key_version, challenge)` tuple
(therefore it satisfies the "only these fields" constraint):

```
check = ( (r4 * 7 + version) % 100 ) formatted %02d
rec6  = rec4 + check        // 6 digits
```

## 6. Session & replay rules (locked, PDA side)

- PDA **binds the `challenge` to its local session** itself.
- Challenge is **retained when the screen reopens within the same session**.
- Challenge is **cleared on session change** (and a new one minted).
- The **5-minute lock** counts with `elapsedRealtime`; **reboot re-arms the
  full 5 minutes**.
- A **used challenge is never replayed within the same `otp_key_version`**.
- PDA advances `otp_key_version` **only after a successful `otp_provision_ack`**.
- **Legacy 0.4.13 path:** the old daily 4-digit password keeps working; the
  Launcher **deletes its old key only after a successful ack**. Backend serves
  **acked versions only**, checks authority, and writes audit. Manager picks the
  OTP flow by **capability** and caches with **DPAPI** limits.

## 7. Cross-implementation self-test

Every implementation must (a) compute `totp6` for each `totp` vector and
`rec4`/`rec6` for each `recovery` vector, and (b) **match 100%**. Any mismatch
= the implementation drifted from this lock.
