# Live PDA Manager OTP and offline unlock algorithm

This file describes the algorithms implemented by `AdminOtp.java`, `OfflineUnlockCode.java` and `manager/src/offline_otp.rs`. It supersedes the old REC4/REC6 draft.

## Fleet TOTP
- 6 decimal digits, 30-second counter, accepted window `current-2..current+2`.
- Legacy: HMAC-SHA256(fleet_key, big-endian counter), RFC 4226 dynamic truncation, `%06d`.
- Authenticator: seed = HMAC-SHA256(fleet_key, ASCII `SUPRA-PDA-AUTHENTICATOR-FLEET-V1`), then HMAC-SHA1(seed, big-endian counter), dynamic truncation, `%06d`.
- Android accepts only a trusted epoch anchored to `elapsedRealtime` and the same boot count. A step must be greater than `last_step`; three failures impose a five-minute elapsed-time lock.

## Admin recovery
A persisted random four-digit challenge is valid for five minutes on the same boot. The submitted recovery value is six digits: HMAC-SHA256 over ASCII `SUPRA-PDA-ADMIN-RECOVERY-V2\n<device_key>\n<challenge>`, first eight bytes reduced modulo 1,000,000 and padded `%06d`.

## Offline employee/session response
`OfflineUnlockCode` generates a random 16-digit challenge. The eight-digit response is HMAC-SHA256 over UTF-8 `SUPRA-PDA-UNLOCK-V1\n<device_key>\n<challenge>\n<employee_code>`, first eight bytes reduced modulo 100,000,000 and padded `%08d`. Manager issuance binds one `(device, challenge)` to one employee. Consumed-code digests are capped at 200.
## V2.1 Per-Device OTP (additive; legacy sections above unchanged)

These algorithms use a distinct 32-byte raw `device_otp_key` provisioned for each PDA by the future `otp-provision` operation. They do not replace the `AdminOtp` or `OfflineUnlockCode` algorithms already documented above.

### V2.1 Device TOTP (6 digits, trusted clock)

1. `step = floor(trusted_time_ms / 30000)`; encode as unsigned `uint64_be(step)`.
2. Message bytes are UTF-8 `SUPRA-PDA-OTP-V21-TOTP\n<device_key>\n<otp_key_version>\n` followed immediately by the 8-byte counter.
3. Compute HMAC-SHA256 with the 32-byte `device_otp_key`; apply RFC 4226 dynamic truncation, modulo 1,000,000, then format `%06d`.
4. Accept only counters in the current step ±2 and require the accepted `step > last_step`.

### V2.1 Recovery 4 digits to 6 digits (`CLOCK_UNTRUSTED`)

1. Use the same 32-byte raw `device_otp_key`.
2. The UTF-8 message is exactly `SUPRA-PDA-OTP-V21-REC4\n<device_key>\n<serial>\n<otp_key_version>\n<challenge_4_digits>`. It MUST NOT include `loan_session_id` or `loan_rev`.
3. Compute HMAC-SHA256, apply RFC 4226 dynamic truncation, modulo 1,000,000 and format `%06d`.
4. Bind the four-digit challenge to the local session. Retain it on screen reopen in the same session; clear it on session change; never replay a challenge within the same `otp_key_version`. After three failures, lock for five minutes measured with `elapsedRealtime`; reboot rearms the full five minutes.

### V2.2 Purpose-Bound Offline Recovery 4 digits to 6 digits (`REC4P`)

1. Use the same 32-byte raw `device_otp_key`.
2. The UTF-8 message is exactly `SUPRA-PDA-OTP-V22-REC4P\n<purpose>\n<device_key>\n<serial>\n<otp_key_version>\n<challenge_4_digits>`, where `<purpose>` is strictly `EXIT_SESSION` or `ADMIN`.
3. Compute HMAC-SHA256, apply RFC 4226 dynamic truncation, modulo 1,000,000 and format `%06d`.
4. `EXIT_SESSION` and `ADMIN` maintain separate single-use challenges and anti-bruteforce state on the PDA. A code issued for `EXIT_SESSION` is never accepted for `ADMIN` and vice versa; never fall back to unscoped `REC4` to cross purposes.

### Vector compatibility

`otp-vectors.json` retains the original `totp` and `offline_exit` arrays unchanged. `v21_device_totp` and `v21_recovery_4to6` test the additive V2.1 per-device algorithms; `v22_recovery_4to6_purpose` tests the additive V2.2 purpose-bound recovery algorithm; `legacy_admin_recovery` tests the running `SUPRA-PDA-ADMIN-RECOVERY-V2` behavior. Test-only keys are never production material.
