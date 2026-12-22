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
