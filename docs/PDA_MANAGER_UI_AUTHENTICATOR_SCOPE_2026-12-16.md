# PDA Manager / Launcher — owner scope, 2026-12-16 ICT

Partial implementation candidate, not a release. Baseline Manager 1.0.11. Do not merge this draft as completion of all 19 items. Keep existing release gates, optional OTA and no extra network polling.

## Implemented in this draft (field acceptance still pending)
- Manager: Excel-style table borders and state fills; selected/focused row outline.
- Manager: 30-second OTP progress sized to the six-digit text, local-only repaint; red blinking during last five seconds. No OTP display on Launcher.
- Manager: full state names; consolidated repair statistic and draft application count near Save; more usable table height.
- Setup CMD: default C:\ADB\platform-tools\setup-apk, Windows folder picker, distinct IP/port fields and six-digit pairing code, visible manual connection controls, equal minimum panel heights.
- Launcher: left-aligned time, Wi-Fi status adjacent to battery via Android validated-network capabilities and foreground callbacks, no new network requests.

## Outstanding work before release
- Google Authenticator two exact account labels: Supra Manager PDA (unique per authenticated user), Supra OTP PDA (common business operations). Separate key domains, enrollment after fresh authentication, only QR in EXE, verify six-digit proof before activation; no direct reuse of existing fleet/recovery secret in QR. Existing HMAC-SHA256 protocol and challenge recovery must remain usable while migrating to interoperable SHA1 TOTP with backend and Android compatibility. Never treat employee codes as credentials or remove Owner role checks for destructive operations.
- Four equal top regions (Login / Statistics / Business OTP / Authenticator setup), polish overall login and CMD region alignment on 1280x800/1600x900.
- Authenticated uninstall/stock HOME after verified Owner handover and retirement. Never bypass Device Owner or service authority.
- Only Báo hàng's exact verified package/signature may receive requested Android permissions, after APK install readback; show platform refusal distinctly, preserve Play Protect.
- Báo hàng production integration must preserve separate QA gate in backend owner scope. Existing real employee codes 100, 200, 300, 400, 500 are field acceptance targets only. Never create, change, elevate, hardcode or auto-authenticate accounts solely by MNV. Use authenticated authoritative loan/session link, isolated QA app, no real business writes. Test borrow/login, return/logout, employee switch, reboot, offline return, absent Launcher/app, stale ACK.
- Cross-repo backend authentication and application session link work remains outstanding. No version bump, release or production configuration change made here.

## Validation
Run existing full GitHub Actions build on the draft PR, including Windows Manager native UI build, Android instrumentation, security/authority regression, and OTA baseline. Record actual failures; no relaxation. Verify Wi-Fi disconnected/connected-no-Internet/validated, each OTP step boundary, both themes and spreadsheet table states. Do not claim PASS from static XML checks alone.
