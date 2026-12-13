SUPRA PDA SETUP 1291 (Windows)
Run SETUP_PDA.cmd; menu loops until 0. UTF-8 BOM and CP65001; use Consolas or Cascadia Mono.
ADB from local platform-tools, C:\ADB\platform-tools, PATH or -AdbPath.
APK version metadata requires official Android SDK Build-Tools (aapt2.exe/aapt.exe), discovered automatically or -AaptPath. Platform-tools alone do not contain aapt. Keep its DLLs.
APK location: -Apk FILE/FOLDER, setup-apk next to script or ADB, otherwise release launcher APK next to script. Highest versionCode per package; same or newer installed version skips, older installs with adb install -r. Reject different bytes for duplicate version. Standalone APKs only. No uninstall/downgrade/security bypass.
SHA256SUMS.txt checked when present; required in silent mode. Use approved signed APKs.
Pair and connect ports differ. All mutations target adb -s selected device. Wi-Fi target disconnected on return.
Enrollment unchanged; -SkipEnrollment for diagnostics, -Silent -SkipEnrollment for noninteractive one-shot, -Optimize to opt in to balanced optimization, -SkipDebloat to preserve apps.
Balanced/Battery: MT90/DT50 only; conservative consumer system APK allowlist, no scanner/network/security/admin changes. Brightness approximate.
Backup original settings and package states before mutation in setup-logs/optimizer-<serial-hash>.json; restore only on same serial and firmware. Keep backup private.
Exit 0 confirmed, 2 partial/unconfirmed, 1 error. Field acceptance on both models required. Audit lists packages for future OEM validation. Launcher cache filtering separate app work.
APK and Manager release process unchanged; scripts source-only.
