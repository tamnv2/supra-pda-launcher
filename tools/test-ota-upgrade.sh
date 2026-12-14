#!/usr/bin/env bash
set -euo pipefail
# Ordinary tests first. Only retry a Gradle dependency throttling error, not a test failure.
run_gradle() {
  local log status
  log=$(mktemp)
  for attempt in 1 2 3; do
    set +e
    gradle "$@" --no-daemon --stacktrace 2>&1 | tee "$log"
    status=${PIPESTATUS[0]}
    set -e
    if [[ "$status" == 0 ]]; then rm -f "$log"; return 0; fi
    if ! grep -Eq 'Received status code 429|Too Many Requests' "$log" || [[ "$attempt" == 3 ]]; then rm -f "$log"; return "$status"; fi
    sleep $((15 * attempt))
  done
}
run_gradle :package-state-fixture:assembleDebug
adb install -t -r package-state-fixture/build/outputs/apk/debug/package-state-fixture-debug.apk
run_gradle :app:connectedDebugAndroidTest
# Separate fixture, never touch production. Test both released source baselines.
run_gradle :app:assembleDebug :app:assembleDebugAndroidTest
run_phase() {
  local phase="$1" method="$2" result
  result="$(adb shell am instrument -w -e ota_phase "$phase" -e ota_baseline "$((10#$label))" -e class "vn.supra.pdalauncher.OtaUpgradeInstrumentedTest#$method" vn.supra.pdalauncher.test/androidx.test.runner.AndroidJUnitRunner)"
  printf '%s\n' "$result"
  grep -Fq 'OK (1 test)' <<<"$result"
  ! grep -Eq 'FAILURES!!!|INSTRUMENTATION_FAILED' <<<"$result"
}
case "${OTA_BASELINE:?Set OTA_BASELINE to 403 or 405}" in
  403) baseline="403:81111778bc80f5befea94fc59947e6a49b259fa4" ;;
  405) baseline="405:870520fbcc645f326fcf91e6d922b65dcdf4fff5" ;;
  *) echo "Unsupported OTA baseline" >&2; exit 1 ;;
esac
# Each baseline runs in a fresh emulator job; never downgrade a Device Owner.
for baseline in "$baseline"; do
  label="${baseline%%:*}"
  BASE="${baseline#*:}"
  git fetch --no-tags --depth=1 origin "$BASE"
  old="$(mktemp -d)"
  rmdir "$old"
  git worktree add --detach "$old" "$BASE"
  trap 'git worktree remove --force "$old"' EXIT
  (cd "$old"; run_gradle :app:assembleDebug)
  adb uninstall vn.supra.pdalauncher.test || true
  adb uninstall vn.supra.pdalauncher || true
  adb install -t "$old/app/build/outputs/apk/debug/app-debug.apk"
  adb shell dpm set-device-owner vn.supra.pdalauncher/.LauncherAdminReceiver
  adb install -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
  run_phase prepare prepare
  run_phase before verifyBeforeUpgrade
  # Real OTA replaces a previously used app, not one deliberately force-stopped.
  # Kill only a background process; don't mark the package stopped.
  adb shell input keyevent KEYCODE_HOME
  adb shell am kill vn.supra.pdalauncher
  adb logcat -c
  adb install -t -r app/build/outputs/apk/debug/app-debug.apk
  # No manual launch: check HOME resolution after the replacement broadcast.
  home=""
  home_ok(){
    grep -Eq '^vn\.supra\.pdalauncher/(\.MainActivity|vn\.supra\.pdalauncher\.MainActivity)
  run_phase verify verifyUpgrade
  echo "OTA_DEBUG_BASE_${label}_TO_CANDIDATE_OWNER_AND_SESSION_PASS"
  git worktree remove --force "$old"
  trap - EXIT
done
# A real signed synthetic APK, not a production package. No live relay calls.
adb uninstall vn.supra.pkgstatefixture
adb push package-state-fixture/build/outputs/apk/debug/package-state-fixture-debug.apk /data/local/tmp/supra-owner-apk-fixture.apk
run_phase owner-apk verifyOwnerApkInstall
adb shell rm /data/local/tmp/supra-owner-apk-fixture.apk
echo 'REMOTE_APK_DEVICE_OWNER_INSTALL_AND_RECEIPT_PASS'
 <<<"$home"
  }
  for attempt in {1..30}; do
    home="$(adb shell cmd package resolve-activity --brief --user 0 -a android.intent.action.MAIN -c android.intent.category.HOME | tr -d '\r')"
    if home_ok; then break; fi
    sleep 1
  done
  printf 'Resolved HOME after OTA:\n%s\n' "$home"
  adb logcat -d -s SUPRA_UPDATE:I AndroidRuntime:E | tail -n 100
  if ! home_ok; then
    adb shell dumpsys package vn.supra.pdalauncher | grep -E 'versionCode=|stopped=|LauncherUpdateReceiver' || true
    exit 1
  fi
  run_phase verify verifyUpgrade
  echo "OTA_DEBUG_BASE_${label}_TO_CANDIDATE_OWNER_AND_SESSION_PASS"
  git worktree remove --force "$old"
  trap - EXIT
done
# A real signed synthetic APK, not a production package. No live relay calls.
adb uninstall vn.supra.pkgstatefixture
adb push package-state-fixture/build/outputs/apk/debug/package-state-fixture-debug.apk /data/local/tmp/supra-owner-apk-fixture.apk
run_phase owner-apk verifyOwnerApkInstall
adb shell rm /data/local/tmp/supra-owner-apk-fixture.apk
echo 'REMOTE_APK_DEVICE_OWNER_INSTALL_AND_RECEIPT_PASS'
