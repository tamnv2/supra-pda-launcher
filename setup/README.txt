SUPRA PDA SETUP (Windows)
1. Extract the signed release bundle to a local folder. ADB is required. Use an existing platform-tools folder or download official Android SDK Platform-Tools:
https://developer.android.com/tools/releases/platform-tools
2. Run SETUP_PDA.cmd. Select USB/existing ADB or Wi-Fi debugging. Pairing and connection ports are different on Android wireless debugging.
3. Follow the requested Inventory administrator proof once to authorize the short-lived serial-bound setup ticket. No manual pairing in the app/EXE.
4. Inspect setup-logs/*.log. Exit 0 means setup was confirmed; exit 2 means one or more checks were not confirmed. Device Owner cannot be forced on incompatible or already managed hardware.
5. Existing production APK signature must match; the script never uninstalls, factory resets, removes accounts/other device owners, or disables security controls.
Use -SkipEnrollment for installation/diagnostics only. For a deliberately chosen candidate, pass -Apk PATH explicitly.

Silent setup for a previously authorized ADB connection: SETUP_PDA.cmd -Silent -SkipEnrollment. Use -Device SERIAL if more than one device, -Connect IP:PORT for a known debugging port, -SkipDebloat to preserve all apps. Silent mode does not defeat Android verification or initial ADB approval. Enrollment requires a verified Manager login. Optional consumer apps are disabled only, with restore commands logged. Auto time/zone flags are verified; actual time correction requires working Android network time.
