package vn.supra.pdalauncher;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * V2.1 L8 Launcher-side session revocation handoff to companion Picker/Inventory apps.
 * Sends a non-credential, explicit-package revocation signal when RECALL_LOAN or
 * REASSIGN_REVOKE_LOCK revokes a local loan. Always fail-soft when target apps are
 * not installed or not running; never launches UI or lifts OS suspension.
 */
final class SessionRevokeHandoff {
    static final String ACTION_SESSION_REVOKED = "vn.supra.pdalauncher.action.SESSION_REVOKED";
    static final String EXTRA_LOAN_SESSION_ID = "loan_session_id";
    static final String EXTRA_EMPLOYEE_CODE = "employee_code";
    static final String EXTRA_REASON = "reason";
    static final String EXTRA_COMMAND_ID = "command_id";
    static final String EXTRA_LOAN_ENDED_AT = "loan_ended_at";
    static final String EXTRA_TRUSTED = "trusted";

    static final String PICKER_PACKAGE_BETA = "cd.cc.supra.inventory.beta";
    static final List<String> TARGET_PACKAGES = Collections.unmodifiableList(
            Arrays.asList(PICKER_PACKAGE_BETA, SessionLinkQa.PACKAGE));

    enum DispatchStatus {
        SENT,
        SKIPPED_NOT_INSTALLED,
        FAILED_SAFE,
        INVALID_SIGNAL
    }

    static final class RevokeSignal {
        final String reason;
        final String loanSessionId;
        final String employeeCode;
        final String commandId;
        final long loanEndedAtMs;
        final boolean trusted;

        RevokeSignal(String reason, String loanSessionId, String employeeCode,
                     String commandId, long loanEndedAtMs, boolean trusted) {
            this.reason = reason == null ? "" : reason.trim().toUpperCase(Locale.ROOT);
            this.loanSessionId = loanSessionId == null ? "" : loanSessionId.trim();
            this.employeeCode = employeeCode == null ? "" : employeeCode.trim();
            this.commandId = commandId == null ? "" : commandId.trim();
            this.loanEndedAtMs = loanEndedAtMs;
            this.trusted = trusted;
        }

        boolean isSupportedReason() {
            return "RECALL_LOAN".equals(reason) || "REASSIGN_REVOKE_LOCK".equals(reason);
        }
    }

    interface PackageChecker {
        boolean isInstalled(String packageName);
    }

    interface SignalSender {
        void send(String packageName, RevokeSignal signal) throws Exception;
    }

    private static final ExecutorService IO = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "pda-session-revoke-handoff");
        t.setDaemon(true);
        return t;
    });

    private SessionRevokeHandoff() {}

    /** Pure, JVM-unit-testable dispatch logic across target packages. */
    static Map<String, DispatchStatus> dispatch(
            RevokeSignal signal,
            List<String> targetPackages,
            PackageChecker checker,
            SignalSender sender) {
        Map<String, DispatchStatus> results = new LinkedHashMap<>();
        if (targetPackages == null || targetPackages.isEmpty()) return results;
        if (signal == null || !signal.isSupportedReason()) {
            for (String pkg : targetPackages) {
                if (pkg != null && !pkg.trim().isEmpty()) {
                    results.put(pkg, DispatchStatus.INVALID_SIGNAL);
                }
            }
            return results;
        }
        for (String pkg : targetPackages) {
            if (pkg == null || pkg.trim().isEmpty()) continue;
            boolean installed;
            try {
                installed = checker != null && checker.isInstalled(pkg);
            } catch (Throwable ignored) {
                installed = false;
            }
            if (!installed) {
                results.put(pkg, DispatchStatus.SKIPPED_NOT_INSTALLED);
                continue;
            }
            try {
                if (sender == null) {
                    results.put(pkg, DispatchStatus.FAILED_SAFE);
                } else {
                    sender.send(pkg, signal);
                    results.put(pkg, DispatchStatus.SENT);
                }
            } catch (Throwable ignored) {
                results.put(pkg, DispatchStatus.FAILED_SAFE);
            }
        }
        return results;
    }

    /** Async, fail-soft handoff triggered after local loan revocation succeeds. */
    static void notifyRevoked(Context context, String reason, String loanSessionId,
                              String employeeCode, String commandId) {
        if (context == null) return;
        final Context app = context.getApplicationContext();
        final TrustedServerClock.StampedTime stamped = TrustedServerClock.resolveTimestamp(
                TrustedServerClock.trustedTimeMs(app), System.currentTimeMillis());
        final RevokeSignal signal = new RevokeSignal(
                reason, loanSessionId, employeeCode, commandId, stamped.atMs, stamped.trusted);
        if (!signal.isSupportedReason()) return;

        // Also trigger existing QA ContentProvider reconciliation if configured.
        try {
            SessionLinkQa.localChanged(app);
        } catch (Throwable ignored) { }

        IO.execute(() -> {
            try {
                PackageManager pm = app.getPackageManager();
                Map<String, DispatchStatus> results = dispatch(
                        signal,
                        TARGET_PACKAGES,
                        pkg -> {
                            try {
                                pm.getPackageInfo(pkg, 0);
                                return true;
                            } catch (PackageManager.NameNotFoundException e) {
                                return false;
                            }
                        },
                        (pkg, sig) -> {
                            Intent intent = new Intent(ACTION_SESSION_REVOKED);
                            intent.setPackage(pkg);
                            intent.putExtra(EXTRA_REASON, sig.reason);
                            intent.putExtra(EXTRA_LOAN_SESSION_ID, sig.loanSessionId);
                            intent.putExtra(EXTRA_EMPLOYEE_CODE, sig.employeeCode);
                            intent.putExtra(EXTRA_COMMAND_ID, sig.commandId);
                            intent.putExtra(EXTRA_LOAN_ENDED_AT, sig.loanEndedAtMs);
                            intent.putExtra(EXTRA_TRUSTED, sig.trusted);
                            app.sendBroadcast(intent);
                        });
                int sent = 0;
                for (DispatchStatus st : results.values()) {
                    if (st == DispatchStatus.SENT) sent++;
                }
                LauncherDiagnostics.recordOperationalEvent(
                        app, "session_revoke_handoff", sent > 0 ? "dispatched" : "skipped_no_target");
            } catch (Throwable ignored) {
                // Fail-soft: never interrupt command receipt or launcher state.
            }
        });
    }
}
