package vn.supra.pdalauncher;

import java.util.Set;

/**
 * Pure-Java UI and scope decision helpers shared by Launcher screens and tests.
 * Keeps security checks grounded in AppAccessDecision.evaluate without duplicating rules.
 */
final class LauncherUiDecisions {
    static final String LOCK_INSTRUCTION_TEXT = "YÊU CẦU VỀ BÀN CHUYÊN VIÊN";

    static final int LAUNCH_STATE_LAUNCHABLE = 0;
    static final int LAUNCH_STATE_DISABLED_OR_MISSING = 1;
    static final int LAUNCH_STATE_SUSPENDED = 2;
    static final int LAUNCH_STATE_UNVERIFIED = 3;

    static final long OVERLAY_STARTUP_GRACE_MS = 3_000L;
    static final long OVERLAY_UNVERIFIED_STATE_MS = 5_000L;

    enum ScopeEventVerdict {
        ALLOW_CONFIRMED,
        IGNORE_NOISE,
        BLOCK_AND_HOME
    }

    static boolean isTransientNoiseClass(String className) {
        if (className == null || className.isEmpty()) return true;
        return className.startsWith("android.widget.")
                || className.startsWith("android.view.");
    }

    /**
     * Pure-Java check for whether Device Owner can safely auto-open a Settings permission page.
     * Android 11 (API 30+) ignores package: URI on ACTION_MANAGE_OVERLAY_PERMISSION and transitions
     * from the all-apps list to a generic SubSettings screen; without window-content access,
     * GuardService cannot reliably prove that SubSettings belongs exclusively to this Launcher.
     */
    static boolean isOwnerPermissionScopeCapable(
            String itemKey,
            boolean triggersBadge,
            boolean granted,
            boolean usePackageUri,
            boolean allowedAction,
            boolean canMonitorOwnerPage,
            int sdkInt) {
        if (itemKey == null || !triggersBadge || granted) return false;
        if ("bluetooth_connect".equals(itemKey)) return true;
        if ("overlay".equals(itemKey) && sdkInt >= 30) return false;
        if (usePackageUri) return allowedAction;
        return "dnd_policy".equals(itemKey) && canMonitorOwnerPage;
    }

    static String ownerScopeBlockReason(String itemKey, int sdkInt) {
        if ("overlay".equals(itemKey) && sdkInt >= 30) {
            return "owner_overlay_api30_unbounded";
        }
        return "owner_scope_unbounded";
    }

    /**
     * Manual admin guidance for Overlay (SYSTEM_ALERT_WINDOW). Keeps grant and revoke explicit;
     * Android 11+ ignores the package URI, so the supported path is manual Settings navigation
     * by the device admin, then Launcher re-reads canDrawOverlays on return.
     */
    static String overlayPermissionGuide(boolean isOwner, int sdkInt) {
        String guide = "Cài đặt > Ứng dụng > Launcher PDA > Hiển thị trên ứng dụng khác "
                + "(hoặc Cài đặt > Ứng dụng > Quyền đặc biệt > Hiển thị trên ứng dụng khác). "
                + "CẤP QUYỀN: bật công tắc. THU HỒI: tắt công tắc. "
                + "Thao tác bật/tắt này cần quản trị viên thiết bị thực hiện; Launcher không tự cấp quyền "
                + "và tự đọc lại canDrawOverlays khi quay lại.";
        if (isOwner && sdkInt >= 30) {
            guide += " Trên Device Owner Android 11+, Launcher không tự mở trang quyền để tránh "
                    + "vào danh sách chung/trang chi tiết không xác minh được.";
        }
        return guide;
    }

    static String ownerOverlayBlockDetail(int sdkInt) {
        return "\n\nAndroid 11+ bỏ qua liên kết riêng từng ứng dụng nên mở danh sách chung rồi "
                + "sang trang chi tiết (SubSettings). Ở chế độ Device Owner, Launcher không thể xác minh "
                + "phạm vi chỉ riêng Launcher mà không nới quyền sang Cài đặt chung, nên đã chặn mở tự động."
                + "\n\n" + overlayPermissionGuide(true, sdkInt);
    }

    static boolean shouldUseNoHistoryFlag(String itemKey, int sdkInt) {
        // On API 30+ (Standard mode 2-step list -> detail), FLAG_ACTIVITY_NO_HISTORY can finish
        // the list screen before the user finishes toggling the detail switch.
        if ("overlay".equals(itemKey) && sdkInt >= 30) return false;
        return true;
    }

    /**
     * Earliest fail-safe deadline for an active permission scope window: startup grace,
     * unverified window-state grace, and the (session/lease-capped) expiry. Returns the first
     * instant at which the corresponding evaluateScopeEvent checks report BLOCK_AND_HOME; the
     * grace instants are inclusive in evaluateScopeEvent, hence the +1ms.
     */
    static long scopeDeadlineElapsed(
            long startedElapsed,
            long expiresElapsed,
            boolean confirmed,
            long unverifiedStateSinceElapsed) {
        if (expiresElapsed <= startedElapsed) return 0L;
        long deadline = expiresElapsed;
        if (!confirmed) {
            deadline = Math.min(deadline, startedElapsed + OVERLAY_STARTUP_GRACE_MS + 1L);
        }
        if (confirmed && unverifiedStateSinceElapsed > 0L) {
            deadline = Math.min(deadline,
                    unverifiedStateSinceElapsed + OVERLAY_UNVERIFIED_STATE_MS + 1L);
        }
        return deadline;
    }

    /**
     * Separates secondary empty/widget accessibility events from real navigation events while
     * strictly checking lock, revoke, maintenance, expiry, device identity, monitor, package,
     * and generic Settings home BEFORE ignoring any noise.
     */
    static ScopeEventVerdict evaluateScopeEvent(
            long nowElapsed,
            long startedElapsed,
            long expiresElapsed,
            String expectedDevice,
            String currentDevice,
            boolean revoked,
            boolean maintenanceLocked,
            boolean securityOrTimedLocked,
            boolean monitorActive,
            String expectedPackage,
            String expectedClass,
            boolean isWindowStateChanged,
            String actualPackage,
            String actualClass,
            boolean isGenericSettingsHome,
            boolean hasConfirmedValidScreen,
            long unverifiedStateSinceElapsed) {
        if (revoked || maintenanceLocked || securityOrTimedLocked) {
            return ScopeEventVerdict.BLOCK_AND_HOME;
        }
        if (nowElapsed < startedElapsed || expiresElapsed <= startedElapsed || nowElapsed >= expiresElapsed) {
            return ScopeEventVerdict.BLOCK_AND_HOME;
        }
        if (expectedDevice != null && !expectedDevice.isEmpty()
                && (currentDevice == null || !expectedDevice.equals(currentDevice))) {
            return ScopeEventVerdict.BLOCK_AND_HOME;
        }
        if (!monitorActive) return ScopeEventVerdict.BLOCK_AND_HOME;
        if (actualPackage == null || actualPackage.isEmpty()
                || expectedPackage == null || expectedPackage.isEmpty()
                || !expectedPackage.equals(actualPackage)) {
            return ScopeEventVerdict.BLOCK_AND_HOME;
        }
        if (isGenericSettingsHome) return ScopeEventVerdict.BLOCK_AND_HOME;

        if (expectedClass != null && !expectedClass.isEmpty()
                && actualClass != null && expectedClass.equals(actualClass)) {
            return ScopeEventVerdict.ALLOW_CONFIRMED;
        }

        if (!isTransientNoiseClass(actualClass)) {
            // Any concrete non-matching class (e.g. SubSettings, WifiSettingsActivity, another app)
            // is rejected immediately instead of being treated as noise.
            return ScopeEventVerdict.BLOCK_AND_HOME;
        }

        if (!isWindowStateChanged) {
            if (hasConfirmedValidScreen) return ScopeEventVerdict.IGNORE_NOISE;
            long sinceStart = nowElapsed - startedElapsed;
            if (sinceStart >= 0L && sinceStart <= OVERLAY_STARTUP_GRACE_MS) {
                return ScopeEventVerdict.IGNORE_NOISE;
            }
            return ScopeEventVerdict.BLOCK_AND_HOME;
        }

        // TYPE_WINDOW_STATE_CHANGED with empty/widget class: only allow briefly after a confirmed
        // valid screen so an unverifiable foreground transition always fails safe.
        if (hasConfirmedValidScreen) {
            if (unverifiedStateSinceElapsed <= 0L) return ScopeEventVerdict.IGNORE_NOISE;
            long elapsedUnverified = nowElapsed - unverifiedStateSinceElapsed;
            if (elapsedUnverified >= 0L && elapsedUnverified <= OVERLAY_UNVERIFIED_STATE_MS) {
                return ScopeEventVerdict.IGNORE_NOISE;
            }
        }
        return ScopeEventVerdict.BLOCK_AND_HOME;
    }

    enum LaunchBlockCode {
        ALLOWED,
        LOCKED_SECURITY_OR_TIMED,
        MAINTENANCE_OR_REAPPROVAL,
        SESSION_CONFLICT,
        SESSION_INACTIVE,
        ANDROID_SUSPENDED_BY_LAUNCHER,
        ANDROID_SUSPENDED_EXTERNAL,
        ANDROID_SUSPENDED_UNKNOWN,
        ANDROID_DISABLED_OR_MISSING,
        ANDROID_UNVERIFIED,
        POLICY_DENIED,
        POLICY_NOT_APPROVED,
        SYSTEM_TIME_INVALID
    }

    static final class LaunchDecision {
        final boolean allowed;
        final LaunchBlockCode code;
        final AppAccessDecision.Reason accessReason;
        final String userMessage;
        final String contentSuffix;

        LaunchDecision(boolean allowed, LaunchBlockCode code,
                       AppAccessDecision.Reason accessReason,
                       String userMessage, String contentSuffix) {
            this.allowed = allowed;
            this.code = code;
            this.accessReason = accessReason;
            this.userMessage = userMessage;
            this.contentSuffix = contentSuffix;
        }
    }

    static LaunchDecision classifyLaunchDecision(
            String packageName,
            boolean enrolled,
            boolean activeSession,
            boolean sessionConflict,
            boolean locked,
            boolean maintenanceOrReapproval,
            int launchStateCode,
            boolean trackedSuspendedByLauncher,
            boolean approvedByPolicy,
            Set<String> packageDeny,
            boolean systemTimeInvalid) {
        return classifyLaunchDecision(
                packageName, enrolled, activeSession, sessionConflict, locked,
                maintenanceOrReapproval, launchStateCode, trackedSuspendedByLauncher,
                true, approvedByPolicy, packageDeny, systemTimeInvalid);
    }

    static LaunchDecision classifyLaunchDecision(
            String packageName,
            boolean enrolled,
            boolean activeSession,
            boolean sessionConflict,
            boolean locked,
            boolean maintenanceOrReapproval,
            int launchStateCode,
            boolean trackedSuspendedByLauncher,
            boolean verifiedExternalSuspension,
            boolean approvedByPolicy,
            Set<String> packageDeny,
            boolean systemTimeInvalid) {
        boolean sessionAllows = !locked
                && !maintenanceOrReapproval
                && (!enrolled || (activeSession && !sessionConflict));
        boolean launchable = launchStateCode == LAUNCH_STATE_LAUNCHABLE;
        AppAccessDecision core = AppAccessDecision.evaluate(
                packageName, sessionAllows, launchable, approvedByPolicy, packageDeny);
        if (!core.allowed) {
            switch (core.reason) {
                case DENIED_SESSION_INACTIVE:
                    if (locked) {
                        return new LaunchDecision(false, LaunchBlockCode.LOCKED_SECURITY_OR_TIMED,
                                core.reason, "PDA đang bị khóa bởi quản trị.", " — đang bị khóa");
                    }
                    if (maintenanceOrReapproval) {
                        return new LaunchDecision(false, LaunchBlockCode.MAINTENANCE_OR_REAPPROVAL,
                                core.reason, "PDA đang chờ xác minh hoặc bảo trì quản trị.", " — chờ xác minh");
                    }
                    if (enrolled && sessionConflict) {
                        return new LaunchDecision(false, LaunchBlockCode.SESSION_CONFLICT,
                                core.reason, "Phiên PDA đang xung đột, vui lòng đồng bộ lại.", " — phiên xung đột");
                    }
                    return new LaunchDecision(false, LaunchBlockCode.SESSION_INACTIVE,
                            core.reason, "Chưa có phiên mượn PDA hoặc phiên đã kết thúc.", " — chưa mượn máy");
                case DENIED_NOT_LAUNCHABLE:
                    if (launchStateCode == LAUNCH_STATE_SUSPENDED) {
                        if (trackedSuspendedByLauncher) {
                            return new LaunchDecision(false, LaunchBlockCode.ANDROID_SUSPENDED_BY_LAUNCHER,
                                    core.reason, "Ứng dụng chưa gỡ được khóa Launcher, hãy đồng bộ lại.", " — đang đồng bộ khóa");
                        }
                        if (verifiedExternalSuspension) {
                            return new LaunchDecision(false, LaunchBlockCode.ANDROID_SUSPENDED_EXTERNAL,
                                    core.reason, "Ứng dụng đang bị đình chỉ ngoài Launcher (hệ thống/quản trị khác).", " — bị đình chỉ");
                        }
                        return new LaunchDecision(false, LaunchBlockCode.ANDROID_SUSPENDED_UNKNOWN,
                                core.reason, "Ứng dụng đang bị đình chỉ trên Android (chưa rõ nguồn), thử đồng bộ lại.", " — bị đình chỉ");
                    }
                    if (launchStateCode == LAUNCH_STATE_UNVERIFIED) {
                        return new LaunchDecision(false, LaunchBlockCode.ANDROID_UNVERIFIED,
                                core.reason, "Không xác minh được trạng thái ứng dụng trên Android.", " — chưa xác minh");
                    }
                    return new LaunchDecision(false, LaunchBlockCode.ANDROID_DISABLED_OR_MISSING,
                            core.reason, "Ứng dụng đang bị tắt hoặc thiếu lối tắt trên Android.", " — đã tắt");
                case DENIED_PACKAGE_DENY:
                    return new LaunchDecision(false, LaunchBlockCode.POLICY_DENIED,
                            core.reason, "Ứng dụng đang bị chặn theo chính sách.", " — bị chặn chính sách");
                default:
                    return new LaunchDecision(false, LaunchBlockCode.POLICY_NOT_APPROVED,
                            core.reason, "Ứng dụng chưa được phê duyệt hoặc đã đổi chữ ký.", " — chưa phê duyệt");
            }
        }
        // Keep existing time-check semantics: an active valid offline session is not blocked solely
        // because the device clock is invalid.
        if (systemTimeInvalid && !activeSession) {
            return new LaunchDecision(false, LaunchBlockCode.SYSTEM_TIME_INVALID,
                    core.reason, "Ngày giờ PDA chưa đúng. Hãy đồng bộ ngày giờ trước.", " — ngày giờ chưa đúng");
        }
        return new LaunchDecision(true, LaunchBlockCode.ALLOWED, core.reason, "", "");
    }

    static boolean shouldDimAppAreaForTime(boolean systemTimeInvalid, boolean activeSession) {
        return systemTimeInvalid && !activeSession;
    }

    enum LocalToggleOutcome {
        DENIED_BY_POLICY,
        QUEUED_EFFECTIVE_MATCH,
        QUEUED_EFFECTIVE_MISMATCH,
        NO_OP,
        CONFLICT_REVERTED
    }

    static LocalToggleOutcome classifyLocalToggleOutcome(
            boolean requestedAllowed,
            boolean effectiveAllowed,
            boolean deniedByPolicy,
            boolean newlyQueued,
            boolean conflictReported) {
        if (conflictReported) return LocalToggleOutcome.CONFLICT_REVERTED;
        if (requestedAllowed && deniedByPolicy) return LocalToggleOutcome.DENIED_BY_POLICY;
        if (!newlyQueued) return LocalToggleOutcome.NO_OP;
        return requestedAllowed == effectiveAllowed
                ? LocalToggleOutcome.QUEUED_EFFECTIVE_MATCH
                : LocalToggleOutcome.QUEUED_EFFECTIVE_MISMATCH;
    }

    static String localToggleMessage(LocalToggleOutcome outcome, boolean requestedAllowed) {
        switch (outcome) {
            case DENIED_BY_POLICY:
                return "Ứng dụng đang bị chặn theo chính sách (deny), không thể bật trên PDA.";
            case QUEUED_EFFECTIVE_MATCH:
                return requestedAllowed
                        ? "Đã ghi nhận bật cục bộ (chờ đồng bộ máy chủ)."
                        : "Đã ghi nhận khóa cục bộ (chờ đồng bộ máy chủ).";
            case QUEUED_EFFECTIVE_MISMATCH:
                return "Đã xếp hàng chờ đồng bộ, nhưng trạng thái hiệu lực chưa đổi.";
            case CONFLICT_REVERTED:
                return "Xung đột chính sách (409), đã cập nhật lại theo máy chủ.";
            case NO_OP:
            default:
                return "Không có thay đổi so với chính sách hiện tại.";
        }
    }

    static String formatAdminAppStatus(
            boolean androidEnabled,
            int launchStateCode,
            boolean trackedSuspendedByLauncher,
            boolean enrolled,
            boolean deniedByPolicy,
            boolean pendingSync,
            boolean effectiveApproved) {
        if (!androidEnabled) return " • Android đã tắt";
        if (launchStateCode == LAUNCH_STATE_SUSPENDED) {
            return trackedSuspendedByLauncher
                    ? " • Đang đồng bộ khóa Launcher"
                    : " • Bị đình chỉ (nguồn ngoài)";
        }
        if (launchStateCode == LAUNCH_STATE_UNVERIFIED) return " • Chưa xác minh Android";
        if (launchStateCode == LAUNCH_STATE_DISABLED_OR_MISSING) return " • Android đã tắt";
        if (enrolled && deniedByPolicy) return " • Bị chặn (deny)";
        if (enrolled && pendingSync) {
            return effectiveApproved ? " • Chờ đồng bộ (bật)" : " • Chờ đồng bộ (khóa/chưa hiệu lực)";
        }
        if (!effectiveApproved) return " • Ẩn / chưa duyệt";
        return "";
    }

    /**
     * Bounded in-memory inbox for local-policy outcomes. Exact key = device + eventId + package;
     * entries are removed when consumed and the eldest entry is evicted above capacity. Never
     * derive an id from package name or queue tail, and never reuse another click's outcome.
     */
    static final class LocalPolicyOutcomeInbox {
        // One sync round processes at most 100 queued events; keep every distinct outcome until read.
        static final int CAPACITY = 100;
        static final class Entry {
            final String deviceKey;
            final String packageName;
            final String eventId;
            final boolean conflict;
            final long seq;
            Entry(String deviceKey, String packageName, String eventId, boolean conflict, long seq) {
                this.deviceKey = deviceKey == null ? "" : deviceKey;
                this.packageName = packageName == null ? "" : packageName;
                this.eventId = eventId == null ? "" : eventId;
                this.conflict = conflict;
                this.seq = seq;
            }
        }
        private final java.util.LinkedHashMap<String, Entry> entries =
                new java.util.LinkedHashMap<String, Entry>(16, 0.75f, true) {
                    @Override protected boolean removeEldestEntry(
                            java.util.Map.Entry<String, LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry> eldest) {
                        return size() > CAPACITY;
                    }
                };
        synchronized void record(Entry entry) {
            if (entry == null || entry.eventId.isEmpty()) return;
            entries.put(entry.eventId, entry);
        }
        synchronized Entry take(String deviceKey, String eventId, String packageName) {
            if (eventId == null || eventId.isEmpty()) return null;
            Entry e = entries.get(eventId);
            if (e == null) return null;
            String dev = deviceKey == null ? "" : deviceKey;
            String pkg = packageName == null ? "" : packageName;
            if (!e.deviceKey.equals(dev) || !e.packageName.equals(pkg)) return null;
            entries.remove(eventId);
            return e;
        }
        synchronized void clear() { entries.clear(); }
        synchronized int size() { return entries.size(); }
    }

    /**
     * During an APK replacement Android emits PACKAGE_REMOVED with EXTRA_REPLACING=true before
     * the stable ADDED/REPLACED state. Treat that intermediate event as dirty-only, not a
     * stable recompute/sync trigger.
     */
    static boolean isIntermediatePackageReplaceBroadcast(String action, boolean replacing) {
        return replacing && "android.intent.action.PACKAGE_REMOVED".equals(action == null ? "" : action);
    }

    private LauncherUiDecisions() {}
}
