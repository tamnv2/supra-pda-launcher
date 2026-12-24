package vn.supra.pdalauncher;

import static org.junit.Assert.*;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.json.JSONObject;
import org.junit.Test;

public class Step3CHardeningTest {

    @Test
    public void borrowErrorMapperCoversAllSeven409CodesAndUiCleanliness() {
        String[] codes = new String[] {
            BorrowErrorMapper.PDA_ALREADY_BORROWED,
            BorrowErrorMapper.LOAN_REVISION_CONFLICT,
            BorrowErrorMapper.OFFLINE_CONFLICT_PENDING,
            BorrowErrorMapper.PDA_DAMAGED,
            BorrowErrorMapper.EMPLOYEE_LIMIT_REACHED,
            BorrowErrorMapper.APK_REMOVE_IN_PROGRESS,
            BorrowErrorMapper.MAINTENANCE_IN_PROGRESS
        };
        for (String code : codes) {
            String msg = BorrowErrorMapper.userMessage(409, code);
            assertNotNull(msg);
            assertFalse("Message must not be empty for " + code, msg.trim().isEmpty());
            assertFalse("Must not leak raw code " + code, msg.contains(code));
            assertFalse("Must not contain 409", msg.contains("409"));
            assertFalse("Must not contain V2.1", msg.contains("V2.1"));
            assertFalse("Must not contain CAS", msg.contains("CAS"));
        }
        assertEquals(
                "PDA đang ghi nhận phiên mượn của nhân viên khác trên hệ thống.",
                BorrowErrorMapper.userMessage(409, BorrowErrorMapper.PDA_ALREADY_BORROWED));
        assertEquals(
                "Trạng thái PDA vừa được cập nhật, vui lòng thử lại.",
                BorrowErrorMapper.userMessage(409, BorrowErrorMapper.LOAN_REVISION_CONFLICT));
        assertEquals(
                "PDA đang có xung đột đồng bộ ngoại tuyến cần quản trị xử lý.",
                BorrowErrorMapper.userMessage(409, BorrowErrorMapper.OFFLINE_CONFLICT_PENDING));
        assertEquals(
                "PDA đang được đánh dấu hư hỏng / không khả dụng.",
                BorrowErrorMapper.userMessage(409, BorrowErrorMapper.PDA_DAMAGED));
        assertEquals(
                "Mã nhân viên đang mượn PDA khác (đạt giới hạn thiết bị cùng lúc).",
                BorrowErrorMapper.userMessage(409, BorrowErrorMapper.EMPLOYEE_LIMIT_REACHED));
        assertEquals(
                "PDA đang trong tiến trình gỡ ứng dụng từ quản trị.",
                BorrowErrorMapper.userMessage(409, BorrowErrorMapper.APK_REMOVE_IN_PROGRESS));
        assertEquals(
                "PDA đang trong chế độ bảo trì kỹ thuật.",
                BorrowErrorMapper.userMessage(409, BorrowErrorMapper.MAINTENANCE_IN_PROGRESS));
    }

    @Test
    public void borrowErrorMapperParsesV21AndLegacyBackendBodies() {
        String v21Body = "{\"error\":\"LOAN_REVISION_CONFLICT\",\"error_code\":\"LOAN_REVISION_CONFLICT\","
                + "\"current_loan_revision\":19,\"expected_loan_revision\":18}";
        BorrowErrorMapper.ParsedError v21 = BorrowErrorMapper.parseError(409, v21Body);
        assertEquals(409, v21.status);
        assertEquals(BorrowErrorMapper.LOAN_REVISION_CONFLICT, v21.errorCode);
        assertEquals(19L, v21.currentLoanRevision);
        assertEquals(18L, v21.expectedLoanRevision);

        String legacyBody = "{\"error\":\"PDA_DAMAGED\"}";
        BorrowErrorMapper.ParsedError legacy = BorrowErrorMapper.parseError(409, legacyBody);
        assertEquals(BorrowErrorMapper.PDA_DAMAGED, legacy.errorCode);
        assertEquals(-1L, legacy.currentLoanRevision);

        // Legacy backend without recognized error_code
        String emptyFallback = BorrowErrorMapper.userMessage(409, "");
        assertFalse(emptyFallback.contains("409"));
        assertTrue(emptyFallback.contains("đồng bộ lại"));
        assertTrue(BorrowErrorMapper.userMessage(404, "").contains("Mã nhân viên"));

        String diag = BorrowErrorMapper.formatDiagnostic(409, BorrowErrorMapper.LOAN_REVISION_CONFLICT, 19L);
        assertEquals("http=409;code=LOAN_REVISION_CONFLICT;rev=19", diag);
    }

    @Test
    public void revisionConflictSyncsOnceAndRetriesAtMostOnce() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        AtomicInteger syncs = new AtomicInteger();
        AtomicLong syncedServerRev = new AtomicLong(-1L);

        String ok = BorrowErrorMapper.executeWithRevisionRetry(attempt -> {
            int n = attempts.incrementAndGet();
            if (n == 1) {
                throw new ManagedRelay.Rejected(409, BorrowErrorMapper.LOAN_REVISION_CONFLICT, 42L, 41L);
            }
            return "BORROWED_OK";
        }, rev -> {
            syncs.incrementAndGet();
            syncedServerRev.set(rev);
        });
        assertEquals("BORROWED_OK", ok);
        assertEquals(2, attempts.get());
        assertEquals(1, syncs.get());
        assertEquals(42L, syncedServerRev.get());

        // Persistent conflict stops after MAX_REVISION_RETRIES = 1 (never loops infinitely)
        AtomicInteger persistentAttempts = new AtomicInteger();
        AtomicInteger persistentSyncs = new AtomicInteger();
        try {
            BorrowErrorMapper.executeWithRevisionRetry(attempt -> {
                persistentAttempts.incrementAndGet();
                throw new ManagedRelay.Rejected(409, BorrowErrorMapper.LOAN_REVISION_CONFLICT, 50L, 49L);
            }, rev -> persistentSyncs.incrementAndGet());
            fail("Expected LOAN_REVISION_CONFLICT to propagate after 1 retry");
        } catch (ManagedRelay.Rejected rejected) {
            assertEquals(BorrowErrorMapper.LOAN_REVISION_CONFLICT, rejected.code);
            assertEquals(2, persistentAttempts.get());
            assertEquals(1, persistentSyncs.get());
        }

        // Non-revision 409 does not trigger retry
        AtomicInteger otherAttempts = new AtomicInteger();
        AtomicInteger otherSyncs = new AtomicInteger();
        try {
            BorrowErrorMapper.executeWithRevisionRetry(attempt -> {
                otherAttempts.incrementAndGet();
                throw new ManagedRelay.Rejected(409, BorrowErrorMapper.EMPLOYEE_LIMIT_REACHED);
            }, rev -> otherSyncs.incrementAndGet());
            fail("Expected EMPLOYEE_LIMIT_REACHED immediately");
        } catch (ManagedRelay.Rejected rejected) {
            assertEquals(BorrowErrorMapper.EMPLOYEE_LIMIT_REACHED, rejected.code);
            assertEquals(1, otherAttempts.get());
            assertEquals(0, otherSyncs.get());
        }
    }

    @Test
    public void launcherCapabilitiesL7MatchesBackendWireSchema() throws Exception {
        DeviceControlAdapter.Capabilities ownerHealthy = DeviceControlAdapter.buildCapabilities(
                true, true, true, false, false, false, LockController.UNLOCKED);
        JSONObject ownerJson = ownerHealthy.toJson();
        assertEquals("DEVICE_OWNER", ownerJson.getString("launcher_mode"));
        assertEquals("HEALTHY", ownerJson.getString("enforcement_health"));
        assertEquals("UNLOCKED", ownerJson.getString("lock_level"));
        assertTrue(ownerJson.getBoolean("home_verified"));
        assertFalse(ownerJson.getBoolean("guard_connected"));

        DeviceControlAdapter.Capabilities standardHealthy = DeviceControlAdapter.buildCapabilities(
                false, false, true, true, false, false, LockController.LIMITED_OVERLAY);
        JSONObject stdJson = standardHealthy.toJson();
        assertEquals("STANDARD", stdJson.getString("launcher_mode"));
        assertEquals("HEALTHY", stdJson.getString("enforcement_health"));
        assertEquals("LIMITED_OVERLAY", stdJson.getString("lock_level"));
        assertTrue(stdJson.getBoolean("home_verified"));
        assertTrue(stdJson.getBoolean("guard_connected"));

        DeviceControlAdapter.Capabilities paused = DeviceControlAdapter.buildCapabilities(
                true, true, true, true, true, false, LockController.UNLOCKED);
        assertEquals("MAINTENANCE_PAUSED", paused.toJson().getString("enforcement_health"));

        DeviceControlAdapter.Capabilities degraded = DeviceControlAdapter.buildCapabilities(
                false, false, false, false, false, false, LockController.UNLOCKED);
        assertEquals("DEGRADED", degraded.toJson().getString("enforcement_health"));
    }

    @Test
    public void deviceControlAdapterIsFailSafeInNormalAndOwnerModes() {
        AtomicInteger calls = new AtomicInteger();
        DeviceControlAdapter.OwnerBackend throwingBackend = new DeviceControlAdapter.OwnerBackend() {
            @Override public void syncPolicy() { calls.incrementAndGet(); throw new SecurityException("Not owner"); }
            @Override public boolean setLockTaskPackages(String[] packages) { calls.incrementAndGet(); throw new SecurityException("Not owner"); }
            @Override public boolean setDebuggingRestricted(boolean restrict) { calls.incrementAndGet(); throw new SecurityException("Not owner"); }
            @Override public boolean ensurePersistentHome() { calls.incrementAndGet(); throw new SecurityException("Not owner"); }
        };

        // NORMAL mode: must NEVER touch any privileged Owner API
        assertFalse(DeviceControlAdapter.applyPackagePolicy(DeviceControlAdapter.Mode.NORMAL, throwingBackend));
        assertFalse(DeviceControlAdapter.setLockTaskPackages(DeviceControlAdapter.Mode.NORMAL, throwingBackend, new String[]{"pkg"}));
        assertFalse(DeviceControlAdapter.setDebuggingRestricted(DeviceControlAdapter.Mode.NORMAL, throwingBackend, true));
        assertTrue(DeviceControlAdapter.ensurePersistentHome(DeviceControlAdapter.Mode.NORMAL, throwingBackend, true));
        assertEquals("Normal mode must never invoke privileged owner backend", 0, calls.get());

        // OWNER mode: catches SecurityException fail-safely without crashing
        assertFalse(DeviceControlAdapter.applyPackagePolicy(DeviceControlAdapter.Mode.OWNER, throwingBackend));
        assertFalse(DeviceControlAdapter.setLockTaskPackages(DeviceControlAdapter.Mode.OWNER, throwingBackend, new String[]{"pkg"}));
        assertFalse(DeviceControlAdapter.setDebuggingRestricted(DeviceControlAdapter.Mode.OWNER, throwingBackend, true));
        assertFalse(DeviceControlAdapter.ensurePersistentHome(DeviceControlAdapter.Mode.OWNER, throwingBackend, true));
        assertEquals(4, calls.get());

        // OWNER mode happy path
        DeviceControlAdapter.OwnerBackend healthyBackend = new DeviceControlAdapter.OwnerBackend() {
            @Override public void syncPolicy() {}
            @Override public boolean setLockTaskPackages(String[] packages) { return true; }
            @Override public boolean setDebuggingRestricted(boolean restrict) { return true; }
            @Override public boolean ensurePersistentHome() { return true; }
        };
        assertTrue(DeviceControlAdapter.applyPackagePolicy(DeviceControlAdapter.Mode.OWNER, healthyBackend));
        assertTrue(DeviceControlAdapter.setLockTaskPackages(DeviceControlAdapter.Mode.OWNER, healthyBackend, new String[]{"pkg"}));
        assertTrue(DeviceControlAdapter.setDebuggingRestricted(DeviceControlAdapter.Mode.OWNER, healthyBackend, true));
        assertTrue(DeviceControlAdapter.ensurePersistentHome(DeviceControlAdapter.Mode.OWNER, healthyBackend, false));
    }

    @Test
    public void maintenanceLeaseAutoLocksOnExpiryAndReboot() {
        MaintenanceLease.State lease = MaintenanceLease.create(10_000L, MaintenanceLease.DEFAULT_DURATION_MS, 7, "proc-a");
        assertTrue(MaintenanceLease.isActive(lease, 10_000L, 7, "proc-a"));
        assertEquals(300_000L, MaintenanceLease.remainingMs(lease, 10_000L, 7, "proc-a"));
        assertEquals("05:00", MaintenanceLease.formatRemaining(300_000L));

        // Still active before expiry
        assertTrue(MaintenanceLease.isActive(lease, 309_999L, 7, "proc-a"));
        // Auto-locks at expiry
        assertFalse(MaintenanceLease.isActive(lease, 310_000L, 7, "proc-a"));
        assertEquals(0L, MaintenanceLease.remainingMs(lease, 310_000L, 7, "proc-a"));

        // Auto-locks after reboot (boot count incremented)
        assertFalse(MaintenanceLease.isActive(lease, 15_000L, 8, "proc-a"));
        // Auto-locks if monotonic clock regressed (reboot reset elapsedRealtime)
        assertFalse(MaintenanceLease.isActive(lease, 5_000L, 7, "proc-a"));

        // When BOOT_COUNT is unavailable (-1), process restart revokes lease
        MaintenanceLease.State noBootLease = MaintenanceLease.create(10_000L, 120_000L, -1, "proc-a");
        assertTrue(MaintenanceLease.isActive(noBootLease, 20_000L, -1, "proc-a"));
        assertFalse(MaintenanceLease.isActive(noBootLease, 20_000L, -1, "proc-b"));
    }

    @Test
    public void operationalStateMapsLentOutToCleanVietnameseLabel() throws Exception {
        JSONObject server = new JSONObject()
                .put("asset_state", "LENT_OUT")
                .put("ota_outdated", false)
                .put("launcher_locked", false)
                .put("recall_state", "IDLE");
        LauncherOperationalState.Snapshot snap = LauncherOperationalState.parse(server, null);
        assertEquals("LENT_OUT", snap.assetState);
        assertEquals("Bộ phận khác mượn", LauncherOperationalState.assetStateLabel(snap.assetState));
    }

    @Test
    public void pack2ABorrowValidationPhaseMessagesDiagnosticsAndLostResponseReconcile() throws Exception {
        // Validation alignment with backend employeeLookupRe (dots + optional role prefix)
        assertTrue(BorrowErrorMapper.isValidEmployeeLookup("100"));
        assertTrue(BorrowErrorMapper.isValidEmployeeLookup("nv.100"));
        assertTrue(BorrowErrorMapper.isValidEmployeeLookup("picker:100"));
        assertTrue(BorrowErrorMapper.isValidEmployeeLookup("root:nguyen.van.a"));
        assertFalse(BorrowErrorMapper.isValidEmployeeLookup(""));
        assertFalse(BorrowErrorMapper.isValidEmployeeLookup("a:b:c"));
        assertFalse(BorrowErrorMapper.isValidEmployeeLookup("bad code"));
        assertFalse(BorrowErrorMapper.isValidEmployeeLookup("role.bad:100"));

        assertTrue(BorrowErrorMapper.matchesResolvedEmployee("picker:100", "100"));
        assertTrue(BorrowErrorMapper.matchesResolvedEmployee("nv.100", "NV.100"));
        assertFalse(BorrowErrorMapper.matchesResolvedEmployee("100", ""));
        assertFalse(BorrowErrorMapper.matchesResolvedEmployee("100", "bad:code"));

        // Phase-aware Vietnamese messages for 400/401/403/404/409/429/5xx
        String[] checkedMessages = new String[] {
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 400, BorrowErrorMapper.INVALID_EMPLOYEE_CODE),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_PRE_SYNC, 401, BorrowErrorMapper.PDA_CREDENTIAL_REVOKED),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_PRE_SYNC, 401, BorrowErrorMapper.DEVICE_AUTH_FAILED),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 403, "FORBIDDEN"),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 404, "EMPLOYEE_NOT_ACTIVE_OR_AMBIGUOUS"),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_PRE_SYNC, 409, BorrowErrorMapper.PDA_REAPPROVAL_PENDING),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 409, BorrowErrorMapper.RETURN_ACK_PENDING),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 409, BorrowErrorMapper.OFFLINE_JOURNAL_PENDING),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 429, "RATE_LIMITED"),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_PRE_SYNC, 502, ""),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 503, ""),
            BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 0, BorrowErrorMapper.BORROW_RESPONSE_LOST)
        };
        for (String m : checkedMessages) {
            assertNotNull(m);
            assertFalse(m.trim().isEmpty());
            assertNotEquals("Must not fall back to generic unknown message",
                    "Hệ thống chưa chấp nhận yêu cầu, vui lòng thử lại.", m);
            assertFalse("Must not leak HTTP 502", m.contains("502"));
            assertFalse("Must not leak raw code", m.contains("PDA_CREDENTIAL_REVOKED"));
        }
        assertNotEquals(
                BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_PRE_SYNC, 502, ""),
                BorrowErrorMapper.userMessage(BorrowErrorMapper.PHASE_BORROW, 502, ""));

        // Redacted diagnostic includes phase, http, code, cid, rev, recovery — never PII
        String diag = BorrowErrorMapper.formatDiagnostic(
                BorrowErrorMapper.PHASE_PRE_SYNC, 401, BorrowErrorMapper.DEVICE_AUTH_FAILED,
                "ray-12345_abc", 7L, "reconciled_idle");
        assertEquals("phase=pre_sync;http=401;code=DEVICE_AUTH_FAILED;cid=ray-12345_abc;rev=7;recovery=reconciled_idle", diag);
        assertEquals("none", BorrowErrorMapper.sanitizeCorrelationId("bad cid with spaces!").isEmpty() ? "none" : "bad");

        // Lost borrow response reconciliation prevents duplicate loan or overwriting another borrower
        assertEquals(BorrowErrorMapper.LostResponseOutcome.COMMITTED_SAME_EMPLOYEE,
                BorrowErrorMapper.classifyLostBorrowReconcile("picker:100", 5L, true, "100", 6L));
        assertEquals(BorrowErrorMapper.LostResponseOutcome.COMMITTED_OTHER_EMPLOYEE,
                BorrowErrorMapper.classifyLostBorrowReconcile("100", 5L, true, "200", 6L));
        assertEquals(BorrowErrorMapper.LostResponseOutcome.NOT_COMMITTED,
                BorrowErrorMapper.classifyLostBorrowReconcile("100", 5L, false, "", 5L));

        // Pairing / re-pair snapshot validation: positive loan_rev allowed, must be idle & clean
        String devKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        JSONObject validRepair = new JSONObject()
                .put("device_key", devKey).put("session", "").put("return_pending", false)
                .put("conflict_session", "").put("loan_rev", 12L).put("policy", new org.json.JSONArray());
        assertTrue(BorrowErrorMapper.validatePairingSnapshot(devKey, validRepair));
        assertFalse(BorrowErrorMapper.validatePairingSnapshot(devKey, new JSONObject(validRepair.toString()).put("loan_rev", -1L)));
        assertFalse(BorrowErrorMapper.validatePairingSnapshot(devKey, new JSONObject(validRepair.toString()).put("session", "s1")));
        assertFalse(BorrowErrorMapper.validatePairingSnapshot(devKey, new JSONObject(validRepair.toString()).put("return_pending", true)));
        assertFalse(BorrowErrorMapper.validatePairingSnapshot(devKey, new JSONObject(validRepair.toString()).put("conflict_session", "offline:1")));
        assertFalse(BorrowErrorMapper.validatePairingSnapshot("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", validRepair));
    }
}
