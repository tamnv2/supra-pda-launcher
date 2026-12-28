package vn.supra.pdalauncher;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import static org.junit.Assert.*;

/**
 * Pure-Java contract & logic tests for PACK 6 G4 Launcher integration with G3C.
 * Exercises real production helpers directly (ShiftContract, BorrowErrorMapper).
 */
public class Pack6G4IntegrationTest {

    @Test
    public void previewParsing_coversAssignedSelectionPendingVerificationAndLegacy() throws Exception {
        // 1. First-time selection with leading zero MNV preserved
        JSONObject selResp = new JSONObject()
                .put("employee", new JSONObject()
                        .put("employee_code", "00123")
                        .put("display_name", "Nguyen Van A")
                        .put("contractor_name", "SUPRA"))
                .put("shift_preview", new JSONObject()
                        .put("business_date", "2026-12-28")
                        .put("continued_from_previous_day", false)
                        .put("shift_code", JSONObject.NULL)
                        .put("shift_label", JSONObject.NULL)
                        .put("shift_revision", 0)
                        .put("selection_required", true)
                        .put("shift_status", "PENDING_SELECTION")
                        .put("shift_can_select", true)
                        .put("shift_needs_manager_resolution", false));
        ShiftContract.ShiftPreview sel = ShiftContract.parsePreviewResponse("00123", selResp);
        assertEquals("00123", sel.canonicalEmployeeCode);
        assertTrue(sel.requiresUserSelection());
        assertFalse(sel.isPendingVerification());
        assertFalse(sel.isAssigned());
        assertEquals("2026-12-28", sel.businessDate);

        // 2. G3C PENDING_SHIFT_VERIFICATION (null business_date, selection_required=false)
        JSONObject pendResp = new JSONObject()
                .put("employee", new JSONObject().put("employee_code", "00123"))
                .put("shift_preview", new JSONObject()
                        .put("business_date", JSONObject.NULL)
                        .put("continued_from_previous_day", false)
                        .put("history_status", "UNVERIFIED_RECENT_EXIT")
                        .put("shift_code", JSONObject.NULL)
                        .put("shift_revision", 0)
                        .put("selection_required", false)
                        .put("shift_status", "PENDING_SHIFT_VERIFICATION")
                        .put("shift_status_label", "Chờ xác minh Ca")
                        .put("shift_can_select", false)
                        .put("shift_needs_manager_resolution", true));
        ShiftContract.ShiftPreview pend = ShiftContract.parsePreviewResponse("00123", pendResp);
        assertTrue(pend.isPendingVerification());
        assertFalse(pend.requiresUserSelection());
        assertEquals("", pend.businessDate);
        assertTrue(pend.needsManagerResolution);

        // 3. Do NOT infer PENDING_SHIFT_VERIFICATION from history_status alone
        JSONObject histOnly = new JSONObject()
                .put("employee", new JSONObject().put("employee_code", "00123"))
                .put("shift_preview", new JSONObject()
                        .put("business_date", "2026-12-28")
                        .put("history_status", "UNVERIFIED_RECENT_EXIT")
                        .put("selection_required", true)
                        .put("shift_status", "PENDING_SELECTION"));
        ShiftContract.ShiftPreview notPend = ShiftContract.parsePreviewResponse("00123", histOnly);
        assertFalse(notPend.isPendingVerification());
        assertTrue(notPend.requiresUserSelection());

        // 4. Assigned shift (cross-PDA keeps shift for same business_date)
        JSONObject assignedResp = new JSONObject()
                .put("employee", new JSONObject().put("employee_code", "00123"))
                .put("shift_preview", new JSONObject()
                        .put("business_date", "2026-12-27")
                        .put("continued_from_previous_day", true)
                        .put("shift_code", "CA_2")
                        .put("shift_label", "Ca 2")
                        .put("shift_revision", 3)
                        .put("selection_required", false)
                        .put("shift_status", "ASSIGNED")
                        .put("shift_can_select", false));
        ShiftContract.ShiftPreview assigned = ShiftContract.parsePreviewResponse("00123", assignedResp);
        assertTrue(assigned.isAssigned());
        assertFalse(assigned.requiresUserSelection());
        assertTrue(assigned.continuedFromPreviousDay);
        assertEquals("CA_2", assigned.shiftCode);
        assertEquals("Ca 2", assigned.shiftLabel);
        assertEquals(3L, assigned.shiftRevision);

        // 5. Legacy backend without shift_preview
        JSONObject legacyResp = new JSONObject()
                .put("employee", new JSONObject().put("employee_code", "00123"));
        ShiftContract.ShiftPreview legacy = ShiftContract.parsePreviewResponse("00123", legacyResp);
        assertFalse(legacy.hasShiftPreview);
        assertFalse(legacy.requiresUserSelection());
        assertFalse(legacy.isPendingVerification());
    }

    @Test
    public void borrowRequestBuilder_neverSendsNullDateOrUnsupportedShiftFields() throws Exception {
        // Legacy backend omits all shift fields
        JSONObject legacy = ShiftContract.buildBorrowRequest("00123", 4L, false, "2026-12-28", "CA_1");
        assertEquals("00123", legacy.getString("employee_code"));
        assertEquals(4L, legacy.getLong("expected_revision"));
        assertFalse(legacy.has("shift_v1"));
        assertFalse(legacy.has("preview_business_date"));
        assertFalse(legacy.has("shift_code"));

        // G3C pending verification omits preview_business_date and shift_code
        JSONObject pending = ShiftContract.buildBorrowRequest("00123", 4L, true, null, null);
        assertTrue(pending.getBoolean("shift_v1"));
        assertFalse(pending.has("preview_business_date"));
        assertFalse(pending.has("shift_code"));

        // First-time selection includes shift_v1, business date, and selected shift code
        JSONObject selected = ShiftContract.buildBorrowRequest("00123", 4L, true, "2026-12-28", "CA_HC");
        assertTrue(selected.getBoolean("shift_v1"));
        assertEquals("2026-12-28", selected.getString("preview_business_date"));
        assertEquals("CA_HC", selected.getString("shift_code"));

        // Assigned shift omits shift_code override
        JSONObject assigned = ShiftContract.buildBorrowRequest("00123", 4L, true, "2026-12-28", "");
        assertTrue(assigned.getBoolean("shift_v1"));
        assertEquals("2026-12-28", assigned.getString("preview_business_date"));
        assertFalse(assigned.has("shift_code"));
    }

    @Test
    public void shiftSelectAndManagerChangeDetection_enforceContractGuards() throws Exception {
        JSONObject canSelectJson = new JSONObject()
                .put("shift_status", "PENDING_SELECTION")
                .put("shift_business_date", "2026-12-28")
                .put("shift_code", JSONObject.NULL)
                .put("shift_can_select", true)
                .put("shift_time_verified", true);
        ShiftContract.ShiftState pendingSel = ShiftContract.ShiftState.fromServer("sess-1", canSelectJson);
        assertTrue(pendingSel.canSelectFirstTime("sess-1", true));
        assertFalse(pendingSel.canSelectFirstTime("sess-1", false)); // legacy backend
        assertFalse(pendingSel.canSelectFirstTime("sess-2", true));  // wrong session

        JSONObject pendingReq = ShiftContract.buildShiftSelectRequest("sess-1", "CA_2", "2026-12-28");
        assertEquals("sess-1", pendingReq.getString("session"));
        assertEquals("CA_2", pendingReq.getString("shift_code"));
        assertEquals("2026-12-28", pendingReq.getString("expected_business_date"));

        // Manager changes shift without bumping loan_rev -> sameSnapshot MUST be false
        ShiftContract.ShiftState before = ShiftContract.ShiftState.fromServer("sess-1", new JSONObject()
                .put("shift_status", "ASSIGNED")
                .put("shift_code", "CA_1")
                .put("shift_label", "Ca 1")
                .put("shift_business_date", "2026-12-28")
                .put("shift_revision", 1));
        ShiftContract.ShiftState after = ShiftContract.ShiftState.fromServer("sess-1", new JSONObject()
                .put("shift_status", "ASSIGNED")
                .put("shift_code", "CA_2")
                .put("shift_label", "Ca 2")
                .put("shift_business_date", "2026-12-28")
                .put("shift_revision", 2));
        assertFalse(before.sameSnapshot(after));
        assertFalse(after.canSelectFirstTime("sess-1", true));

        // Offline pending verification blocks shift-select and displays clear text
        ShiftContract.ShiftState offline = ShiftContract.ShiftState.pendingOffline("offline:123");
        assertFalse(offline.canSelectFirstTime("offline:123", true));
        assertEquals("Chờ xác minh Ca", ShiftContract.formatReadOnlyLabel(offline, "offline:123", true, true));
        assertTrue(ShiftContract.accessibilityLabel(offline, "offline:123", true, true).contains("Chờ xác minh"));
        assertEquals("Ca: Chưa hỗ trợ", ShiftContract.formatReadOnlyLabel(before, "sess-1", true, false));
        assertEquals("Ca: —", ShiftContract.formatReadOnlyLabel(before, "other-sess", true, true));
    }

    @Test
    public void intentGuard_andBorrowErrorCodes_matchG3C() {
        ShiftContract.IntentGuard g = new ShiftContract.IntentGuard(7L, "dev-a", "00123");
        assertTrue(g.matches(7L, "dev-a", "00123"));
        assertFalse(g.matches(8L, "dev-a", "00123")); // newer submit
        assertFalse(g.matches(7L, "dev-b", "00123")); // device changed
        assertFalse(g.matches(7L, "dev-a", "00999")); // MNV edited

        BorrowErrorMapper.ParsedError p = BorrowErrorMapper.parseError(409,
                "{\"error\":\"SHIFT_REQUIRED\",\"error_code\":\"SHIFT_REQUIRED\",\"business_date\":\"2026-12-28\"}");
        assertEquals("SHIFT_REQUIRED", p.errorCode);
        assertTrue(p.rawBody.contains("2026-12-28"));

        String[] codes = {
                BorrowErrorMapper.SHIFT_REQUIRED,
                BorrowErrorMapper.SHIFT_ALREADY_ASSIGNED,
                BorrowErrorMapper.SHIFT_BUSINESS_DATE_CHANGED,
                BorrowErrorMapper.SHIFT_TIME_UNVERIFIED,
                BorrowErrorMapper.INVALID_SHIFT_CODE,
                BorrowErrorMapper.INVALID_BUSINESS_DATE,
                BorrowErrorMapper.SESSION_MISMATCH
        };
        for (String c : codes) {
            String msg = BorrowErrorMapper.userMessage(409, c);
            assertNotNull(msg);
            assertFalse(msg.isEmpty());
            assertFalse("Must not leak raw code " + c, msg.contains(c));
        }
    }

    @Test
    public void permissionReportSanitizer_matchesG3CValidationRules() throws Exception {
        JSONObject raw = new JSONObject()
                .put("mode", "DEVICE_OWNER")
                .put("missing_badge_count", 1)
                .put("notice_last_reason", "overlay_permission_missing")
                .put("items", new JSONArray()
                        .put(new JSONObject()
                                .put("key", "overlay")
                                .put("category", "SPECIAL_ACCESS")
                                .put("granted", false)
                                .put("badge", true)
                                .put("reason", "overlay_permission_missing"))
                        .put(new JSONObject()
                                .put("key", "overlay") // duplicate dropped
                                .put("category", "SPECIAL_ACCESS")
                                .put("granted", true)
                                .put("badge", false)
                                .put("reason", "granted"))
                        .put(new JSONObject()
                                .put("key", "battery_saver")
                                .put("category", "OS_OR_ROM_LIMITED")
                                .put("granted", true)
                                .put("badge", false)
                                .put("reason", "os_restricted_write_secure_settings")))
                .put("exceptions", new JSONObject()
                        .put("ringer", "VIBRATE")
                        .put("volumes", new JSONObject().put("RING", 8).put("BAD_STREAM", 5).put("ALARM", 200))
                        .put("toggles", new JSONObject().put("BLUETOOTH", true).put("DND", false).put("BAD", true)));

        JSONObject clean = ShiftContract.sanitizePermissionReport(raw);
        assertNotNull(clean);
        assertEquals("DEVICE_OWNER", clean.getString("mode"));
        assertEquals(1, clean.getInt("missing_badge_count"));
        assertEquals(2, clean.getJSONArray("items").length());
        assertEquals("battery_saver", clean.getJSONArray("items").getJSONObject(0).getString("key")); // sorted
        assertEquals("overlay", clean.getJSONArray("items").getJSONObject(1).getString("key"));
        JSONObject ex = clean.getJSONObject("exceptions");
        assertEquals("VIBRATE", ex.getString("ringer"));
        assertEquals(8, ex.getJSONObject("volumes").getInt("RING"));
        assertFalse(ex.getJSONObject("volumes").has("BAD_STREAM"));
        assertFalse(ex.getJSONObject("volumes").has("ALARM"));
        assertTrue(ex.getJSONObject("toggles").getBoolean("BLUETOOTH"));
        assertFalse(ex.getJSONObject("toggles").has("DND"));
        assertFalse(ex.getJSONObject("toggles").has("BAD"));
        assertTrue(clean.toString().length() <= ShiftContract.MAX_PERMISSION_REPORT_BYTES);

        assertNull(ShiftContract.sanitizePermissionReport(new JSONObject().put("mode", "UNKNOWN")));
    }

    @Test
    public void noticeAckPayloadAndBackoff_respectCapabilityAndBounds() throws Exception {
        String id = "11111111-1111-4111-8111-111111111111";
        JSONObject modern = ShiftContract.buildNoticeAckPayload(id, "deferred", true, "overlay_permission_missing", "DEFERRED_NO_PERMISSION");
        assertEquals("deferred", modern.getString("stage"));
        assertEquals("overlay_permission_missing", modern.getString("reason"));
        assertEquals("DEFERRED_NO_PERMISSION", modern.getString("surface"));

        JSONObject legacy = ShiftContract.buildNoticeAckPayload(id, "displayed", false, "shown_in_app", "IN_APP_DIALOG");
        assertEquals("displayed", legacy.getString("stage"));
        assertFalse(legacy.has("reason"));
        assertFalse(legacy.has("surface"));

        assertTrue(ShiftContract.shouldRetry(0, 0L, 100L));
        assertFalse(ShiftContract.shouldRetry(1, 50_000L, 10_000L));
        assertTrue(ShiftContract.shouldRetry(1, 50_000L, 60_000L));
        assertFalse(ShiftContract.shouldRetry(ShiftContract.MAX_RETRY_ATTEMPTS, 0L, 999_999L));
        assertEquals(30_000L, ShiftContract.nextBackoffMs(1));
        assertEquals(60_000L, ShiftContract.nextBackoffMs(2));
        assertEquals(120_000L, ShiftContract.nextBackoffMs(3));
    }
}
