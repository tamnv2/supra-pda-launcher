package vn.supra.pdalauncher;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeMap;

/**
 * Pure-Java contract helpers for PACK 6 G3C/G4:
 * - shift preview, borrow, shift-select, and read-only session shift display
 * - permission-report payload sanitization & size guard (<= 8192 bytes)
 * - notice-ack monotonic payload builder & bounded retry backoff
 *
 * Never uses device wall clock or Windows clock to determine business_date.
 */
final class ShiftContract {
    static final String CA_1 = "CA_1";
    static final String CA_2 = "CA_2";
    static final String CA_HC = "CA_HC";
    static final String[] ALLOWED_SHIFTS = new String[]{CA_1, CA_2, CA_HC};

    static final String STATUS_IDLE = "IDLE";
    static final String STATUS_UNASSIGNED = "UNASSIGNED";
    static final String STATUS_PENDING_SELECTION = "PENDING_SELECTION";
    static final String STATUS_PENDING_VERIFICATION = "PENDING_SHIFT_VERIFICATION";
    static final String STATUS_ASSIGNED = "ASSIGNED";

    static final int MAX_PERMISSION_REPORT_BYTES = 8192;
    static final int MAX_PERMISSION_ITEMS = 30;
    static final int MAX_RETRY_ATTEMPTS = 3;

    private static final Set<String> VALID_MODES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("DEVICE_OWNER", "STANDARD")));
    private static final Set<String> VALID_CATEGORIES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("RUNTIME", "SPECIAL_ACCESS", "POLICY_MANAGED", "OS_OR_ROM_LIMITED", "HARDWARE_ABSENT")));
    private static final Set<String> VALID_CONTROL_LEVELS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("PREVENTED_BY_POLICY", "RESTORE_AFTER_CHANGE", "MISSING_PERMISSION",
                    "ROM_OR_API_LIMITED", "UNSUPPORTED_HARDWARE", "EXCEPTION_ALLOWED", "LEASE_PAUSED", "OK")));
    private static final Set<String> VALID_RINGER = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("NORMAL", "VIBRATE", "SILENT")));
    private static final Set<String> VALID_AUDIO_STREAMS = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("RING", "NOTIFICATION", "ALARM", "MUSIC")));
    private static final Set<String> VALID_TOGGLES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("BLUETOOTH", "DND", "FLASHLIGHT", "AUTO_ROTATE", "BATTERY_SAVER", "AIRPLANE_MODE")));
    private static final Set<String> VALID_NOTICE_SURFACES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList("", "IN_APP_DIALOG", "OVERLAY", "DEFERRED_NO_PERMISSION", "SUPPRESSED_LOCK_OR_MAINTENANCE")));

    private ShiftContract() {}

    static boolean isValidShiftCode(String code) {
        return CA_1.equals(code) || CA_2.equals(code) || CA_HC.equals(code);
    }

    static boolean isValidIsoDate(String date) {
        if (date == null || !date.matches("\\d{4}-\\d{2}-\\d{2}")) return false;
        int m = Integer.parseInt(date.substring(5, 7));
        int d = Integer.parseInt(date.substring(8, 10));
        return m >= 1 && m <= 12 && d >= 1 && d <= 31;
    }

    static String shiftLabel(String code) {
        if (CA_1.equals(code)) return "Ca 1";
        if (CA_2.equals(code)) return "Ca 2";
        if (CA_HC.equals(code)) return "Ca HC";
        return "";
    }

    static String sanitizeReason(String raw) {
        if (raw == null) return "";
        String r = raw.trim().toLowerCase(Locale.ROOT);
        if (r.matches("[a-z0-9_]{0,64}")) return r;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < r.length() && sb.length() < 64; i++) {
            char ch = r.charAt(i);
            if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_') sb.append(ch);
            else if (ch == '-' || ch == ' ') sb.append('_');
        }
        return sb.toString();
    }

    static String sanitizeSurface(String raw) {
        if (raw == null) return "";
        return VALID_NOTICE_SURFACES.contains(raw) ? raw : "";
    }

    static final class ShiftPreview {
        final String canonicalEmployeeCode;
        final String displayName;
        final String contractorName;
        final boolean hasShiftPreview;
        final String businessDate; // "" when null/absent
        final boolean continuedFromPreviousDay;
        final String historyStatus;
        final String shiftCode; // "" when null/absent
        final String shiftLabel;
        final long shiftRevision;
        final boolean selectionRequired;
        final String shiftStatus;
        final String shiftStatusLabel;
        final boolean shiftCanSelect;
        final boolean needsManagerResolution;

        ShiftPreview(String canonicalEmployeeCode, String displayName, String contractorName,
                     boolean hasShiftPreview, String businessDate, boolean continuedFromPreviousDay,
                     String historyStatus, String shiftCode, String shiftLabel, long shiftRevision,
                     boolean selectionRequired, String shiftStatus, String shiftStatusLabel,
                     boolean shiftCanSelect, boolean needsManagerResolution) {
            this.canonicalEmployeeCode = canonicalEmployeeCode == null ? "" : canonicalEmployeeCode;
            this.displayName = displayName == null ? "" : displayName;
            this.contractorName = contractorName == null ? "" : contractorName;
            this.hasShiftPreview = hasShiftPreview;
            this.businessDate = isValidIsoDate(businessDate) ? businessDate : "";
            this.continuedFromPreviousDay = continuedFromPreviousDay;
            this.historyStatus = historyStatus == null ? "" : historyStatus;
            this.shiftCode = isValidShiftCode(shiftCode) ? shiftCode : "";
            this.shiftLabel = (shiftLabel != null && !shiftLabel.isEmpty()) ? shiftLabel : ShiftContract.shiftLabel(this.shiftCode);
            this.shiftRevision = Math.max(0L, shiftRevision);
            this.selectionRequired = selectionRequired;
            this.shiftStatus = shiftStatus == null ? "" : shiftStatus;
            this.shiftStatusLabel = shiftStatusLabel == null ? "" : shiftStatusLabel;
            this.shiftCanSelect = shiftCanSelect;
            this.needsManagerResolution = needsManagerResolution;
        }

        boolean isPendingVerification() {
            return STATUS_PENDING_VERIFICATION.equals(shiftStatus)
                    || (hasShiftPreview && businessDate.isEmpty() && !selectionRequired);
        }

        boolean requiresUserSelection() {
            return hasShiftPreview && selectionRequired && isValidIsoDate(businessDate) && shiftCode.isEmpty()
                    && !STATUS_PENDING_VERIFICATION.equals(shiftStatus);
        }

        boolean isAssigned() {
            return !shiftCode.isEmpty();
        }
    }

    static ShiftPreview parsePreviewResponse(String requestedLookup, JSONObject response) {
        if (response == null) throw new IllegalArgumentException("Empty preview response");
        JSONObject emp = response.optJSONObject("employee");
        if (emp == null) throw new IllegalArgumentException("Missing employee object");
        String canonical = emp.optString("employee_code", "").trim();
        if (!BorrowErrorMapper.matchesResolvedEmployee(requestedLookup, canonical)) {
            throw new IllegalStateException("Employee mismatch");
        }
        String name = emp.optString("display_name", "");
        String contractor = emp.optString("contractor_name", "");
        JSONObject sp = response.optJSONObject("shift_preview");
        if (sp == null) {
            return new ShiftPreview(canonical, name, contractor, false, "", false, "", "", "", 0L, false, "", "", false, false);
        }
        String bd = sp.isNull("business_date") ? "" : sp.optString("business_date", "").trim();
        String code = sp.isNull("shift_code") ? "" : sp.optString("shift_code", "").trim();
        String lbl = sp.isNull("shift_label") ? "" : sp.optString("shift_label", "").trim();
        String st = sp.isNull("shift_status") ? "" : sp.optString("shift_status", "").trim();
        String stLbl = sp.isNull("shift_status_label") ? "" : sp.optString("shift_status_label", "").trim();
        String hist = sp.isNull("history_status") ? "" : sp.optString("history_status", "").trim();
        boolean selReq = sp.optBoolean("selection_required", false);
        boolean cont = sp.optBoolean("continued_from_previous_day", false);
        long rev = sp.optLong("shift_revision", 0L);
        boolean canSel = sp.optBoolean("shift_can_select", false);
        boolean needsMgr = sp.optBoolean("shift_needs_manager_resolution", false);
        // Never infer PENDING_SHIFT_VERIFICATION from history_status alone.
        if (st.isEmpty()) {
            if (isValidShiftCode(code)) st = STATUS_ASSIGNED;
            else if (selReq && isValidIsoDate(bd)) st = STATUS_PENDING_SELECTION;
            else if (bd.isEmpty() && !selReq) st = STATUS_PENDING_VERIFICATION;
        }
        return new ShiftPreview(canonical, name, contractor, true, bd, cont, hist, code, lbl, rev, selReq, st, stLbl, canSel, needsMgr);
    }

    static final class ShiftState {
        final String session;
        final String shiftCode;
        final String shiftLabel;
        final String businessDate;
        final long shiftRevision;
        final String shiftStatus;
        final String shiftStatusLabel;
        final boolean shiftCanSelect;
        final boolean continuedFromPreviousDay;
        final boolean needsManagerResolution;
        final boolean timeVerified;
        final String businessDateSource;

        ShiftState(String session, String shiftCode, String shiftLabel, String businessDate,
                   long shiftRevision, String shiftStatus, String shiftStatusLabel,
                   boolean shiftCanSelect, boolean continuedFromPreviousDay,
                   boolean needsManagerResolution, boolean timeVerified, String businessDateSource) {
            this.session = session == null ? "" : session;
            this.shiftCode = isValidShiftCode(shiftCode) ? shiftCode : "";
            this.shiftLabel = (shiftLabel != null && !shiftLabel.isEmpty()) ? shiftLabel : ShiftContract.shiftLabel(this.shiftCode);
            this.businessDate = isValidIsoDate(businessDate) ? businessDate : "";
            this.shiftRevision = Math.max(0L, shiftRevision);
            this.shiftStatus = shiftStatus == null ? "" : shiftStatus;
            this.shiftStatusLabel = shiftStatusLabel == null ? "" : shiftStatusLabel;
            this.shiftCanSelect = shiftCanSelect;
            this.continuedFromPreviousDay = continuedFromPreviousDay;
            this.needsManagerResolution = needsManagerResolution;
            this.timeVerified = timeVerified;
            this.businessDateSource = businessDateSource == null ? "" : businessDateSource;
        }

        static ShiftState empty() {
            return new ShiftState("", "", "", "", 0L, "", "", false, false, false, false, "");
        }

        static ShiftState pendingOffline(String session) {
            return new ShiftState(session, "", "", "", 0L, STATUS_PENDING_VERIFICATION, "Chờ xác minh Ca",
                    false, false, true, false, "UNVERIFIED");
        }

        static boolean hasShiftFields(JSONObject obj) {
            return obj != null && (obj.has("shift_status") || obj.has("shift_code")
                    || obj.has("shift_business_date") || obj.has("shift_revision"));
        }

        static ShiftState fromServer(String session, JSONObject obj) {
            if (session == null || session.isEmpty() || obj == null || !hasShiftFields(obj)) {
                return empty();
            }
            String code = obj.isNull("shift_code") ? "" : obj.optString("shift_code", "").trim();
            String lbl = obj.isNull("shift_label") ? "" : obj.optString("shift_label", "").trim();
            String bd = obj.isNull("shift_business_date") ? "" : obj.optString("shift_business_date", "").trim();
            if (bd.isEmpty() && obj.has("business_date") && !obj.isNull("business_date")) {
                bd = obj.optString("business_date", "").trim();
            }
            long rev = obj.optLong("shift_revision", 0L);
            String st = obj.isNull("shift_status") ? "" : obj.optString("shift_status", "").trim();
            String stLbl = obj.isNull("shift_status_label") ? "" : obj.optString("shift_status_label", "").trim();
            boolean canSel = obj.optBoolean("shift_can_select", false);
            boolean cont = obj.optBoolean("shift_continued_from_previous_day", false);
            boolean needsMgr = obj.optBoolean("shift_needs_manager_resolution", false);
            boolean verified = obj.optBoolean("shift_time_verified", false);
            String src = obj.isNull("shift_business_date_source") ? "" : obj.optString("shift_business_date_source", "").trim();
            if (st.isEmpty()) {
                if (isValidShiftCode(code)) st = STATUS_ASSIGNED;
                else if (isValidIsoDate(bd)) st = STATUS_PENDING_SELECTION;
            }
            return new ShiftState(session, code, lbl, bd, rev, st, stLbl, canSel, cont, needsMgr, verified, src);
        }

        boolean canSelectFirstTime(String activeSession, boolean shiftV1Supported) {
            return shiftV1Supported
                    && activeSession != null && !activeSession.isEmpty()
                    && activeSession.equals(session)
                    && STATUS_PENDING_SELECTION.equals(shiftStatus)
                    && shiftCanSelect
                    && shiftCode.isEmpty()
                    && isValidIsoDate(businessDate);
        }

        boolean sameSnapshot(ShiftState o) {
            if (o == null) return false;
            return session.equals(o.session)
                    && shiftCode.equals(o.shiftCode)
                    && shiftLabel.equals(o.shiftLabel)
                    && businessDate.equals(o.businessDate)
                    && shiftRevision == o.shiftRevision
                    && shiftStatus.equals(o.shiftStatus)
                    && shiftStatusLabel.equals(o.shiftStatusLabel)
                    && shiftCanSelect == o.shiftCanSelect
                    && continuedFromPreviousDay == o.continuedFromPreviousDay
                    && needsManagerResolution == o.needsManagerResolution
                    && timeVerified == o.timeVerified
                    && businessDateSource.equals(o.businessDateSource);
        }

        JSONObject toJson() throws JSONException {
            return new JSONObject()
                    .put("session", session)
                    .put("shift_code", shiftCode)
                    .put("shift_label", shiftLabel)
                    .put("shift_business_date", businessDate)
                    .put("shift_revision", shiftRevision)
                    .put("shift_status", shiftStatus)
                    .put("shift_status_label", shiftStatusLabel)
                    .put("shift_can_select", shiftCanSelect)
                    .put("shift_continued_from_previous_day", continuedFromPreviousDay)
                    .put("shift_needs_manager_resolution", needsManagerResolution)
                    .put("shift_time_verified", timeVerified)
                    .put("shift_business_date_source", businessDateSource);
        }

        static ShiftState fromJson(JSONObject o) {
            if (o == null) return empty();
            return new ShiftState(
                    o.optString("session", ""),
                    o.optString("shift_code", ""),
                    o.optString("shift_label", ""),
                    o.optString("shift_business_date", ""),
                    o.optLong("shift_revision", 0L),
                    o.optString("shift_status", ""),
                    o.optString("shift_status_label", ""),
                    o.optBoolean("shift_can_select", false),
                    o.optBoolean("shift_continued_from_previous_day", false),
                    o.optBoolean("shift_needs_manager_resolution", false),
                    o.optBoolean("shift_time_verified", false),
                    o.optString("shift_business_date_source", "")
            );
        }
    }

    static String formatReadOnlyLabel(ShiftState state, String activeSession, boolean shiftV1Known, boolean shiftV1Supported) {
        if (shiftV1Known && !shiftV1Supported) return "Ca: Chưa hỗ trợ";
        if (state == null || activeSession == null || activeSession.isEmpty() || !activeSession.equals(state.session)) {
            return "Ca: —";
        }
        if (STATUS_ASSIGNED.equals(state.shiftStatus) && !state.shiftCode.isEmpty()) {
            return state.shiftLabel.isEmpty() ? ShiftContract.shiftLabel(state.shiftCode) : state.shiftLabel;
        }
        if (STATUS_PENDING_VERIFICATION.equals(state.shiftStatus)) {
            return "Chờ xác minh Ca";
        }
        if (STATUS_PENDING_SELECTION.equals(state.shiftStatus)) {
            return state.shiftCanSelect ? "Chờ chọn Ca\n(chạm để chọn)" : "Chờ chọn Ca";
        }
        if (STATUS_UNASSIGNED.equals(state.shiftStatus)) {
            return "Chưa gán Ca";
        }
        return "Ca: —";
    }

    static String accessibilityLabel(ShiftState state, String activeSession, boolean shiftV1Known, boolean shiftV1Supported) {
        if (shiftV1Known && !shiftV1Supported) return "Ca làm việc: Máy chủ chưa hỗ trợ";
        if (state == null || activeSession == null || activeSession.isEmpty() || !activeSession.equals(state.session)) {
            return "Ca làm việc: Chưa có dữ liệu";
        }
        if (STATUS_ASSIGNED.equals(state.shiftStatus) && !state.shiftCode.isEmpty()) {
            String lbl = state.shiftLabel.isEmpty() ? ShiftContract.shiftLabel(state.shiftCode) : state.shiftLabel;
            return state.businessDate.isEmpty()
                    ? ("Ca làm việc hiện tại: " + lbl + ", chỉ đọc")
                    : ("Ca làm việc hiện tại: " + lbl + ", ngày " + state.businessDate + ", chỉ đọc");
        }
        if (STATUS_PENDING_VERIFICATION.equals(state.shiftStatus)) {
            return "Ca làm việc: Chờ xác minh Ca bởi quản trị viên";
        }
        if (STATUS_PENDING_SELECTION.equals(state.shiftStatus)) {
            return state.shiftCanSelect
                    ? "Ca làm việc: Chờ chọn Ca lần đầu. Chạm để chọn Ca 1, Ca 2 hoặc Ca HC"
                    : "Ca làm việc: Chờ chọn Ca";
        }
        if (STATUS_UNASSIGNED.equals(state.shiftStatus)) {
            return "Ca làm việc: Chưa gán Ca";
        }
        return "Ca làm việc: Chưa có dữ liệu";
    }

    static JSONObject buildEmployeePreviewRequest(String employeeCode, boolean shiftV1Supported) throws JSONException {
        JSONObject req = new JSONObject().put("employee_code", employeeCode);
        if (shiftV1Supported) req.put("shift_v1", true);
        return req;
    }

    /**
     * Builds POST /borrow payload.
     * NEVER emits preview_business_date: null.
     * Only sends shift_v1/shift_code/preview_business_date when supported and valid.
     */
    static JSONObject buildBorrowRequest(String employeeCode, long expectedRevision,
                                         boolean shiftV1Supported, String previewBusinessDate,
                                         String shiftCode) throws JSONException {
        JSONObject req = new JSONObject()
                .put("employee_code", employeeCode)
                .put("expected_revision", expectedRevision);
        if (shiftV1Supported) {
            req.put("shift_v1", true);
            if (isValidIsoDate(previewBusinessDate)) {
                req.put("preview_business_date", previewBusinessDate);
            }
            if (isValidShiftCode(shiftCode)) {
                req.put("shift_code", shiftCode);
            }
        }
        return req;
    }

    static JSONObject buildShiftSelectRequest(String session, String shiftCode, String expectedBusinessDate) throws JSONException {
        if (session == null || session.trim().isEmpty()) throw new IllegalArgumentException("Missing session");
        if (!isValidShiftCode(shiftCode)) throw new IllegalArgumentException("Invalid shift code");
        JSONObject req = new JSONObject()
                .put("session", session.trim())
                .put("shift_code", shiftCode);
        if (isValidIsoDate(expectedBusinessDate)) {
            req.put("expected_business_date", expectedBusinessDate);
        }
        return req;
    }

    /** Guards async preview callbacks against stale MNV, device change, or rapid re-submit. */
    static final class IntentGuard {
        final long generation;
        final String deviceKey;
        final String lookupCode;

        IntentGuard(long generation, String deviceKey, String lookupCode) {
            this.generation = generation;
            this.deviceKey = deviceKey == null ? "" : deviceKey;
            this.lookupCode = lookupCode == null ? "" : lookupCode.trim();
        }

        boolean matches(long currentGen, String currentDevice, String currentLookup) {
            if (generation != currentGen) return false;
            if (!deviceKey.equals(currentDevice == null ? "" : currentDevice)) return false;
            return lookupCode.equals(currentLookup == null ? "" : currentLookup.trim());
        }
    }

    /**
     * Validates and canonicalizes PermissionChecklist.statusSummaryJson to match G3C
     * validatePermissionReport exactly (keys, enums, bounds, UTF-8 byte cap <= 8192).
     */
    static JSONObject sanitizePermissionReport(JSONObject raw) throws JSONException {
        if (raw == null) return null;
        String mode = raw.optString("mode", "").trim();
        if (!VALID_MODES.contains(mode)) return null;
        int missing = raw.optInt("missing_badge_count", 0);
        if (missing < 0) missing = 0;
        if (missing > MAX_PERMISSION_ITEMS) missing = MAX_PERMISSION_ITEMS;
        String noticeReason = sanitizeReason(raw.optString("notice_last_reason", ""));
        JSONArray srcItems = raw.optJSONArray("items");
        TreeMap<String, JSONObject> byKey = new TreeMap<>();
        if (srcItems != null) {
            for (int i = 0; i < srcItems.length() && byKey.size() < MAX_PERMISSION_ITEMS; i++) {
                JSONObject it = srcItems.optJSONObject(i);
                if (it == null) continue;
                String key = it.optString("key", "").trim().toLowerCase(Locale.ROOT);
                String cat = it.optString("category", "").trim();
                if (!key.matches("[a-z0-9_]{1,48}") || byKey.containsKey(key) || !VALID_CATEGORIES.contains(cat)) {
                    continue;
                }
                JSONObject clean = new JSONObject()
                        .put("key", key)
                        .put("category", cat)
                        .put("granted", it.optBoolean("granted", false))
                        .put("badge", it.optBoolean("badge", false))
                        .put("reason", sanitizeReason(it.optString("reason", "")));
                String ctrl = it.optString("control_level", "").trim();
                if (!ctrl.isEmpty() && VALID_CONTROL_LEVELS.contains(ctrl)) {
                    clean.put("control_level", ctrl);
                }
                byKey.put(key, clean);
            }
        }
        JSONArray items = new JSONArray();
        for (JSONObject v : byKey.values()) items.put(v);

        JSONObject cleanEx = null;
        JSONObject srcEx = raw.optJSONObject("exceptions");
        if (srcEx != null) {
            String ringer = srcEx.optString("ringer", "NORMAL").trim();
            if (!VALID_RINGER.contains(ringer)) ringer = "NORMAL";
            JSONObject vols = new JSONObject();
            JSONObject srcVols = srcEx.optJSONObject("volumes");
            if (srcVols != null) {
                List<String> vKeys = new ArrayList<>();
                Iterator<String> it = srcVols.keys();
                while (it.hasNext()) vKeys.add(it.next());
                Collections.sort(vKeys);
                for (String vk : vKeys) {
                    if (!VALID_AUDIO_STREAMS.contains(vk)) continue;
                    int val = srcVols.optInt(vk, -1);
                    if (val >= 0 && val <= 100) vols.put(vk, val);
                }
            }
            JSONObject togs = new JSONObject();
            JSONObject srcTogs = srcEx.optJSONObject("toggles");
            if (srcTogs != null) {
                List<String> tKeys = new ArrayList<>();
                Iterator<String> it = srcTogs.keys();
                while (it.hasNext()) tKeys.add(it.next());
                Collections.sort(tKeys);
                for (String tk : tKeys) {
                    if (!VALID_TOGGLES.contains(tk)) continue;
                    if (srcTogs.optBoolean(tk, false)) togs.put(tk, true);
                }
            }
            cleanEx = new JSONObject()
                    .put("ringer", ringer)
                    .put("volumes", vols)
                    .put("toggles", togs);
        }

        JSONObject out = new JSONObject()
                .put("mode", mode)
                .put("missing_badge_count", missing)
                .put("notice_last_reason", noticeReason)
                .put("items", items);
        if (cleanEx != null) out.put("exceptions", cleanEx);
        if (out.toString().getBytes(StandardCharsets.UTF_8).length > MAX_PERMISSION_REPORT_BYTES) {
            // Drop optional exceptions before failing completely if near limit.
            out.remove("exceptions");
            if (out.toString().getBytes(StandardCharsets.UTF_8).length > MAX_PERMISSION_REPORT_BYTES) {
                return null;
            }
        }
        return out;
    }

    static String sha256Hex(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest((text == null ? "" : text).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    static JSONObject buildNoticeAckPayload(String messageId, String stage,
                                            boolean includeDisplayMeta,
                                            String reason, String surface) throws JSONException {
        JSONObject body = new JSONObject()
                .put("message_id", messageId)
                .put("stage", stage);
        if (includeDisplayMeta) {
            String r = sanitizeReason(reason);
            String s = sanitizeSurface(surface);
            if (!r.isEmpty()) body.put("reason", r);
            if (!s.isEmpty()) body.put("surface", s);
        }
        return body;
    }

    static boolean shouldRetry(int attempts, long nextRetryAtMs, long nowMs) {
        if (attempts >= MAX_RETRY_ATTEMPTS) return false;
        return nowMs >= nextRetryAtMs;
    }

    static long nextBackoffMs(int attemptsAfterFailure) {
        long base = 30_000L;
        int shift = Math.max(0, Math.min(attemptsAfterFailure - 1, 4));
        return Math.min(base << shift, 300_000L);
    }
}
