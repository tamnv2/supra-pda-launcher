package vn.supra.pdalauncher;

import org.json.JSONObject;

/**
 * Pure mapper for HTTP 409 borrow rejections, redacted diagnostics,
 * and bounded single-retry coordination on LOAN_REVISION_CONFLICT.
 */
final class BorrowErrorMapper {
    static final String PDA_ALREADY_BORROWED = "PDA_ALREADY_BORROWED";
    static final String LOAN_REVISION_CONFLICT = "LOAN_REVISION_CONFLICT";
    static final String OFFLINE_CONFLICT_PENDING = "OFFLINE_CONFLICT_PENDING";
    static final String PDA_DAMAGED = "PDA_DAMAGED";
    static final String PDA_DEPARTMENT_LENT_OUT = "PDA_DEPARTMENT_LENT_OUT";
    static final String EMPLOYEE_LIMIT_REACHED = "EMPLOYEE_LIMIT_REACHED";
    static final String APK_REMOVE_IN_PROGRESS = "APK_REMOVE_IN_PROGRESS";
    static final String MAINTENANCE_IN_PROGRESS = "MAINTENANCE_IN_PROGRESS";
    static final String PDA_CREDENTIAL_REVOKED = "PDA_CREDENTIAL_REVOKED";
    static final String DEVICE_AUTH_FAILED = "DEVICE_AUTH_FAILED";
    static final String DEVICE_CREDENTIAL_REQUIRED = "DEVICE_CREDENTIAL_REQUIRED";
    static final String PDA_REAPPROVAL_PENDING = "PDA_REAPPROVAL_PENDING";
    static final String INVALID_EMPLOYEE_CODE = "INVALID_EMPLOYEE_CODE";
    static final String RETURN_ACK_PENDING = "RETURN_ACK_PENDING";
    static final String RETURN_SESSION_MISMATCH = "RETURN_SESSION_MISMATCH";
    static final String OFFLINE_JOURNAL_PENDING = "OFFLINE_JOURNAL_PENDING";
    static final String BORROW_RESPONSE_LOST = "BORROW_RESPONSE_LOST";
    static final String COMMAND_CONDITION_REQUIRED = "COMMAND_CONDITION_REQUIRED";
    static final String INVALID_SHIFT_CODE = "INVALID_SHIFT_CODE";
    static final String INVALID_BUSINESS_DATE = "INVALID_BUSINESS_DATE";
    static final String SHIFT_REQUIRED = "SHIFT_REQUIRED";
    static final String SHIFT_BUSINESS_DATE_CHANGED = "SHIFT_BUSINESS_DATE_CHANGED";
    static final String SHIFT_ALREADY_ASSIGNED = "SHIFT_ALREADY_ASSIGNED";
    static final String SHIFT_TIME_UNVERIFIED = "SHIFT_TIME_UNVERIFIED";
    static final String SESSION_MISMATCH = "SESSION_MISMATCH";

    static final String PHASE_PRE_SYNC = "pre_sync";
    static final String PHASE_BORROW = "borrow";
    static final String PHASE_LOCAL_GUARD = "local_guard";
    static final String PHASE_MANUAL_SYNC = "manual_sync";
    static final String PHASE_BG_SYNC = "bg_sync";

    static final int MAX_REVISION_RETRIES = 1;

    private BorrowErrorMapper() {}

    static final class ParsedError {
        final int status;
        final String errorCode;
        final long currentLoanRevision;
        final long expectedLoanRevision;
        final String rawBody;

        ParsedError(int status, String errorCode, long currentLoanRevision, long expectedLoanRevision) {
            this(status, errorCode, currentLoanRevision, expectedLoanRevision, "");
        }

        ParsedError(int status, String errorCode, long currentLoanRevision, long expectedLoanRevision, String rawBody) {
            this.status = status;
            this.errorCode = errorCode == null ? "" : errorCode;
            this.currentLoanRevision = currentLoanRevision;
            this.expectedLoanRevision = expectedLoanRevision;
            this.rawBody = rawBody == null ? "" : rawBody;
        }
    }

    interface BorrowAttempt<T> {
        T execute(int attemptIndex) throws Exception;
    }

    interface RevisionSync {
        void syncRevision(long serverCurrentRevision) throws Exception;
    }

    static String sanitizeCode(String raw) {
        if (raw == null) return "";
        String trimmed = raw.trim();
        return trimmed.matches("[A-Z0-9_]{1,64}") ? trimmed : "";
    }

    static String sanitizeCorrelationId(String raw) {
        if (raw == null) return "";
        String trimmed = raw.trim();
        return trimmed.matches("[A-Za-z0-9._-]{1,64}") ? trimmed : "";
    }

    /** Matches backend employeeLookupRe: optional role prefix + MNV/username (including dots). */
    static boolean isValidEmployeeLookup(String raw) {
        if (raw == null) return false;
        return raw.trim().matches("(?:[A-Za-z0-9_-]{1,64}:)?[A-Za-z0-9._-]{1,64}");
    }

    /** Matches canonical employee_code returned by backend (including dots, no colon). */
    static boolean isValidCanonicalEmployee(String raw) {
        if (raw == null) return false;
        return raw.trim().matches("[A-Za-z0-9._-]{1,64}");
    }

    /**
     * Checks whether the authoritative server canonical employee_code is a valid
     * resolution for the requested lookup (exact match, role-prefix suffix match,
     * or valid canonical code from server after commit).
     */
    static boolean matchesResolvedEmployee(String requested, String canonical) {
        return requested != null && !requested.trim().isEmpty() && isValidCanonicalEmployee(canonical);
    }

    /** Validates pairing/re-pair server snapshot: positive loan_rev allowed, must be idle & clean. */
    static boolean validatePairingSnapshot(String deviceKey, JSONObject result) {
        if (deviceKey == null || result == null) return false;
        if (!deviceKey.equals(result.optString("device_key", ""))) return false;
        if (!result.optString("session", "").isEmpty()) return false;
        if (result.optBoolean("return_pending", false) || result.optInt("return_pending", 0) != 0) return false;
        if (!result.optString("conflict_session", "").isEmpty()) return false;
        if (!result.has("loan_rev") || result.optLong("loan_rev", -1L) < 0) return false;
        return result.optJSONArray("policy") != null;
    }

    /**
     * Parses backend JSON error body. Prefers structured {@code error_code}
     * and falls back cleanly to legacy {@code error}.
     */
    static ParsedError parseError(int status, String rawBody) {
        if (rawBody == null || rawBody.trim().isEmpty()) {
            return new ParsedError(status, "", -1L, -1L);
        }
        try {
            JSONObject obj = new JSONObject(rawBody);
            String code = sanitizeCode(obj.optString("error_code", ""));
            if (code.isEmpty()) {
                code = sanitizeCode(obj.optString("error", ""));
            }
            long currentRev = obj.has("current_loan_revision") ? obj.optLong("current_loan_revision", -1L) : -1L;
            long expectedRev = obj.has("expected_loan_revision") ? obj.optLong("expected_loan_revision", -1L) : -1L;
            return new ParsedError(status, code, currentRev, expectedRev, rawBody);
        } catch (Exception ignored) {
            return new ParsedError(status, "", -1L, -1L);
        }
    }

    /**
     * Clean operational Vietnamese copy for PDA UI.
     * Never exposes raw English error codes, HTTP status numbers, or internal terms.
     */
    static String userMessage(int status, String errorCode) {
        return userMessage(PHASE_BORROW, status, errorCode);
    }

    static String userMessage(String phase, int status, String errorCode) {
        String code = sanitizeCode(errorCode);
        String p = phase == null ? PHASE_BORROW : phase;
        if (PDA_ALREADY_BORROWED.equals(code)) {
            return "PDA đang ghi nhận phiên mượn của nhân viên khác trên hệ thống.";
        }
        if (LOAN_REVISION_CONFLICT.equals(code)) {
            return "Trạng thái PDA vừa được cập nhật, vui lòng thử lại.";
        }
        if (OFFLINE_CONFLICT_PENDING.equals(code)) {
            return "PDA đang có xung đột đồng bộ ngoại tuyến cần quản trị xử lý.";
        }
        if (PDA_DAMAGED.equals(code)) {
            return "PDA đang được đánh dấu hư hỏng / không khả dụng.";
        }
        if (PDA_DEPARTMENT_LENT_OUT.equals(code)) {
            return "Thiết bị đang cho bộ phận khác mượn. Liên hệ quản trị viên để trả về Khả dụng.";
        }
        if (EMPLOYEE_LIMIT_REACHED.equals(code)) {
            return "Mã nhân viên đang mượn PDA khác (đạt giới hạn thiết bị cùng lúc).";
        }
        if (APK_REMOVE_IN_PROGRESS.equals(code)) {
            return "PDA đang trong tiến trình gỡ ứng dụng từ quản trị.";
        }
        if (MAINTENANCE_IN_PROGRESS.equals(code)) {
            return "PDA đang trong chế độ bảo trì kỹ thuật.";
        }
        if (PDA_CREDENTIAL_REVOKED.equals(code)) {
            return "Thiết bị đã bị thu hồi quyền quản lý, cần quản trị cấp lại.";
        }
        if (DEVICE_AUTH_FAILED.equals(code) || DEVICE_CREDENTIAL_REQUIRED.equals(code) || status == 401) {
            return "Thông tin xác thực PDA không khớp máy chủ, vui lòng liên hệ quản trị.";
        }
        if (PDA_REAPPROVAL_PENDING.equals(code)) {
            return "PDA đang chờ quản trị duyệt lại trước khi mượn.";
        }
        if (RETURN_ACK_PENDING.equals(code) || RETURN_SESSION_MISMATCH.equals(code)) {
            return "PDA đang chờ xác nhận trả máy với máy chủ, vui lòng đồng bộ lại.";
        }
        if (OFFLINE_JOURNAL_PENDING.equals(code)) {
            return "PDA còn dữ liệu phiên ngoại tuyến chưa đồng bộ xong, vui lòng thử lại.";
        }
        if (COMMAND_CONDITION_REQUIRED.equals(code)) {
            return "Lệnh đồng bộ từ máy chủ chưa hoàn tất, vui lòng bấm Đồng bộ lại.";
        }
        if (SHIFT_REQUIRED.equals(code)) {
            return "Cần chọn Ca làm việc trước khi mượn PDA.";
        }
        if (SHIFT_BUSINESS_DATE_CHANGED.equals(code)) {
            return "Ngày nghiệp vụ đã thay đổi. Vui lòng xem lại và xác nhận Ca làm việc.";
        }
        if (SHIFT_ALREADY_ASSIGNED.equals(code)) {
            return "Nhân viên đã được gán Ca khác trong ngày. Đã cập nhật thông tin Ca hiện tại.";
        }
        if (SHIFT_TIME_UNVERIFIED.equals(code)) {
            return "Phiên này chưa xác minh được ngày nghiệp vụ. Liên hệ quản trị viên để xác nhận Ca.";
        }
        if (INVALID_SHIFT_CODE.equals(code)) {
            return "Ca làm việc không hợp lệ.";
        }
        if (INVALID_BUSINESS_DATE.equals(code)) {
            return "Ngày nghiệp vụ không hợp lệ.";
        }
        if (SESSION_MISMATCH.equals(code)) {
            return "Phiên làm việc đã thay đổi, vui lòng đồng bộ lại.";
        }
        if (INVALID_EMPLOYEE_CODE.equals(code) || (status == 400 && PHASE_BORROW.equals(p))) {
            return "Mã nhân viên hoặc tên đăng nhập không đúng định dạng.";
        }
        if (BORROW_RESPONSE_LOST.equals(code)) {
            return "Mất kết nối khi chờ xác nhận mượn, đã đối soát trạng thái PDA. Vui lòng thử lại.";
        }
        if (status == 403) {
            return "Thiết bị không có quyền thực hiện yêu cầu này.";
        }
        if (status == 404) {
            return "Mã nhân viên không hợp lệ hoặc đã ngừng hoạt động.";
        }
        if (status == 429) {
            return "Hệ thống đang giới hạn tần suất yêu cầu, vui lòng chờ giây lát rồi thử lại.";
        }
        if (status >= 500 && status < 600) {
            if (PHASE_PRE_SYNC.equals(p)) {
                return "Không thể đồng bộ trạng thái PDA do máy chủ tạm gián đoạn, vui lòng thử lại.";
            }
            return "Máy chủ đang tạm gián đoạn khi ghi nhận mượn PDA, vui lòng thử lại.";
        }
        if (status == 409) {
            if (PHASE_PRE_SYNC.equals(p)) {
                return "Không thể đồng bộ trạng thái PDA trước khi mượn, vui lòng thử lại.";
            }
            return "Không thể mượn PDA do trạng thái thiết bị chưa sẵn sàng, vui lòng đồng bộ lại.";
        }
        if (PHASE_PRE_SYNC.equals(p)) {
            return "Không thể đồng bộ trạng thái PDA trước khi mượn, vui lòng thử lại.";
        }
        return "Hệ thống chưa chấp nhận yêu cầu, vui lòng thử lại.";
    }

    /**
     * Redacted local diagnostic detail: only HTTP status, error_code, and loan_revision.
     * Never includes tokens, secrets, PINs, or employee codes.
     */
    static String formatDiagnostic(int status, String errorCode, long loanRevision) {
        String code = sanitizeCode(errorCode);
        if (code.isEmpty()) code = "UNKNOWN";
        return "http=" + status + ";code=" + code + ";rev=" + loanRevision;
    }

    /**
     * Full redacted operational diagnostic including phase, HTTP status,
     * error_code, sanitized correlation ID, loan_revision and recovery outcome.
     * Never includes tokens, OTPs, secrets, raw employee codes, or PII.
     */
    static String formatDiagnostic(String phase, int status, String errorCode,
                                   String correlationId, long loanRevision, String recovery) {
        String p = (phase == null || !phase.matches("[a-z0-9_]{1,32}")) ? "unknown" : phase;
        String code = sanitizeCode(errorCode);
        if (code.isEmpty()) code = "UNKNOWN";
        String cid = sanitizeCorrelationId(correlationId);
        if (cid.isEmpty()) cid = "none";
        String rec = (recovery == null || !recovery.matches("[a-z0-9_]{1,32}")) ? "none" : recovery;
        return "phase=" + p + ";http=" + status + ";code=" + code
                + ";cid=" + cid + ";rev=" + loanRevision + ";recovery=" + rec;
    }

    /**
     * Sanitized V2 command diagnostic: operation, stage, command_type, state,
     * HTTP status, error_code, correlation ID, revision, session presence
     * (present/empty/missing — never raw session ID), and recovery outcome.
     */
    static String formatCommandDiagnostic(
            String operation,
            String stage,
            String commandType,
            String state,
            int status,
            String errorCode,
            String correlationId,
            long revision,
            String sessionPresence,
            String recovery) {
        String op = (operation == null || !operation.matches("[a-z0-9_-]{1,32}")) ? "command-ack" : operation;
        String stg = (stage == null || !stage.matches("[A-Z0-9_]{1,16}")) ? "UNKNOWN" : stage;
        String type = (commandType == null || !commandType.matches("[A-Z0-9_]{1,32}")) ? "UNKNOWN" : commandType;
        String st = (state == null || !state.matches("[A-Z0-9_]{1,32}")) ? "UNKNOWN" : state;
        String code = sanitizeCode(errorCode);
        if (code.isEmpty()) code = "UNKNOWN";
        String cid = sanitizeCorrelationId(correlationId);
        if (cid.isEmpty()) cid = "none";
        String sess = ("present".equals(sessionPresence) || "empty".equals(sessionPresence) || "missing".equals(sessionPresence))
                ? sessionPresence : "missing";
        String rec = (recovery == null || !recovery.matches("[a-z0-9_]{1,32}")) ? "none" : recovery;
        return "op=" + op + ";stage=" + stg + ";type=" + type + ";state=" + st
                + ";http=" + status + ";code=" + code + ";cid=" + cid
                + ";rev=" + revision + ";session=" + sess + ";recovery=" + rec;
    }

    enum LostResponseOutcome {
        COMMITTED_SAME_EMPLOYEE,
        COMMITTED_OTHER_EMPLOYEE,
        NOT_COMMITTED
    }

    /**
     * Reconciles authoritative post-sync state after a lost HTTP response to POST /borrow.
     * Prevents creating duplicate loans or overwriting another borrower's active loan.
     */
    static LostResponseOutcome classifyLostBorrowReconcile(
            String requestedEmployee,
            long expectedRevision,
            boolean activeAfterSync,
            String activeEmployeeAfterSync,
            long loanRevAfterSync) {
        if (!activeAfterSync || activeEmployeeAfterSync == null || activeEmployeeAfterSync.trim().isEmpty()) {
            return LostResponseOutcome.NOT_COMMITTED;
        }
        String req = requestedEmployee == null ? "" : requestedEmployee.trim();
        String act = activeEmployeeAfterSync.trim();
        int colon = req.indexOf(':');
        String reqSuffix = colon >= 0 ? req.substring(colon + 1) : req;
        boolean same = req.equalsIgnoreCase(act) || reqSuffix.equalsIgnoreCase(act);
        if (same && loanRevAfterSync > expectedRevision) {
            return LostResponseOutcome.COMMITTED_SAME_EMPLOYEE;
        }
        return LostResponseOutcome.COMMITTED_OTHER_EMPLOYEE;
    }

    static boolean isRevisionConflict(int status, String errorCode) {
        return status == 409 && LOAN_REVISION_CONFLICT.equals(sanitizeCode(errorCode));
    }

    /**
     * Executes a borrow attempt and, on LOAN_REVISION_CONFLICT, synchronizes
     * state/revision once and retries at most {@link #MAX_REVISION_RETRIES} time.
     */
    static <T> T executeWithRevisionRetry(BorrowAttempt<T> attempt, RevisionSync sync) throws Exception {
        int retries = 0;
        while (true) {
            try {
                return attempt.execute(retries);
            } catch (ManagedRelay.Rejected rejected) {
                if (retries >= MAX_REVISION_RETRIES || !isRevisionConflict(rejected.status, rejected.code)) {
                    throw rejected;
                }
                retries++;
                if (sync != null) {
                    sync.syncRevision(rejected.currentLoanRevision);
                }
            }
        }
    }
}
