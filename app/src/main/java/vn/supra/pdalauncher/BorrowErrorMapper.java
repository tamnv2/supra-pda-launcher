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
    static final String EMPLOYEE_LIMIT_REACHED = "EMPLOYEE_LIMIT_REACHED";
    static final String APK_REMOVE_IN_PROGRESS = "APK_REMOVE_IN_PROGRESS";
    static final String MAINTENANCE_IN_PROGRESS = "MAINTENANCE_IN_PROGRESS";

    static final int MAX_REVISION_RETRIES = 1;

    private BorrowErrorMapper() {}

    static final class ParsedError {
        final int status;
        final String errorCode;
        final long currentLoanRevision;
        final long expectedLoanRevision;

        ParsedError(int status, String errorCode, long currentLoanRevision, long expectedLoanRevision) {
            this.status = status;
            this.errorCode = errorCode == null ? "" : errorCode;
            this.currentLoanRevision = currentLoanRevision;
            this.expectedLoanRevision = expectedLoanRevision;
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
            return new ParsedError(status, code, currentRev, expectedRev);
        } catch (Exception ignored) {
            return new ParsedError(status, "", -1L, -1L);
        }
    }

    /**
     * Clean operational Vietnamese copy for PDA UI.
     * Never exposes raw English error codes, HTTP status numbers, or internal terms.
     */
    static String userMessage(int status, String errorCode) {
        String code = sanitizeCode(errorCode);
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
        if (EMPLOYEE_LIMIT_REACHED.equals(code)) {
            return "Mã nhân viên đang mượn PDA khác (đạt giới hạn thiết bị cùng lúc).";
        }
        if (APK_REMOVE_IN_PROGRESS.equals(code)) {
            return "PDA đang trong tiến trình gỡ ứng dụng từ quản trị.";
        }
        if (MAINTENANCE_IN_PROGRESS.equals(code)) {
            return "PDA đang trong chế độ bảo trì kỹ thuật.";
        }
        if (status == 404) {
            return "Mã nhân viên không hợp lệ hoặc đã ngừng hoạt động.";
        }
        if (status == 409) {
            return "Không thể mượn PDA do trạng thái thiết bị chưa sẵn sàng, vui lòng đồng bộ lại.";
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
