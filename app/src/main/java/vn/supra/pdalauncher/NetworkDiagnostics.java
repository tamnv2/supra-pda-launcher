package vn.supra.pdalauncher;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.util.HashMap;
import java.util.Map;
import javax.net.ssl.SSLException;

/**
 * Pure-Java network failure classifier and monotonic event rate limiter.
 * Never logs tokens, OTPs, identities, notice contents, or raw exception messages.
 */
final class NetworkDiagnostics {
    static final String KIND_DNS = "dns";
    static final String KIND_TIMEOUT = "timeout";
    static final String KIND_CONNECT = "connect";
    static final String KIND_TLS_SKEW = "tls_skew_suspected";
    static final String KIND_TLS_OTHER = "tls_other";
    static final String KIND_HTTP = "http";
    static final String KIND_UNKNOWN = "unknown";

    private NetworkDiagnostics() {}

    static final class FailureInfo {
        final String kind;
        final int httpStatus;
        final boolean certTimeError;

        FailureInfo(String kind, int httpStatus, boolean certTimeError) {
            this.kind = kind;
            this.httpStatus = httpStatus;
            this.certTimeError = certTimeError;
        }

        boolean isTls() {
            return KIND_TLS_SKEW.equals(kind) || KIND_TLS_OTHER.equals(kind);
        }

        String formatTag(String trigger, int versionCode) {
            StringBuilder sb = new StringBuilder();
            sb.append("kind=").append(kind);
            if (httpStatus > 0) sb.append(";http=").append(httpStatus);
            if (trigger != null && trigger.matches("[A-Za-z0-9_.-]{1,32}")) {
                sb.append(";trigger=").append(trigger);
            }
            if (versionCode > 0) sb.append(";ver=").append(versionCode);
            return sb.toString();
        }
    }

    static FailureInfo classifyFailure(Throwable error, long wallTimeMs) {
        Throwable cursor = error;
        boolean sawTls = false;
        boolean sawCertTime = false;
        boolean sawTimeout = false;
        boolean sawDns = false;
        boolean sawConnect = false;
        for (int depth = 0; cursor != null && depth < 8; depth++) {
            if (cursor instanceof CertificateExpiredException
                    || cursor instanceof CertificateNotYetValidException) {
                sawTls = true;
                sawCertTime = true;
            } else if (cursor instanceof SSLException || cursor instanceof CertificateException) {
                sawTls = true;
            } else if (cursor instanceof SocketTimeoutException) {
                sawTimeout = true;
            } else if (cursor instanceof UnknownHostException) {
                sawDns = true;
            } else if (cursor instanceof ConnectException || cursor instanceof NoRouteToHostException) {
                sawConnect = true;
            }
            cursor = cursor.getCause();
        }
        if (sawTls) {
            boolean skew = sawCertTime || !TrustedServerClock.isValidEpochMs(wallTimeMs);
            return new FailureInfo(skew ? KIND_TLS_SKEW : KIND_TLS_OTHER, 0, sawCertTime);
        }
        if (sawTimeout) return new FailureInfo(KIND_TIMEOUT, 0, false);
        if (sawDns) return new FailureInfo(KIND_DNS, 0, false);
        if (sawConnect) return new FailureInfo(KIND_CONNECT, 0, false);
        return new FailureInfo(KIND_UNKNOWN, 0, false);
    }

    static FailureInfo classifyHttp(int statusCode) {
        return new FailureInfo(KIND_HTTP, Math.max(0, statusCode), false);
    }

    /** True only on genuine transition from untrusted/skewed clock to trusted/verified clock. */
    static boolean shouldWakeAfterClockRecovery(boolean previouslyTrusted, boolean nowTrusted) {
        return !previouslyTrusted && nowTrusted;
    }

    /** Bounded per-key monotonic rate limiter to avoid log spam during retry loops. */
    static final class RateLimiter {
        private final long minIntervalMs;
        private final int maxKeys;
        private final Map<String, Long> lastSeen = new HashMap<>();

        RateLimiter(long minIntervalMs, int maxKeys) {
            this.minIntervalMs = Math.max(0L, minIntervalMs);
            this.maxKeys = Math.max(4, maxKeys);
        }

        synchronized boolean allow(String key, long elapsedMs) {
            String safeKey = key == null ? "" : key;
            Long prev = lastSeen.get(safeKey);
            if (prev != null && elapsedMs >= prev && (elapsedMs - prev) < minIntervalMs) {
                return false;
            }
            if (lastSeen.size() >= maxKeys && !lastSeen.containsKey(safeKey)) {
                lastSeen.clear();
            }
            lastSeen.put(safeKey, elapsedMs);
            return true;
        }

        synchronized void reset() {
            lastSeen.clear();
        }
    }
}
