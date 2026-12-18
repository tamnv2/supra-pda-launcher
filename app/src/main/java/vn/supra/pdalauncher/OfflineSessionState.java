package vn.supra.pdalauncher;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import javax.crypto.SecretKey;

/**
 * Device-bound offline session state machine.
 * Callers must persist every transition atomically before reporting success.
 * This is deliberately independent of Android UI and transport.
 */
final class OfflineSessionState {
    static final long LOCK_MS = 300_000L;
    static final int MAX_FAILURES = 3;
    final String deviceKey, employee, challenge, session;
    final int failures;
    final long blockedUntil, lastElapsed;

    OfflineSessionState(String deviceKey, String employee, String challenge, String session,
                        int failures, long blockedUntil, long lastElapsed) {
        this.deviceKey = deviceKey;
        this.employee = employee;
        this.challenge = challenge;
        this.session = session;
        this.failures = failures;
        this.blockedUntil = blockedUntil;
        this.lastElapsed = lastElapsed;
    }
    static OfflineSessionState empty(String deviceKey) {
        if (deviceKey == null || !deviceKey.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Invalid device");
        return new OfflineSessionState(deviceKey,"","","",0,0,0);
    }
    boolean active() { return !session.isEmpty(); }
    OfflineSessionState observe(long elapsed) {
        if (elapsed < 0) throw new IllegalArgumentException("Invalid elapsed time");
        // On an observed reboot, preserve the full lockout duration rather
        // than allowing a wall-clock change to reset the failure counter.
        long block = blockedUntil;
        if (elapsed < lastElapsed && failures >= MAX_FAILURES) block = elapsed + LOCK_MS;
        if (failures >= MAX_FAILURES && elapsed >= block)
            return new OfflineSessionState(deviceKey,employee,challenge,session,0,0,elapsed);
        return new OfflineSessionState(deviceKey,employee,challenge,session,failures,block,elapsed);
    }
    OfflineSessionState request(String code, long elapsed) {
        OfflineSessionState s = observe(elapsed);
        if (s.active() || s.failures >= MAX_FAILURES) return s;
        if (code == null || !code.matches("[A-Za-z0-9._-]{1,64}"))
            throw new IllegalArgumentException("Invalid employee");
        return new OfflineSessionState(deviceKey,code,OfflineUnlockCode.newChallenge(),"",
                s.failures,0,elapsed);
    }
    OfflineSessionState verify(SecretKey key, String supplied, long elapsed)
            throws GeneralSecurityException {
        OfflineSessionState s = observe(elapsed);
        if (s.active() || s.challenge.isEmpty() || s.failures >= MAX_FAILURES) return s;
        String expected = OfflineUnlockCode.response(key,deviceKey,s.challenge,s.employee);
        boolean valid = supplied != null && supplied.matches("[0-9]{8}") &&
                MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                        supplied.getBytes(StandardCharsets.US_ASCII));
        if (!valid) {
            int failed=s.failures+1;
            return new OfflineSessionState(deviceKey,s.employee,s.challenge,"",failed,
                    failed >= MAX_FAILURES ? elapsed+LOCK_MS : 0,elapsed);
        }
        // The challenge is consumed and the provisional session identifier
        // is stored in the same transition; no wall-clock expiry.
        return new OfflineSessionState(deviceKey,s.employee,"",
                "offline:"+s.challenge,0,0,elapsed);
    }
    OfflineSessionState returned(String verifiedSessionId, long elapsed) {
        OfflineSessionState s=observe(elapsed);
        if (!s.active() || !s.session.equals(verifiedSessionId)) return s;
        return new OfflineSessionState(deviceKey,"","","",0,0,elapsed);
    }
}
