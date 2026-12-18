package vn.supra.pdalauncher;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * Offline challenge-response protocol v1, shared with PDA Manager.
 * This primitive does not authorize a session by itself. The caller must
 * enforce enrollment, persistent challenge consumption, rate limits,
 * local approved-app policy and employee/session binding atomically.
 */
final class OfflineUnlockCode {
    private static final SecureRandom RANDOM = new SecureRandom();
    private OfflineUnlockCode() {}

    static String newChallenge() {
        StringBuilder s = new StringBuilder(16);
        for (int i = 0; i < 16; i++) s.append(RANDOM.nextInt(10));
        return s.toString();
    }

    static String response(byte[] deviceSecret, String deviceKey,
                           String challenge, String employeeCode)
            throws GeneralSecurityException {
        if (deviceSecret == null || deviceSecret.length != 32)
            throw new IllegalArgumentException("Invalid device secret");
        return response(new SecretKeySpec(deviceSecret, "HmacSHA256"), deviceKey, challenge, employeeCode);
    }

    static String response(SecretKey deviceSecret, String deviceKey, String challenge,
                           String employeeCode) throws GeneralSecurityException {
        if (deviceSecret == null || deviceKey == null || !deviceKey.matches("[0-9a-f]{64}") ||
                challenge == null || !challenge.matches("[0-9]{16}") ||
                employeeCode == null || !employeeCode.matches("[A-Za-z0-9._-]{1,64}"))
            throw new IllegalArgumentException("Invalid unlock input");
        String message = "SUPRA-PDA-UNLOCK-V1\n" + deviceKey + "\n" + challenge +
                "\n" + employeeCode;
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(deviceSecret);
        byte[] hash = mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        long value = 0;
        for (int i = 0; i < 8; i++) value = ((value * 256) + (hash[i] & 255)) % 100000000L;
        return String.format(Locale.ROOT, "%08d", value);
    }

    static boolean matches(byte[] deviceSecret, String deviceKey,
                           String challenge, String employeeCode, String supplied)
            throws GeneralSecurityException {
        if (supplied == null || !supplied.matches("[0-9]{8}")) return false;
        return MessageDigest.isEqual(
                response(deviceSecret, deviceKey, challenge, employeeCode).getBytes(StandardCharsets.US_ASCII),
                supplied.getBytes(StandardCharsets.US_ASCII));
    }
}
