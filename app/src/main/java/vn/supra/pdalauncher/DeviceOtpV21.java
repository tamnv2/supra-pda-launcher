package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyProtection;
import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/**
 * V2.1 L6 per-device offline OTP provisioning, key lifecycle, Device TOTP,
 * and CLOCK_UNTRUSTED 4-to-6 recovery. Additive to AdminOtp and OfflineUnlockCode.
 */
final class DeviceOtpV21 {
    interface Transport { JSONObject call(String action, JSONObject body) throws Exception; }

    enum Purpose {
        EXIT_SESSION,
        ADMIN
    }

    enum KeyState {
        NONE, PENDING, PROVISIONED, ACTIVE, RETIRING, REVOKED;

        static KeyState parse(String raw) {
            if (raw == null) return NONE;
            String normalized = raw.trim().toUpperCase(Locale.ROOT);
            for (KeyState s : values()) {
                if (s.name().equals(normalized)) return s;
            }
            return NONE;
        }

        boolean canVerify() {
            return this == ACTIVE || this == RETIRING;
        }

        boolean canTransitionTo(KeyState next) {
            if (next == null) return false;
            if (this == next) return true;
            switch (this) {
                case NONE:
                    return next == PENDING || next == PROVISIONED || next == ACTIVE;
                case PENDING:
                    return next == PROVISIONED || next == ACTIVE || next == REVOKED;
                case PROVISIONED:
                    return next == ACTIVE || next == REVOKED;
                case ACTIVE:
                    return next == RETIRING || next == REVOKED;
                case RETIRING:
                    return next == REVOKED;
                case REVOKED:
                default:
                    return false;
            }
        }
    }

    private static final String PREF = "managed_device_otp_v21";
    private static final String ALIAS = "supra_device_otp_v21_";
    static final long STEP_MS = 30_000L;
    static final long WINDOW_STEPS = 2L;
    private static final long LOCK_MS = 300_000L;
    private static final long MAX_ANCHOR_MS = 7L * 24L * 60L * 60L * 1000L;

    private DeviceOtpV21() {}

    // ---- Pure V2.1 cryptographic primitives (JVM unit-testable) ----

    static long stepForTimeMs(long trustedTimeMs) {
        return Math.floorDiv(trustedTimeMs, STEP_MS);
    }

    private static String dynamicTruncate6(byte[] hmac) {
        int offset = hmac[hmac.length - 1] & 0x0f;
        int binary = ((hmac[offset] & 0x7f) << 24)
                | ((hmac[offset + 1] & 0xff) << 16)
                | ((hmac[offset + 2] & 0xff) << 8)
                | (hmac[offset + 3] & 0xff);
        return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
    }

    static String deviceTotp(byte[] rawKey32, String deviceKey, long otpKeyVersion, long step)
            throws GeneralSecurityException {
        if (rawKey32 == null || rawKey32.length != 32) {
            throw new IllegalArgumentException("Invalid device OTP key length");
        }
        return deviceTotp(new SecretKeySpec(rawKey32, "HmacSHA256"), deviceKey, otpKeyVersion, step);
    }

    static String deviceTotp(SecretKey key, String deviceKey, long otpKeyVersion, long step)
            throws GeneralSecurityException {
        if (key == null || deviceKey == null || !deviceKey.matches("[0-9a-f]{64}") || otpKeyVersion < 1 || step < 0) {
            throw new IllegalArgumentException("Invalid V2.1 TOTP input");
        }
        byte[] prefix = ("SUPRA-PDA-OTP-V21-TOTP\n" + deviceKey + "\n" + otpKeyVersion + "\n")
                .getBytes(StandardCharsets.UTF_8);
        byte[] counter = ByteBuffer.allocate(8).putLong(step).array();
        byte[] message = new byte[prefix.length + 8];
        System.arraycopy(prefix, 0, message, 0, prefix.length);
        System.arraycopy(counter, 0, message, prefix.length, 8);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return dynamicTruncate6(mac.doFinal(message));
    }

    static String recovery4To6(byte[] rawKey32, String deviceKey, String serial, long otpKeyVersion, String challenge4)
            throws GeneralSecurityException {
        if (rawKey32 == null || rawKey32.length != 32) {
            throw new IllegalArgumentException("Invalid device OTP key length");
        }
        return recovery4To6(new SecretKeySpec(rawKey32, "HmacSHA256"), deviceKey, serial, otpKeyVersion, challenge4);
    }

    static String recovery4To6(SecretKey key, String deviceKey, String serial, long otpKeyVersion, String challenge4)
            throws GeneralSecurityException {
        if (key == null || deviceKey == null || !deviceKey.matches("[0-9a-f]{64}")
                || serial == null || serial.trim().isEmpty()
                || otpKeyVersion < 1
                || challenge4 == null || !challenge4.matches("[0-9]{4}")) {
            throw new IllegalArgumentException("Invalid V2.1 recovery input");
        }
        byte[] message = ("SUPRA-PDA-OTP-V21-REC4\n" + deviceKey + "\n" + serial + "\n" + otpKeyVersion + "\n" + challenge4)
                .getBytes(StandardCharsets.UTF_8);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return dynamicTruncate6(mac.doFinal(message));
    }

    /**
     * V2.2 purpose-bound 4-to-6 offline recovery:
     * HMAC-SHA256(device_otp_key, "SUPRA-PDA-OTP-V22-REC4P\n<purpose>\n<device_key>\n<serial>\n<otp_key_version>\n<challenge4>")
     */
    static String recoveryPurpose4To6(byte[] rawKey32, Purpose purpose, String deviceKey, String serial, long otpKeyVersion, String challenge4)
            throws GeneralSecurityException {
        if (rawKey32 == null || rawKey32.length != 32) {
            throw new IllegalArgumentException("Invalid device OTP key length");
        }
        return recoveryPurpose4To6(new SecretKeySpec(rawKey32, "HmacSHA256"), purpose, deviceKey, serial, otpKeyVersion, challenge4);
    }

    static String recoveryPurpose4To6(SecretKey key, Purpose purpose, String deviceKey, String serial, long otpKeyVersion, String challenge4)
            throws GeneralSecurityException {
        if (key == null || purpose == null || deviceKey == null || !deviceKey.matches("[0-9a-f]{64}")
                || serial == null || serial.trim().isEmpty()
                || otpKeyVersion < 1
                || challenge4 == null || !challenge4.matches("[0-9]{4}")) {
            throw new IllegalArgumentException("Invalid V2.2 purpose recovery input");
        }
        byte[] message = ("SUPRA-PDA-OTP-V22-REC4P\n" + purpose.name() + "\n" + deviceKey + "\n" + serial.trim() + "\n" + otpKeyVersion + "\n" + challenge4)
                .getBytes(StandardCharsets.UTF_8);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return dynamicTruncate6(mac.doFinal(message));
    }

    /** Returns matched step (>= 0) within currentStep +/- 2 strictly > lastStep, or -1 if rejected. */
    static long verifyTotpWindow(
            SecretKey key,
            String deviceKey,
            long otpKeyVersion,
            long trustedTimeMs,
            long lastStep,
            String supplied) throws GeneralSecurityException {
        if (supplied == null || !supplied.matches("[0-9]{6}")) return -1L;
        long currentStep = stepForTimeMs(trustedTimeMs);
        long start = Math.max(0L, currentStep - WINDOW_STEPS);
        long end = currentStep + WINDOW_STEPS;
        for (long candidate = start; candidate <= end; candidate++) {
            if (candidate <= lastStep) continue;
            if (constantTimeEquals(deviceTotp(key, deviceKey, otpKeyVersion, candidate), supplied)) {
                return candidate;
            }
        }
        return -1L;
    }

    static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.US_ASCII),
                b.getBytes(StandardCharsets.US_ASCII));
    }

    /** Pure decision helper for whether sync should invoke otp-provision. */
    static boolean shouldRequestProvision(long localVersion, KeyState localState, long serverVersion, KeyState serverState) {
        if (localVersion <= 0 || localState == KeyState.NONE || localState == KeyState.REVOKED) return true;
        if (serverVersion > localVersion) return true;
        if (serverState == KeyState.PENDING || serverState == KeyState.PROVISIONED) return true;
        return false;
    }

    // ---- Android persistence & zero-touch provisioning ----

    private static SharedPreferences prefs(Context c) {
        return c.getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    private static int boot(Context c) {
        return Settings.Global.getInt(c.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
    }

    private static KeyStore ks() throws Exception {
        KeyStore k = KeyStore.getInstance("AndroidKeyStore");
        k.load(null);
        return k;
    }

    static long version(Context c) {
        return prefs(c).getLong("version", 0L);
    }

    static KeyState state(Context c) {
        return KeyState.parse(prefs(c).getString("state", KeyState.NONE.name()));
    }

    static boolean available(Context c) {
        return version(c) > 0 && state(c).canVerify();
    }

    static synchronized void clearForDeletion(Context c) throws Exception {
        SharedPreferences p = prefs(c);
        long ver = p.getLong("version", 0L);
        long prev = p.getLong("retiring_version", 0L);
        KeyStore k = ks();
        if (ver > 0) try { k.deleteEntry(ALIAS + ver); } catch (Exception ignored) {}
        if (prev > 0) try { k.deleteEntry(ALIAS + prev); } catch (Exception ignored) {}
        if (!p.edit().clear().commit()) throw new IllegalStateException("Device OTP cleanup failed");
    }

    static synchronized void observeClock(Context c, JSONObject remote) {
        if (remote == null) return;
        long epoch = TrustedServerClock.extractServerEpochMs(remote);
        int b = boot(c);
        if (epoch > 0L && b >= 0) {
            prefs(c).edit()
                    .putLong("anchor", epoch)
                    .putLong("anchor_elapsed", SystemClock.elapsedRealtime())
                    .putInt("anchor_boot", b)
                    .commit();
        }
    }

    static Long trustedTimeMs(Context c) {
        SharedPreferences p = prefs(c);
        int b = boot(c);
        long delta = SystemClock.elapsedRealtime() - p.getLong("anchor_elapsed", -1L);
        long epoch = p.getLong("anchor", 0L);
        if (b < 0 || p.getInt("anchor_boot", -2) != b || epoch <= 0 || delta < 0 || delta > MAX_ANCHOR_MS) {
            return null;
        }
        return epoch + delta;
    }

    private static SecretKey loadKey(long version) throws Exception {
        SecretKey k = (SecretKey) ks().getKey(ALIAS + version, null);
        if (k == null) throw new IllegalStateException("Device OTP key missing");
        return k;
    }

    static SecretKey loadKeyForVerifier(long version) throws Exception {
        return loadKey(version);
    }

    private static void storeProvisionedKey(Context c, long nextVersion, byte[] rawKey32, KeyState nextState, boolean needsAck)
            throws Exception {
        if (nextVersion < 1 || rawKey32 == null || rawKey32.length != 32) {
            throw new IllegalArgumentException("Invalid provisioned OTP key");
        }
        SharedPreferences p = prefs(c);
        long oldVersion = p.getLong("version", 0L);
        KeyStore k = ks();
        try {
            k.setEntry(ALIAS + nextVersion,
                    new KeyStore.SecretKeyEntry(new SecretKeySpec(rawKey32, "HmacSHA256")),
                    new KeyProtection.Builder(KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .build());
            SharedPreferences.Editor edit = p.edit()
                    .putLong("version", nextVersion)
                    .putString("state", nextState.name())
                    .putLong("pending_ack_version", needsAck ? nextVersion : 0L)
                    .remove("last_step")
                    .remove("challenge")
                    .remove("challenge_session")
                    .remove("used_challenges")
                    .remove("challenge_exit")
                    .remove("challenge_session_exit")
                    .remove("challenge_key_ver_exit")
                    .remove("used_challenges_exit")
                    .remove("challenge_admin")
                    .remove("challenge_session_admin")
                    .remove("challenge_key_ver_admin")
                    .remove("used_challenges_admin");
            if (oldVersion > 0 && oldVersion != nextVersion) {
                edit.putLong("retiring_version", oldVersion);
            }
            if (!edit.commit()) throw new IllegalStateException("Device OTP metadata persist failed");
        } finally {
            Arrays.fill(rawKey32, (byte) 0);
        }
    }

    private static void finalizeActive(Context c, long version) throws Exception {
        SharedPreferences p = prefs(c);
        long retiring = p.getLong("retiring_version", 0L);
        if (!p.edit()
                .putLong("version", version)
                .putString("state", KeyState.ACTIVE.name())
                .putLong("pending_ack_version", 0L)
                .remove("retiring_version")
                .commit()) {
            throw new IllegalStateException("Device OTP active persist failed");
        }
        if (retiring > 0 && retiring != version) {
            try { ks().deleteEntry(ALIAS + retiring); } catch (Exception ignored) {}
        }
    }

    /** Zero-touch provisioning and ACK reconciliation during authenticated sync. */
    static synchronized void syncProvisioning(Context c, JSONObject serverSync, Transport transport) throws Exception {
        if (serverSync == null || transport == null || !OfflineSessionJournal.enrolled(c)) return;
        observeClock(c, serverSync);
        String syncSerial = serverSync.optString("serial", "").trim();
        if (!syncSerial.isEmpty()) {
            prefs(c).edit().putString("server_serial", syncSerial).commit();
        }
        String deviceKey = OfflineSessionJournal.current(c).deviceKey;
        SharedPreferences p = prefs(c);
        long localVersion = p.getLong("version", 0L);
        KeyState localState = KeyState.parse(p.getString("state", KeyState.NONE.name()));
        long pendingAck = p.getLong("pending_ack_version", 0L);

        long serverVersion = serverSync.optLong("otp_key_version", 0L);
        KeyState serverState = KeyState.parse(serverSync.optString("otp_key_state", "NONE"));

        if (serverState == KeyState.REVOKED && serverVersion == localVersion && localVersion > 0) {
            try { ks().deleteEntry(ALIAS + localVersion); } catch (Exception ignored) {}
            p.edit().putString("state", KeyState.REVOKED.name()).putLong("pending_ack_version", 0L).commit();
            localState = KeyState.REVOKED;
            pendingAck = 0L;
        }

        if (pendingAck > 0) {
            JSONObject ackResp = transport.call("otp-provision-ack", new JSONObject().put("otp_key_version", pendingAck));
            observeClock(c, ackResp);
            if (ackResp.optBoolean("ok", false) && ackResp.optLong("otp_key_version", 0L) == pendingAck) {
                finalizeActive(c, pendingAck);
                localVersion = pendingAck;
                localState = KeyState.ACTIVE;
            }
        }

        if (!shouldRequestProvision(localVersion, localState, serverVersion, serverState)) {
            return;
        }

        JSONObject provReq = new JSONObject().put("current_version", localVersion);
        JSONObject provResp = transport.call("otp-provision", provReq);
        observeClock(c, provResp);
        if (!deviceKey.equals(provResp.optString("device_key", ""))) {
            throw new IllegalStateException("OTP provision device mismatch");
        }
        String provSerial = provResp.optString("serial", "").trim();
        if (!provSerial.isEmpty()) {
            p.edit().putString("server_serial", provSerial).commit();
        }
        long nextVer = provResp.optLong("otp_key_version", 0L);
        if (nextVer < 1) return;
        KeyState respState = KeyState.parse(provResp.optString("state", "PROVISIONED"));

        if (provResp.optBoolean("already_active", false) && nextVer == localVersion && ks().containsAlias(ALIAS + nextVer)) {
            finalizeActive(c, nextVer);
            return;
        }

        String hex = provResp.optString("device_otp_key_hex", "");
        if (hex.isEmpty()) return;
        byte[] raw = ManagedApps.unhex(hex);
        boolean needsAck = respState != KeyState.ACTIVE;
        storeProvisionedKey(c, nextVer, raw, needsAck ? KeyState.PROVISIONED : KeyState.ACTIVE, needsAck);

        if (needsAck) {
            JSONObject ackResp = transport.call("otp-provision-ack", new JSONObject().put("otp_key_version", nextVer));
            observeClock(c, ackResp);
            if (ackResp.optBoolean("ok", false) && ackResp.optLong("otp_key_version", 0L) == nextVer) {
                finalizeActive(c, nextVer);
            }
        } else {
            finalizeActive(c, nextVer);
        }
    }

    private static String currentSessionId(Context c) {
        try {
            OfflineSessionState s = OfflineSessionJournal.current(c);
            return s.active() ? s.session : "";
        } catch (Exception e) {
            return "";
        }
    }

    static String resolveCanonicalSerial(String serverSerial, DeviceIdentifier.Result id) {
        if (serverSerial != null && !serverSerial.trim().isEmpty()) {
            return serverSerial.trim();
        }
        if (id != null && id.serialNormalized != null && !id.serialNormalized.trim().isEmpty()) {
            return id.serialNormalized.trim();
        }
        if (id != null && id.value != null && !id.value.trim().isEmpty()) {
            String raw = id.value.trim();
            if ("ANDROID_ID".equalsIgnoreCase(id.source) && raw.matches("[A-Fa-f0-9]{4,32}")) {
                return "ID:" + raw.toUpperCase(Locale.ROOT);
            }
            return raw;
        }
        return "";
    }

    static String deviceSerial(Context c) {
        String serverSerial = prefs(c).getString("server_serial", "");
        return resolveCanonicalSerial(serverSerial, DeviceIdentifier.resolve(c));
    }

    /** Session-bound 4-digit recovery challenge; retained on reopen in same session, cleared on session change. */
    static synchronized String recoveryChallenge(Context c) throws Exception {
        if (!available(c)) throw new IllegalStateException("Device OTP unavailable");
        SharedPreferences p = prefs(c);
        String session = currentSessionId(c);
        String current = p.getString("challenge", "");
        String boundSession = p.getString("challenge_session", "");
        long elapsed = SystemClock.elapsedRealtime();
        int b = boot(c);

        if (!session.equals(boundSession)) {
            p.edit().remove("challenge").remove("challenge_session").commit();
            current = "";
        }
        if (current.matches("[0-9]{4}")
                && session.equals(boundSession)
                && p.getInt("challenge_boot", -2) == b
                && elapsed >= p.getLong("challenge_elapsed", -1L)
                && elapsed - p.getLong("challenge_elapsed", -1L) <= LOCK_MS) {
            return current;
        }

        BitSet used = BitSet.valueOf(android.util.Base64.decode(p.getString("used_challenges", ""), android.util.Base64.NO_WRAP));
        if (used.cardinality() >= 10_000) {
            throw new IllegalStateException("Recovery challenges exhausted; rotate device OTP key");
        }
        int start = new SecureRandom().nextInt(10_000);
        int index = used.nextClearBit(start);
        if (index >= 10_000) index = used.nextClearBit(0);
        used.set(index);
        String challenge = String.format(Locale.ROOT, "%04d", index);
        if (!p.edit()
                .putString("used_challenges", android.util.Base64.encodeToString(used.toByteArray(), android.util.Base64.NO_WRAP))
                .putString("challenge", challenge)
                .putString("challenge_session", session)
                .putLong("challenge_elapsed", elapsed)
                .putInt("challenge_boot", b)
                .commit()) {
            throw new IllegalStateException("Device OTP challenge persist failed");
        }
        return challenge;
    }

    static synchronized boolean verify(Context c, String supplied, boolean recoveryMode) throws Exception {
        if (!available(c) || supplied == null || !supplied.matches("[0-9]{6}")) return false;
        SharedPreferences p = prefs(c);
        long elapsed = SystemClock.elapsedRealtime();
        int b = boot(c);
        int failures = p.getInt("failures", 0);
        long blocked = p.getLong("blocked", 0L);

        // Reboot rearms a full 5-minute lock when already locked.
        if (failures >= 3 && (p.getInt("failure_boot", -2) != b || elapsed < p.getLong("failure_elapsed", 0L))) {
            blocked = elapsed + LOCK_MS;
            if (!p.edit().putInt("failure_boot", b).putLong("failure_elapsed", elapsed).putLong("blocked", blocked).commit()) {
                throw new IllegalStateException("Device OTP lock persist failed");
            }
        }
        if (failures >= 3 && elapsed < blocked) return false;
        if (failures >= 3) failures = 0;

        long ver = version(c);
        SecretKey key = loadKey(ver);
        String deviceKey = Prefs.getRegistryDeviceKey(c);
        boolean valid = false;
        long acceptedStep = -1L;

        if (!recoveryMode) {
            Long now = trustedTimeMs(c);
            if (now != null) {
                long lastStep = p.getLong("last_step", -1L);
                acceptedStep = verifyTotpWindow(key, deviceKey, ver, now, lastStep, supplied);
                valid = acceptedStep >= 0;
            }
        } else {
            String challenge = p.getString("challenge", "");
            String session = currentSessionId(c);
            String boundSession = p.getString("challenge_session", "");
            long delta = elapsed - p.getLong("challenge_elapsed", -1L);
            String serial = deviceSerial(c);
            if (challenge.matches("[0-9]{4}")
                    && session.equals(boundSession)
                    && !serial.isEmpty()
                    && p.getInt("challenge_boot", -2) == b
                    && delta >= 0 && delta <= LOCK_MS) {
                valid = constantTimeEquals(recovery4To6(key, deviceKey, serial, ver, challenge), supplied);
            }
        }

        SharedPreferences.Editor edit = p.edit().putInt("failure_boot", b).putLong("failure_elapsed", elapsed);
        if (valid) {
            edit.putInt("failures", 0).putLong("blocked", 0L).remove("challenge").remove("challenge_session");
            if (acceptedStep >= 0) edit.putLong("last_step", acceptedStep);
        } else {
            int nextFailures = failures + 1;
            edit.putInt("failures", nextFailures).putLong("blocked", nextFailures >= 3 ? elapsed + LOCK_MS : 0L);
        }
        if (!edit.commit()) throw new IllegalStateException("Device OTP verify persist failed");
        return valid;
    }

    private static String purposeSuffix(Purpose purpose) {
        return purpose == Purpose.EXIT_SESSION ? "_exit" : "_admin";
    }

    /**
     * Purpose-bound 4-digit offline challenge (preserving leading zeros).
     * EXIT_SESSION is bound to the active loan session; ADMIN is bound to device + key version.
     */
    static synchronized String recoveryChallengeForPurpose(Context c, Purpose purpose) throws Exception {
        if (purpose == null || !available(c)) throw new IllegalStateException("Device OTP unavailable");
        String suf = purposeSuffix(purpose);
        SharedPreferences p = prefs(c);
        String session = purpose == Purpose.EXIT_SESSION ? currentSessionId(c) : "";
        if (purpose == Purpose.EXIT_SESSION && session.isEmpty()) {
            throw new IllegalStateException("No active loan session");
        }
        String current = p.getString("challenge" + suf, "");
        String boundSession = p.getString("challenge_session" + suf, "");
        long boundKeyVer = p.getLong("challenge_key_ver" + suf, 0L);
        long ver = version(c);
        long elapsed = SystemClock.elapsedRealtime();
        int b = boot(c);

        if (!session.equals(boundSession) || boundKeyVer != ver) {
            p.edit().remove("challenge" + suf).remove("challenge_session" + suf).remove("challenge_key_ver" + suf).commit();
            current = "";
        }
        if (current.matches("[0-9]{4}")
                && session.equals(boundSession)
                && boundKeyVer == ver
                && p.getInt("challenge_boot" + suf, -2) == b
                && elapsed >= p.getLong("challenge_elapsed" + suf, -1L)
                && elapsed - p.getLong("challenge_elapsed" + suf, -1L) <= LOCK_MS) {
            return current;
        }

        BitSet used = BitSet.valueOf(android.util.Base64.decode(p.getString("used_challenges" + suf, ""), android.util.Base64.NO_WRAP));
        if (used.cardinality() >= 10_000) {
            throw new IllegalStateException("Recovery challenges exhausted; rotate device OTP key");
        }
        int start = new SecureRandom().nextInt(10_000);
        int index = used.nextClearBit(start);
        if (index >= 10_000) index = used.nextClearBit(0);
        used.set(index);
        String challenge = String.format(Locale.ROOT, "%04d", index);
        if (!p.edit()
                .putString("used_challenges" + suf, android.util.Base64.encodeToString(used.toByteArray(), android.util.Base64.NO_WRAP))
                .putString("challenge" + suf, challenge)
                .putString("challenge_session" + suf, session)
                .putLong("challenge_key_ver" + suf, ver)
                .putLong("challenge_elapsed" + suf, elapsed)
                .putInt("challenge_boot" + suf, b)
                .commit()) {
            throw new IllegalStateException("Device OTP purpose challenge persist failed");
        }
        return challenge;
    }

    /**
     * Verifies a purpose-bound V2.2 6-digit OTP strictly for the given purpose.
     * Never falls back to unscoped V2.1 REC4 or the opposite purpose.
     */
    static synchronized boolean verifyPurposeRecovery(Context c, Purpose purpose, String supplied) throws Exception {
        if (purpose == null || !available(c) || supplied == null || !supplied.matches("[0-9]{6}")) return false;
        String suf = purposeSuffix(purpose);
        SharedPreferences p = prefs(c);
        long elapsed = SystemClock.elapsedRealtime();
        int b = boot(c);
        int failures = p.getInt("failures" + suf, 0);
        long blocked = p.getLong("blocked" + suf, 0L);

        if (failures >= 3 && (p.getInt("failure_boot" + suf, -2) != b || elapsed < p.getLong("failure_elapsed" + suf, 0L))) {
            blocked = elapsed + LOCK_MS;
            if (!p.edit().putInt("failure_boot" + suf, b).putLong("failure_elapsed" + suf, elapsed).putLong("blocked" + suf, blocked).commit()) {
                throw new IllegalStateException("Device OTP lock persist failed");
            }
        }
        if (failures >= 3 && elapsed < blocked) return false;
        if (failures >= 3) failures = 0;

        long ver = version(c);
        SecretKey key = loadKey(ver);
        String deviceKey = Prefs.getRegistryDeviceKey(c);
        String challenge = p.getString("challenge" + suf, "");
        String session = purpose == Purpose.EXIT_SESSION ? currentSessionId(c) : "";
        String boundSession = p.getString("challenge_session" + suf, "");
        long boundKeyVer = p.getLong("challenge_key_ver" + suf, 0L);
        long delta = elapsed - p.getLong("challenge_elapsed" + suf, -1L);
        String serial = deviceSerial(c);

        boolean valid = false;
        if (challenge.matches("[0-9]{4}")
                && (purpose != Purpose.EXIT_SESSION || !session.isEmpty())
                && session.equals(boundSession)
                && boundKeyVer == ver
                && !serial.isEmpty()
                && p.getInt("challenge_boot" + suf, -2) == b
                && delta >= 0 && delta <= LOCK_MS) {
            valid = constantTimeEquals(recoveryPurpose4To6(key, purpose, deviceKey, serial, ver, challenge), supplied);
        }

        SharedPreferences.Editor edit = p.edit().putInt("failure_boot" + suf, b).putLong("failure_elapsed" + suf, elapsed);
        if (valid) {
            edit.putInt("failures" + suf, 0).putLong("blocked" + suf, 0L)
                    .remove("challenge" + suf).remove("challenge_session" + suf).remove("challenge_key_ver" + suf);
        } else {
            int nextFailures = failures + 1;
            edit.putInt("failures" + suf, nextFailures).putLong("blocked" + suf, nextFailures >= 3 ? elapsed + LOCK_MS : 0L);
        }
        if (!edit.commit()) throw new IllegalStateException("Device OTP purpose verify persist failed");
        return valid;
    }
}
