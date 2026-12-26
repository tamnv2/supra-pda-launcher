package vn.supra.pdalauncher;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.*;

/**
 * Verifies 100% of vectors in contracts/pda-v21/otp-vectors.json:
 * totp, offline_exit, legacy_admin_recovery, v21_device_totp, v21_recovery_4to6,
 * plus V2.1 replay fence and key lifecycle transitions.
 */
public class OtpVectorsV21Test {
    private static JSONObject vectors;

    @BeforeClass
    public static void loadVectors() throws Exception {
        File[] candidates = new File[] {
                new File("../contracts/pda-v21/otp-vectors.json"),
                new File("contracts/pda-v21/otp-vectors.json")
        };
        File target = null;
        for (File f : candidates) {
            if (f.isFile()) {
                target = f;
                break;
            }
        }
        assertNotNull("contracts/pda-v21/otp-vectors.json not found", target);
        String raw = new String(Files.readAllBytes(target.toPath()), StandardCharsets.UTF_8);
        vectors = new JSONObject(raw);
    }

    @Test
    public void totpLegacyAndAuthenticatorVectorsMatch100Percent() throws Exception {
        JSONArray arr = vectors.getJSONArray("totp");
        assertTrue(arr.length() >= 5);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject v = arr.getJSONObject(i);
            String id = v.getString("id");
            byte[] secret = ManagedApps.unhex(v.getString("secret_hex"));
            SecretKey key = new SecretKeySpec(secret, "HmacSHA256");
            long timeMs = v.getLong("trusted_time_ms");
            long step = v.getLong("step");
            assertEquals(id + " step", step, DeviceOtpV21.stepForTimeMs(timeMs));
            assertEquals(id + " legacy", v.getString("expected_legacy"), AdminOtp.totp(key, step));
            assertEquals(id + " authenticator", v.getString("expected_authenticator"), AdminOtp.authenticatorTotp(key, step));
        }
    }

    @Test
    public void offlineExitVectorsMatch100Percent() throws Exception {
        JSONArray arr = vectors.getJSONArray("offline_exit");
        assertTrue(arr.length() >= 3);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject v = arr.getJSONObject(i);
            String id = v.getString("id");
            byte[] secret = ManagedApps.unhex(v.getString("secret_hex"));
            String actual = OfflineUnlockCode.response(
                    secret,
                    v.getString("device_key"),
                    v.getString("challenge"),
                    v.getString("employee_code"));
            assertEquals(id, v.getString("expected_code"), actual);
            assertTrue(id + " matches", OfflineUnlockCode.matches(
                    secret,
                    v.getString("device_key"),
                    v.getString("challenge"),
                    v.getString("employee_code"),
                    v.getString("expected_code")));
        }
    }

    @Test
    public void legacyAdminRecoveryVectorsMatch100Percent() throws Exception {
        JSONArray arr = vectors.getJSONArray("legacy_admin_recovery");
        assertTrue(arr.length() >= 3);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject v = arr.getJSONObject(i);
            String id = v.getString("id");
            byte[] fleet = ManagedApps.unhex(v.getString("fleet_key_hex"));
            SecretKey key = new SecretKeySpec(fleet, "HmacSHA256");
            String actual = AdminOtp.recovery(key, v.getString("device_key"), v.getString("challenge_4_digits"));
            assertEquals(id, v.getString("expected_code"), actual);
            assertEquals(6, actual.length());
        }
    }

    @Test
    public void v21DeviceTotpVectorsMatch100PercentIncludingLeadingZeros() throws Exception {
        JSONArray arr = vectors.getJSONArray("v21_device_totp");
        assertTrue(arr.length() >= 5);
        boolean sawLeadingZero = false;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject v = arr.getJSONObject(i);
            String id = v.getString("id");
            byte[] key = ManagedApps.unhex(v.getString("device_otp_key_hex"));
            long timeMs = v.getLong("trusted_time_ms");
            long step = v.getLong("step");
            assertEquals(id + " step", step, DeviceOtpV21.stepForTimeMs(timeMs));
            String actual = DeviceOtpV21.deviceTotp(
                    key,
                    v.getString("device_key"),
                    v.getLong("otp_key_version"),
                    step);
            String expected = v.getString("expected_code");
            assertEquals(id, expected, actual);
            assertEquals(6, actual.length());
            if (expected.startsWith("0")) sawLeadingZero = true;
        }
        assertTrue("Expected at least one leading-zero V2.1 TOTP vector", sawLeadingZero);
    }

    @Test
    public void v22PurposeRecoveryVectorsMatch100PercentAndIsolatePurposes() throws Exception {
        JSONArray arr = vectors.getJSONArray("v22_recovery_4to6_purpose");
        assertTrue(arr.length() >= 4);
        for (int i = 0; i < arr.length(); i++) {
            JSONObject v = arr.getJSONObject(i);
            String id = v.getString("id");
            byte[] key = ManagedApps.unhex(v.getString("device_otp_key_hex"));
            DeviceOtpV21.Purpose purpose = DeviceOtpV21.Purpose.valueOf(v.getString("purpose"));
            String actual = DeviceOtpV21.recoveryPurpose4To6(
                    key,
                    purpose,
                    v.getString("device_key"),
                    v.getString("serial"),
                    v.getLong("otp_key_version"),
                    v.getString("challenge_4_digits"));
            assertEquals(id, v.getString("expected_code"), actual);
            assertEquals(6, actual.length());

            DeviceOtpV21.Purpose other = purpose == DeviceOtpV21.Purpose.EXIT_SESSION
                    ? DeviceOtpV21.Purpose.ADMIN : DeviceOtpV21.Purpose.EXIT_SESSION;
            String opposite = DeviceOtpV21.recoveryPurpose4To6(
                    key,
                    other,
                    v.getString("device_key"),
                    v.getString("serial"),
                    v.getLong("otp_key_version"),
                    v.getString("challenge_4_digits"));
            assertNotEquals(id + " must differ across purposes", actual, opposite);

            String legacyRec4 = DeviceOtpV21.recovery4To6(
                    key,
                    v.getString("device_key"),
                    v.getString("serial"),
                    v.getLong("otp_key_version"),
                    v.getString("challenge_4_digits"));
            assertNotEquals(id + " must differ from legacy unscoped REC4", actual, legacyRec4);
        }
    }

    @Test
    public void v21Recovery4To6VectorsMatch100PercentIncludingLeadingZeros() throws Exception {
        JSONArray arr = vectors.getJSONArray("v21_recovery_4to6");
        assertTrue(arr.length() >= 5);
        boolean sawLeadingZero = false;
        for (int i = 0; i < arr.length(); i++) {
            JSONObject v = arr.getJSONObject(i);
            String id = v.getString("id");
            byte[] key = ManagedApps.unhex(v.getString("device_otp_key_hex"));
            String actual = DeviceOtpV21.recovery4To6(
                    key,
                    v.getString("device_key"),
                    v.getString("serial"),
                    v.getLong("otp_key_version"),
                    v.getString("challenge_4_digits"));
            String expected = v.getString("expected_code");
            assertEquals(id, expected, actual);
            assertEquals(6, actual.length());
            if (expected.startsWith("0")) sawLeadingZero = true;
        }
        assertTrue("Expected at least one leading-zero V2.1 recovery vector", sawLeadingZero);
    }

    @Test
    public void v21TotpWindowAndReplayFenceEnforced() throws Exception {
        JSONObject v = vectors.getJSONArray("v21_device_totp").getJSONObject(3); // step 4115
        byte[] raw = ManagedApps.unhex(v.getString("device_otp_key_hex"));
        SecretKey key = new SecretKeySpec(raw, "HmacSHA256");
        String deviceKey = v.getString("device_key");
        long ver = v.getLong("otp_key_version");
        long timeMs = v.getLong("trusted_time_ms");
        long step = v.getLong("step");
        String codeAtStep = v.getString("expected_code");

        // Accepted when step > lastStep
        assertEquals(step, DeviceOtpV21.verifyTotpWindow(key, deviceKey, ver, timeMs, step - 1, codeAtStep));
        // Replay rejected when step <= lastStep
        assertEquals(-1L, DeviceOtpV21.verifyTotpWindow(key, deviceKey, ver, timeMs, step, codeAtStep));
        // +/-2 window accepted; +/-3 rejected
        String plus2 = DeviceOtpV21.deviceTotp(key, deviceKey, ver, step + 2);
        String plus3 = DeviceOtpV21.deviceTotp(key, deviceKey, ver, step + 3);
        assertEquals(step + 2, DeviceOtpV21.verifyTotpWindow(key, deviceKey, ver, timeMs, -1L, plus2));
        assertEquals(-1L, DeviceOtpV21.verifyTotpWindow(key, deviceKey, ver, timeMs, -1L, plus3));
    }

    @Test
    public void keyLifecycleAndProvisioningDecisions() {
        assertTrue(DeviceOtpV21.KeyState.PENDING.canTransitionTo(DeviceOtpV21.KeyState.PROVISIONED));
        assertTrue(DeviceOtpV21.KeyState.PROVISIONED.canTransitionTo(DeviceOtpV21.KeyState.ACTIVE));
        assertTrue(DeviceOtpV21.KeyState.ACTIVE.canTransitionTo(DeviceOtpV21.KeyState.RETIRING));
        assertTrue(DeviceOtpV21.KeyState.RETIRING.canTransitionTo(DeviceOtpV21.KeyState.REVOKED));
        assertFalse(DeviceOtpV21.KeyState.REVOKED.canTransitionTo(DeviceOtpV21.KeyState.ACTIVE));

        assertFalse(DeviceOtpV21.KeyState.PENDING.canVerify());
        assertFalse(DeviceOtpV21.KeyState.PROVISIONED.canVerify());
        assertTrue(DeviceOtpV21.KeyState.ACTIVE.canVerify());
        assertTrue(DeviceOtpV21.KeyState.RETIRING.canVerify());
        assertFalse(DeviceOtpV21.KeyState.REVOKED.canVerify());

        assertTrue(DeviceOtpV21.shouldRequestProvision(0, DeviceOtpV21.KeyState.NONE, 0, DeviceOtpV21.KeyState.NONE));
        assertTrue(DeviceOtpV21.shouldRequestProvision(1, DeviceOtpV21.KeyState.ACTIVE, 2, DeviceOtpV21.KeyState.PROVISIONED));
        assertFalse(DeviceOtpV21.shouldRequestProvision(2, DeviceOtpV21.KeyState.ACTIVE, 2, DeviceOtpV21.KeyState.ACTIVE));
    }

    @Test
    public void pack5C_canonicalSerialAndAllThreeScreensPurposeBinding() throws Exception {
        // 1) Authoritative server serial takes precedence; ANDROID_ID fallback normalizes to "ID:<HEX>" matching Backend discoveryIdentity
        DeviceIdentifier.Result hwSerial = new DeviceIdentifier.Result(
                "SN", "SN-MT90-01", "", "BUILD_SERIAL", "SN-MT90-01", "SN-MT90-01", "SN-MT90-01", "SN-MT90-01", "", "abc123");
        DeviceIdentifier.Result androidIdOnly = new DeviceIdentifier.Result(
                "ID", "deadbeef01", "", "ANDROID_ID", "deadbeef01", "DEADBEEF01", "", "", "", "deadbeef01");
        assertEquals("ID:DEADBEEF01", DeviceOtpV21.resolveCanonicalSerial("ID:DEADBEEF01", hwSerial));
        assertEquals("SN-MT90-01", DeviceOtpV21.resolveCanonicalSerial("", hwSerial));
        assertEquals("ID:DEADBEEF01", DeviceOtpV21.resolveCanonicalSerial("", androidIdOnly));
        assertEquals("ID:DEADBEEF01", DeviceOtpV21.resolveCanonicalSerial("  ID:DEADBEEF01  ", androidIdOnly));

        // 2) Cross-language parity with Rust pack5_c_v21_otp_dpapi_offline_reconcile_and_rust_java_vectors:
        //    Screen 1 (Thoát MNV -> EXIT_SESSION), Screen 2 (Quản trị -> ADMIN), Screen 3 (Mở khóa PDA -> ADMIN, NEVER unscoped REC4)
        byte[] key = ManagedApps.unhex("488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800");
        String dk = "000000000000000000000000000000000000000000000000000000000000000b";
        String exitCode = DeviceOtpV21.recoveryPurpose4To6(key, DeviceOtpV21.Purpose.EXIT_SESSION, dk, "SN-V21-001", 1, "0001");
        String adminAndTimedUnlockCode = DeviceOtpV21.recoveryPurpose4To6(key, DeviceOtpV21.Purpose.ADMIN, dk, "SN-V21-001", 1, "0001");
        String legacyUnscopedRec4 = DeviceOtpV21.recovery4To6(key, dk, "SN-V21-001", 1, "0001");

        assertEquals("856565", exitCode);
        assertEquals("512536", adminAndTimedUnlockCode);
        assertNotEquals("TimedLock/Admin must NOT match legacy unscoped REC4", legacyUnscopedRec4, adminAndTimedUnlockCode);
        assertNotEquals("EXIT_SESSION and ADMIN must stay strictly isolated", exitCode, adminAndTimedUnlockCode);

        // 3) Canonical ID: serial produces distinct, deterministic 6-digit codes for EXIT_SESSION vs ADMIN
        String idExit = DeviceOtpV21.recoveryPurpose4To6(key, DeviceOtpV21.Purpose.EXIT_SESSION, dk, "ID:DEADBEEF01", 1, "0420");
        String idAdmin = DeviceOtpV21.recoveryPurpose4To6(key, DeviceOtpV21.Purpose.ADMIN, dk, "ID:DEADBEEF01", 1, "0420");
        assertEquals(6, idExit.length());
        assertEquals(6, idAdmin.length());
        assertNotEquals(idExit, idAdmin);
    }
}
