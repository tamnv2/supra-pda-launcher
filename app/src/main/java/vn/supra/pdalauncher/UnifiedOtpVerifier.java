package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;

import org.json.JSONArray;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

import javax.crypto.SecretKey;

/**
 * Owner C1: Centralized authoritative OTP evaluator for all PDA entrypoints
 * (Admin screen, TimedLock unlock, Employee EXIT_SESSION, Bluetooth admin auth).
 *
 * Evaluates all eligible candidates WITHOUT mutation, then commits AT MOST ONE
 * replay/lockout state transition atomically before granting authorization.
 */
final class UnifiedOtpVerifier {
    static final long STEP_MS = 30_000L;
    static final long WINDOW_STEPS = 2L;
    static final long LOCK_MS = 300_000L;
    static final int MAX_FAILURES = 3;
    static final int MAX_USED_DIGESTS = 200;
    private static final String PREF = "managed_unified_otp_v1";

    enum Purpose {
        ADMIN,
        EXIT_SESSION
    }

    enum Status {
        VALID_DEVICE_TOTP,
        VALID_FLEET_TOTP,
        VALID_GA_TOTP,
        VALID_REC4P,
        VALID_LEGACY_RECOVERY,
        VALID_EXE_CHALLENGE,
        FORMAT_ERROR,
        LOCKED_OUT,
        CLOCK_UNTRUSTED_CHALLENGE_REQUIRED,
        KEY_MISSING,
        CHALLENGE_EXPIRED,
        REPLAY,
        WRONG_CODE,
        SESSION_CHANGED,
        PERSIST_FAILED
    }

    static final class Result {
        final boolean valid;
        final Status status;
        final String scheme;
        final long acceptedStep;
        final String replayDigest;
        final String userMessage;

        Result(boolean valid, Status status, String scheme, long acceptedStep,
               String replayDigest, String userMessage) {
            this.valid = valid;
            this.status = status;
            this.scheme = scheme == null ? "" : scheme;
            this.acceptedStep = acceptedStep;
            this.replayDigest = replayDigest == null ? "" : replayDigest;
            this.userMessage = userMessage == null ? "" : userMessage;
        }
    }

    static final class LockoutState {
        int failures;
        long blockedUntilElapsed;
        int failureBoot;
        long failureElapsed;
    }

    /** Pure evaluation input for deterministic unit testing across all C1 scenarios. */
    static final class EvalInput {
        Purpose purpose = Purpose.ADMIN;
        String supplied = "";
        boolean recoveryMode;
        long nowElapsed;
        int currentBoot = 1;
        Long trustedTimeMs;

        // Lockout state (unified across all schemes & purposes)
        int failures;
        long blockedUntilElapsed;
        int failureBoot = 1;
        long failureElapsed;

        // Device V2.1 key material (optional)
        boolean deviceV21Available;
        SecretKey deviceV21Key;
        long deviceKeyVersion;
        String deviceKey = "";
        String serial = "";
        long lastDeviceTotpStep = -1L;

        // Fleet / Manager business & Google Authenticator key material (optional)
        boolean fleetAvailable;
        SecretKey fleetKey;
        long fleetKeyVersion;
        long lastFleetTotpStep = -1L;

        // Unified step/challenge replay digests (high-entropy SHA-256, never raw code alone)
        Set<String> usedDigests = new HashSet<>();

        // Recovery challenge state (purpose-bound REC4P or legacy recovery)
        String recoveryChallenge = "";
        String recoveryChallengeSession = "";
        long recoveryChallengeKeyVer;
        int recoveryChallengeBoot = 1;
        long recoveryChallengeElapsed = -1L;

        // Active session context (required for EXIT_SESSION)
        String activeSession = "";
        String activeEmployee = "";

        // 8-digit EXE challenge-response context (EXIT_SESSION only)
        SecretKey exeDeviceKey;
        String exeChallenge = "";
    }

    static final class EvalOutcome {
        final Result result;
        final boolean shouldMutateState;
        final boolean resetFailures;
        final int nextFailures;
        final long nextBlockedUntilElapsed;
        final boolean consumeRecoveryChallenge;
        final long nextDeviceTotpStep;
        final long nextFleetTotpStep;
        final String newReplayDigest;

        EvalOutcome(Result result, boolean shouldMutateState, boolean resetFailures,
                    int nextFailures, long nextBlockedUntilElapsed,
                    boolean consumeRecoveryChallenge, long nextDeviceTotpStep,
                    long nextFleetTotpStep, String newReplayDigest) {
            this.result = result;
            this.shouldMutateState = shouldMutateState;
            this.resetFailures = resetFailures;
            this.nextFailures = nextFailures;
            this.nextBlockedUntilElapsed = nextBlockedUntilElapsed;
            this.consumeRecoveryChallenge = consumeRecoveryChallenge;
            this.nextDeviceTotpStep = nextDeviceTotpStep;
            this.nextFleetTotpStep = nextFleetTotpStep;
            this.newReplayDigest = newReplayDigest == null ? "" : newReplayDigest;
        }
    }

    private UnifiedOtpVerifier() {}

    interface KeyAliasLoader {
        SecretKey load(String alias) throws Exception;
    }

    private static volatile KeyAliasLoader exeKeyLoaderOverride;

    static void setExeKeyLoaderForTest(KeyAliasLoader loader) {
        exeKeyLoaderOverride = loader;
    }

    /** Single authoritative EXE offline-exit key lookup reusing OfflineSessionJournal's alias. */
    static SecretKey loadExeDeviceKey() throws Exception {
        KeyAliasLoader override = exeKeyLoaderOverride;
        if (override != null) {
            return override.load(OfflineSessionJournal.offlineExitKeyAlias());
        }
        return OfflineSessionJournal.loadOfflineExitKey();
    }

    /** Single authoritative trusted-clock resolution shared by all OTP prompts and verify(). */
    static Long resolveTrustedTimeMs(Context c) {
        Context app = c.getApplicationContext();
        Long trusted = TrustedServerClock.trustedTimeMs(app);
        if (trusted == null) trusted = DeviceOtpV21.trustedTimeMs(app);
        if (trusted == null) trusted = AdminOtp.trustedTimeMs(app);
        return trusted;
    }

    static boolean isClockUntrusted(Context c) {
        return resolveTrustedTimeMs(c) == null;
    }

    static final class LockoutSource {
        final int failures;
        final long blockedUntilElapsed;
        final int failureBoot;
        final long failureElapsed;
        final boolean hasBootMetadata;

        LockoutSource(int failures, long blockedUntilElapsed, int failureBoot,
                      long failureElapsed, boolean hasBootMetadata) {
            this.failures = Math.max(0, failures);
            this.blockedUntilElapsed = Math.max(0L, blockedUntilElapsed);
            this.failureBoot = failureBoot;
            this.failureElapsed = Math.max(0L, failureElapsed);
            this.hasBootMetadata = hasBootMetadata;
        }
    }

    /**
     * Pure cross-purpose lockout merger: honors the strongest active or reboot-rearmed
     * lockout across unified, admin, v21 (general/admin/exit), and legacy journal exit state.
     */
    static LockoutState mergeStrongestLockout(int currentBoot, long nowElapsed, LockoutSource... sources) {
        LockoutState best = new LockoutState();
        best.failureBoot = currentBoot;
        best.failureElapsed = nowElapsed;
        long bestEffectiveBlocked = 0L;
        boolean bestIsLocked = false;

        if (sources == null) return best;
        for (LockoutSource src : sources) {
            if (src == null) continue;
            if (src.failures <= 0 && src.blockedUntilElapsed <= 0L) continue;

            boolean rebootedWhileLocked = src.failures >= MAX_FAILURES
                    && src.hasBootMetadata
                    && (src.failureBoot != currentBoot || nowElapsed < src.failureElapsed);
            boolean activeOnCurrentBoot = src.blockedUntilElapsed > nowElapsed
                    && (src.failures >= MAX_FAILURES || src.blockedUntilElapsed > 0L);

            if (rebootedWhileLocked) {
                long rearmedBlocked = nowElapsed + LOCK_MS;
                if (!bestIsLocked || rearmedBlocked > bestEffectiveBlocked) {
                    bestIsLocked = true;
                    bestEffectiveBlocked = rearmedBlocked;
                    best.failures = Math.max(MAX_FAILURES, Math.max(best.failures, src.failures));
                    best.blockedUntilElapsed = src.blockedUntilElapsed;
                    best.failureBoot = src.failureBoot;
                    best.failureElapsed = src.failureElapsed;
                }
            } else if (activeOnCurrentBoot) {
                if (!bestIsLocked || src.blockedUntilElapsed > bestEffectiveBlocked) {
                    bestIsLocked = true;
                    bestEffectiveBlocked = src.blockedUntilElapsed;
                    best.failures = Math.max(MAX_FAILURES, Math.max(best.failures, src.failures));
                    best.blockedUntilElapsed = src.blockedUntilElapsed;
                    best.failureBoot = src.hasBootMetadata ? src.failureBoot : currentBoot;
                    best.failureElapsed = src.hasBootMetadata ? src.failureElapsed : nowElapsed;
                }
            } else if (!bestIsLocked && src.failures < MAX_FAILURES && src.failures > best.failures) {
                best.failures = src.failures;
                best.blockedUntilElapsed = 0L;
                best.failureBoot = src.hasBootMetadata ? src.failureBoot : currentBoot;
                best.failureElapsed = src.hasBootMetadata ? src.failureElapsed : nowElapsed;
            }
        }
        return best;
    }

    static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(dig.length * 2);
            for (byte b : dig) sb.append(String.format(Locale.US, "%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static String stepReplayDigest(String deviceKey, String schemeFamily, long keyVersion, long step) {
        return sha256Hex("STEP_V2|" + safeLower(deviceKey) + "|" + schemeFamily + "|" + keyVersion + "|" + step);
    }

    static String crossPurposeStepDigest(String deviceKey, long step) {
        return sha256Hex("DEV_STEP_V2|" + safeLower(deviceKey) + "|" + step);
    }

    static String exeReplayDigest(String deviceKey, String challenge, String employee) {
        return sha256Hex("EXE_V2|" + safeLower(deviceKey) + "|" + challenge + "|" + employee);
    }

    static String rec4pReplayDigest(String deviceKey, Purpose purpose, long keyVer, String challenge) {
        return sha256Hex("REC4P_V2|" + safeLower(deviceKey) + "|" + purpose.name() + "|" + keyVer + "|" + challenge);
    }

    private static String safeLower(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.US);
    }

    private static boolean ctEq(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.US_ASCII),
                b.getBytes(StandardCharsets.US_ASCII));
    }

    /**
     * Pure, side-effect-free evaluation of all eligible OTP schemes for a single submit.
     * Never mutates counters on format errors; returns at most one failure/success commit.
     */
    static EvalOutcome evaluatePure(EvalInput in) {
        if (in == null || in.purpose == null) {
            return noMutate(Status.FORMAT_ERROR, "Yêu cầu xác thực không hợp lệ.");
        }
        String code = in.supplied == null ? "" : in.supplied.trim();
        boolean is6Digit = code.matches("[0-9]{6}");
        boolean is8DigitExe = (in.purpose == Purpose.EXIT_SESSION) && code.matches("[0-9]{8}");

        // Format errors never consume attempts or increment failure counters.
        if (!is6Digit && !is8DigitExe) {
            String msg = in.purpose == Purpose.EXIT_SESSION
                    ? "Nhập mã 6 số (OTP) hoặc 8 số (mã thoát EXE)."
                    : "Nhập đúng mã OTP gồm 6 chữ số.";
            return noMutate(Status.FORMAT_ERROR, msg);
        }

        // Check active lockout (reboot rearms full 5-minute lock when already locked).
        int failures = in.failures;
        long blockedUntil = in.blockedUntilElapsed;
        if (failures >= MAX_FAILURES) {
            if (in.failureBoot != in.currentBoot || in.nowElapsed < in.failureElapsed) {
                blockedUntil = in.nowElapsed + LOCK_MS;
                return new EvalOutcome(
                        new Result(false, Status.LOCKED_OUT, "", -1L, "",
                                "Nhập sai quá nhiều lần. Vui lòng thử lại sau 5 phút."),
                        true, false, failures, blockedUntil, false,
                        in.lastDeviceTotpStep, in.lastFleetTotpStep, "");
            }
            if (in.nowElapsed < blockedUntil) {
                return noMutate(Status.LOCKED_OUT,
                        "Nhập sai quá nhiều lần. Vui lòng thử lại sau ít phút.");
            }
            // Lockout window elapsed cleanly.
            failures = 0;
        }

        // Branch A: 8-digit EXE challenge response (EXIT_SESSION only).
        if (is8DigitExe) {
            if (in.activeSession == null || in.activeSession.isEmpty()
                    || in.activeEmployee == null || in.activeEmployee.isEmpty()) {
                return noMutate(Status.SESSION_CHANGED, "Phiên mượn máy đã thay đổi.");
            }
            if (in.exeChallenge == null || !in.exeChallenge.matches("[0-9]{16}")) {
                return noMutate(Status.CHALLENGE_EXPIRED, "Thử thách thoát máy đã hết hạn, vui lòng mở lại.");
            }
            if (in.exeDeviceKey == null) {
                return noMutate(Status.KEY_MISSING, "Thiếu khóa thiết bị để xác thực mã 8 số.");
            }
            String digest = exeReplayDigest(in.deviceKey, in.exeChallenge, in.activeEmployee);
            if (in.usedDigests.contains(digest)) {
                return failMutate(Status.REPLAY, "Mã thoát 8 số này đã được sử dụng.", failures, in);
            }
            try {
                String expected = OfflineUnlockCode.response(
                        in.exeDeviceKey, in.deviceKey, in.exeChallenge, in.activeEmployee);
                if (ctEq(expected, code)) {
                    return new EvalOutcome(
                            new Result(true, Status.VALID_EXE_CHALLENGE, "EXE_8DIGIT", -1L, digest, ""),
                            true, true, 0, 0L, false,
                            in.lastDeviceTotpStep, in.lastFleetTotpStep, digest);
                }
            } catch (Exception ignored) { }
            return failMutate(Status.WRONG_CODE, "Mã thoát 8 số không đúng.", failures, in);
        }

        // Branch B: Recovery mode OR untrusted clock -> purpose-bound REC4P (V2.1) or legacy recovery.
        if (in.recoveryMode || in.trustedTimeMs == null) {
            if (!in.recoveryMode && in.trustedTimeMs == null) {
                // Clock is untrusted and caller did not supply a recovery challenge context.
                if (in.recoveryChallenge == null || !in.recoveryChallenge.matches("[0-9]{4}")) {
                    return noMutate(Status.CLOCK_UNTRUSTED_CHALLENGE_REQUIRED,
                            "Giờ máy chưa xác minh. Hãy dùng mã khôi phục theo mã thử thách 4 số.");
                }
            }
            if (in.deviceV21Available) {
                if (in.deviceV21Key == null || in.deviceKeyVersion <= 0L) {
                    return noMutate(Status.KEY_MISSING, "Thiếu khóa OTP thiết bị V2.1.");
                }
                if (in.purpose == Purpose.EXIT_SESSION
                        && (in.activeSession == null || in.activeSession.isEmpty()
                        || !in.activeSession.equals(in.recoveryChallengeSession))) {
                    return noMutate(Status.SESSION_CHANGED, "Phiên làm việc đã thay đổi, cần lấy mã thử thách mới.");
                }
                long delta = in.nowElapsed - in.recoveryChallengeElapsed;
                boolean challengeValid = in.recoveryChallenge != null
                        && in.recoveryChallenge.matches("[0-9]{4}")
                        && in.recoveryChallengeKeyVer == in.deviceKeyVersion
                        && in.recoveryChallengeBoot == in.currentBoot
                        && in.recoveryChallengeElapsed >= 0L
                        && delta >= 0L && delta <= LOCK_MS
                        && in.serial != null && !in.serial.trim().isEmpty();
                if (!challengeValid) {
                    return noMutate(Status.CHALLENGE_EXPIRED,
                            "Mã thử thách 4 số đã hết hạn hoặc khóa đã xoay vòng. Vui lòng tạo mã mới.");
                }
                String digest = rec4pReplayDigest(in.deviceKey, in.purpose, in.deviceKeyVersion, in.recoveryChallenge);
                if (in.usedDigests.contains(digest)) {
                    return failMutate(Status.REPLAY, "Mã khôi phục này đã được sử dụng.", failures, in);
                }
                try {
                    DeviceOtpV21.Purpose v21Purpose = in.purpose == Purpose.EXIT_SESSION
                            ? DeviceOtpV21.Purpose.EXIT_SESSION : DeviceOtpV21.Purpose.ADMIN;
                    String expected = DeviceOtpV21.recoveryPurpose4To6(
                            in.deviceV21Key, v21Purpose, in.deviceKey, in.serial,
                            in.deviceKeyVersion, in.recoveryChallenge);
                    if (ctEq(expected, code)) {
                        return new EvalOutcome(
                                new Result(true, Status.VALID_REC4P, "REC4P_" + in.purpose.name(), -1L, digest, ""),
                                true, true, 0, 0L, true,
                                in.lastDeviceTotpStep, in.lastFleetTotpStep, digest);
                    }
                } catch (Exception ignored) { }
                return failMutate(Status.WRONG_CODE,
                        "Mã khôi phục không đúng hoặc sai mục đích (" + in.purpose.name() + ").", failures, in);
            }

            // Legacy device without DeviceOtpV21: preserve legacy AdminOtp.recovery
            if (in.fleetAvailable && in.fleetKey != null && in.fleetKeyVersion > 0L) {
                long delta = in.nowElapsed - in.recoveryChallengeElapsed;
                boolean challengeValid = in.recoveryChallenge != null
                        && in.recoveryChallenge.matches("[0-9]{4}")
                        && in.recoveryChallengeBoot == in.currentBoot
                        && in.recoveryChallengeElapsed >= 0L
                        && delta >= 0L && delta <= LOCK_MS;
                if (!challengeValid) {
                    return noMutate(Status.CHALLENGE_EXPIRED,
                            "Mã thử thách khôi phục đã hết hạn. Vui lòng mở lại để tạo mã mới.");
                }
                String digest = sha256Hex("LEGACY_REC_V2|" + safeLower(in.deviceKey) + "|" + in.fleetKeyVersion + "|" + in.recoveryChallenge);
                if (in.usedDigests.contains(digest)) {
                    return failMutate(Status.REPLAY, "Mã khôi phục này đã được sử dụng.", failures, in);
                }
                try {
                    String expected = AdminOtp.recovery(in.fleetKey, in.deviceKey, in.recoveryChallenge);
                    if (ctEq(expected, code)) {
                        return new EvalOutcome(
                                new Result(true, Status.VALID_LEGACY_RECOVERY, "LEGACY_RECOVERY", -1L, digest, ""),
                                true, true, 0, 0L, true,
                                in.lastDeviceTotpStep, in.lastFleetTotpStep, digest);
                    }
                } catch (Exception ignored) { }
                return failMutate(Status.WRONG_CODE, "Mã khôi phục không đúng.", failures, in);
            }

            return noMutate(Status.KEY_MISSING, "Chưa có khóa OTP để xác thực khôi phục.");
        }

        // Branch C: Trusted time 6-digit TOTP (accepts Device V2.1 TOTP, Manager Fleet TOTP, and Business GA TOTP
        // for BOTH ADMIN and EXIT_SESSION, evaluated side-effect-free with unified replay & lockout).
        if (!in.deviceV21Available && !in.fleetAvailable) {
            return noMutate(Status.KEY_MISSING, "Chưa có khóa OTP được cấp cho thiết bị.");
        }

        long centerStep = in.trustedTimeMs / STEP_MS;
        long startStep = Math.max(0L, centerStep - WINDOW_STEPS);
        long endStep = centerStep + WINDOW_STEPS;

        boolean sawReplay = false;

        // 1. Evaluate Device V2.1 TOTP candidate (without mutating any state).
        if (in.deviceV21Available && in.deviceV21Key != null && in.deviceKeyVersion > 0L) {
            long matchedStep = -1L;
            for (long n = startStep; n <= endStep; n++) {
                try {
                    String expected = DeviceOtpV21.deviceTotp(in.deviceV21Key, in.deviceKey, in.deviceKeyVersion, n);
                    if (ctEq(expected, code)) {
                        matchedStep = n;
                    }
                } catch (Exception ignored) { }
            }
            if (matchedStep >= 0L) {
                String stepDigest = stepReplayDigest(in.deviceKey, "V21", in.deviceKeyVersion, matchedStep);
                String devStepDigest = crossPurposeStepDigest(in.deviceKey, matchedStep);
                if (matchedStep > in.lastDeviceTotpStep
                        && !in.usedDigests.contains(stepDigest)
                        && !in.usedDigests.contains(devStepDigest)) {
                    return new EvalOutcome(
                            new Result(true, Status.VALID_DEVICE_TOTP, "DEVICE_V21_TOTP", matchedStep, devStepDigest, ""),
                            true, true, 0, 0L, false,
                            matchedStep, in.lastFleetTotpStep, devStepDigest);
                }
                sawReplay = true;
            }
        }

        // 2. Evaluate Manager Fleet Business TOTP & Business Google Authenticator TOTP (without mutating).
        if (in.fleetAvailable && in.fleetKey != null && in.fleetKeyVersion > 0L) {
            long matchedStep = -1L;
            Status matchedStatus = null;
            String matchedScheme = "";
            for (long n = startStep; n <= endStep; n++) {
                try {
                    boolean hitFleet = ctEq(AdminOtp.totp(in.fleetKey, n), code);
                    boolean hitGa = ctEq(AdminOtp.authenticatorTotp(in.fleetKey, n), code);
                    if (hitFleet || hitGa) {
                        matchedStep = n;
                        matchedStatus = hitGa ? Status.VALID_GA_TOTP : Status.VALID_FLEET_TOTP;
                        matchedScheme = hitGa ? "BUSINESS_GA_TOTP" : "MANAGER_FLEET_TOTP";
                    }
                } catch (Exception ignored) { }
            }
            if (matchedStep >= 0L && matchedStatus != null) {
                String stepDigest = stepReplayDigest(in.deviceKey, "FLEET", in.fleetKeyVersion, matchedStep);
                String devStepDigest = crossPurposeStepDigest(in.deviceKey, matchedStep);
                if (matchedStep > in.lastFleetTotpStep
                        && !in.usedDigests.contains(stepDigest)
                        && !in.usedDigests.contains(devStepDigest)) {
                    return new EvalOutcome(
                            new Result(true, matchedStatus, matchedScheme, matchedStep, devStepDigest, ""),
                            true, true, 0, 0L, false,
                            in.lastDeviceTotpStep, matchedStep, devStepDigest);
                }
                sawReplay = true;
            }
        }

        // 3. If no TOTP matched in trusted-time mode, still accept a valid active purpose-bound
        // V2.1 REC4P code when an unexpired session-bound 4-digit challenge is present (preserves
        // Manager "Cấp Offline OTP" 4-digit challenge workflow even when clock is trusted).
        if (in.deviceV21Available && in.deviceV21Key != null && in.deviceKeyVersion > 0L
                && in.recoveryChallenge != null && in.recoveryChallenge.matches("[0-9]{4}")
                && in.serial != null && !in.serial.trim().isEmpty()) {
            boolean sessionOk = in.purpose != Purpose.EXIT_SESSION
                    || (in.activeSession != null && !in.activeSession.isEmpty()
                    && in.activeSession.equals(in.recoveryChallengeSession));
            long delta = in.nowElapsed - in.recoveryChallengeElapsed;
            boolean challengeValid = sessionOk
                    && in.recoveryChallengeKeyVer == in.deviceKeyVersion
                    && in.recoveryChallengeBoot == in.currentBoot
                    && in.recoveryChallengeElapsed >= 0L
                    && delta >= 0L && delta <= LOCK_MS;
            if (challengeValid) {
                String digest = rec4pReplayDigest(in.deviceKey, in.purpose, in.deviceKeyVersion, in.recoveryChallenge);
                try {
                    DeviceOtpV21.Purpose v21Purpose = in.purpose == Purpose.EXIT_SESSION
                            ? DeviceOtpV21.Purpose.EXIT_SESSION : DeviceOtpV21.Purpose.ADMIN;
                    String expected = DeviceOtpV21.recoveryPurpose4To6(
                            in.deviceV21Key, v21Purpose, in.deviceKey, in.serial,
                            in.deviceKeyVersion, in.recoveryChallenge);
                    if (ctEq(expected, code)) {
                        if (in.usedDigests.contains(digest)) {
                            sawReplay = true;
                        } else {
                            return new EvalOutcome(
                                    new Result(true, Status.VALID_REC4P, "REC4P_" + in.purpose.name(), -1L, digest, ""),
                                    true, true, 0, 0L, true,
                                    in.lastDeviceTotpStep, in.lastFleetTotpStep, digest);
                        }
                    }
                } catch (Exception ignored) { }
            }
        }

        if (sawReplay) {
            return failMutate(Status.REPLAY,
                    "Mã OTP ở khung giờ này đã được sử dụng. Chờ mã mới sau 30 giây.", failures, in);
        }
        return failMutate(Status.WRONG_CODE, "Mã OTP không đúng.", failures, in);
    }

    private static EvalOutcome noMutate(Status status, String message) {
        return new EvalOutcome(
                new Result(false, status, "", -1L, "", message),
                false, false, 0, 0L, false, -1L, -1L, "");
    }

    private static EvalOutcome failMutate(Status status, String message, int currentFailures, EvalInput in) {
        int next = currentFailures + 1;
        long blocked = next >= MAX_FAILURES ? in.nowElapsed + LOCK_MS : 0L;
        return new EvalOutcome(
                new Result(false, status, "", -1L, "", message),
                true, false, next, blocked, false,
                in.lastDeviceTotpStep, in.lastFleetTotpStep, "");
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    private static int bootCount(Context c) {
        return Settings.Global.getInt(c.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
    }

    private static Set<String> readUsedDigests(SharedPreferences p) {
        Set<String> set = new HashSet<>();
        try {
            JSONArray arr = new JSONArray(p.getString("used_digests", "[]"));
            for (int i = 0; i < arr.length(); i++) {
                String s = arr.optString(i, "");
                if (!s.isEmpty()) set.add(s);
            }
        } catch (Exception ignored) { }
        return set;
    }

    private static String appendUsedDigest(SharedPreferences p, String digest) {
        JSONArray arr;
        try {
            arr = new JSONArray(p.getString("used_digests", "[]"));
        } catch (Exception ignored) {
            arr = new JSONArray();
        }
        if (digest != null && !digest.isEmpty()) {
            arr.put(digest);
            while (arr.length() > MAX_USED_DIGESTS) arr.remove(0);
        }
        return arr.toString();
    }

    /**
     * Authoritative Android verification entrypoint. Serialized so concurrent submits
     * cannot race, double-count failures, or double-spend a one-time code.
     */
    static synchronized Result verify(
            Context c,
            Purpose purpose,
            String supplied,
            boolean recoveryMode,
            String expectedSession,
            String expectedEmployee,
            String exeChallenge) {
        Context app = c.getApplicationContext();
        SharedPreferences up = prefs(app);
        SharedPreferences adminPrefs = app.getSharedPreferences("managed_admin_otp", Context.MODE_PRIVATE);
        SharedPreferences v21Prefs = app.getSharedPreferences("managed_device_otp_v21", Context.MODE_PRIVATE);

        long elapsed = SystemClock.elapsedRealtime();
        int boot = bootCount(app);

        // Migrate/honor strongest active lockout across unified + ALL legacy prefs & journal (cross-purpose).
        LockoutState journalExitLock = OfflineSessionJournal.readLegacyExitLockout(app);
        LockoutState merged = mergeStrongestLockout(
                boot,
                elapsed,
                new LockoutSource(up.getInt("failures", 0), up.getLong("blocked", 0L),
                        up.getInt("failure_boot", boot), up.getLong("failure_elapsed", 0L),
                        up.contains("failure_boot")),
                new LockoutSource(adminPrefs.getInt("failures", 0), adminPrefs.getLong("blocked", 0L),
                        adminPrefs.getInt("failure_boot", boot), adminPrefs.getLong("failure_elapsed", 0L),
                        adminPrefs.contains("failure_boot")),
                new LockoutSource(v21Prefs.getInt("failures", 0), v21Prefs.getLong("blocked", 0L),
                        v21Prefs.getInt("failure_boot", boot), v21Prefs.getLong("failure_elapsed", 0L),
                        v21Prefs.contains("failure_boot")),
                new LockoutSource(v21Prefs.getInt("failures_admin", 0), v21Prefs.getLong("blocked_admin", 0L),
                        v21Prefs.getInt("failure_boot_admin", boot), v21Prefs.getLong("failure_elapsed_admin", 0L),
                        v21Prefs.contains("failure_boot_admin")),
                new LockoutSource(v21Prefs.getInt("failures_exit", 0), v21Prefs.getLong("blocked_exit", 0L),
                        v21Prefs.getInt("failure_boot_exit", boot), v21Prefs.getLong("failure_elapsed_exit", 0L),
                        v21Prefs.contains("failure_boot_exit")),
                new LockoutSource(journalExitLock.failures, journalExitLock.blockedUntilElapsed,
                        boot, elapsed, false)
        );

        EvalInput in = new EvalInput();
        in.purpose = purpose;
        in.supplied = supplied == null ? "" : supplied.trim();
        in.recoveryMode = recoveryMode;
        in.nowElapsed = elapsed;
        in.currentBoot = boot;
        in.failures = merged.failures;
        in.blockedUntilElapsed = merged.blockedUntilElapsed;
        in.failureBoot = merged.failureBoot;
        in.failureElapsed = merged.failureElapsed;
        in.deviceKey = Prefs.getRegistryDeviceKey(app);
        in.usedDigests = readUsedDigests(up);
        in.activeSession = expectedSession == null ? "" : expectedSession;
        in.activeEmployee = expectedEmployee == null ? "" : expectedEmployee;
        in.exeChallenge = exeChallenge == null ? "" : exeChallenge;

        // Resolve trusted time from single shared safe anchor chain (never wall clock).
        in.trustedTimeMs = resolveTrustedTimeMs(app);

        // Load Device V2.1 key material if provisioned.
        // If V2.1 is provisioned but key load fails, keep deviceV21Available=true with deviceV21Key=null
        // so untrusted recovery NEVER silently falls back to legacy unscoped recovery, while trusted-time
        // Fleet/GA TOTP acceptance remains intact.
        if (DeviceOtpV21.available(app)) {
            in.deviceV21Available = true;
            try {
                long ver = DeviceOtpV21.version(app);
                in.deviceKeyVersion = ver;
                in.deviceV21Key = DeviceOtpV21.loadKeyForVerifier(ver);
                in.serial = DeviceOtpV21.deviceSerial(app);
                in.lastDeviceTotpStep = Math.max(
                        up.getLong("last_step_v21_" + ver, -1L),
                        v21Prefs.getLong("last_step", -1L));
                String suf = purpose == Purpose.EXIT_SESSION ? "_exit" : "_admin";
                in.recoveryChallenge = v21Prefs.getString("challenge" + suf, "");
                in.recoveryChallengeSession = v21Prefs.getString("challenge_session" + suf, "");
                in.recoveryChallengeKeyVer = v21Prefs.getLong("challenge_key_ver" + suf, 0L);
                in.recoveryChallengeBoot = v21Prefs.getInt("challenge_boot" + suf, -2);
                in.recoveryChallengeElapsed = v21Prefs.getLong("challenge_elapsed" + suf, -1L);
            } catch (Exception ignored) {
                in.deviceV21Key = null;
            }
        }

        // Load Fleet / Business Google Authenticator key material if available.
        if (AdminOtp.version(app) > 0L) {
            try {
                long fver = AdminOtp.version(app);
                in.fleetAvailable = true;
                in.fleetKeyVersion = fver;
                in.fleetKey = AdminOtp.loadKeyForVerifier(app);
                in.lastFleetTotpStep = Math.max(
                        up.getLong("last_step_fleet_" + fver, -1L),
                        adminPrefs.getLong("last_step", -1L));
                if (!in.deviceV21Available) {
                    in.recoveryChallenge = adminPrefs.getString("challenge", "");
                    in.recoveryChallengeBoot = adminPrefs.getInt("challenge_boot", -2);
                    in.recoveryChallengeElapsed = adminPrefs.getLong("challenge_elapsed", -1L);
                }
            } catch (Exception ignored) {
                in.fleetAvailable = false;
            }
        }

        // Load 8-digit EXE challenge key via single shared OfflineSessionJournal accessor.
        if (purpose == Purpose.EXIT_SESSION && in.supplied.matches("[0-9]{8}")) {
            try {
                in.exeDeviceKey = loadExeDeviceKey();
            } catch (Exception ignored) { }
        }

        EvalOutcome outcome = evaluatePure(in);
        if (!outcome.shouldMutateState) {
            return outcome.result;
        }

        // Persist unified state atomically BEFORE granting one-time authorization.
        SharedPreferences.Editor ued = up.edit()
                .putInt("failure_boot", boot)
                .putLong("failure_elapsed", elapsed);
        if (outcome.resetFailures) {
            ued.putInt("failures", 0).putLong("blocked", 0L);
        } else {
            ued.putInt("failures", outcome.nextFailures)
                    .putLong("blocked", outcome.nextBlockedUntilElapsed);
        }
        if (in.deviceV21Available && outcome.nextDeviceTotpStep >= 0L) {
            ued.putLong("last_step_v21_" + in.deviceKeyVersion, outcome.nextDeviceTotpStep);
        }
        if (in.fleetAvailable && outcome.nextFleetTotpStep >= 0L) {
            ued.putLong("last_step_fleet_" + in.fleetKeyVersion, outcome.nextFleetTotpStep);
        }
        if (!outcome.newReplayDigest.isEmpty()) {
            ued.putString("used_digests", appendUsedDigest(up, outcome.newReplayDigest));
        }
        if (!ued.commit()) {
            return new Result(false, Status.PERSIST_FAILED, "", -1L, "",
                    "Không lưu được trạng thái xác thực OTP.");
        }

        // Sync cleared lockout / consumed challenge back to legacy stores cleanly.
        if (outcome.resetFailures) {
            adminPrefs.edit().putInt("failures", 0).putLong("blocked", 0L).apply();
            v21Prefs.edit().putInt("failures", 0).putLong("blocked", 0L)
                    .putInt("failures_admin", 0).putLong("blocked_admin", 0L)
                    .putInt("failures_exit", 0).putLong("blocked_exit", 0L).apply();
            OfflineSessionJournal.clearLegacyExitLockout(app);
        }
        if (outcome.consumeRecoveryChallenge) {
            if (in.deviceV21Available) {
                String suf = purpose == Purpose.EXIT_SESSION ? "_exit" : "_admin";
                v21Prefs.edit()
                        .remove("challenge" + suf)
                        .remove("challenge_session" + suf)
                        .remove("challenge_key_ver" + suf)
                        .commit();
            } else {
                adminPrefs.edit().remove("challenge").commit();
            }
        }
        return outcome.result;
    }

    static synchronized void clearForDeletion(Context c) {
        prefs(c).edit().clear().commit();
    }
}
