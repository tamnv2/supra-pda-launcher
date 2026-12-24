package vn.supra.pdalauncher;

import org.json.JSONObject;
import org.junit.Test;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import javax.net.ssl.SSLHandshakeException;

import static org.junit.Assert.*;

public class UpdateManagerCheckTest {
    private static final String VALID_SHA = "13329285d0293bfe0567885475d2bb89697ea4b8c474665cc3e0ce8c58516797";

    private static String manifestJson(String version, int versionCode, String sha256,
                                       String apkPath, boolean required, String policyId) throws Exception {
        return new JSONObject()
                .put("version", version)
                .put("version_code", versionCode)
                .put("sha256", sha256)
                .put("apk_path", apkPath)
                .put("required", required)
                .put("policy_id", policyId)
                .toString();
    }

    @Test
    public void lowerFoundation325And415NeverDowngradeOrErrorWhen416Installed() throws Exception {
        UpdateManager.CheckResult foundation = UpdateManager.evaluateManifest(
                200, manifestJson("0.3.25", 325, VALID_SHA, "/downloads/launcher/latest", false, "foundation"),
                416, "0.4.16");
        assertEquals(UpdateManager.CheckStatus.AHEAD_OF_CHANNEL, foundation.status);
        assertFalse(foundation.required);
        assertTrue(foundation.diagnosticDetail.contains("kind=ahead_of_channel"));
        assertTrue(foundation.diagnosticDetail.contains("channel=325"));
        assertTrue(foundation.userMessage.contains("0.4.16"));

        UpdateManager.CheckResult prev415 = UpdateManager.evaluateManifest(
                200, manifestJson("0.4.15", 415, VALID_SHA, "/downloads/launcher/releases/0.4.15", true, "owner-v0-4-15-all"),
                416, "0.4.16");
        assertEquals(UpdateManager.CheckStatus.AHEAD_OF_CHANNEL, prev415.status);
        assertFalse(prev415.required);
        assertTrue(prev415.diagnosticDetail.contains("channel=415"));
    }

    @Test
    public void equalAndHigherVersionsPreservePolicyAndRequiredFlags() throws Exception {
        UpdateManager.CheckResult equal = UpdateManager.evaluateManifest(
                200, manifestJson("0.4.16", 416, VALID_SHA, "/downloads/launcher/releases/0.4.16", false, "owner-v0-4-16-all"),
                416, "0.4.16");
        assertEquals(UpdateManager.CheckStatus.UP_TO_DATE, equal.status);

        UpdateManager.CheckResult higherOpt = UpdateManager.evaluateManifest(
                200, manifestJson("0.4.17", 417, VALID_SHA, "/downloads/launcher/releases/0.4.17", false, "owner-v0-4-17-all"),
                416, "0.4.16");
        assertEquals(UpdateManager.CheckStatus.UPDATE_AVAILABLE, higherOpt.status);
        assertEquals(417, higherOpt.versionCode);
        assertFalse(higherOpt.required);
        assertEquals("owner-v0-4-17-all", higherOpt.policyId);

        UpdateManager.CheckResult higherReq = UpdateManager.evaluateManifest(
                200, manifestJson("0.4.17", 417, VALID_SHA, "/downloads/launcher/releases/0.4.17", true, "owner-v0-4-17-all"),
                416, "0.4.16");
        assertEquals(UpdateManager.CheckStatus.UPDATE_AVAILABLE, higherReq.status);
        assertTrue(higherReq.required);
    }

    @Test
    public void http403_429_503AndInvalidManifestAreClassifiedSafely() throws Exception {
        for (int code : new int[]{403, 429, 503}) {
            UpdateManager.CheckResult r = UpdateManager.evaluateManifest(code, "", 416, "0.4.16");
            assertEquals(UpdateManager.CheckStatus.HTTP_ERROR, r.status);
            assertEquals(code, r.httpStatus);
            assertTrue(r.diagnosticDetail.contains("http=" + code));
        }

        // Bad JSON
        assertEquals(UpdateManager.CheckStatus.INVALID_MANIFEST,
                UpdateManager.evaluateManifest(200, "{not-json", 416, "0.4.16").status);
        // Mismatched version vs version_code
        assertEquals(UpdateManager.CheckStatus.INVALID_MANIFEST,
                UpdateManager.evaluateManifest(200,
                        manifestJson("0.4.17", 416, VALID_SHA, "/downloads/launcher/releases/0.4.17", false, "p1"),
                        416, "0.4.16").status);
        // Invalid SHA
        assertEquals(UpdateManager.CheckStatus.INVALID_MANIFEST,
                UpdateManager.evaluateManifest(200,
                        manifestJson("0.4.17", 417, "not-a-sha", "/downloads/launcher/releases/0.4.17", false, "p1"),
                        416, "0.4.16").status);
        // Unsafe path traversal or external URL
        assertEquals(UpdateManager.CheckStatus.INVALID_MANIFEST,
                UpdateManager.evaluateManifest(200,
                        manifestJson("0.4.17", 417, VALID_SHA, "/downloads/launcher/../evil.apk", false, "p1"),
                        416, "0.4.16").status);
        assertEquals(UpdateManager.CheckStatus.INVALID_MANIFEST,
                UpdateManager.evaluateManifest(200,
                        manifestJson("0.4.17", 417, VALID_SHA, "https://evil.example/a.apk", false, "p1"),
                        416, "0.4.16").status);
    }

    @Test
    public void timeoutDnsTlsAndDeviceKeyRedaction() {
        String fakeKey = "a433093162e2adf0e121487756ec991cf592bcc3c35ac96b487564112dff07a3";
        String leakyUrl = "https://inventory.supra.cc.cd/downloads/launcher/manifest?device_key=" + fakeKey;

        UpdateManager.CheckResult timeout = UpdateManager.classifyFailure(
                new SocketTimeoutException("timeout " + leakyUrl), 416);
        assertEquals(UpdateManager.CheckStatus.NETWORK_TIMEOUT, timeout.status);
        assertFalse(timeout.diagnosticDetail.contains(fakeKey));
        assertFalse(timeout.userMessage.contains(fakeKey));

        UpdateManager.CheckResult dns = UpdateManager.classifyFailure(
                new UnknownHostException("Unable to resolve " + leakyUrl), 416);
        assertEquals(UpdateManager.CheckStatus.DNS_ERROR, dns.status);
        assertFalse(dns.diagnosticDetail.contains(fakeKey));

        UpdateManager.CheckResult tls = UpdateManager.classifyFailure(
                new SSLHandshakeException("Certificate not yet valid " + leakyUrl), 416);
        assertEquals(UpdateManager.CheckStatus.TLS_ERROR, tls.status);
        assertTrue(tls.userMessage.contains("TLS"));
        assertFalse(tls.diagnosticDetail.contains(fakeKey));
        assertFalse(tls.userMessage.contains(fakeKey));

        UpdateManager.CheckResult io = UpdateManager.classifyFailure(
                new IOException("failed " + leakyUrl), 416);
        assertEquals(UpdateManager.CheckStatus.UNKNOWN_ERROR, io.status);
        assertFalse(io.diagnosticDetail.contains(fakeKey));
        assertFalse(io.userMessage.contains(fakeKey));
    }
}
