package vn.supra.pdalauncher;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Boundary test for the real LauncherDiagnostics.uploadFile POST and
 * checkDriveArchiveReceipt GET against a local HTTP server. The server applies
 * the same v2 envelope/hash contract as the Worker and returns the terminal v2
 * receipt shape; no helper stands in for uploadFile or the receipt parser.
 */
public class LauncherDiagnosticsUploadHttpTest {
    private static final String DEVICE_KEY =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private ServerSocket serverSocket;
    private Thread serverThread;
    private volatile boolean running;
    private String previousBaseUrl;
    private final List<String> postBodies = new ArrayList<>();
    private final List<String> getQueries = new ArrayList<>();
    private final AtomicReference<String> lastBundleId = new AtomicReference<>("");
    private final AtomicReference<String> lastContentSha = new AtomicReference<>("");
    private volatile boolean conflict;

    private static final class SwapRequest {
        final String method;
        final String path;
        final String query;
        final Map<String, String> headers;
        final String body;

        SwapRequest(String method, String path, String query, Map<String, String> headers, String body) {
            this.method = method;
            this.path = path;
            this.query = query;
            this.headers = headers;
            this.body = body;
        }
    }

    private static final class SwapResponse {
        final int code;
        final String body;

        SwapResponse(int code, String body) {
            this.code = code;
            this.body = body;
        }
    }

    @Before
    public void setUp() throws Exception {
        previousBaseUrl = LauncherDiagnostics.apiBaseUrl;
        serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        running = true;
        serverThread = new Thread(() -> {
            while (running) {
                try (Socket socket = serverSocket.accept()) {
                    serve(socket);
                } catch (IOException stopped) {
                    if (!running) return;
                } catch (Throwable ignored) {
                    if (!running) return;
                }
            }
        }, "launcher-diagnostics-http-test");
        serverThread.setDaemon(true);
        serverThread.start();
        LauncherDiagnostics.apiBaseUrl = "http://127.0.0.1:" + serverSocket.getLocalPort()
                + "/api/pda/launcher/logs";
    }

    @After
    public void tearDown() throws Exception {
        LauncherDiagnostics.apiBaseUrl = previousBaseUrl;
        running = false;
        if (serverSocket != null) serverSocket.close();
        if (serverThread != null) serverThread.join(2000L);
    }

    private void serve(Socket socket) throws Exception {
        InputStream input = socket.getInputStream();
        BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.ISO_8859_1));
        String requestLine = reader.readLine();
        if (requestLine == null || requestLine.trim().isEmpty()) return;
        String[] parts = requestLine.split(" ");
        Map<String, String> headers = new HashMap<>();
        String line;
        while ((line = reader.readLine()) != null && !line.isEmpty()) {
            int index = line.indexOf(':');
            if (index > 0) headers.put(line.substring(0, index).trim().toLowerCase(Locale.US), line.substring(index + 1).trim());
        }
        int length = 0;
        try {
            length = Integer.parseInt(headers.getOrDefault("content-length", "0"));
        } catch (NumberFormatException ignored) { }
        byte[] bodyBytes = new byte[Math.max(0, length)];
        int offset = 0;
        while (offset < bodyBytes.length) {
            int read = input.read(bodyBytes, offset, bodyBytes.length - offset);
            if (read < 0) break;
            offset += read;
        }
        String target = parts.length > 1 ? parts[1] : "/";
        String path = target;
        String query = "";
        int q = target.indexOf('?');
        if (q >= 0) {
            path = target.substring(0, q);
            query = target.substring(q + 1);
        }
        SwapRequest request = new SwapRequest(parts.length > 0 ? parts[0] : "GET", path, query, headers,
                new String(bodyBytes, 0, offset, StandardCharsets.UTF_8));
        SwapResponse response = route(request);
        byte[] output = response.body.getBytes(StandardCharsets.UTF_8);
        OutputStream out = socket.getOutputStream();
        String statusText = response.code == 200 ? "OK" : response.code == 202 ? "Accepted"
                : response.code == 409 ? "Conflict" : response.code == 404 ? "Not Found" : "Error";
        String head = "HTTP/1.1 " + response.code + " " + statusText + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + output.length + "\r\n"
                + "Connection: close\r\n\r\n";
        out.write(head.getBytes(StandardCharsets.ISO_8859_1));
        out.write(output);
        out.flush();
    }

    private SwapResponse route(SwapRequest request) {
        try {
            if ("POST".equals(request.method) && request.path.equals("/api/pda/launcher/logs")) {
                postBodies.add(request.body);
                JSONObject envelope = new JSONObject(request.body);
                JSONObject payload = envelope.getJSONObject("payload");
                String payloadSha = sha256Hex(payload.toString());
                if (!"2".equals(request.headers.get("x-supra-launcher-log-version"))) {
                    return new SwapResponse(400, "{\"error\":\"LAUNCHER_LOG_HEADER_REQUIRED\"}");
                }
                if (!envelope.optString("content_sha256", "").equals(payloadSha)) {
                    return new SwapResponse(400, "{\"error\":\"LAUNCHER_LOG_CONTENT_HASH_MISMATCH\"}");
                }
                JSONArray capabilities = envelope.optJSONArray("receipt_capabilities");
                boolean hasCapability = false;
                if (capabilities != null) {
                    for (int i = 0; i < capabilities.length(); i++) {
                        if ("archive_receipt_v2".equals(capabilities.optString(i))) hasCapability = true;
                    }
                }
                if (!hasCapability) {
                    return new SwapResponse(400, "{\"error\":\"LAUNCHER_LOG_CAPABILITY_REQUIRED\"}");
                }
                lastBundleId.set(envelope.optString("bundle_id", ""));
                lastContentSha.set(payloadSha);
                if (postBodies.size() == 1) {
                    return new SwapResponse(202,
                            "{\"status\":\"BUFFERED\",\"archived\":false,\"durable\":false,\"archive_status\":\"CORE_STAGED\",\"content_verified\":false}");
                }
                return new SwapResponse(200, terminalReceipt(lastBundleId.get(), lastContentSha.get()));
            }
            if ("GET".equals(request.method) && request.path.equals("/api/pda/launcher/logs/status")) {
                getQueries.add(request.query);
                if (conflict) {
                    return new SwapResponse(409, "{\"error\":\"LAUNCHER_LOG_CONTENT_MISMATCH\"}");
                }
                String expectedQuery = "device_key=" + DEVICE_KEY + "&bundle_id=" + lastBundleId.get()
                        + "&content_sha256=" + lastContentSha.get();
                if (!expectedQuery.equals(request.query)) {
                    return new SwapResponse(409, "{\"error\":\"LAUNCHER_LOG_CONTENT_MISMATCH\"}");
                }
                return new SwapResponse(200, terminalReceipt(lastBundleId.get(), lastContentSha.get()));
            }
            return new SwapResponse(404, "{\"error\":\"NOT_FOUND\"}");
        } catch (Throwable error) {
            return new SwapResponse(500, "{\"error\":\"TEST_SERVER_FAILURE\"}");
        }
    }

    private static String terminalReceipt(String bundleId, String contentSha) {
        return "{\"receipt_version\":2,\"status\":\"ARCHIVE_SYNCED\",\"durable\":true,"
                + "\"archived\":true,\"content_verified\":true,\"bundle_id\":\"" + bundleId
                + "\",\"content_sha256\":\"" + contentSha
                + "\",\"receipt_id\":\"local_test_receipt_1\",\"stored_at\":\"2027-01-01T00:00:00Z\"}";
    }

    private static String sha256Hex(String value) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(value.getBytes(StandardCharsets.UTF_8));
        StringBuilder out = new StringBuilder(hash.length * 2);
        for (byte b : hash) out.append(String.format(Locale.US, "%02x", b & 0xff));
        return out.toString();
    }

    private static void writeFile(File file, String content) throws IOException {
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }

    @Test
    public void uploadFileFirstSendOverHttpPersistsEnvelopeAndGetVerifiesIt() throws Exception {
        File dir = tmp.newFolder("uploadHttp");
        File file = new File(dir, "launcher-log-2026-12-28-s1230.jsonl");
        writeFile(file,
                "{\"ts\":\"2026-12-28T05:30:00.000Z\",\"event\":\"invoice_scan\",\"clock_verified\":true,"
                        + "\"data\":{\"note\":\"H\u00e0ng \u0111\u1ee3i\\nqu\u00e9t m\u00e3\",\"count\":2}}\n"
                        + "{\"ts\":\"2026-12-28T05:30:01.000Z\",\"event\":\"sync\",\"clock_verified\":true,"
                        + "\"data\":\"valid\\\"quote\"}\n");

        LauncherDiagnostics.PostResult first = LauncherDiagnostics.uploadFile(
                null, file, DEVICE_KEY, "2026-12-28", false, "", "");
        assertEquals(LauncherDiagnostics.UPLOAD_BUFFERED, first.status);
        assertEquals(202, first.httpCode);
        assertEquals(1, postBodies.size());
        String capturedBody = postBodies.get(0);

        JSONObject request = new JSONObject(capturedBody);
        JSONObject payload = request.getJSONObject("payload");
        String payloadSha = sha256Hex(payload.toString());
        assertEquals(payloadSha, request.getString("content_sha256"));
        String expectedBundleId = LauncherDiagnostics.canonicalBundleId(
                DEVICE_KEY, "2026-12-28", "s1230", payloadSha);
        assertEquals(expectedBundleId, request.getString("bundle_id"));
        assertEquals("launcher_daily_diagnostic", request.getString("reason"));
        assertTrue("Vietnamese payload must be transmitted intact",
                payload.getJSONArray("events").getJSONObject(0).getJSONObject("data")
                        .getString("note").contains("H\u00e0ng \u0111\u1ee3i"));
        assertTrue("Sealed v2 envelope must survive a lost response",
                new File(dir, file.getName() + ".receipt-v2").isFile());

        String goldenPath = System.getenv("SUPRA_CAPTURE_GOLDEN");
        if (goldenPath != null && !goldenPath.trim().isEmpty()) {
            Files.write(new File(goldenPath).toPath(), capturedBody.getBytes(StandardCharsets.UTF_8));
        }

        // A local writer may append while the POST response is lost. The retry
        // must resend the exact persisted envelope and identity, not rehash.
        Files.write(file.toPath(),
                "{\"ts\":\"2026-12-28T05:31:00.000Z\",\"event\":\"after_post\",\"clock_verified\":true}\n"
                        .getBytes(StandardCharsets.UTF_8),
                StandardOpenOption.APPEND);
        LauncherDiagnostics.PostResult retry = LauncherDiagnostics.uploadFile(
                null, file, DEVICE_KEY, "2026-12-28", false, "", "");
        assertEquals(LauncherDiagnostics.UPLOAD_ARCHIVE_SYNCED, retry.status);
        assertEquals(200, retry.httpCode);
        assertEquals(2, postBodies.size());
        assertEquals("retry body must be byte-for-byte the persisted envelope",
                capturedBody, postBodies.get(1));

        LauncherDiagnostics.ReceiptResult receipt = LauncherDiagnostics.checkDriveArchiveReceipt(
                file, DEVICE_KEY, expectedBundleId, payloadSha);
        assertEquals(LauncherDiagnostics.UPLOAD_ARCHIVE_SYNCED, receipt.status);
        assertEquals(1, getQueries.size());

        conflict = true;
        LauncherDiagnostics.ReceiptResult mismatch = LauncherDiagnostics.checkDriveArchiveReceipt(
                file, DEVICE_KEY, expectedBundleId, payloadSha);
        assertEquals(LauncherDiagnostics.UPLOAD_CONTENT_MISMATCH, mismatch.status);
    }
}
