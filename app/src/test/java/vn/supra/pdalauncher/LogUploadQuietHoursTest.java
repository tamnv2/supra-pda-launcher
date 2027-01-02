package vn.supra.pdalauncher;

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
import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * R3 quiet window (00:00-05:00 Asia/Ho_Chi_Minh, Owner rule 2027-01-02) for the
 * Launcher daily diagnostics upload.
 *
 * Proves both exact boundaries, a device zone that is not Vietnam, mid-batch /
 * multi-segment blocking, that a receipt (ACK) for an already-sent bundle is still
 * applied, and that the real gate in LauncherDiagnostics.uploadFile() stops the
 * POST against a loopback test server. No device and no real network.
 */
public class LogUploadQuietHoursTest {

    private static final String DEVICE_KEY =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    private static final String DATE = "2026-12-28";

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private ServerSocket serverSocket;
    private Thread serverThread;
    private volatile boolean running;
    private String previousBaseUrl;
    private TimeZone previousZone;
    private Long previousOverride;
    private final AtomicInteger posts = new AtomicInteger();
    private final List<String> requests = new CopyOnWriteArrayList<>();

    @Before
    public void setUp() throws Exception {
        previousBaseUrl = LauncherDiagnostics.apiBaseUrl;
        previousZone = TimeZone.getDefault();
        previousOverride = LogUploadQuietHours.nowOverrideMs;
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
        }, "launcher-quiet-hours-test");
        serverThread.setDaemon(true);
        serverThread.start();
        LauncherDiagnostics.apiBaseUrl = "http://127.0.0.1:" + serverSocket.getLocalPort()
                + "/api/pda/launcher/logs";
    }

    @After
    public void tearDown() throws Exception {
        LauncherDiagnostics.apiBaseUrl = previousBaseUrl;
        LogUploadQuietHours.nowOverrideMs = previousOverride;
        if (previousZone != null) TimeZone.setDefault(previousZone);
        running = false;
        if (serverSocket != null) serverSocket.close();
        if (serverThread != null) serverThread.join(2000L);
    }

    private void serve(Socket socket) throws Exception {
        InputStream input = socket.getInputStream();
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(input, StandardCharsets.ISO_8859_1));
        String requestLine = reader.readLine();
        if (requestLine == null || requestLine.trim().isEmpty()) return;
        String[] parts = requestLine.split(" ");
        int length = 0;
        String line;
        while ((line = reader.readLine()) != null && !line.isEmpty()) {
            int index = line.indexOf(":");
            if (index > 0 && "content-length".equalsIgnoreCase(line.substring(0, index).trim())) {
                try {
                    length = Integer.parseInt(line.substring(index + 1).trim());
                } catch (NumberFormatException ignored) { }
            }
        }
        byte[] body = new byte[Math.max(0, length)];
        int offset = 0;
        while (offset < body.length) {
            int read = input.read(body, offset, body.length - offset);
            if (read < 0) break;
            offset += read;
        }
        String target = parts.length > 1 ? parts[1] : "/";
        String path = target;
        String query = "";
        int q = target.indexOf("?");
        if (q >= 0) {
            path = target.substring(0, q);
            query = target.substring(q + 1);
        }
        String method = parts.length > 0 ? parts[0] : "GET";
        requests.add(method + " " + path);
        int code;
        String response;
        if ("POST".equals(method) && "/api/pda/launcher/logs".equals(path)) {
            posts.incrementAndGet();
            code = 202;
            response = "{\"status\":\"BUFFERED\",\"archived\":false,\"durable\":false,"
                    + "\"archive_status\":\"CORE_STAGED\",\"content_verified\":false}";
        } else if ("/api/pda/launcher/logs/status".equals(path)) {
            code = 200;
            response = terminalReceipt(queryValue(query, "bundle_id"),
                    queryValue(query, "content_sha256"));
        } else {
            code = 404;
            response = "{\"error\":\"NOT_FOUND\"}";
        }
        byte[] output = response.getBytes(StandardCharsets.UTF_8);
        OutputStream out = socket.getOutputStream();
        String statusText = code == 200 ? "OK" : code == 202 ? "Accepted" : "Not Found";
        out.write(("HTTP/1.1 " + code + " " + statusText + "\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + output.length + "\r\n"
                + "Connection: close\r\n\r\n")
                .getBytes(StandardCharsets.ISO_8859_1));
        out.write(output);
        out.flush();
    }

    private static String queryValue(String query, String key) {
        for (String part : query.split("&")) {
            int eq = part.indexOf("=");
            if (eq > 0 && part.substring(0, eq).equals(key)) return part.substring(eq + 1);
        }
        return "";
    }

    private static String terminalReceipt(String bundleId, String contentSha) {
        return "{\"receipt_version\":2,\"status\":\"ARCHIVE_SYNCED\","
                + "\"durable\":true,\"archived\":true,\"content_verified\":true,"
                + "\"bundle_id\":\"" + bundleId + "\","
                + "\"content_sha256\":\"" + contentSha + "\","
                + "\"receipt_id\":\"local_test_receipt_1\","
                + "\"stored_at\":\"2027-01-01T00:00:00Z\"}";
    }

    private static void writeFile(File file, String content) throws IOException {
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static long vnMs(int day, int hour, int minute, int second) {
        Calendar calendar = Calendar.getInstance(LogUploadQuietHours.ZONE, Locale.US);
        calendar.clear();
        calendar.set(2027, Calendar.JANUARY, day, hour, minute, second);
        return calendar.getTimeInMillis();
    }

    private static int vnSecondOfDay(long epochMillis) {
        Calendar calendar = Calendar.getInstance(LogUploadQuietHours.ZONE, Locale.US);
        calendar.setTimeInMillis(epochMillis);
        return calendar.get(Calendar.HOUR_OF_DAY) * 3600 + calendar.get(Calendar.MINUTE) * 60
                + calendar.get(Calendar.SECOND);
    }

    private static String segment(String eventName) {
        return "{\"ts\":\"2026-12-28T05:30:00.000Z\",\"event\":\"seg_"
                + eventName + "\",\"clock_verified\":true}\n";
    }

    private File newSegment(String name) throws IOException {
        File dir = tmp.newFolder("quiet_" + name);
        File file = new File(dir, "launcher-log-" + DATE + "-s1230.jsonl");
        writeFile(file, segment(name));
        return file;
    }

    private LauncherDiagnostics.UploadTransport realTransport() {
        return new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(File file, String deviceKey, String date,
                    boolean manual, String bundleId, String contentSha256) {
                posts.incrementAndGet();
                return LauncherDiagnostics.uploadFile(null, file, deviceKey, date, manual, bundleId,
                        contentSha256);
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File file, String deviceKey,
                    String bundleId, String contentSha256) {
                return LauncherDiagnostics.checkDriveArchiveReceipt(file, deviceKey, bundleId,
                        contentSha256);
            }
        };
    }

    @Test
    public void twentyThreeFiftyNineFiftyNineIsNormal() {
        assertEquals(86399, vnSecondOfDay(vnMs(2, 23, 59, 59)));
        assertFalse(LogUploadQuietHours.isWithinWindow(vnMs(2, 23, 59, 59)));
    }

    @Test
    public void midnightIsQuiet() {
        assertEquals(0, vnSecondOfDay(vnMs(2, 0, 0, 0)));
        assertTrue(LogUploadQuietHours.isWithinWindow(vnMs(2, 0, 0, 0)));
    }

    @Test
    public void fourFiftyNineFiftyNineIsQuiet() {
        assertTrue(LogUploadQuietHours.isWithinWindow(vnMs(2, 4, 59, 59)));
    }

    @Test
    public void fiveOClockIsNormalAgain() {
        assertEquals(5 * 3600, vnSecondOfDay(vnMs(2, 5, 0, 0)));
        assertFalse(LogUploadQuietHours.isWithinWindow(vnMs(2, 5, 0, 0)));
    }

    @Test
    public void deviceZoneOutsideVietnamDoesNotChangeTheWindow() {
        for (String deviceZone : new String[] {"UTC", "America/New_York", "Europe/Berlin", "Asia/Tokyo"}) {
            TimeZone.setDefault(TimeZone.getTimeZone(deviceZone));
            assertTrue(deviceZone + " holds at 00:00 VN", LogUploadQuietHours.isWithinWindow(vnMs(2, 0, 0, 0)));
            assertTrue(deviceZone + " holds at 04:59:59 VN", LogUploadQuietHours.isWithinWindow(vnMs(2, 4, 59, 59)));
            assertFalse(deviceZone + " idle at 05:00 VN", LogUploadQuietHours.isWithinWindow(vnMs(2, 5, 0, 0)));
            assertFalse(deviceZone + " idle at 23:59:59 VN", LogUploadQuietHours.isWithinWindow(vnMs(2, 23, 59, 59)));
        }
    }

    @Test
    public void realGateStopsThePostInsideTheWindow() throws Exception {
        LogUploadQuietHours.nowOverrideMs = Long.valueOf(vnMs(2, 2, 0, 0));
        File file = newSegment("inside");
        LauncherDiagnostics.PostResult result = LauncherDiagnostics.uploadFile(
                null, file, DEVICE_KEY, DATE, false, "", "");
        assertEquals(LauncherDiagnostics.UPLOAD_QUIET_HOURS, result.status);
        assertEquals("no HTTP request may leave during the window", 0, posts.get());
        assertTrue("the gate must fire before any I/O", requests.isEmpty());
    }

    @Test
    public void realGateLetsTheSameUploadGoAtFive() throws Exception {
        LogUploadQuietHours.nowOverrideMs = Long.valueOf(vnMs(2, 5, 0, 0));
        File file = newSegment("after");
        LauncherDiagnostics.PostResult result = LauncherDiagnostics.uploadFile(
                null, file, DEVICE_KEY, DATE, false, "", "");
        assertFalse("the upload must not be held at 05:00",
                result.status == LauncherDiagnostics.UPLOAD_QUIET_HOURS);
        assertEquals(1, posts.get());
    }

    @Test
    public void receiptForAnAlreadySentBundleIsStillAppliedInsideTheWindow() throws Exception {
        File file = newSegment("ack");
        String sha = repeated("b", 64);
        writeFile(new File(file.getParentFile(), file.getName() + ".receipt-v2"),
                "{\"bundle_id\":\"" + DEVICE_KEY + "\",\"content_sha256\":\""
                        + sha + "\"}");
        LogUploadQuietHours.nowOverrideMs = Long.valueOf(vnMs(2, 2, 0, 0));
        LauncherDiagnostics.ReceiptResult receipt = LauncherDiagnostics.checkDriveArchiveReceipt(
                file, DEVICE_KEY, DEVICE_KEY, sha);
        assertEquals("an ACK for a request that already left must still be applied",
                LauncherDiagnostics.UPLOAD_ARCHIVE_SYNCED, receipt.status);
        assertEquals(1, requests.size());
        assertEquals(0, posts.get());
    }

    @Test
    public void multipartBacklogStopsAtTheFirstHeldPostAndQueuesNoFiveAmFlush() throws Exception {
        File first = newSegment("batch1");
        File dir = first.getParentFile();
        for (String suffix : new String[] {"s1330", "s2030", "s2130"}) {
            writeFile(new File(dir, "launcher-log-" + DATE + "-" + suffix + ".jsonl"),
                    segment(suffix));
        }
        long quietNow = vnMs(2, 4, 59, 59);
        LogUploadQuietHours.nowOverrideMs = Long.valueOf(quietNow);
        List<String> recorded = new ArrayList<>();
        LauncherDiagnostics.QueueSummary summary = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, quietNow, true, false, realTransport(),
                (httpCode, status) -> recorded.add(status));
        assertEquals("the pass must stop at the first held POST", 1, posts.get());
        assertTrue("the held pass must report it", recorded.contains("QUIET_HOURS_WITHHELD"));
        assertEquals(0, summary.verifiedInPass);
        assertEquals("no segment may be dropped or marked sent", 4,
                dir.listFiles((d, name) -> name.startsWith("launcher-log-")
                        && name.endsWith(".jsonl")).length);
        assertTrue("no wake-up may be queued for 05:00",
                summary.nextWakeupDelayMs == Long.MAX_VALUE);
    }

    @Test
    public void withheldRecordIsUploadedOnTheNextNormalTurnAfterFive() throws Exception {
        File first = newSegment("resume1");
        File dir = first.getParentFile();
        long afterFive = vnMs(2, 5, 0, 0);
        LogUploadQuietHours.nowOverrideMs = Long.valueOf(afterFive);
        LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, afterFive, true, false, realTransport(), (httpCode, status) -> { });
        assertTrue("the next normal turn must send the withheld record", posts.get() >= 1);
    }

    private static String repeated(String value, int count) {
        StringBuilder out = new StringBuilder(value.length() * count);
        for (int i = 0; i < count; i++) out.append(value);
        return out.toString();
    }
}