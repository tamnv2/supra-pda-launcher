package vn.supra.pdalauncher;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class LauncherDiagnosticsQueueTest {
    private static final String DEVICE_KEY =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final long TRUSTED_NOW_MS = 1798100000000L; // 2026-12-24

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    private File writeLog(File dir, String name, String content) throws Exception {
        File f = new File(dir, name);
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        }
        return f;
    }

    @Test
    public void conflict409NeverDeletesOrBuffersCollidingFileBAfterRestart() throws Exception {
        File dirA = tmp.newFolder("dirA");
        File dirB = tmp.newFolder("dirB");
        String fileName = "launcher-log-2026-12-23-s1230.jsonl";
        String contentA = "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"alpha_1\",\"clock_verified\":true}\n";
        String contentB = "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"bravo_2\",\"clock_verified\":true}\n";
        assertEquals(contentA.getBytes(StandardCharsets.UTF_8).length,
                contentB.getBytes(StandardCharsets.UTF_8).length);

        File fileA = writeLog(dirA, fileName, contentA);
        File fileB = writeLog(dirB, fileName, contentB);
        String bundleA = LauncherDiagnostics.bundleIdFor(fileA, DEVICE_KEY, "2026-12-23");
        String bundleB = LauncherDiagnostics.bundleIdFor(fileB, DEVICE_KEY, "2026-12-23");
        assertEquals("Same device, date, segment and byte length collide on bundle_id", bundleA, bundleB);
        assertNotEquals(
                LauncherDiagnostics.contentSha256For(fileA),
                LauncherDiagnostics.contentSha256For(fileB));

        AtomicInteger postCalls = new AtomicInteger();
        AtomicInteger receiptCalls = new AtomicInteger();
        List<String> statuses = new ArrayList<>();
        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public int postBundle(File file, String dk, String date, boolean manual, String bid, String sha) {
                postCalls.incrementAndGet();
                return LauncherDiagnostics.classifyHttpError(409, "LAUNCHER_LOG_BUNDLE_CONFLICT");
            }

            @Override
            public int checkReceipt(File file, String dk, String bid, String sha) {
                receiptCalls.incrementAndGet();
                // Even if a buggy/legacy receipt endpoint returned A's DRIVE_SYNCED, 409 must never consult it.
                return LauncherDiagnostics.UPLOAD_DRIVE_SYNCED;
            }
        };

        // Run 1: POST B returns 409 LAUNCHER_LOG_BUNDLE_CONFLICT
        LauncherDiagnostics.processUploadQueue(dirB, DEVICE_KEY, TRUSTED_NOW_MS, false, transport,
                (code, st) -> statuses.add(code + ":" + st));

        assertEquals(1, postCalls.get());
        assertEquals("409 conflict must not clear via /status receipt", 0, receiptCalls.get());
        assertTrue("File B must remain intact", fileB.exists());
        assertTrue("File B must be marked .conflict", new File(dirB, fileName + ".conflict").exists());
        assertFalse("File B must not be marked .buffered", new File(dirB, fileName + ".buffered").exists());
        assertFalse("File B must not be marked .sent", new File(dirB, fileName + ".sent").exists());
        assertTrue(statuses.contains("409:HTTP_409_LAUNCHER_LOG_BUNDLE_CONFLICT"));

        // Run 2 (simulated restart): File B stays intact and is not re-POSTed or deleted
        LauncherDiagnostics.processUploadQueue(dirB, DEVICE_KEY, TRUSTED_NOW_MS, false, transport,
                (code, st) -> statuses.add(code + ":" + st));
        assertEquals(1, postCalls.get());
        assertTrue("File B must still exist after restart", fileB.exists());
    }

    @Test
    public void lostResponseAndStaleBufferedMarkerRequireContentVerifiedReceipt() throws Exception {
        File dir = tmp.newFolder("lostResp");
        String fileName = "launcher-log-2026-12-23-s1230.jsonl";
        File fileB = writeLog(dir, fileName,
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"bravo_2\",\"clock_verified\":true}\n");

        // Legacy receipt without content_verified=true must NOT delete file
        assertEquals(LauncherDiagnostics.RECEIPT_UNVERIFIED,
                LauncherDiagnostics.parseReceiptResponse(200, "{\"status\":\"DRIVE_SYNCED\",\"archived\":true}"));
        assertEquals(LauncherDiagnostics.UPLOAD_CONTENT_MISMATCH,
                LauncherDiagnostics.parseReceiptResponse(409, "{\"status\":\"CONFLICT\"}"));
        assertEquals(LauncherDiagnostics.UPLOAD_DRIVE_SYNCED,
                LauncherDiagnostics.parseReceiptResponse(200,
                        "{\"status\":\"DRIVE_SYNCED\",\"archived\":true,\"content_verified\":true}"));

        // Lost response on B when server has A -> receipt returns UPLOAD_CONTENT_MISMATCH -> B kept & quarantined
        LauncherDiagnostics.UploadTransport mismatchTransport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public int postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                return LauncherDiagnostics.UPLOAD_TRANSPORT_ERROR;
            }

            @Override
            public int checkReceipt(File f, String dk, String bid, String sha) {
                return LauncherDiagnostics.UPLOAD_CONTENT_MISMATCH;
            }
        };
        LauncherDiagnostics.processUploadQueue(dir, DEVICE_KEY, TRUSTED_NOW_MS, false, mismatchTransport,
                (code, st) -> { });
        assertTrue("File B must not be deleted on content mismatch", fileB.exists());
        assertTrue(new File(dir, fileName + ".conflict").exists());
    }

    @Test
    public void automaticWindowStopsAfterOnePostAndQuarantinedFileDoesNotBlockNextWindow() throws Exception {
        File dir = tmp.newFolder("windowLimit");
        File file1 = writeLog(dir, "launcher-log-2026-12-22-s1230.jsonl",
                "{\"ts\":\"2026-12-22T05:30:00.000Z\",\"event\":\"first\",\"clock_verified\":true}\n");
        File file2 = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl",
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"second\",\"clock_verified\":true}\n");

        AtomicInteger postCalls = new AtomicInteger();
        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public int postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                postCalls.incrementAndGet();
                if (f.getName().contains("2026-12-22")) {
                    return LauncherDiagnostics.UPLOAD_CONFLICT;
                }
                return LauncherDiagnostics.UPLOAD_DRIVE_SYNCED;
            }

            @Override
            public int checkReceipt(File f, String dk, String bid, String sha) {
                return LauncherDiagnostics.RECEIPT_MISSING;
            }
        };

        // Window 1: file1 gets 409 -> quarantined and stops (strictly 1 POST)
        LauncherDiagnostics.processUploadQueue(dir, DEVICE_KEY, TRUSTED_NOW_MS, false, transport,
                (code, st) -> { });
        assertEquals("At most 1 POST per automatic window", 1, postCalls.get());
        assertTrue(file1.exists());
        assertTrue(file2.exists());

        // Window 2: file1 is skipped (quarantined), file2 uploads and is deleted
        LauncherDiagnostics.processUploadQueue(dir, DEVICE_KEY, TRUSTED_NOW_MS, false, transport,
                (code, st) -> { });
        assertEquals(2, postCalls.get());
        assertTrue("Quarantined file1 still preserved", file1.exists());
        assertFalse("Valid file2 uploaded and deleted after DRIVE_SYNCED", file2.exists());
    }

    @Test
    public void failedFileIsNotAbandonedForeverAndValidRetryCompletes() throws Exception {
        File dir = tmp.newFolder("failedRecovery");
        File file = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl",
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"ok\",\"clock_verified\":true}\n");

        AtomicInteger postCalls = new AtomicInteger();
        LauncherDiagnostics.UploadTransport firstFailThenOk = new LauncherDiagnostics.UploadTransport() {
            @Override
            public int postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                int n = postCalls.incrementAndGet();
                return n == 1 ? LauncherDiagnostics.UPLOAD_LOCAL_INVALID : LauncherDiagnostics.UPLOAD_DRIVE_SYNCED;
            }

            @Override
            public int checkReceipt(File f, String dk, String bid, String sha) {
                return LauncherDiagnostics.RECEIPT_MISSING;
            }
        };

        // Auto run 1: local invalid -> marked .failed
        LauncherDiagnostics.processUploadQueue(dir, DEVICE_KEY, TRUSTED_NOW_MS, false, firstFailThenOk,
                (code, st) -> { });
        assertTrue(file.exists());
        assertTrue(new File(dir, file.getName() + ".failed").exists());

        // Auto run 2 (unchanged): skipped without blocking
        LauncherDiagnostics.processUploadQueue(dir, DEVICE_KEY, TRUSTED_NOW_MS, false, firstFailThenOk,
                (code, st) -> { });
        assertEquals(1, postCalls.get());

        // Manual retry clears .failed and completes valid upload
        LauncherDiagnostics.processUploadQueue(dir, DEVICE_KEY, TRUSTED_NOW_MS, true, firstFailThenOk,
                (code, st) -> { });
        assertEquals(2, postCalls.get());
        assertFalse("File uploaded and removed on manual retry", file.exists());
    }
}
