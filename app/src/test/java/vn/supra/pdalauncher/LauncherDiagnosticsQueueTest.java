package vn.supra.pdalauncher;

import org.json.JSONObject;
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
    private static final String VECTOR_DEVICE_KEY =
            "1111111111111111111111111111111111111111111111111111111111111111";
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

    private void writeMarker(File dir, String name, String content) throws Exception {
        try (FileOutputStream out = new FileOutputStream(new File(dir, name))) {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        }
    }

    private LauncherDiagnostics.ReceiptResult archiveSyncedReceipt(String bundleId, String contentSha256) {
        return LauncherDiagnostics.parseReceiptV2Result(200,
                "{\"receipt_version\":2,\"status\":\"ARCHIVE_SYNCED\",\"durable\":true,\"archived\":true,\"content_verified\":true,\"bundle_id\":\""
                        + bundleId + "\",\"content_sha256\":\"" + contentSha256
                        + "\",\"receipt_id\":\"r-1\",\"stored_at\":\"2027-01-01T00:00:00Z\"}",
                bundleId, contentSha256);
    }

    @Test
    public void g2SyntheticHashVectorsMatchExactlyAndSeparateSameLengthContent() throws Exception {
        File dirA = tmp.newFolder("vecA");
        File dirB = tmp.newFolder("vecB");
        String fileName = "launcher-log-2026-12-28-s1230.jsonl";
        String vecA = "{\"ts\":\"2026-12-28T05:30:00Z\",\"event\":\"boot\"}\n";
        String vecB = "{\"ts\":\"2026-12-28T05:30:00Z\",\"event\":\"sync\"}\n";
        assertEquals(vecA.getBytes(StandardCharsets.UTF_8).length,
                vecB.getBytes(StandardCharsets.UTF_8).length);

        File fA = writeLog(dirA, fileName, vecA);
        File fB = writeLog(dirB, fileName, vecB);

        assertEquals("16391fff831cf15bff00bce68e368201fe86c5aa9181955653d8daa0192f75d6",
                LauncherDiagnostics.contentSha256For(fA));
        assertEquals("fd2dbdfe35cb3f3b2478a0c23bebbb78a6926b00a47b88ee2cbe1fd22c7267b3",
                LauncherDiagnostics.bundleIdFor(fA, VECTOR_DEVICE_KEY, "2026-12-28"));

        assertEquals("94fd0bf5102b63cc107604f9a3b9c84e87fbe623b64716a76244fda5cc4c3f87",
                LauncherDiagnostics.contentSha256For(fB));
        assertEquals("bebfd589422eb6e190ec7ee1d4a4792bb3bd4a57ade395a5d2cf4ae5aac0ca28",
                LauncherDiagnostics.bundleIdFor(fB, VECTOR_DEVICE_KEY, "2026-12-28"));

        assertNotEquals(
                LauncherDiagnostics.bundleIdFor(fA, VECTOR_DEVICE_KEY, "2026-12-28"),
                LauncherDiagnostics.bundleIdFor(fB, VECTOR_DEVICE_KEY, "2026-12-28"));
    }

    @Test
    public void legacyConflictMigratesOnceTo64HexAfterMismatchAndNeverOverwrites() throws Exception {
        File dir = tmp.newFolder("legacyConflict");
        String fileName = "launcher-log-2026-12-23-s1230.jsonl";
        File file = writeLog(dir, fileName,
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"bravo_2\",\"clock_verified\":true}\n");
        String legacyId = LauncherDiagnostics.legacyBundleIdFor(file, DEVICE_KEY, "2026-12-23");
        String canonicalId = LauncherDiagnostics.bundleIdFor(file, DEVICE_KEY, "2026-12-23");
        writeMarker(dir, fileName + ".conflict", legacyId);

        List<String> receiptBids = new ArrayList<>();
        List<String> postBids = new ArrayList<>();
        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(
                    File f, String dk, String date, boolean manual, String bid, String sha) {
                postBids.add(bid);
                return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_DRIVE_SYNCED, 200, 0L, "DRIVE_SYNCED");
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File f, String dk, String bid, String sha) {
                receiptBids.add(bid);
                if (legacyId.equals(bid)) {
                    return LauncherDiagnostics.parseReceiptResult(409, "");
                }
                return archiveSyncedReceipt(bid, sha);
            }
        };

        LauncherDiagnostics.QueueSummary s = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS, true, false, true, transport, (c, st) -> { });

        assertEquals("Legacy ID must be probed via GET /status first", legacyId, receiptBids.get(0));
        assertEquals("Must transition once to canonical 64-hex ID for POST", 1, postBids.size());
        assertEquals(canonicalId, postBids.get(0));
        assertEquals("Must confirm via GET /status before deleting", canonicalId, receiptBids.get(1));
        assertEquals(1, s.verifiedInPass);
        assertFalse("File removed only after terminal archive receipt v2", file.exists());
    }

    @Test
    public void get503RetriesSameLegacyIdNeverTreatedAsNotFound() throws Exception {
        File dir = tmp.newFolder("legacy503");
        String fileName = "launcher-log-2026-12-23-s1230.jsonl";
        File file = writeLog(dir, fileName,
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"alpha\",\"clock_verified\":true}\n");
        String legacyId = LauncherDiagnostics.legacyBundleIdFor(file, DEVICE_KEY, "2026-12-23");
        writeMarker(dir, fileName + ".buffered", legacyId);

        AtomicInteger posts = new AtomicInteger();
        List<String> checked = new ArrayList<>();
        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                posts.incrementAndGet();
                return LauncherDiagnostics.PostResult.of(LauncherDiagnostics.UPLOAD_BUFFERED);
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File f, String dk, String bid, String sha) {
                checked.add(bid);
                return LauncherDiagnostics.parseReceiptResult(503,
                        "{\"status\":\"UNAVAILABLE\",\"error\":\"LAUNCHER_LOG_STATUS_UNAVAILABLE\",\"retryable\":true}");
            }
        };

        LauncherDiagnostics.QueueSummary s = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS, true, false, true, transport, (c, st) -> { });

        assertEquals(0, posts.get());
        assertEquals(1, checked.size());
        assertEquals(legacyId, checked.get(0));
        assertTrue(file.exists());
        JSONObject meta = LauncherDiagnostics.readMeta(file);
        assertFalse("503 must NOT mark legacy_probed=true", meta.getBoolean("legacy_probed"));
        assertTrue("Must schedule retry wakeup", s.nextWakeupDelayMs > 0 && s.nextWakeupDelayMs < Long.MAX_VALUE);
    }

    @Test
    public void missingStoredHashReplaysSameLegacyIdIdempotentlyNeverBlindDeletes() throws Exception {
        File dir = tmp.newFolder("missingHash");
        String fileName = "launcher-log-2026-12-23-s1230.jsonl";
        File file = writeLog(dir, fileName,
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"alpha\",\"clock_verified\":true}\n");
        String legacyId = LauncherDiagnostics.legacyBundleIdFor(file, DEVICE_KEY, "2026-12-23");
        writeMarker(dir, fileName + ".buffered", legacyId);

        List<String> postIds = new ArrayList<>();
        AtomicInteger checks = new AtomicInteger();
        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                postIds.add(bid);
                return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_BUFFERED, 202, 0L, "BUFFERED");
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File f, String dk, String bid, String sha) {
                int n = checks.incrementAndGet();
                if (n == 1) {
                    return LauncherDiagnostics.parseReceiptResult(200,
                            "{\"status\":\"BUFFERED\",\"archived\":false,\"content_verified\":false,\"content_hash_state\":\"MISSING_STORED_HASH\"}");
                }
                return LauncherDiagnostics.parseReceiptResult(200,
                        "{\"status\":\"BUFFERED\",\"archived\":false,\"content_verified\":true,\"content_hash_state\":\"MATCHED\"}");
            }
        };

        LauncherDiagnostics.processUploadQueue(dir, DEVICE_KEY, TRUSTED_NOW_MS, true, false, true, transport, (c, st) -> { });

        assertEquals(1, postIds.size());
        assertEquals("Idempotent replay must use SAME legacy ID", legacyId, postIds.get(0));
        assertTrue("File must remain until DRIVE_SYNCED verified", file.exists());
    }

    @Test
    public void post200WithoutVerifiedGetStatusNeverDeletesRawFile() throws Exception {
        File dir = tmp.newFolder("strictGetStatus");
        File file = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl",
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"ok\",\"clock_verified\":true}\n");

        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_DRIVE_SYNCED, 200, 0L, "DRIVE_SYNCED");
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File f, String dk, String bid, String sha) {
                // A v1 DRIVE_SYNCED response cannot authorize queue deletion.
                return LauncherDiagnostics.parseReceiptResult(200,
                        "{\"status\":\"DRIVE_SYNCED\",\"archived\":true,\"content_verified\":true}");
            }
        };

        LauncherDiagnostics.QueueSummary s = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS, true, false, true, transport, (c, st) -> { });

        assertTrue("Raw log must survive a non-v2 terminal receipt", file.exists());
        assertEquals(0, s.verifiedInPass);
        assertEquals(1, s.buffered);
    }

    @Test
    public void rateLimit429HonorsRetryAfterAndPausesDrain() throws Exception {
        File dir = tmp.newFolder("rateLimit");
        File f1 = writeLog(dir, "launcher-log-2026-12-22-s1230.jsonl",
                "{\"ts\":\"2026-12-22T05:30:00.000Z\",\"event\":\"a\",\"clock_verified\":true}\n");
        File f2 = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl",
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"b\",\"clock_verified\":true}\n");

        AtomicInteger postCount = new AtomicInteger();
        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                postCount.incrementAndGet();
                return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_RATE_LIMITED, 429, 25_000L, "HTTP_429");
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File f, String dk, String bid, String sha) {
                return LauncherDiagnostics.ReceiptResult.of(LauncherDiagnostics.RECEIPT_MISSING);
            }
        };

        LauncherDiagnostics.QueueSummary s = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS, true, false, true, transport, (c, st) -> { });

        assertEquals("429 must immediately stop further POSTs in pass", 1, postCount.get());
        assertTrue(s.rateLimited);
        assertTrue("Wakeup delay must honor Retry-After >= 25s", s.nextWakeupDelayMs >= 25_000L);
        assertTrue(f1.exists() && f2.exists());
    }

    @Test
    public void oversizedOver180EventsSplitsSafelyPreservingAllLinesAndOrder() throws Exception {
        File dir = tmp.newFolder("oversized");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 250; i++) {
            sb.append("{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"e_").append(i)
                    .append("\",\"clock_verified\":true}\n");
        }
        File parent = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl", sb.toString());

        boolean split = LauncherDiagnostics.splitOversizedSegmentIfNeeded(parent, DEVICE_KEY, "2026-12-23", TRUSTED_NOW_MS);
        assertTrue("Oversized >180 file must split", split);
        assertFalse("Parent removed only after all parts verified", parent.exists());

        File[] parts = dir.listFiles((d, name) -> name.endsWith(".jsonl"));
        assertEquals("250 lines at max 140/part -> 2 parts", 2, parts.length);

        int total = 0;
        for (File part : parts) {
            assertTrue(new File(dir, part.getName() + ".closed").exists());
            assertTrue(new File(dir, part.getName() + ".meta").exists());
            String content = new String(java.nio.file.Files.readAllBytes(part.toPath()), StandardCharsets.UTF_8);
            String[] lines = content.trim().split("\n");
            assertTrue(lines.length <= 140);
            total += lines.length;
        }
        assertEquals("Zero events dropped during split", 250, total);
    }

    @Test
    public void fairInterleavingAndInvalidSegmentIsolationWithUntrustedClock() throws Exception {
        File dir = tmp.newFolder("fairness");
        File old1 = writeLog(dir, "launcher-log-2026-12-20-s1230.jsonl",
                "{\"ts\":\"2026-12-20T05:30:00.000Z\",\"event\":\"old1\",\"clock_verified\":false}\n");
        File bad = writeLog(dir, "launcher-log-2026-12-21-s1230.jsonl",
                "NOT_VALID_JSON\n");
        File newest = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl",
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"new1\",\"clock_verified\":false}\n");
        writeMarker(dir, old1.getName() + ".closed", "2026-12-20");
        writeMarker(dir, bad.getName() + ".closed", "2026-12-21");
        writeMarker(dir, newest.getName() + ".closed", "2026-12-23");

        List<String> postOrder = new ArrayList<>();
        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                postOrder.add(f.getName());
                if (f.getName().contains("2026-12-21")) {
                    return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_LOCAL_INVALID, 0, 0L, "INVALID_LOCAL_JSONL");
                }
                return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_DRIVE_SYNCED, 200, 0L, "DRIVE_SYNCED");
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File f, String dk, String bid, String sha) {
                return archiveSyncedReceipt(bid, sha);
            }
        };

        // Untrusted clock (clockTrusted=false) still drains sealed backlog fairly!
        LauncherDiagnostics.QueueSummary s = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS, false, false, true, transport, (c, st) -> { });

        assertEquals(2, s.verifiedInPass);
        assertEquals(1, s.blocked);
        assertEquals("Newest due segment prioritized first", newest.getName(), postOrder.get(0));
        assertEquals("Oldest backlog interleaved second", old1.getName(), postOrder.get(1));
        assertFalse(newest.exists());
        assertFalse(old1.exists());
        assertTrue("Invalid segment isolated and preserved for export", bad.exists());
    }

    @Test
    public void lostResponseAfterCommitRecoversViaGetStatusWithoutDuplicateDelete() throws Exception {
        File dir = tmp.newFolder("lostResp");
        File file = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl",
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"lost\",\"clock_verified\":true}\n");

        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
            @Override
            public LauncherDiagnostics.PostResult postBundle(File f, String dk, String date, boolean manual, String bid, String sha) {
                return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_TRANSPORT_ERROR, 0, 0L, "SocketTimeoutException");
            }

            @Override
            public LauncherDiagnostics.ReceiptResult checkReceipt(File f, String dk, String bid, String sha) {
                return archiveSyncedReceipt(bid, sha);
            }
        };

        LauncherDiagnostics.QueueSummary s = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS, true, false, true, transport, (c, st) -> { });

        assertEquals(1, s.verifiedInPass);
        assertFalse("Recovered verified receipt cleans local file safely", file.exists());
    }

    @Test
    public void persistedReceiptEnvelopeBindsAllFutureStatusProbes() throws Exception {
        File dir = tmp.newFolder("receiptHash");
        File file = writeLog(dir, "launcher-log-2026-12-23-s1230.jsonl",
                "{\"ts\":\"2026-12-23T05:30:00.000Z\",\"event\":\"receipt\",\"clock_verified\":true}\n");
        String payload = "{\"date\":\"2026-12-23\"}";
        String receiptHash = "70245809d437ff0ffa9e3974679e2e43b46d4b7c6664915e738cba500f8e5508";
        String bundleId = LauncherDiagnostics.canonicalBundleId(DEVICE_KEY, "2026-12-23", "s1230", receiptHash);
        String body = "{\"bundle_id\":\"" + bundleId + "\",\"content_sha256\":\"" + receiptHash
                + "\",\"boundary_id\":\"launcher:" + DEVICE_KEY.substring(0, 16)
                + ":2026-12-23:s1230\",\"device\":{\"device_key\":\"" + DEVICE_KEY
                + "\"},\"payload\":" + payload + "}";
        assertEquals(bundleId, LauncherDiagnostics.persistReceiptEnvelope(file, bundleId, receiptHash, body).bundleId);
        List<String> postHashes = new ArrayList<>();
        List<String> postBundles = new ArrayList<>();
        List<String> receiptHashes = new ArrayList<>();
        AtomicInteger checks = new AtomicInteger();

        LauncherDiagnostics.UploadTransport transport = new LauncherDiagnostics.UploadTransport() {
           @Override
           public LauncherDiagnostics.PostResult postBundle(
                    File f, String dk, String date, boolean manual, String bid, String sha) {
                postBundles.add(bid);
                postHashes.add(sha);
                return new LauncherDiagnostics.PostResult(LauncherDiagnostics.UPLOAD_BUFFERED, 202, 0L, "BUFFERED");
            }

           @Override
           public LauncherDiagnostics.ReceiptResult checkReceipt(
                    File f, String dk, String bid, String sha) {
                receiptHashes.add(sha);
                return checks.getAndIncrement() < 2
                        ? LauncherDiagnostics.ReceiptResult.of(LauncherDiagnostics.RECEIPT_MISSING)
                        : archiveSyncedReceipt(bid, sha);
            }
        };

        LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS, true, true, true, transport, (c, st) -> { });
        LauncherDiagnostics.QueueSummary retry = LauncherDiagnostics.processUploadQueue(
                dir, DEVICE_KEY, TRUSTED_NOW_MS + 1L, true, true, true, transport, (c, st) -> { });

        assertEquals(2, postHashes.size());
        assertEquals(receiptHash, postHashes.get(0));
        assertEquals(receiptHash, postHashes.get(1));
       assertEquals(bundleId, postBundles.get(0));
       assertEquals(bundleId, postBundles.get(1));
        assertEquals(receiptHash, receiptHashes.get(0));
        assertEquals(receiptHash, receiptHashes.get(1));
        assertEquals(1, retry.verifiedInPass);
        assertFalse("Terminal status probe removes the local segment", file.exists());
    }

    @Test
    public void receiptBundleIdPreservesExisting32And64IdsAcrossPayloadHashMigration() throws Exception {
        String payloadHash = "1".repeat(64);
        String rawFileBundleId = LauncherDiagnostics.canonicalBundleId(
                DEVICE_KEY, "2026-12-23", "s1230", "2".repeat(64));
        String receiptBundleId = LauncherDiagnostics.receiptBundleId(
                rawFileBundleId, DEVICE_KEY, "2026-12-23", "s1230", payloadHash);
        assertEquals(rawFileBundleId, receiptBundleId);

        String legacyId = "f".repeat(32);
        assertEquals(legacyId, LauncherDiagnostics.receiptBundleId(
                legacyId, DEVICE_KEY, "2026-12-23", "s1230", payloadHash));

        String fresh = LauncherDiagnostics.receiptBundleId(
                "", DEVICE_KEY, "2026-12-23", "s1230", payloadHash);
        assertEquals(LauncherDiagnostics.canonicalBundleId(
                DEVICE_KEY, "2026-12-23", "s1230", payloadHash), fresh);
    }

    @Test
    public void receiptV2RequiresExactDurableArchiveBinding() {
        String bundle = "a".repeat(64);
        String hash = "b".repeat(64);
        String valid = "{\"receipt_version\":2,\"status\":\"ARCHIVE_SYNCED\",\"durable\":true,\"archived\":true,\"content_verified\":true,\"bundle_id\":\"" + bundle + "\",\"content_sha256\":\"" + hash + "\",\"receipt_id\":\"r-1\",\"stored_at\":\"2027-01-01T00:00:00Z\"}";
        assertEquals(LauncherDiagnostics.UPLOAD_ARCHIVE_SYNCED,
                LauncherDiagnostics.parseReceiptV2Result(200, valid, bundle, hash).status);
        assertEquals(LauncherDiagnostics.RECEIPT_UNVERIFIED,
                LauncherDiagnostics.parseReceiptV2Result(200, valid.replace("\"durable\":true", "\"durable\":false"), bundle, hash).status);
        assertEquals(LauncherDiagnostics.UPLOAD_BUFFERED,
                LauncherDiagnostics.parseReceiptV2Result(200, "{\"status\":\"BUFFERED\"}", bundle, hash).status);
        assertEquals(LauncherDiagnostics.RECEIPT_UNVERIFIED,
                LauncherDiagnostics.parseReceiptV2Result(200,
                        "{\"status\":\"DRIVE_SYNCED\",\"archived\":true,\"content_verified\":true}", bundle, hash).status);
        assertNotEquals(LauncherDiagnostics.UPLOAD_ARCHIVE_SYNCED,
                LauncherDiagnostics.parseReceiptV2Result(200, valid.replace(bundle, "c".repeat(64)), bundle, hash).status);
    }
}
