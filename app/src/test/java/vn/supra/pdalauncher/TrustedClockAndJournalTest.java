package vn.supra.pdalauncher;

import org.json.JSONObject;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class TrustedClockAndJournalTest {

    private static final long VALID_EPOCH_MS = 1735000000000L;

    @Test
    public void extractServerEpochSupportsV21AndLegacyShapes() throws Exception {
        JSONObject nested = new JSONObject().put("trusted_server_time",
                new JSONObject().put("server_now_ms", VALID_EPOCH_MS).put("trusted", true));
        assertEquals(VALID_EPOCH_MS, TrustedServerClock.extractServerEpochMs(nested));

        JSONObject untrustedBlock = new JSONObject().put("trusted_server_time",
                new JSONObject().put("server_now_ms", VALID_EPOCH_MS).put("trusted", false));
        assertEquals(0L, TrustedServerClock.extractServerEpochMs(untrustedBlock));

        JSONObject numeric = new JSONObject().put("trusted_server_time", VALID_EPOCH_MS + 5000L);
        assertEquals(VALID_EPOCH_MS + 5000L, TrustedServerClock.extractServerEpochMs(numeric));

        JSONObject legacy = new JSONObject().put("server_now_ms", VALID_EPOCH_MS + 1000L);
        assertEquals(VALID_EPOCH_MS + 1000L, TrustedServerClock.extractServerEpochMs(legacy));

        JSONObject outOfRange = new JSONObject().put("server_now_ms", 1000L);
        assertEquals(0L, TrustedServerClock.extractServerEpochMs(outOfRange));
    }

    @Test
    public void computeTrustedTimeRejectsRebootNegativeDeltaAndExpiredAnchor() {
        Long ok = TrustedServerClock.computeTrustedTimeMs(VALID_EPOCH_MS, 10_000L, 5, 25_000L, 5);
        assertNotNull(ok);
        assertEquals(VALID_EPOCH_MS + 15_000L, ok.longValue());

        // Reboot changes boot count -> untrusted
        assertNull(TrustedServerClock.computeTrustedTimeMs(VALID_EPOCH_MS, 10_000L, 5, 25_000L, 6));
        // Negative elapsed delta -> untrusted
        assertNull(TrustedServerClock.computeTrustedTimeMs(VALID_EPOCH_MS, 25_000L, 5, 10_000L, 5));
        // Exceeds max anchor age (7 days) -> untrusted
        assertNull(TrustedServerClock.computeTrustedTimeMs(
                VALID_EPOCH_MS, 10_000L, 5, 10_000L + TrustedServerClock.MAX_ANCHOR_AGE_MS + 1L, 5));
    }

    @Test
    public void stampJournalEntrySetsTrustedFlagAccurately() throws Exception {
        JSONObject trustedEntry = new JSONObject().put("entry_type", "EXIT");
        TrustedServerClock.stampJournalEntry(trustedEntry, VALID_EPOCH_MS, 1700000000000L);
        assertEquals(VALID_EPOCH_MS, trustedEntry.getLong("at"));
        assertTrue(trustedEntry.getBoolean("trusted"));

        JSONObject untrustedEntry = new JSONObject().put("entry_type", "EXIT");
        TrustedServerClock.stampJournalEntry(untrustedEntry, null, 1735001234567L);
        assertEquals(1735001234567L, untrustedEntry.getLong("at"));
        assertFalse(untrustedEntry.getBoolean("trusted"));
    }

    @Test
    public void retryableJournalRejectionCoversPriorityBackpressureAndTrustedTime() {
        assertTrue(V2Commands.isRetryableJournalRejection(409, "SECURITY_LOCK_PRIORITY"));
        assertTrue(V2Commands.isRetryableJournalRejection(409, "JOURNAL_SESSION_MISMATCH"));
        assertTrue(V2Commands.isRetryableJournalRejection(409, "TRUSTED_TIME_REQUIRED"));
        assertTrue(V2Commands.isRetryableJournalRejection(429, ""));
        assertTrue(V2Commands.isRetryableJournalRejection(503, "SERVICE_UNAVAILABLE"));

        assertFalse(V2Commands.isRetryableJournalRejection(400, "INVALID_OFFLINE_JOURNAL"));
        assertFalse(V2Commands.isRetryableJournalRejection(401, "PDA_CREDENTIAL_REVOKED"));
        assertFalse(V2Commands.isRetryableJournalRejection(409, "JOURNAL_ENTRY_CONFLICT"));
    }
}
