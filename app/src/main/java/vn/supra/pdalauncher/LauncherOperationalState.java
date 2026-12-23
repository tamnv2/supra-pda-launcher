package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * V2.1 L2/L3 operational status cache and clean Vietnamese UI copy helpers.
 * Pure formatting methods have no Android framework dependency for JVM unit tests.
 */
final class LauncherOperationalState {
    static final String RECALL_IDLE = "IDLE";
    static final String RECALL_PENDING = "RECALL_PENDING";
    static final String RECALL_ACK = "RECALL_ACK";
    static final String RECALL_RECALLED = "RECALLED";

    static final String ASSET_AVAILABLE = "AVAILABLE";
    static final String ASSET_LENT_OUT = "LENT_OUT";
    static final String ASSET_DAMAGED_AT_DC = "DAMAGED_AT_DC";
    static final String ASSET_SENT_FOR_REPAIR = "SENT_FOR_REPAIR";

    private static final String PREF = "managed_operational_state_v1";

    static final class Snapshot {
        final boolean otaOutdated;
        final boolean launcherLocked;
        final String recallState;
        final String assetState;

        Snapshot(boolean otaOutdated, boolean launcherLocked, String recallState) {
            this(otaOutdated, launcherLocked, recallState, "");
        }

        Snapshot(boolean otaOutdated, boolean launcherLocked, String recallState, String assetState) {
            this.otaOutdated = otaOutdated;
            this.launcherLocked = launcherLocked;
            this.recallState = normalizeRecallState(recallState);
            this.assetState = normalizeAssetState(assetState);
        }

        static Snapshot empty() {
            return new Snapshot(false, false, RECALL_IDLE, "");
        }
    }

    private LauncherOperationalState() {}

    static String normalizeAssetState(String raw) {
        if (raw == null) return "";
        String s = raw.trim().toUpperCase(Locale.ROOT);
        if (ASSET_AVAILABLE.equals(s) || ASSET_LENT_OUT.equals(s)
                || ASSET_DAMAGED_AT_DC.equals(s) || ASSET_SENT_FOR_REPAIR.equals(s)) {
            return s;
        }
        return "";
    }

    static String assetStateLabel(String assetState) {
        String s = normalizeAssetState(assetState);
        if (ASSET_LENT_OUT.equals(s)) return "Bộ phận khác mượn";
        if (ASSET_DAMAGED_AT_DC.equals(s)) return "Hư hỏng tại kho";
        if (ASSET_SENT_FOR_REPAIR.equals(s)) return "Đang gửi sửa chữa";
        if (ASSET_AVAILABLE.equals(s)) return "Sẵn sàng";
        return "";
    }

    static String normalizeRecallState(String raw) {
        if (raw == null) return RECALL_IDLE;
        String s = raw.trim().toUpperCase(Locale.ROOT);
        if (RECALL_PENDING.equals(s) || RECALL_ACK.equals(s) || RECALL_RECALLED.equals(s)) {
            return s;
        }
        return RECALL_IDLE;
    }

    static Snapshot parse(JSONObject server, Snapshot fallback) {
        Snapshot base = fallback != null ? fallback : Snapshot.empty();
        if (server == null) return base;
        JSONObject device = server.optJSONObject("device");
        JSONObject asset = server.optJSONObject("asset");

        boolean otaOutdated = base.otaOutdated;
        if (server.has("ota_outdated")) otaOutdated = server.optBoolean("ota_outdated", false);
        else if (device != null && device.has("ota_outdated")) otaOutdated = device.optBoolean("ota_outdated", false);
        else if (asset != null && asset.has("ota_outdated")) otaOutdated = asset.optBoolean("ota_outdated", false);

        boolean launcherLocked = base.launcherLocked;
        if (server.has("launcher_locked")) launcherLocked = server.optBoolean("launcher_locked", false);
        else if (device != null && device.has("launcher_locked")) launcherLocked = device.optBoolean("launcher_locked", false);
        else if (asset != null && asset.has("launcher_locked")) launcherLocked = asset.optBoolean("launcher_locked", false);

        String recallState = base.recallState;
        if (server.has("recall_state")) recallState = normalizeRecallState(server.optString("recall_state", RECALL_IDLE));
        else if (device != null && device.has("recall_state")) recallState = normalizeRecallState(device.optString("recall_state", RECALL_IDLE));
        else if (asset != null && asset.has("recall_state")) recallState = normalizeRecallState(asset.optString("recall_state", RECALL_IDLE));

        String assetState = base.assetState;
        if (server.has("asset_state")) assetState = normalizeAssetState(server.optString("asset_state", ""));
        else if (asset != null && asset.has("asset_state")) assetState = normalizeAssetState(asset.optString("asset_state", ""));
        else if (device != null && device.has("asset_state")) assetState = normalizeAssetState(device.optString("asset_state", ""));

        return new Snapshot(otaOutdated, launcherLocked, recallState, assetState);
    }

    static String recallLabel(String recallState) {
        String s = normalizeRecallState(recallState);
        if (RECALL_PENDING.equals(s) || RECALL_ACK.equals(s)) {
            return "Đang yêu cầu thu hồi máy";
        }
        if (RECALL_RECALLED.equals(s)) {
            return "Phiên sử dụng đã được thu hồi";
        }
        return "Bình thường";
    }

    static String lockLabel(String lockLevel, boolean timedLocked, boolean remoteLocked) {
        if (LockController.FULL_DO.equals(lockLevel)) return "Đang khóa toàn màn hình";
        if (LockController.LIMITED_OVERLAY.equals(lockLevel)) return "Đang khóa màn hình";
        if (timedLocked) return "Đang khóa tạm thời";
        if (remoteLocked) return "Đang bị khóa từ quản trị";
        return "Không khóa";
    }

    /**
     * Build a concise, jargon-free Vietnamese operational banner for the home screen,
     * or empty string when no operational notice/alert is active.
     */
    static String bannerText(Snapshot remote, boolean localGateLocked, boolean localTimedLocked, int unreadNoticeCount) {
        Snapshot s = remote != null ? remote : Snapshot.empty();
        List<String> parts = new ArrayList<>();
        if (RECALL_PENDING.equals(s.recallState) || RECALL_ACK.equals(s.recallState)) {
            parts.add("Quản trị đang yêu cầu thu hồi máy");
        } else if (RECALL_RECALLED.equals(s.recallState)) {
            parts.add("Phiên sử dụng đã được thu hồi");
        }
        if (s.launcherLocked && !localGateLocked && !localTimedLocked) {
            parts.add("Thiết bị đang bị khóa từ quản trị");
        }
        if (s.otaOutdated) {
            parts.add("Cần cập nhật ứng dụng điều khiển");
        }
        if (unreadNoticeCount > 0) {
            parts.add("Có " + unreadNoticeCount + " thông báo chưa đọc");
        }
        if (parts.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) sb.append(" • ");
            sb.append(parts.get(i));
        }
        return sb.toString();
    }

    /**
     * Clean Vietnamese guidance for the offline unlock / admin verification dialog.
     */
    static String otpPromptText(boolean clockUntrusted, boolean recoveryMode, String challenge4) {
        if (recoveryMode) {
            String code = (challenge4 == null || challenge4.isEmpty()) ? "----" : challenge4;
            if (clockUntrusted) {
                return "Đồng hồ máy chưa đồng bộ. Gửi mã thử thách 4 số sau cho quản trị viên để nhận mã khôi phục 6 số:\nMã thử thách: " + code;
            }
            return "Mã thử thách: " + code + "\nGửi mã này cho quản trị viên để nhận mã khôi phục 6 số.";
        }
        return "Nhập mã xác thực 6 số trên phần mềm quản lý. Nếu đồng hồ máy chưa đồng bộ, chọn Mã khôi phục.";
    }

    static String timedLockHintText(boolean clockUntrusted, boolean recoveryMode, String challenge4) {
        if (recoveryMode) {
            String code = (challenge4 == null || challenge4.isEmpty()) ? "----" : challenge4;
            if (clockUntrusted) {
                return "Đồng hồ chưa đồng bộ • Mã thử thách: " + code + " • Nhập mã khôi phục 6 số";
            }
            return "Mã thử thách: " + code + " • Gửi quản trị viên lấy mã 6 số";
        }
        return "Tự động mở khóa khi hết thời gian";
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREF, Context.MODE_PRIVATE);
    }

    static Snapshot current(Context c) {
        SharedPreferences p = prefs(c);
        return new Snapshot(
                p.getBoolean("ota_outdated", false),
                p.getBoolean("launcher_locked", false),
                p.getString("recall_state", RECALL_IDLE),
                p.getString("asset_state", ""));
    }

    static synchronized boolean accept(Context c, JSONObject server) {
        if (server == null) return false;
        Snapshot before = current(c);
        Snapshot after = parse(server, before);
        if (before.otaOutdated == after.otaOutdated
                && before.launcherLocked == after.launcherLocked
                && before.recallState.equals(after.recallState)
                && before.assetState.equals(after.assetState)) {
            return false;
        }
        return prefs(c).edit()
                .putBoolean("ota_outdated", after.otaOutdated)
                .putBoolean("launcher_locked", after.launcherLocked)
                .putString("recall_state", after.recallState)
                .putString("asset_state", after.assetState)
                .commit();
    }

    static synchronized void clearForDeletion(Context c) {
        prefs(c).edit().clear().apply();
    }
}
