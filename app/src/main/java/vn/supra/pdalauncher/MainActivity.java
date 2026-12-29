package vn.supra.pdalauncher;
import org.json.JSONObject;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Typeface;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.InputType;
import android.text.InputFilter;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TimeZone;

public class MainActivity extends Activity {
    private static final int GRID_COLUMNS = 3;

    private LinearLayout appArea;
    private TextView clock;
    private TextView battery;
    private ImageView wifiIndicator;
    private ConnectivityManager.NetworkCallback wifiCallback;
    private LinearLayout timeWarningCard;
    private TextView timeWarningText;
    private ImageView guardPauseIcon;
    private ImageView permissionWarningIcon;
    private android.animation.ObjectAnimator warningPulseAnimator;
    private AlertDialog permissionDialog;
    private boolean permissionDialogOpenedWithLease;
    private long permissionDialogGen;
    private static final int REQ_PERMISSION_SETTINGS = 4305;
    private static final int REQ_BT_CONNECT = 4306;
    private Runnable pendingPermissionScopeExpiry;
    private void cancelPermissionScopeExpiry() {
        if (pendingPermissionScopeExpiry != null) {
            handler.removeCallbacks(pendingPermissionScopeExpiry);
            pendingPermissionScopeExpiry = null;
        }
    }
    private void schedulePermissionScopeExpiry(final PermissionChecklist.ScopeSession boundScope) {
        cancelPermissionScopeExpiry();
        if (boundScope == null) return;
        long remaining = boundScope.remainingMs(SystemClock.elapsedRealtime());
        Runnable expiry = new Runnable() {
            @Override public void run() {
                if (pendingPermissionScopeExpiry != this) return;
                pendingPermissionScopeExpiry = null;
                if (Prefs.peekPermissionScopeSession() != boundScope) return;
                Prefs.clearPermissionFixSessionIf(boundScope);
                if (isFinishing() || isDestroyed()) return;
                try { finishActivity(REQ_PERMISSION_SETTINGS); } catch (RuntimeException ignored) { }
                if (permissionDialog != null && permissionDialog.isShowing()) {
                    permissionDialog.dismiss();
                    permissionDialog = null;
                }
            }
        };
        pendingPermissionScopeExpiry = expiry;
        handler.postDelayed(expiry, Math.max(1_000L, remaining));
    }
    private final NetworkDiagnostics.RateLimiter launchBlockLogLimiter =
            new NetworkDiagnostics.RateLimiter(30_000L, 12);
    private TextView developerIcon;
    private LinearLayout deviceIdentityCard;
    private ImageView deviceBarcode;
    private TextView deviceIdText;
    private TextView deviceIdHint;
    private TextView deviceConditionText;
    private TextView launcherMenuButton;
    private String lastDeviceBarcodeValue;
    private boolean systemTimeInvalid;
    private final Handler handler = new Handler();
    private boolean batteryReceiverRegistered;
    private boolean timeReceiverRegistered;
    private String lastAllowedKey;
    private Button managedSessionButton;
    private Button managedExitButton;
    private LinearLayout managedExitRow;
    private TextView managedShiftView;
    private long borrowIntentGen;
    private AlertDialog shiftSelectDialog;
    private String pendingShiftPickerCode="";
    private String pendingShiftPickerDate="";
    private long pendingShiftPickerRev=-1L;
    private LinearLayout managedEmployeeInfo;
    private TextView managedEmployeeCode, managedEmployeeContractor, managedEmployeeName;
    private EditText managedEmployeeInput;
    private LinearLayout managedEmployeeRow;
    private LinearLayout managedInputRow;
    private Button managedInputMode;
    private boolean managedTextInput;
    private boolean revokedUiShown;
    private AlertDialog noticeDialog;
    private String noticeDialogId="";
    private boolean noticeForeground;
    private LinearLayout timedLockPanel;
    private TextView timedLockCountdown,timedLockHint;
    private EditText timedLockOtp;
    private Button timedLockRecovery;
    private LinearLayout locateBanner;
    private boolean ringerReceiverRegistered;
    private final android.content.BroadcastReceiver ringerReceiver=new android.content.BroadcastReceiver(){
        @Override public void onReceive(Context ctx,Intent intent){
            if(!RingerPolicy.isSelfEnforcing()){
                DeviceSettingsEnforcer.onSettingEvent(ctx,"audio_changed");
            }
        }
    };
    private void updateLocateBannerUi(){
        if(locateBanner==null)return;
        locateBanner.setVisibility(LocateController.isRinging(this)?View.VISIBLE:View.GONE);
    }
    private TextView operationalStatusBanner;
    private long displayedLockRevision=-1;
    private boolean timedLockRecoveryMode;
    private final Runnable lockUiTick=new Runnable(){public void run(){
        if(!noticeForeground||timedLockPanel==null||timedLockPanel.getVisibility()!=View.VISIBLE)return;
        if(TimedLock.isIndefinite(MainActivity.this)){
            timedLockCountdown.setText("Khóa vô thời hạn");
            return;
        }
        long remaining=TimedLock.remaining(MainActivity.this);
        if(remaining<=0){TimedLock.reconcile(MainActivity.this);refreshManagedSession();loadAllowedApps();return;}
        renderLockCountdown(remaining);
        handler.postDelayed(this,((remaining-1)%1000)+1);
    }};
    private void renderLockCountdown(long remaining){
        long seconds=(remaining+999)/1000;
        timedLockCountdown.setText(String.format(Locale.ROOT,"Đang khóa PDA • %02d:%02d",seconds/60,seconds%60));
    }
    private boolean managedBusy;
    private String setupTicket;
    private long setupUntil;
    private boolean setupRunning;
    private boolean discoveryRunning;
    private long lastDiscovery=-60_000L;
    private long discoveryInterval=5000L;
    private final Runnable managedUiRefresh=()->{if(!isFinishing()&&!isDestroyed()){refreshManagedSession();loadAllowedApps();}};
    private final android.content.SharedPreferences.OnSharedPreferenceChangeListener journalUiListener=(prefs,key)->{handler.removeCallbacks(managedUiRefresh);handler.post(managedUiRefresh);};
    private final Runnable enterpriseUiRefresh=()->{if(!isFinishing()&&!isDestroyed()){lastAllowedKey="";loadAllowedApps();}};
    private final android.content.SharedPreferences.OnSharedPreferenceChangeListener enterprisePolicyListener=(prefs,key)->{handler.removeCallbacks(enterpriseUiRefresh);handler.post(enterpriseUiRefresh);};
    private void recomputeLocalPolicyForPackageChange(){
        final Context app=getApplicationContext();
        // Single worker with coalesced follow-up; a package event arriving while the worker
        // runs (or while it is releasing) never gets lost and never starts a second worker.
        packageRecomputeFlight.submit(true,true,new SingleFlightCoordinator.Task(){
            @Override public boolean run(){
                boolean changed=false;
                boolean ok=true;
                try{
                    if(OfflineSessionJournal.enrolled(app)&&!OfflineSessionJournal.revoked(app)){
                        org.json.JSONArray apps=ManagedApps.syncSnapshot(app);
                        changed|=OfflineSessionJournal.recomputeApprovedFromStoredPolicy(app,apps);
                    }
                    if(EnterprisePolicy.enabled(app)){
                        long before=EnterprisePolicy.stateEpoch();
                        try{EnterprisePolicy.sync(app);}catch(RuntimeException ignored){}
                        changed|=EnterprisePolicy.stateEpoch()!=before;
                    }
                }catch(Exception ignored){
                    ok=false;
                    LauncherDiagnostics.recordOperationalEvent(app,"managed_pkg_recompute","deferred");
                }
                if(changed){
                    handler.removeCallbacks(enterpriseUiRefresh);
                    handler.post(enterpriseUiRefresh);
                }
                return ok;
            }
        },null);
    }
    private final Runnable managedTick=new Runnable(){public void run(){if(OfflineSessionJournal.revoked(MainActivity.this)){showRevokedScreen();return;}ManagedEvents.tick(MainActivity.this,()->handler.post(()->discoverIfNeeded(true)));syncManaged(false);updateDeviceConditionUi();showManagedNotice();if(noticeForeground&&noticeDialog==null)RemoteApkInstall.showConfirmation(MainActivity.this);discoverIfNeeded(false);if(TimedLock.reconcile(MainActivity.this)){refreshManagedSession();loadAllowedApps();}if(TimedLock.active(MainActivity.this)||(timedLockPanel!=null&&timedLockPanel.getVisibility()==View.VISIBLE)){refreshManagedSession();loadAllowedApps();}handler.postDelayed(this,5000L);}};
    private String discoveryStatus="Đang đồng bộ danh tính";
    private static final int LOCAL_MAINTENANCE=4202;
    private final Runnable setupRetry=()->trySetupEnrollment();
    private static final java.util.concurrent.ExecutorService MANAGED_IO =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                Thread t=new Thread(r,"pda-managed-session");t.setDaemon(true);return t;
            });
    private final SingleFlightCoordinator packageRecomputeFlight = new SingleFlightCoordinator(MANAGED_IO);

    private final Runnable clockTick = new Runnable() {
        @Override public void run() {
            if(OfflineSessionJournal.revoked(MainActivity.this)){handler.removeCallbacks(this);showRevokedScreen();return;}
            updateClock();
            updateGuardPauseUi();
            updatePermissionWarningUi();
            updateDeveloperIcon();
            syncEnterprisePolicy();
            DeviceSettingsEnforcer.tick(MainActivity.this);
            ManagedNetworkPolicy.maintain(MainActivity.this,false);
            LauncherDiagnostics.tick(MainActivity.this);
            // Reuse the visible clock tick, but the existing 60-minute cache
            // prevents any extra network polling or background wakeups.
            UpdateManager.checkOnLaunch(MainActivity.this);
            long now = System.currentTimeMillis();
            long delay = 60000L - (now % 60000L);
            handler.postDelayed(this, delay);
        }
    };

    private final BroadcastReceiver timeReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (!ManagedNetworkPolicy.shouldIgnoreSelfZoneBroadcast()) {
                ManagedNetworkPolicy.onTimezoneOrTimeChanged(context);
            }
            updateClock();
            refreshTimeState();
            LauncherDiagnostics.onSystemClockOrBoot(context);
        }
    };

    private final BroadcastReceiver batteryReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (intent == null || !Intent.ACTION_BATTERY_CHANGED.equals(intent.getAction())) return;
            int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            int percent = (level >= 0 && scale > 0) ? Math.round(level * 100f / scale) : -1;
            updateBatteryUi(percent, isCharging(intent));
            ChargeEvents.observeIntent(MainActivity.this,intent,null);
            LauncherDiagnostics.onBatteryChanged(MainActivity.this, intent);
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LauncherDiagnostics.initialize(this);
        ScreenPresence.ensureRegistered(this);
        acceptSetupIntent(getIntent());
        buildUi();
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();applyImmersive();return;}
        updateDeviceIdentityUi();
        updateDeviceConditionUi();
        NoticeOverlayService.cleanupLegacyFallbacks(this);
        DeviceRegistryClient.syncIfNeeded(this);
        UpdateManager.checkOnLaunch(this);
        applyImmersive();
    }

    @Override protected void onNewIntent(Intent intent){
        super.onNewIntent(intent);
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        acceptSetupIntent(intent);trySetupEnrollment();syncManaged(false);
    }
    private void acceptSetupIntent(Intent intent){
        if(intent==null)return;
        if(OfflineSessionJournal.revoked(this))return;
        String ticket=intent.getStringExtra("pdam_setup_ticket");intent.removeExtra("pdam_setup_ticket");
        if(ticket!=null&&ticket.matches("[0-9a-f]{64}")&&(!OfflineSessionJournal.enrolled(this)||OwnerMaintenance.handedOver(this)&&EnterprisePolicy.isOwner(this))){
            setupTicket=ticket;setupUntil=android.os.SystemClock.elapsedRealtime()+600_000L;
        }
    }
    private void trySetupEnrollment(){
        if(OfflineSessionJournal.revoked(this))return;
        if(setupTicket==null||setupRunning||isFinishing()||isDestroyed())return;
        if(android.os.SystemClock.elapsedRealtime()>=setupUntil){setupTicket=null;android.util.Log.w("SUPRA_SETUP","ENROLL_TIMEOUT");return;}
        setupRunning=true;final String ticket=setupTicket;
        MANAGED_IO.execute(()->{
            boolean success=false;String status="ENROLL_RETRY";
            try{
                ManagedRelay.enrollFromSetup(getApplicationContext(),ticket);
                success=true;status="ENROLL_PASS";
            }catch(ManagedRelay.Rejected e){status="ENROLL_HTTP_"+e.status;}
            catch(Exception e){status="ENROLL_"+e.getClass().getSimpleName();}
            try{android.util.Log.i("SUPRA_SETUP",ManagedApps.hash(ticket.getBytes(java.nio.charset.StandardCharsets.US_ASCII)).substring(0,12)+" "+status);}
            catch(Exception ignored){android.util.Log.i("SUPRA_SETUP",status);}
            final boolean ok=success;
            runOnUiThread(()->{
                setupRunning=false;if(isFinishing()||isDestroyed())return;
                if(ok){
                    setupTicket=null;refreshManagedSession();loadAllowedApps();ManagedSync.schedule(this);
                }else{handler.removeCallbacks(setupRetry);handler.postDelayed(setupRetry,10_000L);}
            });
        });
    }

    private boolean packageReceiverRegistered;
    private final android.content.BroadcastReceiver packageReceiver=new android.content.BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent event){
            ManagedApps.invalidateReport();
            // Intermediate APK replacement (REMOVED+EXTRA_REPLACING) is not a stable state;
            // wait for ADDED/REPLACED (or the onResume recompute) before final reconciliation.
            if(LauncherUiDecisions.isIntermediatePackageReplaceBroadcast(
                    event==null?"":event.getAction(),
                    event!=null&&event.getBooleanExtra(Intent.EXTRA_REPLACING,false))){
                return;
            }
            lastAllowedKey="";loadAllowedApps();
            recomputeLocalPolicyForPackageChange();
            syncManaged(false);
        }
    };

    @Override protected void onResume() {
        super.onResume();
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        LockController.reconcile(this);
        startWifiIndicator();
        noticeForeground=true;
        OfflineSessionJournal.prefs(this).registerOnSharedPreferenceChangeListener(journalUiListener);
        EnterprisePolicy.prefs(this).registerOnSharedPreferenceChangeListener(enterprisePolicyListener);
        if(!packageReceiverRegistered){
            if(android.os.Build.VERSION.SDK_INT>=33)registerReceiver(packageReceiver,AndroidAppState.changes(),Context.RECEIVER_NOT_EXPORTED);
            else registerReceiver(packageReceiver,AndroidAppState.changes());
            packageReceiverRegistered=true;
        }
        // Receiver was unregistered while paused; force a fresh snapshot and final recompute
        // pass on resume so broadcasts missed in the gap cannot leave approvals stale.
        ManagedApps.invalidateReport();
        recomputeLocalPolicyForPackageChange();
        Prefs.clearAdminSession(this);
        DeviceSettingsEnforcer.tick(this);
        LocateController.setListener(ringing->handler.post(this::updateLocateBannerUi));
        updateLocateBannerUi();
        if(!ringerReceiverRegistered){
            android.content.IntentFilter rf=new android.content.IntentFilter();
            rf.addAction(android.media.AudioManager.RINGER_MODE_CHANGED_ACTION);
            rf.addAction("android.media.VOLUME_CHANGED_ACTION");
            if(android.os.Build.VERSION.SDK_INT>=33)registerReceiver(ringerReceiver,rf,Context.RECEIVER_NOT_EXPORTED);
            else registerReceiver(ringerReceiver,rf);
            ringerReceiverRegistered=true;
        }
        if(EnterprisePolicy.isOwner(this))MANAGED_IO.execute(()->{
            try{EnterprisePolicy.ensureOwnerDefaults(getApplicationContext());DeviceRegistryClient.syncIfNeeded(getApplicationContext());}
            catch(RuntimeException e){android.util.Log.w("SUPRA_SETUP","OWNER_DEFAULTS_"+e.getClass().getSimpleName());}
        });
        Prefs.clearTimeFixSession(this);
        cancelPermissionScopeExpiry();
        Prefs.clearPermissionFixSession();
        syncEnterprisePolicy();
        loadAllowedApps();
        refreshManagedSession();
        ChargeEvents.initialize(this);
        ScreenPresence.reconcile(this,true);
        ManagedSync.setOnSyncCompleted(() -> runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) return;
            refreshManagedSession();
            loadAllowedApps();
        }));
        ManagedSync.schedule(this);
        syncManaged(false);
        ManagedNetworkPolicy.triggerRecovery(this, "resume");
        refreshTimeState();
        updateDeviceIdentityUi();
        updateDeviceConditionUi();
        updateGuardPauseUi();
        updatePermissionWarningUi();
        refreshOpenPermissionDialogIfAny();
        DeviceRegistryClient.retryPending(this);
        trySetupEnrollment();
        discoverIfNeeded(false);
        LauncherDiagnostics.onLauncherForeground(this);
        UpdateManager.checkOnLaunch(this);
        applyImmersive();

        handler.removeCallbacks(clockTick);
        handler.post(clockTick);
        handler.removeCallbacks(managedTick);handler.post(managedTick);
        NoticeOverlayService.setLauncherForeground(this,true);
        showManagedNotice();

        if (!timeReceiverRegistered) {
            IntentFilter timeFilter = new IntentFilter();
            timeFilter.addAction(Intent.ACTION_TIME_CHANGED);
            timeFilter.addAction(Intent.ACTION_TIMEZONE_CHANGED);
            timeFilter.addAction(Intent.ACTION_DATE_CHANGED);
            registerReceiver(timeReceiver, timeFilter);
            timeReceiverRegistered = true;
        }

        if (!batteryReceiverRegistered) {
            IntentFilter filter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
            Intent sticky = registerReceiver(batteryReceiver, filter);
            batteryReceiverRegistered = true;
            if (sticky != null) {
                int level = sticky.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = sticky.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
                int percent = (level >= 0 && scale > 0) ? Math.round(level * 100f / scale) : -1;
                updateBatteryUi(percent, isCharging(sticky));
            }
        }
    }

    @Override protected void onPause() {
        noticeForeground=false;
        stopWarningPulse();
        if(noticeDialog!=null){noticeDialog.dismiss();noticeDialog=null;noticeDialogId="";}
        NoticeOverlayService.setLauncherForeground(this,false);
        super.onPause();
        stopWifiIndicator();
        OfflineSessionJournal.prefs(this).unregisterOnSharedPreferenceChangeListener(journalUiListener);handler.removeCallbacks(managedUiRefresh);
        EnterprisePolicy.prefs(this).unregisterOnSharedPreferenceChangeListener(enterprisePolicyListener);handler.removeCallbacks(enterpriseUiRefresh);
        if(packageReceiverRegistered){unregisterReceiver(packageReceiver);packageReceiverRegistered=false;}
        if(ringerReceiverRegistered){try{unregisterReceiver(ringerReceiver);}catch(Exception ignored){}ringerReceiverRegistered=false;}
        LocateController.setListener(null);
        ManagedSync.setOnSyncCompleted(null);
        handler.removeCallbacks(clockTick);handler.removeCallbacks(managedTick);handler.removeCallbacks(lockUiTick);ManagedEvents.clearDiscovery();
        if (timeReceiverRegistered) {
            try { unregisterReceiver(timeReceiver); } catch (Exception ignored) { }
            timeReceiverRegistered = false;
        }
        if (batteryReceiverRegistered) {
            try { unregisterReceiver(batteryReceiver); } catch (Exception ignored) { }
            batteryReceiverRegistered = false;
        }
    }

    @Override public void onBackPressed() { }
    @Override protected void onDestroy() {
        cancelPermissionScopeExpiry();
        handler.removeCallbacks(enterpriseUiRefresh);
        handler.removeCallbacks(managedUiRefresh);
        super.onDestroy();
    }

    @Override public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) applyImmersive();
    }

    private void buildUi() {
        final boolean compact = isCompactWidth();
        final int side = dp(compact ? 12 : 16);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(side, dp(10), side, dp(8));
        root.setBackgroundColor(0xFFF5F7FA);

        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        ImageView brandIcon = new ImageView(this);
        brandIcon.setImageDrawable(getApplicationInfo().loadIcon(getPackageManager()));
        brandIcon.setScaleType(ImageView.ScaleType.CENTER_CROP);
        int brandSize = dp(compact ? 40 : 44);
        LinearLayout.LayoutParams brandIconLp = new LinearLayout.LayoutParams(brandSize, brandSize);
        brandIconLp.setMargins(0, 0, dp(9), 0);
        topRow.addView(brandIcon, brandIconLp);

        topRow.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1f));

        int settingsSize = dp(compact ? 36 : 40);

        // L4: Hamburger menu icon removed from topRow; OTP admin, diagnostics and
        // notices are accessed from Cài đặt (Settings) and the Home notice surface.
        ImageView update = new ImageView(this);
        update.setImageResource(R.drawable.ic_supra_update);
        update.setPadding(dp(9), dp(9), dp(9), dp(9));
        update.setBackground(roundRect(0xFFFFFFFF, 12f, true));
        update.setContentDescription("Kiểm tra cập nhật");
        update.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                confirmManualUpdate();
            }
        });
        LinearLayout.LayoutParams updateLp =
                new LinearLayout.LayoutParams(settingsSize, settingsSize);
        updateLp.setMargins(0, 0, dp(6), 0);
        topRow.addView(update, updateLp);
        permissionWarningIcon = new ImageView(this);
        permissionWarningIcon.setImageResource(R.drawable.ic_supra_warning);
        permissionWarningIcon.setPadding(dp(8), dp(8), dp(8), dp(8));
        GradientDrawable warnBg = roundRect(0xFFFEF2F2, 12f, false);
        warnBg.setStroke(dp(1), 0xFFFCA5A5);
        permissionWarningIcon.setBackground(warnBg);
        permissionWarningIcon.setContentDescription("Thiếu quyền cần thiết. Chạm để xác thực OTP và cấp quyền.");
        permissionWarningIcon.setVisibility(View.GONE);
        permissionWarningIcon.setOnClickListener(v -> handlePermissionWarningClick());
        LinearLayout.LayoutParams warnLp =
                new LinearLayout.LayoutParams(settingsSize, settingsSize);
        warnLp.setMargins(0, 0, dp(6), 0);
        topRow.addView(permissionWarningIcon, warnLp);
        ImageView sync=new ImageView(this);sync.setImageResource(R.drawable.ic_supra_sync);sync.setPadding(dp(9),dp(9),dp(9),dp(9));sync.setBackground(roundRect(0xFFFFFFFF,12f,true));sync.setContentDescription("Đồng bộ dữ liệu Launcher");
        sync.setOnClickListener(v->confirmManualSync());
        LinearLayout.LayoutParams syncLp=new LinearLayout.LayoutParams(settingsSize,settingsSize);syncLp.setMargins(0,0,dp(6),0);topRow.addView(sync,syncLp);

        guardPauseIcon = new ImageView(this);
        guardPauseIcon.setImageResource(R.drawable.ic_supra_shield);
        guardPauseIcon.setPadding(dp(10), dp(10), dp(10), dp(10));
        guardPauseIcon.setBackground(roundRect(0xFFFFFFFF, 12f, true));
        guardPauseIcon.setContentDescription("Tạm hoãn chống lách 5 phút");
        guardPauseIcon.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { handleGuardPauseClick(); }
        });
        LinearLayout.LayoutParams pauseLp =
                new LinearLayout.LayoutParams(settingsSize, settingsSize);
        pauseLp.setMargins(0, 0, dp(6), 0);
        topRow.addView(guardPauseIcon, pauseLp);

        ImageView settings = new ImageView(this);
        settings.setImageResource(R.drawable.ic_supra_settings);
        settings.setPadding(dp(9), dp(9), dp(9), dp(9));
        settings.setBackground(roundRect(0xFFFFFFFF, 12f, true));
        settings.setContentDescription("Cài đặt quản trị");
        settings.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showAdminLogin(); }
        });
        topRow.addView(settings, new LinearLayout.LayoutParams(settingsSize, settingsSize));
        root.addView(topRow);

        LinearLayout metaRow = new LinearLayout(this);
        metaRow.setOrientation(LinearLayout.HORIZONTAL);
        metaRow.setGravity(Gravity.CENTER_VERTICAL);
        metaRow.setPadding(0, dp(4), 0, dp(9));

        clock = new TextView(this);
        clock.setTextSize(compact ? 13f : 14f);
        clock.setTextColor(0xFF475569);
        clock.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        clock.setSingleLine(true);
        clock.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        clock.setEllipsize(TextUtils.TruncateAt.END);
        metaRow.addView(clock, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        wifiIndicator = new ImageView(this);
        wifiIndicator.setImageResource(R.drawable.ic_wifi_disconnected);
        wifiIndicator.setColorFilter(0xFF64748B);
        wifiIndicator.setContentDescription("Chưa kết nối Wi-Fi");
        LinearLayout.LayoutParams wifiLp = new LinearLayout.LayoutParams(dp(24), dp(24));
        wifiLp.setMargins(dp(5), 0, dp(5), 0);
        metaRow.addView(wifiIndicator, wifiLp);
        updateWifiIndicator();

        battery = new TextView(this);
        battery.setGravity(Gravity.CENTER);
        battery.setTextSize(compact ? 11.5f : 12f);
        battery.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        battery.setPadding(dp(9), dp(5), dp(9), dp(5));
        battery.setBackground(roundRect(0xFFFFFFFF, 12f, true));
        metaRow.addView(battery, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        root.addView(metaRow);

        locateBanner=new LinearLayout(this);
        locateBanner.setOrientation(LinearLayout.VERTICAL);
        locateBanner.setPadding(dp(12),dp(10),dp(12),dp(10));
        locateBanner.setBackground(roundRect(0xFFFEE2E2,12f,true));
        locateBanner.setVisibility(View.GONE);
        TextView locateTitle=new TextView(this);
        locateTitle.setText("Đang phát chuông tìm PDA");
        locateTitle.setTextColor(0xFFB91C1C);
        locateTitle.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        locateTitle.setTextSize(compact?14f:16f);
        locateTitle.setGravity(Gravity.CENTER);
        locateBanner.addView(locateTitle,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        Button stopLocateBtn=new Button(this);
        stopLocateBtn.setAllCaps(false);
        stopLocateBtn.setText("Tắt chuông cảnh báo");
        stopLocateBtn.setTextSize(compact?14f:16f);
        stopLocateBtn.setTextColor(0xFFFFFFFF);
        stopLocateBtn.setBackground(roundRect(0xFFDC2626,10f,false));
        stopLocateBtn.setOnClickListener(v->{
            LocateController.stopLocal(MainActivity.this);
            updateLocateBannerUi();
            ManagedSync.invalidate(MainActivity.this);
        });
        LinearLayout.LayoutParams stopLp=new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,dp(48));
        stopLp.topMargin=dp(8);
        locateBanner.addView(stopLocateBtn,stopLp);
        LinearLayout.LayoutParams locBannerLp=new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT);
        locBannerLp.setMargins(0,dp(4),0,dp(6));
        root.addView(locateBanner,locBannerLp);

        managedEmployeeInput=new EditText(this);
        managedEmployeeInput.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        managedEmployeeInput.setSingleLine(true);managedEmployeeInput.setTextSize(compact?14f:16f);
        managedEmployeeInput.setKeyListener(android.text.method.DigitsKeyListener.getInstance("0123456789"));
        managedEmployeeInput.setRawInputType(InputType.TYPE_CLASS_NUMBER);
        managedEmployeeInput.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(64)});
        managedEmployeeInput.setHint("Nhập mã nhân viên");
        managedInputRow=new LinearLayout(this);managedInputRow.setOrientation(LinearLayout.HORIZONTAL);
        managedInputRow.setVisibility(View.GONE);
        managedInputRow.addView(managedEmployeeInput,new LinearLayout.LayoutParams(0,dp(48),1f));
        managedInputMode=new Button(this);managedInputMode.setAllCaps(false);managedInputMode.setText("ABC");
        managedInputMode.setTextSize(compact?12f:14f);
        managedInputMode.setContentDescription("Chuyển nhập mã nhân viên hoặc tên đăng nhập");
        managedInputMode.setOnClickListener(v->toggleManagedInputMode());
        managedInputRow.addView(managedInputMode,new LinearLayout.LayoutParams(dp(64),dp(48)));
        root.addView(managedInputRow);
        managedEmployeeRow=new LinearLayout(this);managedEmployeeRow.setOrientation(LinearLayout.VERTICAL);
        managedEmployeeRow.setVisibility(View.GONE);
        managedSessionButton = new Button(this);
        managedSessionButton.setAllCaps(false);managedSessionButton.setTextSize(compact?12.5f:14f);
        managedSessionButton.setSingleLine(true);managedSessionButton.setEllipsize(TextUtils.TruncateAt.END);
        managedSessionButton.setOnClickListener(v -> submitManagedEmployee());
        managedEmployeeRow.addView(managedSessionButton,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,dp(44)));
        managedEmployeeInfo=new LinearLayout(this);
        managedEmployeeInfo.setOrientation(LinearLayout.HORIZONTAL);
        managedEmployeeInfo.setGravity(Gravity.CENTER_VERTICAL);
        managedEmployeeInfo.setVisibility(View.GONE);
        managedEmployeeCode=addEmployeeCell("Mã nhân viên",compact,0.95f);
        managedEmployeeContractor=addEmployeeCell("NCC",compact,0.95f);
        managedEmployeeName=addEmployeeCell("Họ và tên",compact,1.3f);
        managedEmployeeRow.addView(managedEmployeeInfo,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        managedExitRow = new LinearLayout(this);
        managedExitRow.setOrientation(LinearLayout.HORIZONTAL);
        managedExitRow.setGravity(Gravity.CENTER_VERTICAL);
        managedExitRow.setVisibility(View.GONE);
        managedExitButton = new Button(this);
        managedExitButton.setAllCaps(false);managedExitButton.setTextSize(compact?11.5f:13f);
        managedExitButton.setText("Thoát phiên MNV");
        managedExitButton.setContentDescription("Đăng xuất phiên nhân viên (gặp Chuyên viên để xử lí)");
        managedExitButton.setOnClickListener(v -> showManagedExitDialog());
        LinearLayout.LayoutParams exitBtnLp=new LinearLayout.LayoutParams(0,dp(44),1f);
        exitBtnLp.rightMargin=dp(4);
        managedExitRow.addView(managedExitButton,exitBtnLp);
        managedShiftView = new TextView(this);
        managedShiftView.setGravity(Gravity.CENTER);
        managedShiftView.setTextSize(compact?11.5f:13f);
        managedShiftView.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        managedShiftView.setTextColor(0xFF1E293B);
        managedShiftView.setBackground(roundRect(0xFFF8FAFC,10f,true));
        managedShiftView.setPadding(dp(8),dp(6),dp(8),dp(6));
        managedShiftView.setMaxLines(2);
        managedShiftView.setIncludeFontPadding(false);
        managedShiftView.setMinimumHeight(dp(44));
        managedShiftView.setText("Ca: —");
        managedShiftView.setContentDescription("Ca làm việc: Chưa có dữ liệu");
        managedShiftView.setClickable(true);
        managedShiftView.setFocusable(false);
        managedShiftView.setOnClickListener(v -> onManagedShiftBoxClicked());
        LinearLayout.LayoutParams shiftLp=new LinearLayout.LayoutParams(0,LinearLayout.LayoutParams.WRAP_CONTENT,1f);
        shiftLp.leftMargin=dp(4);
        managedExitRow.addView(managedShiftView,shiftLp);
        LinearLayout.LayoutParams exitRowLp=new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT);
        exitRowLp.topMargin=dp(6);
        managedEmployeeRow.addView(managedExitRow,exitRowLp);
        root.addView(managedEmployeeRow);
        timedLockPanel=new LinearLayout(this);timedLockPanel.setOrientation(LinearLayout.VERTICAL);
        timedLockPanel.setPadding(dp(10),dp(8),dp(10),dp(8));
        timedLockPanel.setBackground(roundRect(0xFFFFF7E6,13f,true));timedLockPanel.setVisibility(View.GONE);
        timedLockCountdown=new TextView(this);timedLockCountdown.setGravity(Gravity.CENTER);
        timedLockCountdown.setTextSize(19f);timedLockCountdown.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        timedLockCountdown.setTextColor(0xFF8A4B08);timedLockPanel.addView(timedLockCountdown);
        TextView timedLockInstruction=new TextView(this);
        timedLockInstruction.setText(LauncherUiDecisions.LOCK_INSTRUCTION_TEXT);
        timedLockInstruction.setGravity(Gravity.CENTER);
        timedLockInstruction.setTextSize(15f);
        timedLockInstruction.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        timedLockInstruction.setTextColor(0xFF991B1B);
        timedLockInstruction.setSingleLine(false);
        timedLockInstruction.setPadding(dp(4),dp(4),dp(4),dp(2));
        timedLockPanel.addView(timedLockInstruction,new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        timedLockHint=new TextView(this);timedLockHint.setGravity(Gravity.CENTER);timedLockHint.setTextSize(12f);
        timedLockHint.setText("Tự động mở khóa khi hết thời gian");timedLockPanel.addView(timedLockHint);
        timedLockOtp=new EditText(this);
        timedLockOtp.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);timedLockOtp.setSingleLine(true);timedLockOtp.setGravity(Gravity.CENTER);
        timedLockOtp.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        timedLockOtp.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(6)});
        timedLockOtp.setHint("OTP mở khóa 6 số");
        timedLockPanel.addView(timedLockOtp,new LinearLayout.LayoutParams(-1,dp(48)));
        LinearLayout lockActions=new LinearLayout(this);lockActions.setOrientation(LinearLayout.HORIZONTAL);
        Button open=new Button(this);open.setAllCaps(false);open.setText("Mở khóa");open.setOnClickListener(v->submitTimedLockOtp());
        lockActions.addView(open,new LinearLayout.LayoutParams(0,dp(48),1f));
        timedLockRecovery=new Button(this);timedLockRecovery.setAllCaps(false);timedLockRecovery.setText("Khôi phục OTP");
        timedLockRecovery.setOnClickListener(v->toggleTimedLockRecovery());
        lockActions.addView(timedLockRecovery,new LinearLayout.LayoutParams(0,dp(48),1f));
        timedLockPanel.addView(lockActions);root.addView(timedLockPanel);

        timeWarningCard = new LinearLayout(this);
        timeWarningCard.setOrientation(LinearLayout.VERTICAL);
        timeWarningCard.setPadding(dp(12), dp(10), dp(12), dp(10));
        timeWarningCard.setBackground(roundRect(0xFFFFF7E6, 13f, true));
        timeWarningCard.setVisibility(View.GONE);

        timeWarningText = new TextView(this);
        timeWarningText.setTextSize(compact ? 11.5f : 12.5f);
        timeWarningText.setTextColor(0xFF8A4B08);
        timeWarningText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        timeWarningText.setMaxLines(3);
        timeWarningText.setEllipsize(TextUtils.TruncateAt.END);
        timeWarningCard.addView(timeWarningText, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        LinearLayout timeActions = new LinearLayout(this);
        timeActions.setOrientation(LinearLayout.HORIZONTAL);
        timeActions.setGravity(Gravity.CENTER_VERTICAL);

        Button wifiSettings = new Button(this);
        wifiSettings.setText("Wi-Fi");
        wifiSettings.setTextSize(compact ? 11f : 12f);
        wifiSettings.setAllCaps(false);
        wifiSettings.setSingleLine(true);
        wifiSettings.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openWifiSettings(); }
        });
        LinearLayout.LayoutParams wifiButtonLp = new LinearLayout.LayoutParams(
                0, dp(compact ? 42 : 44), 1f);
        wifiButtonLp.setMargins(0, 0, dp(4), 0);
        timeActions.addView(wifiSettings, wifiButtonLp);

        Button timeSettings = new Button(this);
        timeSettings.setText("Ngày giờ");
        timeSettings.setTextSize(compact ? 11f : 12f);
        timeSettings.setAllCaps(false);
        timeSettings.setSingleLine(true);
        timeSettings.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openDateTimeSettings(); }
        });
        LinearLayout.LayoutParams timeButtonLp = new LinearLayout.LayoutParams(
                0, dp(compact ? 42 : 44), 1f);
        timeButtonLp.setMargins(dp(4), 0, 0, 0);
        timeActions.addView(timeSettings, timeButtonLp);

        LinearLayout.LayoutParams timeActionsLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        timeActionsLp.setMargins(0, dp(7), 0, 0);
        timeWarningCard.addView(timeActions, timeActionsLp);

        LinearLayout.LayoutParams warningLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        warningLp.setMargins(0, 0, 0, dp(8));
        root.addView(timeWarningCard, warningLp);

        operationalStatusBanner = new TextView(this);
        operationalStatusBanner.setTextSize(compact ? 11.5f : 12.5f);
        operationalStatusBanner.setTextColor(0xFF9A3412);
        operationalStatusBanner.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        operationalStatusBanner.setGravity(Gravity.CENTER_VERTICAL);
        operationalStatusBanner.setMaxLines(2);
        operationalStatusBanner.setEllipsize(TextUtils.TruncateAt.END);
        operationalStatusBanner.setPadding(dp(10), dp(7), dp(10), dp(7));
        operationalStatusBanner.setBackground(roundRect(0xFFFFF1F2, 12f, true));
        operationalStatusBanner.setVisibility(View.GONE);
        operationalStatusBanner.setOnClickListener(v -> handleOperationalBannerClick());
        LinearLayout.LayoutParams statusBannerLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        statusBannerLp.setMargins(0, 0, 0, dp(6));
        root.addView(operationalStatusBanner, statusBannerLp);

        View divider = new View(this);
        divider.setBackgroundColor(0xFFE2E7EC);
        root.addView(divider, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(1)));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);

        appArea = new LinearLayout(this);
        appArea.setOrientation(LinearLayout.VERTICAL);
        appArea.setPadding(0, dp(10), 0, dp(4));
        scroll.addView(appArea);
        root.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        deviceIdentityCard = new LinearLayout(this);
        deviceIdentityCard.setOrientation(LinearLayout.VERTICAL);
        deviceIdentityCard.setGravity(Gravity.CENTER);
        deviceIdentityCard.setPadding(dp(10), dp(7), dp(10), dp(7));
        deviceIdentityCard.setBackground(roundRect(0xFFFFFFFF, 13f, true));
        deviceIdentityCard.setClickable(true);
        deviceIdentityCard.setFocusable(true);
        deviceIdentityCard.setContentDescription("Mã thiết bị PDA");
        deviceIdentityCard.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                updateDeviceIdentityUi();
            }
        });

        deviceBarcode = new ImageView(this);
        deviceBarcode.setScaleType(ImageView.ScaleType.FIT_CENTER);
        deviceBarcode.setAdjustViewBounds(false);
        deviceIdentityCard.addView(deviceBarcode, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(compact ? 44 : 50)));

        deviceConditionText = new TextView(this);
        deviceConditionText.setGravity(Gravity.CENTER);
        deviceConditionText.setTextSize(compact ? 14f : 15.5f);
        deviceConditionText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        deviceConditionText.setTextColor(0xFF16784A);
        deviceConditionText.setSingleLine(true);
        deviceConditionText.setEllipsize(TextUtils.TruncateAt.END);
        deviceConditionText.setPadding(dp(2), dp(2), dp(2), 0);
        deviceIdentityCard.addView(deviceConditionText, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        deviceIdText = new TextView(this);
        deviceIdText.setGravity(Gravity.CENTER);
        deviceIdText.setTextSize(compact ? 11.5f : 12.5f);
        deviceIdText.setTextColor(0xFF152238);
        deviceIdText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        deviceIdText.setSingleLine(true);
        deviceIdText.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        deviceIdText.setPadding(dp(2), dp(4), dp(2), 0);
        deviceIdentityCard.addView(deviceIdText, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        deviceIdHint = new TextView(this);
        deviceIdHint.setGravity(Gravity.CENTER);
        deviceIdHint.setTextSize(compact ? 9f : 9.5f);
        deviceIdHint.setTextColor(0xFF64748B);
        deviceIdHint.setSingleLine(true);
        deviceIdHint.setEllipsize(TextUtils.TruncateAt.END);
        deviceIdentityCard.addView(deviceIdHint, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        LinearLayout.LayoutParams identityLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        identityLp.setMargins(0, dp(4), 0, dp(2));
        root.addView(deviceIdentityCard, identityLp);

        TextView footer = new TextView(this);
        footer.setText("Phát triển hệ thống bởi tamnv2 - Pick Pack 1291");
        footer.setTextSize(compact ? 9f : 9.5f);
        footer.setTextColor(0xFF94A3B8);
        footer.setGravity(Gravity.END);
        footer.setSingleLine(true);
        footer.setEllipsize(TextUtils.TruncateAt.END);
        footer.setPadding(0, dp(4), 0, 0);
        LinearLayout footerRow = new LinearLayout(this);
        footerRow.setOrientation(LinearLayout.HORIZONTAL);
        footerRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView footerVersion = new TextView(this);
        footerVersion.setText("v" + BuildConfig.VERSION_NAME);
        footerVersion.setTextSize(compact ? 9f : 9.5f);
        footerVersion.setTextColor(0xFF94A3B8);
        footerVersion.setPadding(0, dp(4), dp(4), 0);
        footerRow.addView(footerVersion, new LinearLayout.LayoutParams(-2, -2));
        footerRow.addView(footer, new LinearLayout.LayoutParams(0, -2, 1f));
        root.addView(footerRow, new LinearLayout.LayoutParams(-1, -2));

        setContentView(root);
    }

    private TextView addEmployeeCell(String label,boolean compact,float weight){
        LinearLayout cell=new LinearLayout(this);
        cell.setOrientation(LinearLayout.VERTICAL);
        cell.setGravity(Gravity.CENTER);
        cell.setPadding(dp(5),dp(6),dp(5),dp(6));
        cell.setMinimumHeight(dp(62));
        cell.setBackground(roundRect(0xFFFFFFFF,10f,true));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,LinearLayout.LayoutParams.WRAP_CONTENT,weight);
        if(managedEmployeeInfo.getChildCount()>0)lp.leftMargin=dp(6);
        managedEmployeeInfo.addView(cell,lp);
        TextView caption=new TextView(this);
        caption.setText(label);caption.setGravity(Gravity.CENTER);
        caption.setSingleLine(true);caption.setEllipsize(TextUtils.TruncateAt.END);
        caption.setIncludeFontPadding(false);
        caption.setTextSize(compact?10f:11f);caption.setTextColor(0xFF64748B);
        cell.addView(caption,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        TextView value=new TextView(this);
        value.setGravity(Gravity.CENTER);value.setTextColor(0xFF263445);
        value.setTextSize(compact?12f:13.5f);value.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        value.setMaxLines(2);value.setMinLines(2);value.setEllipsize(TextUtils.TruncateAt.END);
        value.setIncludeFontPadding(false);
        value.setPadding(0,dp(3),0,0);
        cell.addView(value,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        return value;
    }

    private void discoverIfNeeded(boolean manual){
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        if(OfflineSessionJournal.enrolled(this)||discoveryRunning||setupRunning||setupTicket!=null)return;
        long now=android.os.SystemClock.elapsedRealtime();
        if(!manual&&now-lastDiscovery<(ManagedEvents.connected()?Math.max(30_000L,discoveryInterval):discoveryInterval))return;
        lastDiscovery=now;discoveryRunning=true;
        DeviceRegistryClient.syncIfNeeded(this);
        MANAGED_IO.execute(()->{
            String status="Chờ kết nối / đăng ký";
            try{
                if(ManagedRelay.discover(getApplicationContext()))status="Đã kết nối";
                else{String fp=ManagedRelay.discoveryFingerprint(this);status=fp.isEmpty()?"Đang đồng bộ danh tính":"Chờ duyệt trên EXE • "+fp;}
            }catch(ManagedRelay.Rejected e){status="Chưa kết nối máy chủ";}
            catch(Exception e){status="Chờ mạng / đồng bộ";}
            final String message=status;
            runOnUiThread(()->{
                discoveryRunning=false;discoveryStatus=message;
                discoveryInterval=message.startsWith("Chưa kết nối")||message.startsWith("Chờ mạng")?Math.min(60_000L,discoveryInterval*2):5000L;
                if(isFinishing()||isDestroyed())return;
                refreshManagedSession();loadAllowedApps();ManagedSync.schedule(this);
            });
        });
    }
    private void toggleManagedInputMode(){
        if(managedEmployeeInput==null)return;
        managedTextInput=!managedTextInput;
        int start=managedEmployeeInput.getSelectionStart(),end=managedEmployeeInput.getSelectionEnd();
        if(managedTextInput){
            managedEmployeeInput.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD);
        }else{
            managedEmployeeInput.setInputType(InputType.TYPE_CLASS_NUMBER);
            managedEmployeeInput.setKeyListener(android.text.method.DigitsKeyListener.getInstance("0123456789"));
            managedEmployeeInput.setRawInputType(InputType.TYPE_CLASS_NUMBER);
        }
        managedEmployeeInput.setSingleLine(true);
        managedEmployeeInput.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(64)});
        managedEmployeeInput.setHint(managedTextInput?"Nhập mã nhân viên hoặc tên đăng nhập":"Nhập mã nhân viên");
        if(managedInputMode!=null)managedInputMode.setText(managedTextInput?"123":"ABC");
        int length=managedEmployeeInput.length();
        if(start>=0&&end>=0)managedEmployeeInput.setSelection(Math.min(start,length),Math.min(end,length));
    }
    private void setManagedInputVisible(boolean visible){
        if(managedInputRow!=null)managedInputRow.setVisibility(visible?View.VISIBLE:View.GONE);
        if(managedEmployeeInput!=null)managedEmployeeInput.setVisibility(visible?View.VISIBLE:View.GONE);
    }
    private void showRevokedScreen(){
        if(revokedUiShown)return;
        revokedUiShown=true;
        handler.removeCallbacks(managedTick);handler.removeCallbacks(clockTick);handler.removeCallbacks(managedUiRefresh);
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);root.setPadding(dp(24),dp(24),dp(24),dp(24));
        root.setBackgroundColor(0xFFF5F6F8);
        TextView title=new TextView(this);title.setText("Đã bị thu hồi");title.setTextSize(24f);
        title.setTypeface(Typeface.DEFAULT,Typeface.BOLD);title.setGravity(Gravity.CENTER);
        title.setTextColor(0xFFB42318);root.addView(title);
        TextView message=new TextView(this);
        message.setText("Thiết bị này đã bị quản trị viên thu hồi. Các chức năng SUPRA đã dừng và dữ liệu cục bộ đã được xóa.\n\nHãy gỡ cài đặt Launcher hoặc chọn ứng dụng màn hình chính khác.");
        message.setTextSize(16f);message.setGravity(Gravity.CENTER);message.setPadding(0,dp(16),0,dp(20));
        root.addView(message);
        Button uninstall=new Button(this);uninstall.setAllCaps(false);uninstall.setText("Gỡ cài đặt");
        uninstall.setOnClickListener(v->launchRevokedUninstall());root.addView(uninstall);
        if(!EnterprisePolicy.isOwner(this)){
            Button home=new Button(this);home.setAllCaps(false);home.setText("Chọn màn hình chính khác");
            home.setOnClickListener(v->changeDefaultHome());root.addView(home);
        }
        setContentView(root);
        applyImmersive();
        promptRevokedUninstallOnce();
    }
    private void promptRevokedUninstallOnce(){
        if(OfflineSessionJournal.revocationPrompted(this)||isFinishing()||isDestroyed())return;
        OfflineSessionJournal.markRevocationPrompted(this);
        try{
            new AlertDialog.Builder(this)
                    .setTitle("Gỡ cài đặt SUPRA Launcher?")
                    .setMessage("PDA đã bị thu hồi. Bạn có thể gỡ cài đặt ngay bây giờ hoặc để sau; chức năng SUPRA vẫn bị khóa.")
                    .setPositiveButton("Gỡ cài đặt",(d,w)->launchRevokedUninstall())
                    .setNegativeButton("Để sau",null)
                    .show();
        }catch(RuntimeException ignored){}
    }
    private void changeDefaultHome(){
        try{startActivity(new Intent(Settings.ACTION_HOME_SETTINGS));}
        catch(RuntimeException e){
            try{startActivity(new Intent(Settings.ACTION_SETTINGS));}catch(RuntimeException ignored){}
        }
    }
    private void launchRevokedUninstall(){
        if(!EnterprisePolicy.releaseRevokedOwner(this)){
            Toast.makeText(this,"Không gỡ được quyền quản trị Device Owner nên chưa thể mở trình gỡ cài đặt. Hãy thử lại; nếu vẫn lỗi, dùng SUPRA PDA Manager để gỡ cài đặt.",Toast.LENGTH_LONG).show();
            return;
        }
        Intent uninstall=new Intent(Intent.ACTION_UNINSTALL_PACKAGE);
        uninstall.setData(android.net.Uri.parse("package:"+getPackageName()));
        uninstall.putExtra(Intent.EXTRA_RETURN_RESULT,true);
        ResolveInfo handler=getPackageManager().resolveActivity(uninstall,PackageManager.MATCH_DEFAULT_ONLY);
        if(handler==null||handler.activityInfo==null){
            uninstall=new Intent(Intent.ACTION_DELETE,android.net.Uri.parse("package:"+getPackageName()));
            handler=getPackageManager().resolveActivity(uninstall,PackageManager.MATCH_DEFAULT_ONLY);
        }
        if(handler==null||handler.activityInfo==null){
            Toast.makeText(this,"PDA không tìm thấy trình gỡ cài đặt.",Toast.LENGTH_LONG).show();return;
        }
        Prefs.beginUninstallSession(this,handler.activityInfo.packageName);
        try{startActivity(uninstall);}
        catch(RuntimeException e){
            Prefs.clearUninstallSession(this);
            Toast.makeText(this,"Không mở được trình gỡ cài đặt: "+e.getMessage(),Toast.LENGTH_LONG).show();
        }
    }
    private void refreshManagedSession() {
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        updateOperationalStatusBanner();
        if(managedSessionButton==null)return;
        handler.removeCallbacks(lockUiTick);
        managedSessionButton.setVisibility(View.VISIBLE);managedEmployeeInfo.setVisibility(View.GONE);
        if(managedExitRow!=null)managedExitRow.setVisibility(View.GONE);
        managedExitButton.setVisibility(View.GONE);
        if(LockController.gate(this)){
            managedEmployeeRow.setVisibility(View.VISIBLE);setManagedInputVisible(false);
            managedSessionButton.setEnabled(false);managedSessionButton.setText("PDA đang bị khóa");
            return;
        }
        if(TimedLock.active(this)&&!OfflineSessionJournal.maintenanceLocked(this)){
            managedEmployeeRow.setVisibility(View.GONE);setManagedInputVisible(false);
            long rev=TimedLock.revision(this);
            if(displayedLockRevision!=rev){displayedLockRevision=rev;resetTimedLockInput();}
            handler.removeCallbacks(lockUiTick);
            if(TimedLock.isIndefinite(this)){
                timedLockCountdown.setText("Khóa vô thời hạn");
                timedLockPanel.setVisibility(View.VISIBLE);
            }else{
                long remaining=TimedLock.remaining(this);
                renderLockCountdown(remaining);
                timedLockPanel.setVisibility(View.VISIBLE);
                if(noticeForeground)handler.postDelayed(lockUiTick,remaining>0?((remaining-1)%1000)+1:1);
            }
            return;
        }
        if(timedLockPanel.getVisibility()!=View.GONE){timedLockPanel.setVisibility(View.GONE);displayedLockRevision=-1;resetTimedLockInput();}
        if(OfflineSessionJournal.reapprovalPending(this)){
            managedEmployeeRow.setVisibility(View.VISIBLE);setManagedInputVisible(false);
            managedSessionButton.setEnabled(false);managedSessionButton.setText(OfflineSessionJournal.deletionResetRevision(this)>0?"Đang đặt lại đăng ký PDA":("Chờ duyệt PDA • "+ManagedRelay.discoveryFingerprint(this)));return;
        }
        if(OfflineSessionJournal.maintenanceLocked(this)){
            managedEmployeeRow.setVisibility(View.VISIBLE);
            setManagedInputVisible(false);
            managedSessionButton.setEnabled(false);
            try{
                org.json.JSONObject maintenance=OfflineSessionJournal.maintenance(this);
                String phase=maintenance==null?"":maintenance.optString("phase");
                managedSessionButton.setText("REVOKE_PASS".equals(phase)?"Đã thu hồi quyền Launcher":"REVOKE_PARTIAL".equals(phase)?"Thu hồi chưa hoàn tất • Liên hệ OWNER":"Đang bảo trì • Chờ xác nhận");
            }catch(Exception e){managedSessionButton.setText("Đang khóa bảo trì");}
            return;
        }
        if(!OfflineSessionJournal.enrolled(this)){
            managedEmployeeRow.setVisibility(View.VISIBLE);
            setManagedInputVisible(true);managedEmployeeInput.setEnabled(false);
            managedSessionButton.setEnabled(!discoveryRunning);managedSessionButton.setText(discoveryRunning?"Đang kết nối…":discoveryStatus);
            return;
        }
        managedEmployeeRow.setVisibility(View.VISIBLE);
        try{
            OfflineSessionState state=OfflineSessionJournal.current(this);
            org.json.JSONObject local=OfflineSessionJournal.syncState(this);
            boolean idle=!state.active()&&!local.optBoolean("conflict")&&!local.has("return_ack")&&!local.has("discard_ack");
            setManagedInputVisible(idle);
            managedEmployeeInput.setEnabled(idle&&!managedBusy);
            managedSessionButton.setEnabled(!managedBusy);
            if(managedBusy)managedSessionButton.setText("Đang xử lý");
            else if(local.optBoolean("conflict"))managedSessionButton.setText("Xung đột • Đồng bộ");
            else if(local.has("return_ack"))managedSessionButton.setText("Chờ trả • Đồng bộ");
            else if(state.active()){
                managedEmployeeInput.setText("");managedSessionButton.setVisibility(View.GONE);
                managedEmployeeInfo.setVisibility(View.VISIBLE);
                boolean hideExit=LockController.locked(this);
                if(managedExitRow!=null)managedExitRow.setVisibility(hideExit?View.GONE:View.VISIBLE);
                managedExitButton.setVisibility(hideExit?View.GONE:View.VISIBLE);
                if(managedShiftView!=null){
                    boolean shiftKnown=OfflineSessionJournal.shiftV1Known(this);
                    boolean shiftOk=OfflineSessionJournal.shiftV1Supported(this);
                    ShiftContract.ShiftState ss=OfflineSessionJournal.shiftState(this);
                    String sLbl=ShiftContract.formatReadOnlyLabel(ss,state.session,shiftKnown,shiftOk);
                    String sDesc=ShiftContract.accessibilityLabel(ss,state.session,shiftKnown,shiftOk);
                    boolean canPick=ss.canSelectFirstTime(state.session,shiftOk)&&!managedBusy;
                    managedShiftView.setText(sLbl);
                    managedShiftView.setContentDescription(sDesc);
                    managedShiftView.setFocusable(canPick);
                    managedShiftView.setTextColor(canPick?0xFF0F4C81:0xFF1E293B);
                    managedShiftView.setBackground(roundRect(canPick?0xFFEFF6FF:0xFFF8FAFC,10f,true));
                }
                String name=local.optString("employee_full_name",""),ncc=local.optString("employee_contractor","");
                managedEmployeeCode.setText(state.employee);
                managedEmployeeContractor.setText(ncc.isEmpty()?"—":ncc);
                managedEmployeeName.setText(name.isEmpty()?"—":name);
            }
            else managedSessionButton.setText("Xác nhận mã nhân viên");
        }catch(Exception e){
            setManagedInputVisible(false);
            managedSessionButton.setText("Lỗi trạng thái quản lý");managedSessionButton.setEnabled(false);
        }
    }
    private void updateOperationalStatusBanner(){
        if(operationalStatusBanner==null)return;
        if(!OfflineSessionJournal.enrolled(this)){
            operationalStatusBanner.setVisibility(View.GONE);
            return;
        }
        LauncherOperationalState.Snapshot op=LauncherOperationalState.current(this);
        int unreadNotices=NoticeInbox.pendingDisplayCount(this);
        String text=LauncherOperationalState.bannerText(op,LockController.gate(this),TimedLock.active(this),unreadNotices);
        if(text.isEmpty()){
            operationalStatusBanner.setVisibility(View.GONE);
            return;
        }
        operationalStatusBanner.setText(text);
        boolean critical=!LauncherOperationalState.RECALL_IDLE.equals(op.recallState)||op.launcherLocked;
        operationalStatusBanner.setTextColor(critical?0xFF991B1B:0xFF9A3412);
        operationalStatusBanner.setBackground(roundRect(critical?0xFFFEF2F2:0xFFFFF7ED,12f,true));
        operationalStatusBanner.setVisibility(View.VISIBLE);
    }
    private void handleOperationalBannerClick(){
        if(NoticeInbox.pendingDisplayCount(this)>0){
            openNoticeInbox();
            return;
        }
        LauncherOperationalState.Snapshot op=LauncherOperationalState.current(this);
        if(op.otaOutdated){
            UpdateManager.check(this,true);
            return;
        }
        syncManaged(true);
    }
    private void resetTimedLockInput(){
        timedLockRecoveryMode=false;timedLockOtp.setText("");timedLockOtp.setError(null);
        boolean untrusted=AdminOtp.available(this)&&AdminOtp.clockUntrusted(this);
        if(untrusted){
            try{
                String challenge=DeviceOtpV21.available(this)
                    ?DeviceOtpV21.recoveryChallengeForPurpose(this,DeviceOtpV21.Purpose.ADMIN)
                    :AdminOtp.recoveryChallenge(this);
                timedLockRecoveryMode=true;
                timedLockOtp.setHint("Mã khôi phục 6 số");
                timedLockRecovery.setText("Dùng mã 6 số");
                timedLockHint.setText(LauncherOperationalState.timedLockHintText(true,true,challenge));
                return;
            }catch(Exception ignored){}
        }
        timedLockOtp.setHint("Nhập mã mở khóa 6 số");timedLockRecovery.setText("Mã khôi phục");
        timedLockHint.setText(LauncherOperationalState.timedLockHintText(false,false,""));
    }
    private void toggleTimedLockRecovery(){
        if(timedLockRecoveryMode){
            if(AdminOtp.available(this)&&AdminOtp.clockUntrusted(this)){
                try{
                    String challenge=DeviceOtpV21.available(this)
                        ?DeviceOtpV21.recoveryChallengeForPurpose(this,DeviceOtpV21.Purpose.ADMIN)
                        :AdminOtp.recoveryChallenge(this);
                    timedLockHint.setText(LauncherOperationalState.timedLockHintText(true,true,challenge));
                }catch(Exception ignored){}
                Toast.makeText(this,"Đồng hồ máy chưa đồng bộ, hãy dùng mã khôi phục 6 số.",Toast.LENGTH_SHORT).show();
                return;
            }
            resetTimedLockInput();return;
        }
        try{
            if(!AdminOtp.available(this)&&!DeviceOtpV21.available(this))throw new IllegalStateException("OTP unavailable");
            boolean untrusted=AdminOtp.clockUntrusted(this);
            String challenge=DeviceOtpV21.available(this)
                ?DeviceOtpV21.recoveryChallengeForPurpose(this,DeviceOtpV21.Purpose.ADMIN)
                :AdminOtp.recoveryChallenge(this);
            timedLockRecoveryMode=true;timedLockOtp.setText("");
            timedLockOtp.setHint("Mã khôi phục 6 số");timedLockRecovery.setText("Dùng mã 6 số");
            timedLockHint.setText(LauncherOperationalState.timedLockHintText(untrusted,true,challenge));
        }catch(Exception e){timedLockOtp.setError("Không tạo được mã thử thách");}
    }
    private void submitTimedLockOtp(){
        try{
            if(!TimedLock.active(this)){refreshManagedSession();loadAllowedApps();return;}
            boolean ok=TimedLock.unlockWithOtp(this,displayedLockRevision,timedLockOtp.getText().toString().trim(),timedLockRecoveryMode);
            LauncherDiagnostics.recordSecurityEvent(this,"timed_lock_otp",ok);
            if(ok){refreshManagedSession();loadAllowedApps();ManagedSync.invalidate(this);}
            else timedLockOtp.setError("Mã sai, hết hạn hoặc trạng thái khóa đã thay đổi");
        }catch(Exception e){timedLockOtp.setError("Không xác thực được OTP");}
    }
    private void hideSoftKeyboardKeepingInput(){
        try{
            android.view.inputmethod.InputMethodManager imm=(android.view.inputmethod.InputMethodManager)getSystemService(Context.INPUT_METHOD_SERVICE);
            View focus=getCurrentFocus();
            if(focus==null)focus=getWindow()!=null?getWindow().getDecorView():null;
            if(imm!=null&&focus!=null){
                imm.hideSoftInputFromWindow(focus.getWindowToken(),0);
            }
        }catch(RuntimeException ignored){ }
    }
    private void showManagedNotice(){
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        boolean blocked=!noticeForeground||isFinishing()||isDestroyed()||OfflineSessionJournal.maintenanceLocked(this)
            ||LockController.locked(this)||LockController.securityLocked(this)||LockController.gate(this)
            ||LockActivity.isActive()||LockOverlayService.isActive();
        if(blocked){
            if(noticeDialog!=null){noticeDialog.dismiss();noticeDialog=null;noticeDialogId="";}
            if(LockController.locked(this)||LockController.securityLocked(this)||LockController.gate(this)
                    ||LockActivity.isActive()||LockOverlayService.isActive()){
                NoticeInbox.setLastSurfaceReason("locked");
                JSONObject pendingNotice=NoticeInbox.next(this);
                if(pendingNotice!=null&&NoticeInbox.markDeferred(this,pendingNotice.optString("message_id",""),"locked","SUPPRESSED_LOCK_OR_MAINTENANCE"))ManagedSync.invalidate(this);
            }else if(OfflineSessionJournal.maintenanceLocked(this)){
                NoticeInbox.setLastSurfaceReason("maintenance");
                JSONObject pendingNotice=NoticeInbox.next(this);
                if(pendingNotice!=null&&NoticeInbox.markDeferred(this,pendingNotice.optString("message_id",""),"maintenance","SUPPRESSED_LOCK_OR_MAINTENANCE"))ManagedSync.invalidate(this);
            }
            return;
        }
        JSONObject next=NoticeInbox.next(this);
        if(next==null){
            if(noticeDialog!=null){noticeDialog.dismiss();noticeDialog=null;noticeDialogId="";}
            NoticeInbox.setLastSurfaceReason("idle");
            return;
        }
        String id=next.optString("message_id");
        if(noticeDialog!=null){
            if(id.equals(noticeDialogId)&&noticeDialog.isShowing())return;
            noticeDialog.dismiss();noticeDialog=null;noticeDialogId="";
        }
        // Launcher is foreground: single in-app popup surface; yield overlay/fallback without faking read.
        NoticeOverlayService.stop(this);
        NoticeOverlayService.cancelFallbackForId(this,id);
        hideSoftKeyboardKeepingInput();
        ScrollView scroll=new ScrollView(this);
        scroll.setFillViewport(false);
        TextView msg=new TextView(this);
        msg.setText(next.optString("text"));
        msg.setTextColor(0xFF263445);
        msg.setTextSize(15f);
        msg.setPadding(dp(20),dp(12),dp(20),dp(12));
        scroll.addView(msg,new ScrollView.LayoutParams(ScrollView.LayoutParams.MATCH_PARENT,ScrollView.LayoutParams.WRAP_CONTENT));
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Thông báo từ Chuyên viên")
            .setView(scroll).setPositiveButton("Đã đọc",null).setCancelable(false).create();
        dialog.setCanceledOnTouchOutside(false);
        noticeDialog=dialog;
        noticeDialogId=id;
        dialog.setOnDismissListener(d->{if(noticeDialog==dialog){noticeDialog=null;noticeDialogId="";}});
        dialog.setOnShowListener(d->{
            hideSoftKeyboardKeepingInput();
            NoticeInbox.setLastSurfaceReason("shown_in_app");
            if(NoticeInbox.markDisplayed(this,id,"shown_in_app","IN_APP_DIALOG"))ManagedSync.invalidate(this);
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                NoticeOverlayService.cancelFallbackForId(this,id);
                if(NoticeInbox.mark(this,id,2)){
                    dialog.dismiss();
                    refreshManagedSession();
                    ManagedSync.invalidate(this);
                    handler.post(this::showManagedNotice);
                }else{
                    dialog.dismiss();
                }
            });
        });
        dialog.show();
    }
    private volatile boolean manualSyncInFlight;
    private long lastUpdateConfirmAtMs;
    private void confirmManualUpdate(){
        long now=SystemClock.elapsedRealtime();
        if(now-lastUpdateConfirmAtMs<1500L)return;
        lastUpdateConfirmAtMs=now;
        new AlertDialog.Builder(this)
            .setTitle("Kiểm tra cập nhật")
            .setMessage("Bạn có muốn kiểm tra cập nhật Launcher ngay bây giờ?")
            .setNegativeButton("Hủy",null)
            .setPositiveButton("Xác nhận",(d,w)->UpdateManager.check(MainActivity.this,true))
            .show();
    }
    private void confirmManualSync(){
        if(manualSyncInFlight||discoveryRunning){
            Toast.makeText(this,"Đang đồng bộ dữ liệu…",Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
            .setTitle("Đồng bộ dữ liệu")
            .setMessage("Bạn có muốn đồng bộ dữ liệu Launcher với máy chủ ngay bây giờ?")
            .setNegativeButton("Hủy",null)
            .setPositiveButton("Xác nhận",(d,w)->{
                if(manualSyncInFlight||discoveryRunning){
                    Toast.makeText(this,"Đang đồng bộ dữ liệu…",Toast.LENGTH_SHORT).show();
                    return;
                }
                if(OfflineSessionJournal.enrolled(this)){
                    manualSyncInFlight=true;
                    syncManaged(true);
                }else{
                    discoverIfNeeded(true);
                }
            }).show();
    }
    private void syncManaged(boolean manual) {
        if(OfflineSessionJournal.revoked(this)){manualSyncInFlight=false;showRevokedScreen();return;}
        ManagedSync.run(this,manual,ok -> runOnUiThread(() -> {
            if(manual)manualSyncInFlight=false;
            if(isFinishing()||isDestroyed())return;
            refreshManagedSession();loadAllowedApps();
            updateDeviceConditionUi();
            showManagedNotice();
            if(manual)Toast.makeText(this,ok?"Đã đồng bộ":"Chưa đồng bộ được",Toast.LENGTH_SHORT).show();
        }));
    }
    private void submitManagedEmployee(){
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        if(LockController.gate(this)){Toast.makeText(this,"PDA đang bị khóa",Toast.LENGTH_LONG).show();return;}
        if(!OfflineSessionJournal.enrolled(this)){discoverIfNeeded(true);refreshManagedSession();return;}
        if(managedBusy||OfflineSessionJournal.reapprovalPending(this))return;
        try{
            org.json.JSONObject local=OfflineSessionJournal.syncState(this);
            if(OfflineSessionJournal.current(this).active()||local.has("return_ack")||local.optBoolean("conflict")){
                syncManaged(true);return;
            }
        }catch(Exception e){managedError();return;}
        final String code=managedEmployeeInput.getText().toString().trim();
        if(!BorrowErrorMapper.isValidEmployeeLookup(code)){managedEmployeeInput.setError("Mã nhân viên hoặc tên đăng nhập không hợp lệ");return;}
        if(!ManagedAccess.enforcementReady(this)){
            Toast.makeText(this,"Cần bật Launcher mặc định và chế độ bảo vệ trước khi mở khóa.",Toast.LENGTH_LONG).show();return;
        }
        final String deviceKey=Prefs.getRegistryDeviceKey(this);
        final long intentGen=++borrowIntentGen;
        final ShiftContract.IntentGuard guard=new ShiftContract.IntentGuard(intentGen,deviceKey,code);
        managedBusy=true;refreshManagedSession();
        android.net.ConnectivityManager cm=(android.net.ConnectivityManager)getSystemService(Context.CONNECTIVITY_SERVICE);
        if(cm!=null&&cm.getActiveNetwork()==null){
            confirmManagedBorrow(code,null,null,-1L,true);
            return;
        }
        MANAGED_IO.execute(()->{
            try{
                Context app=getApplicationContext();
                try{
                    ManagedRelay.sync(app);
                }catch(java.net.UnknownHostException|java.net.SocketTimeoutException|java.net.SocketException unavailable){
                    runOnUiThread(()->{
                        if(isFinishing()||isDestroyed()||!guard.matches(borrowIntentGen,Prefs.getRegistryDeviceKey(this),managedEmployeeInput.getText().toString())){
                            managedBusy=false;refreshManagedSession();return;
                        }
                        confirmManagedBorrow(code,null,null,-1L,true);
                    });
                    return;
                }
                if(!OfflineSessionJournal.shiftV1Supported(app)){
                    runOnUiThread(()->{
                        if(isFinishing()||isDestroyed()||!guard.matches(borrowIntentGen,Prefs.getRegistryDeviceKey(this),managedEmployeeInput.getText().toString())){
                            managedBusy=false;refreshManagedSession();return;
                        }
                        confirmManagedBorrow(code,null,null,-1L,false);
                    });
                    return;
                }
                final long expectedRev=OfflineSessionJournal.syncState(app).optLong("loan_rev",-1L);
                final ShiftContract.ShiftPreview preview=ManagedRelay.employeePreviewWithShift(app,code,true);
                runOnUiThread(()->{
                    if(isFinishing()||isDestroyed()||OfflineSessionJournal.revoked(this)){
                        managedBusy=false;return;
                    }
                    if(!guard.matches(borrowIntentGen,Prefs.getRegistryDeviceKey(this),managedEmployeeInput.getText().toString())){
                        managedBusy=false;refreshManagedSession();return;
                    }
                    if(preview.requiresUserSelection()){
                        showBorrowShiftPicker(code,preview.businessDate,expectedRev,preview.canonicalEmployeeCode,preview.displayName,guard);
                    }else if(preview.isPendingVerification()){
                        confirmManagedBorrow(code,null,null,expectedRev,false);
                    }else if(preview.isAssigned()){
                        confirmManagedBorrow(code,preview.businessDate,null,expectedRev,false);
                    }else{
                        confirmManagedBorrow(code,preview.businessDate.isEmpty()?null:preview.businessDate,null,expectedRev,false);
                    }
                });
            }catch(ManagedRelay.Rejected e){
                final String message=BorrowErrorMapper.userMessage(e.phase,e.status,e.code);
                runOnUiThread(()->{
                    managedBusy=false;if(isFinishing()||isDestroyed())return;
                    if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
                    refreshManagedSession();
                    Toast.makeText(this,message,Toast.LENGTH_LONG).show();
                });
            }catch(IllegalArgumentException e){
                runOnUiThread(()->{
                    managedBusy=false;if(isFinishing()||isDestroyed())return;
                    refreshManagedSession();
                    Toast.makeText(this,"Mã nhân viên không hợp lệ hoặc không có trong dữ liệu.",Toast.LENGTH_LONG).show();
                });
            }catch(Exception e){
                managedError();
            }
        });
    }
    private void showBorrowShiftPicker(final String lookupCode,final String businessDate,final long expectedRev,
                                       final String canonicalCode,final String displayName,final ShiftContract.IntentGuard guard){
        if(shiftSelectDialog!=null&&shiftSelectDialog.isShowing()){
            shiftSelectDialog.dismiss();
            shiftSelectDialog=null;
        }
        final String[] labels={"Ca 1","Ca 2","Ca HC"};
        final int[] picked=new int[]{-1};
        String who=displayName.isEmpty()?canonicalCode:(canonicalCode+" — "+displayName);
        pendingShiftPickerCode=lookupCode;
        pendingShiftPickerDate=businessDate;
        pendingShiftPickerRev=expectedRev;
        LinearLayout box=new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20),dp(10),dp(20),dp(6));
        TextView info=new TextView(this);
        info.setTextSize(14f);
        info.setTextColor(0xFF1E293B);
        info.setText("Nhân viên: "+who+"\nNgày nghiệp vụ: "+businessDate+"\nChưa có Ca làm việc. Vui lòng chọn đúng Ca:");
        box.addView(info);
        android.widget.RadioGroup group=new android.widget.RadioGroup(this);
        group.setPadding(0,dp(8),0,0);
        for(int i=0;i<labels.length;i++){
            final int idx=i;
            android.widget.RadioButton rb=new android.widget.RadioButton(this);
            rb.setId(View.generateViewId());
            rb.setText(labels[i]);
            rb.setTextSize(15f);
            rb.setMinHeight(dp(44));
            rb.setOnClickListener(v->picked[0]=idx);
            group.addView(rb);
        }
        box.addView(group);
        AlertDialog dialog=new AlertDialog.Builder(this)
            .setTitle("Chọn Ca làm việc")
            .setView(box)
            .setPositiveButton("Xác nhận",null)
            .setNegativeButton("Hủy",(d,w)->{
                managedBusy=false;
                pendingShiftPickerCode="";pendingShiftPickerDate="";pendingShiftPickerRev=-1L;
                refreshManagedSession();
            })
            .setCancelable(true)
            .create();
        dialog.setOnCancelListener(d->{
            managedBusy=false;
            pendingShiftPickerCode="";pendingShiftPickerDate="";pendingShiftPickerRev=-1L;
            refreshManagedSession();
        });
        dialog.setOnDismissListener(d->{if(shiftSelectDialog==dialog)shiftSelectDialog=null;});
        dialog.setOnShowListener(d->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(picked[0]<0||picked[0]>=ShiftContract.ALLOWED_SHIFTS.length){
                Toast.makeText(this,"Vui lòng chọn Ca 1, Ca 2 hoặc Ca HC.",Toast.LENGTH_SHORT).show();
                return;
            }
            if(!guard.matches(borrowIntentGen,Prefs.getRegistryDeviceKey(this),managedEmployeeInput.getText().toString())){
                dialog.dismiss();
                managedBusy=false;refreshManagedSession();
                return;
            }
            String chosen=ShiftContract.ALLOWED_SHIFTS[picked[0]];
            dialog.dismiss();
            confirmManagedBorrow(pendingShiftPickerCode,pendingShiftPickerDate,chosen,pendingShiftPickerRev,false);
        }));
        shiftSelectDialog=dialog;
        dialog.show();
    }
    private void onManagedShiftBoxClicked(){
        if(managedBusy||OfflineSessionJournal.revoked(this))return;
        if(!OfflineSessionJournal.shiftV1Supported(this))return;
        try{
            OfflineSessionState state=OfflineSessionJournal.current(this);
            ShiftContract.ShiftState ss=OfflineSessionJournal.shiftState(this);
            if(!ss.canSelectFirstTime(state.session,true))return;
            final String session=state.session;
            final String businessDate=ss.businessDate;
            final String[] labels={"Ca 1","Ca 2","Ca HC"};
            final int[] picked=new int[]{-1};
            AlertDialog dialog=new AlertDialog.Builder(this)
                .setTitle("Chọn Ca lần đầu ("+businessDate+")")
                .setSingleChoiceItems(labels,-1,(d,which)->picked[0]=which)
                .setPositiveButton("Xác nhận",null)
                .setNegativeButton("Hủy",null)
                .create();
            dialog.setOnShowListener(d->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                if(picked[0]<0||picked[0]>=ShiftContract.ALLOWED_SHIFTS.length){
                    Toast.makeText(this,"Vui lòng chọn Ca 1, Ca 2 hoặc Ca HC.",Toast.LENGTH_SHORT).show();
                    return;
                }
                if(managedBusy)return;
                String chosen=ShiftContract.ALLOWED_SHIFTS[picked[0]];
                dialog.dismiss();
                managedBusy=true;refreshManagedSession();
                MANAGED_IO.execute(()->{
                    try{
                        ManagedRelay.shiftSelect(getApplicationContext(),session,chosen,businessDate);
                        runOnUiThread(()->{
                            managedBusy=false;if(isFinishing()||isDestroyed())return;
                            refreshManagedSession();
                            Toast.makeText(this,"Đã lưu Ca làm việc.",Toast.LENGTH_SHORT).show();
                        });
                    }catch(ManagedRelay.Rejected e){
                        final String msg=BorrowErrorMapper.userMessage(e.phase,e.status,e.code);
                        runOnUiThread(()->{
                            managedBusy=false;if(isFinishing()||isDestroyed())return;
                            refreshManagedSession();
                            Toast.makeText(this,msg,Toast.LENGTH_LONG).show();
                            if(BorrowErrorMapper.SHIFT_ALREADY_ASSIGNED.equals(e.code)||BorrowErrorMapper.SHIFT_BUSINESS_DATE_CHANGED.equals(e.code)){
                                ManagedSync.invalidate(this);
                            }
                        });
                    }catch(Exception e){managedError();}
                });
            }));
            dialog.show();
        }catch(Exception ignored){}
    }
    private void confirmManagedBorrow(final String code,final String previewBusinessDate,final String shiftCode,final long expectedRev,final boolean runPreSync){
        if(LockController.gate(this)){managedBusy=false;refreshManagedSession();return;}
        MANAGED_IO.execute(()->{
            try{
                boolean offline=ManagedRelay.borrow(getApplicationContext(),code,previewBusinessDate,shiftCode,expectedRev,runPreSync);
                try{EnterprisePolicy.sync(getApplicationContext());}catch(RuntimeException ignored){}
                runOnUiThread(()->{
                    managedBusy=false;if(isFinishing()||isDestroyed())return;
                    refreshManagedSession();loadAllowedApps();
                    if(offline)Toast.makeText(this,"Đã mượn offline • Chờ đồng bộ",Toast.LENGTH_SHORT).show();
                });
            }catch(ManagedRelay.Rejected e){
                final String message=BorrowErrorMapper.userMessage(e.phase,e.status,e.code);
                runOnUiThread(()->{managedBusy=false;if(isFinishing()||isDestroyed())return;
                    if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
                    refreshManagedSession();
                    if(BorrowErrorMapper.SHIFT_REQUIRED.equals(e.code)){
                        try{
                            org.json.JSONObject body=new org.json.JSONObject(e.rawBody);
                            String serverDate=body.optString("business_date","");
                            if(ShiftContract.isValidIsoDate(serverDate)){
                                String dev=Prefs.getRegistryDeviceKey(this);
                                ShiftContract.IntentGuard g=new ShiftContract.IntentGuard(++borrowIntentGen,dev,code);
                                managedBusy=true;refreshManagedSession();
                                showBorrowShiftPicker(code,serverDate,-1L,code,"",g);
                                return;
                            }
                        }catch(Exception ignored){}
                    }
                    if(BorrowErrorMapper.SHIFT_ALREADY_ASSIGNED.equals(e.code)||BorrowErrorMapper.SHIFT_BUSINESS_DATE_CHANGED.equals(e.code)){
                        ManagedSync.invalidate(this);
                    }
                    Toast.makeText(this,message,Toast.LENGTH_LONG).show();});
            }catch(IllegalArgumentException e){
                runOnUiThread(()->{managedBusy=false;if(isFinishing()||isDestroyed())return;
                    refreshManagedSession();Toast.makeText(this,"Mã nhân viên không hợp lệ hoặc không có trong dữ liệu local.",Toast.LENGTH_LONG).show();});
            }catch(Exception e){managedError();}
        });
    }
    private void showManagedExitDialog(){
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        if(managedBusy)return;
        if(LockController.locked(this)||LockController.securityLocked(this)){
            Toast.makeText(this,"PDA đang bị khóa, không thể thoát MNV.",Toast.LENGTH_LONG).show();return;
        }
        try{
            OfflineSessionState state=OfflineSessionJournal.current(this);
            if(!state.active()){refreshManagedSession();return;}
            String challenge=OfflineSessionJournal.exitChallenge(this);
            boolean clockUntrusted=UnifiedOtpVerifier.isClockUntrusted(this);
            String purposeCh4="";
            if(clockUntrusted){
                if(DeviceOtpV21.available(this)){
                    try{purposeCh4=DeviceOtpV21.recoveryChallengeForPurpose(this,DeviceOtpV21.Purpose.EXIT_SESSION);}catch(Exception ignored){}
                }else if(AdminOtp.available(this)){
                    try{purposeCh4=AdminOtp.recoveryChallenge(this);}catch(Exception ignored){}
                }
            }
            LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);
            box.setPadding(dp(20),dp(8),dp(20),dp(4));
            TextView hint=new TextView(this);hint.setTextSize(14f);
            if(clockUntrusted&&!purposeCh4.isEmpty()){
                hint.setText("Mục đích: Thoát phiên nhân viên (giờ máy chưa xác minh)\nNhân viên: "+state.employee
                    +"\nMã thử thách (4 số): "+purposeCh4
                    +"\nMã thách thức EXE: "+challenge
                    +"\n\nNhập mã khôi phục 6 số cấp từ Manager cho mục đích Thoát phiên (hoặc mã phản hồi EXE 8 số). OTP chỉ dùng một lần.");
            }else if(clockUntrusted){
                hint.setText("Giờ máy chưa xác minh.\nNhân viên: "+state.employee
                    +"\nMã thách thức EXE: "+challenge
                    +"\n\nNhập mã phản hồi EXE (8 số) để thoát phiên.");
            }else{
                hint.setText("Nhân viên: "+state.employee+"\nMã thách thức EXE: "+challenge+
                    "\n\nNhập OTP 6 số (Manager / Business Google Authenticator) hoặc mã phản hồi EXE (8 số).\nOTP chỉ dùng một lần.");
            }
            EditText otp=new EditText(this);otp.setHint("OTP 6 số hoặc mã EXE 8 số");
            otp.setInputType(InputType.TYPE_CLASS_NUMBER);otp.setSingleLine(true);
            otp.setFilters(new InputFilter[]{new InputFilter.LengthFilter(8)});
            box.addView(hint);box.addView(otp);
            AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Thoát phiên MNV")
                .setView(box).setPositiveButton("Xác nhận",null).setNegativeButton("Hủy",null).create();
            dialog.setOnShowListener(d->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
                String code=otp.getText().toString().trim();
                if(!code.matches("[0-9]{6}")&&!code.matches("[0-9]{8}")){otp.setError("OTP phải có 6 hoặc 8 số");return;}
                if(managedBusy)return;
                submitManagedExit(code,dialog,otp);
            }));
            dialog.show();
        }catch(Exception e){
            Toast.makeText(this,"Không tạo được yêu cầu thoát",Toast.LENGTH_LONG).show();
        }
    }
    private void submitManagedExit(String code,AlertDialog dialog,EditText otp){
        managedBusy=true;
        MANAGED_IO.execute(()->{
            try{
                UnifiedOtpVerifier.Result res=OfflineSessionJournal.confirmOfflineExitDetailed(getApplicationContext(),code);
                if(!res.valid){
                    final String err=res.userMessage.isEmpty()
                        ?"OTP không đúng, đã dùng hoặc đang tạm khóa"
                        :res.userMessage;
                    runOnUiThread(()->{managedBusy=false;if(!isFinishing()&&!isDestroyed())otp.setError(err);});
                    return;
                }
                try{EnterprisePolicy.sync(getApplicationContext());}catch(RuntimeException ignored){}
                runOnUiThread(()->{
                    managedBusy=false;otp.setText("");
                    if(dialog.isShowing())dialog.dismiss();
                    if(isFinishing()||isDestroyed())return;
                    refreshManagedSession();loadAllowedApps();
                    Toast.makeText(this,"Đã thoát MNV • Đang đồng bộ",Toast.LENGTH_SHORT).show();
                    ManagedSync.invalidate(this);
                });
            }catch(Exception e){
                runOnUiThread(()->{managedBusy=false;if(!isFinishing()&&!isDestroyed())otp.setError("Không xác thực được OTP hoặc phiên đã thay đổi");});
            }
        });
    }

    private void managedError() {
        runOnUiThread(() -> {
            managedBusy=false;
            if(isFinishing()||isDestroyed())return;
            refreshManagedSession();
            Toast.makeText(this,"Không thể xử lý phiên. Liên hệ quản trị.",Toast.LENGTH_LONG).show();
        });
    }
    private void loadAllowedApps() {
        if (appArea == null) return;

        Set<String> allowed = ManagedAccess.policyPackages(this);
        List<String> allowedSorted = new ArrayList<String>(allowed);
        Collections.sort(allowedSorted);
        boolean timeInvalidNow = isSystemTimeInvalid();
        boolean activeSessionNow = OfflineSessionJournal.enrolled(this) && OfflineSessionJournal.active(this);
        List<ResolveInfo> apps = queryLauncherApps();
        List<String> installedKeys = new ArrayList<>();
        for (ResolveInfo r : apps) {
            if (r.activityInfo != null) {
                String p = r.activityInfo.packageName;
                AndroidAppState.LaunchState ls = AndroidAppState.launchState(this, p);
                boolean tracked = ls == AndroidAppState.LaunchState.SUSPENDED
                        && EnterprisePolicy.isTrackedSuspendedByLauncher(this, p);
                LauncherUiDecisions.LaunchDecision dec = ManagedAccess.inspectLaunch(this, p, timeInvalidNow);
                installedKeys.add(p + "/" + r.activityInfo.name + ":" + ls.code()
                        + ":" + (tracked ? 1 : 0) + ":" + dec.code.name());
            }
        }
        Collections.sort(installedKeys);
        boolean awaitingBorrow=!ManagedAccess.sessionAllows(this);
        String allowedKey = (awaitingBorrow?"LOCKED|":"READY|")
                + (timeInvalidNow?"T1|":"T0|")
                + (activeSessionNow?"A1|":"A0|")
                + TextUtils.join("|", allowedSorted) + "\\n" + TextUtils.join("|", installedKeys);
        if (allowedKey.equals(lastAllowedKey) && appArea.getChildCount() > 0) return;
        appArea.removeAllViews();
        lastAllowedKey = allowedKey;
        // Visible installed apps remain dimmed until a valid employee session.
        List<ResolveInfo> visible = new ArrayList<ResolveInfo>();
        Set<String> seen = new HashSet<String>();

        for (ResolveInfo r : apps) {
            if (r.activityInfo == null) continue;
            String pkg = r.activityInfo.packageName;
            if (pkg.equals(getPackageName())) continue;
            if (allowed.contains(pkg) && seen.add(pkg)) visible.add(r);
        }

        if (visible.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("Chưa có ứng dụng nào được hiển thị");
            empty.setGravity(Gravity.CENTER);
            empty.setTextSize(isCompactWidth() ? 14f : 15f);
            empty.setTextColor(0xFF64748B);
            empty.setPadding(dp(16), dp(42), dp(16), dp(42));
            empty.setBackground(roundRect(0xFFFFFFFF, 16f, true));
            appArea.addView(empty, new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));
            return;
        }

        final int tileCount=visible.size();

        final int tileHeight = calculateTileHeightDp();
        LinearLayout row = null;

        for (int index = 0; index < tileCount; index++) {
            if (index % GRID_COLUMNS == 0) {
                row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setBaselineAligned(false);
                LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                rowLp.setMargins(0, 0, 0, dp(8));
                appArea.addView(row, rowLp);
            }

            LinearLayout.LayoutParams tileLp =
                    new LinearLayout.LayoutParams(0, dp(tileHeight), 1f);
            tileLp.setMargins(dp(3), 0, dp(3), 0);
            row.addView(createTile(visible.get(index)), tileLp);
        }

        int remainder = tileCount % GRID_COLUMNS;
        if (row != null && remainder != 0) {
            for (int i = remainder; i < GRID_COLUMNS; i++) {
                LinearLayout.LayoutParams filler = new LinearLayout.LayoutParams(0, dp(1), 1f);
                filler.setMargins(dp(3), 0, dp(3), 0);
                row.addView(new View(this), filler);
            }
        }
    }

    private View createTile(final ResolveInfo info){return createTile(info,false);}
    private View createTile(final ResolveInfo info,boolean inFolder) {
        final boolean compact = isCompactWidth();
        final int iconDp = calculateIconSizeDp();

        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(5), dp(8), dp(5), dp(7));
        tile.setBackground(roundRect(0xFFFFFFFF, 15f, true));
        tile.setClickable(true);
        tile.setFocusable(true);

        ImageView icon = new ImageView(this);
        Drawable drawable = "com.android.settings".equals(info.activityInfo.packageName)
                ? getDrawable(R.drawable.ic_supra_settings) : info.loadIcon(getPackageManager());
        icon.setImageDrawable(drawable);
        icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        tile.addView(icon, new LinearLayout.LayoutParams(dp(iconDp), dp(iconDp)));

        TextView label = new TextView(this);
        label.setText(info.loadLabel(getPackageManager()));
        label.setTextSize(compact ? 11.2f : 12f);
        label.setTextColor(0xFF263445);
        label.setGravity(Gravity.CENTER);
        label.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        label.setMaxLines(2);
        label.setEllipsize(TextUtils.TruncateAt.END);
        label.setIncludeFontPadding(false);
        label.setLineSpacing(0f, 0.94f);
        label.setPadding(dp(2), dp(7), dp(2), 0);
        tile.addView(label, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        final String pkg = info.activityInfo.packageName;
        final LauncherUiDecisions.LaunchDecision tileDecision =
                ManagedAccess.inspectLaunch(this, pkg, isSystemTimeInvalid());
        final boolean approved = tileDecision.allowed;
        if (!approved) {
            icon.setAlpha(0.35f);
            label.setAlpha(0.55f);
        }
        tile.setContentDescription(String.valueOf(info.loadLabel(getPackageManager()))
                + (approved ? "" : tileDecision.contentSuffix));
        tile.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                // Re-read current policy, session, Android state, and clock at click time;
                // an old tile can never grant access.
                boolean timeInvalid = isSystemTimeInvalid();
                boolean launchableNow = AndroidAppState.launchable(MainActivity.this,pkg);
                LauncherUiDecisions.LaunchDecision decision =
                        ManagedAccess.inspectLaunch(MainActivity.this, pkg, timeInvalid);
                if (!launchableNow || !decision.allowed) {
                    if (decision.code == LauncherUiDecisions.LaunchBlockCode.SYSTEM_TIME_INVALID) {
                        refreshTimeState();
                    }
                    String limitKey = decision.code.name() + ":" + (AppAccessDecision.isProtectedPackage(pkg) ? "p" : "o");
                    if (launchBlockLogLimiter.allow(limitKey, SystemClock.elapsedRealtime())) {
                        LauncherDiagnostics.recordOperationalEvent(
                                MainActivity.this,
                                "app_launch_blocked",
                                "reason=" + decision.code.name() + ";protected=" + (AppAccessDecision.isProtectedPackage(pkg) ? "1" : "0"));
                    }
                    Toast.makeText(
                            MainActivity.this,
                            decision.userMessage.isEmpty()
                                    ? "Không xác minh được trạng thái ứng dụng trên Android."
                                    : decision.userMessage,
                            decision.code == LauncherUiDecisions.LaunchBlockCode.SYSTEM_TIME_INVALID
                                    ? Toast.LENGTH_LONG : Toast.LENGTH_SHORT).show();
                    return;
                }
                try {
                    Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
                    if(launch==null&&"com.android.settings".equals(pkg))launch=new Intent(Settings.ACTION_SETTINGS).setPackage(pkg);
                    if (launch == null) throw new IllegalStateException("No launch intent");
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    LauncherDiagnostics.recordAppLaunch(MainActivity.this, pkg);
                    startActivity(launch);
                } catch (Exception e) {
                    Toast.makeText(MainActivity.this,
                            "Không thể mở ứng dụng.", Toast.LENGTH_SHORT).show();
                }
            }
        });
        return tile;
    }

    private List<ResolveInfo> queryLauncherApps() {
        Intent i = new Intent(Intent.ACTION_MAIN);
        i.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> result = AndroidAppState.visibleApps(this);
        result.removeIf(r -> !AndroidAppState.activityEnabled(this,r.activityInfo));
        Collections.sort(result, new Comparator<ResolveInfo>() {
            @Override public int compare(ResolveInfo a, ResolveInfo b) {
                return String.valueOf(a.loadLabel(getPackageManager()))
                        .compareToIgnoreCase(String.valueOf(b.loadLabel(getPackageManager())));
            }
        });
        return result;
    }

    private Boolean debuggingRestricted(){
        try{
            android.os.UserManager um=(android.os.UserManager)getSystemService(Context.USER_SERVICE);
            return um==null?null:um.hasUserRestriction(android.os.UserManager.DISALLOW_DEBUGGING_FEATURES);
        }catch(RuntimeException e){return null;}
    }
    private void updateDeveloperIcon(){
        if(developerIcon==null)return;
        Boolean blocked=debuggingRestricted();
        boolean owner=EnterprisePolicy.isOwner(this);
        developerIcon.setAlpha(owner?1f:0.45f);
        developerIcon.setTextColor(Boolean.TRUE.equals(blocked)?0xFFB45309:0xFF334155);
        developerIcon.setContentDescription(!owner?"Gỡ lỗi: cần Device Owner":blocked==null?"Gỡ lỗi: chưa xác minh":blocked?"Gỡ lỗi đang bị hạn chế":"Gỡ lỗi được phép; không đồng nghĩa ADB đang bật");
    }
    private void showDeveloperControl(){
        if(!EnterprisePolicy.isOwner(this)||!AdminOtp.available(this)||OfflineSessionJournal.maintenanceLocked(this)||OfflineSessionJournal.reapprovalPending(this)){
            Toast.makeText(this,"Cần Device Owner và OTP quản trị hợp lệ.",Toast.LENGTH_LONG).show();return;
        }
        showFleetAdminOtp("Quản lý tùy chọn nhà phát triển",()->{
            Boolean blocked=debuggingRestricted();
            if(blocked==null){Toast.makeText(this,"Không xác minh được chính sách Android.",Toast.LENGTH_LONG).show();return;}
            new AlertDialog.Builder(this).setTitle(blocked?"Cho phép gỡ lỗi":"Chặn gỡ lỗi")
                .setMessage(blocked?"Bỏ hạn chế do Launcher đặt. Có thể vẫn cần bật tùy chọn trong Android.":"Chặn gỡ lỗi có thể ngắt ADB USB/Wi-Fi đang kết nối.")
                .setNegativeButton("Hủy",null).setPositiveButton("Xác nhận",(d,w)->{
                    try{
                        if(DeviceControlAdapter.currentMode(this)!=DeviceControlAdapter.Mode.OWNER||OfflineSessionJournal.maintenanceLocked(this)||OfflineSessionJournal.reapprovalPending(this))throw new IllegalStateException();
                        if(!DeviceControlAdapter.setDebuggingRestricted(this,!blocked))throw new IllegalStateException();
                        Boolean actual=debuggingRestricted();
                        updateDeveloperIcon();
                        Toast.makeText(this,actual!=null&&actual!=blocked.booleanValue()?(actual?"Đã chặn gỡ lỗi":"Đã cho phép gỡ lỗi"):"Chưa xác nhận thay đổi; có thể còn chính sách khác.",Toast.LENGTH_LONG).show();
                    }catch(RuntimeException e){Toast.makeText(this,"Firmware không cho phép thay đổi chính sách.",Toast.LENGTH_LONG).show();}
                }).show();
        });
    }

    private void showLauncherMenu(){
        if(OfflineSessionJournal.revoked(this)){showRevokedScreen();return;}
        final String[] items=new String[]{"Thông tin thiết bị","Thoát / Đổi MNV","Hộp thông báo","Đồng bộ ngay","Wi-Fi / Cài đặt nhanh"};
        new AlertDialog.Builder(this).setTitle("Menu Launcher").setItems(items,(dialog,which)->{
            if(which==0)showDeviceInfoDialog();
            else if(which==1)openExitOrChangeEmployee();
            else if(which==2)openNoticeInbox();
            else if(which==3){if(OfflineSessionJournal.enrolled(this))syncManaged(true);else discoverIfNeeded(true);}
            else showQuickSettingsMenu();
        }).setNegativeButton("Đóng",null)
            .setNeutralButton("Quản trị (OTP)",(dialog,which)->showAdminOtpMenu()).show();
    }
    private void showAdminOtpMenu(){
        if(OfflineSessionJournal.reapprovalPending(this)){Toast.makeText(this,"PDA đang chờ duyệt hoặc đặt lại đăng ký.",Toast.LENGTH_LONG).show();return;}
        if(OfflineSessionJournal.maintenanceLocked(this)){Toast.makeText(this,"PDA đang trong chế độ bảo trì.",Toast.LENGTH_LONG).show();return;}
        if(AdminOtp.available(this)){
            showFleetAdminOtp("Quản trị (OTP)",()->showAdminMenu());
        }else showInitialSetup();
    }
    private void showAdminMenu(){
        final String[] items=new String[]{"Cài đặt Android","Nhật ký chẩn đoán","Bảo trì / Gỡ khóa","Đặt lại liên kết"};
        new AlertDialog.Builder(this).setTitle("Menu quản trị").setItems(items,(dialog,which)->{
            if(which==0)openAndroidSettings();
            else if(which==1)showDiagnosticsLog();
            else if(which==2)showMaintenanceLockMenu();
            else showResetLink();
        }).setNegativeButton("Đóng",null).show();
    }
    private void showDeviceInfoDialog(){
        DeviceIdentifier.Result id=DeviceIdentifier.resolve(this);
        LauncherOperationalState.Snapshot op=LauncherOperationalState.current(this);
        int unreadNotices=NoticeInbox.pendingDisplayCount(this);
        StringBuilder info=new StringBuilder();
        info.append("Serial: ").append(id.isAvailable()?id.value:"Không đọc được").append('\n');
        info.append("Thiết bị: ").append(id.detail).append('\n');
        info.append("Tình trạng máy: ").append(DeviceCondition.label(this)).append('\n');
        String assetLabel=LauncherOperationalState.assetStateLabel(op.assetState);
        if(!assetLabel.isEmpty()){
            info.append("Trạng thái thiết bị: ").append(assetLabel).append('\n');
        }
        info.append("Kết nối: ").append(ManagedEvents.connected()?"Đang kết nối":"Ngoại tuyến").append('\n');
        info.append("Trạng thái khóa: ").append(LauncherOperationalState.lockLabel(LockController.level(this),TimedLock.active(this),op.launcherLocked)).append('\n');
        if(!LauncherOperationalState.RECALL_IDLE.equals(op.recallState)){
            info.append("Thu hồi máy: ").append(LauncherOperationalState.recallLabel(op.recallState)).append('\n');
        }
        if(op.otaOutdated){
            info.append("Cập nhật: Cần cập nhật phiên bản mới\n");
        }
        if(unreadNotices>0){
            info.append("Thông báo chưa đọc: ").append(unreadNotices).append('\n');
        }
        info.append("Phiên bản: ").append(BuildConfig.VERSION_NAME);
        new AlertDialog.Builder(this).setTitle("Thông tin thiết bị").setMessage(info.toString())
            .setPositiveButton("Đóng",null).show();
    }
    private void openExitOrChangeEmployee(){
        try{
            if(OfflineSessionJournal.enrolled(this)&&OfflineSessionJournal.current(this).active()){
                showManagedExitDialog();return;
            }
        }catch(Exception ignored){ }
        refreshManagedSession();
        if(managedEmployeeInput!=null&&managedEmployeeInput.getVisibility()==View.VISIBLE){
            managedEmployeeInput.requestFocus();
            Toast.makeText(this,"Nhập mã nhân viên để bắt đầu ca mới",Toast.LENGTH_SHORT).show();
        }else Toast.makeText(this,"Chưa có phiên mượn để thoát",Toast.LENGTH_SHORT).show();
    }
    private void openNoticeInbox(){
        if(NoticeInbox.next(this)==null){Toast.makeText(this,"Không có thông báo mới",Toast.LENGTH_SHORT).show();return;}
        showManagedNotice();
    }
    private void showQuickSettingsMenu(){
        final String[] items=new String[]{"Wi-Fi","Ngày giờ","Cài đặt nhanh Android"};
        new AlertDialog.Builder(this).setTitle("Wi-Fi / Cài đặt nhanh").setItems(items,(dialog,which)->{
            if(which==0)openWifiSettings();
            else if(which==1)openDateTimeSettings();
            else openQuickSettingsPanel();
        }).setNegativeButton("Đóng",null).show();
    }
    private void openQuickSettingsPanel(){
        try{
            if(Build.VERSION.SDK_INT>=29)startActivity(new Intent(Settings.Panel.ACTION_INTERNET_CONNECTIVITY));
            else startActivity(new Intent(Settings.ACTION_WIFI_SETTINGS));
        }catch(RuntimeException e){
            try{startActivity(new Intent(Settings.ACTION_WIFI_SETTINGS));}
            catch(RuntimeException ignored){Toast.makeText(this,"Không mở được cài đặt nhanh",Toast.LENGTH_LONG).show();}
        }
    }
    private void openAndroidSettings(){
        try{startActivity(new Intent(Settings.ACTION_SETTINGS));}
        catch(RuntimeException e){Toast.makeText(this,"Không mở được Cài đặt Android",Toast.LENGTH_LONG).show();}
    }
    private void showDiagnosticsLog(){
        new AlertDialog.Builder(this).setTitle("Nhật ký chẩn đoán")
            .setMessage(LauncherDiagnostics.uploadStatusText(this))
            .setPositiveButton("Đóng",null).show();
    }
    private void showMaintenanceLockMenu(){
        LauncherOperationalState.Snapshot op=LauncherOperationalState.current(this);
        String lockState=LauncherOperationalState.lockLabel(LockController.level(this),false,op.launcherLocked);
        String timed=TimedLock.isIndefinite(this)?"Khóa vô thời hạn":(TimedLock.active(this)?("Còn "+Math.max(1L,TimedLock.remaining(this)/1000L)+" giây"):"Không khóa");
        long leaseLeft=MaintenanceLease.remainingMs(this);
        String lease=leaseLeft>0L?("Đang mở bảo trì (còn "+MaintenanceLease.formatRemaining(leaseLeft)+")"):"Đang khóa bảo vệ";
        new AlertDialog.Builder(this).setTitle("Bảo trì / Gỡ khóa")
            .setMessage("Khóa quản trị: "+lockState+"\nKhóa tạm thời: "+timed+"\nPhiên bảo trì: "+lease+"\nQuyền quản lý thiết bị: "+(EnterprisePolicy.isOwner(this)?"Đã bật":"Chưa bật"))
            .setNegativeButton("Đóng",null)
            .setNeutralButton("Gỡ lỗi",(dialog,which)->showDeveloperControl())
            .setPositiveButton("Mở khóa bằng mã",(dialog,which)->{
                if(TimedLock.active(MainActivity.this)){
                    refreshManagedSession();
                    Toast.makeText(MainActivity.this,"Nhập mã mở khóa trên màn hình chính",Toast.LENGTH_LONG).show();
                }else Toast.makeText(MainActivity.this,"Không có khóa tạm thời để mở",Toast.LENGTH_SHORT).show();
            }).show();
    }
    private void showResetLink(){
        new AlertDialog.Builder(this).setTitle("Đặt lại liên kết")
            .setMessage("Đặt lại liên kết được thực hiện bởi quản trị viên trên PDA Manager. Sau khi đặt lại, PDA quay về trạng thái chờ duyệt và cần duyệt lại.\n\nMã đối chiếu: "+ManagedRelay.discoveryFingerprint(this))
            .setNegativeButton("Đóng",null)
            .setPositiveButton("Đồng bộ ngay",(dialog,which)->{if(OfflineSessionJournal.enrolled(this))syncManaged(true);else discoverIfNeeded(true);})
            .show();
    }

    private void showAdminLogin() {
        if(OfflineSessionJournal.reapprovalPending(this)){Toast.makeText(this,"PDA đang chờ duyệt hoặc đặt lại đăng ký.",Toast.LENGTH_LONG).show();return;}
        if(AdminOtp.available(this)){
            showFleetAdminOtp("Cài đặt quản trị",()->{
                Prefs.beginAdminSession(this);
                startActivity(new Intent(this,AdminActivity.class));
            });return;
        }
        showInitialSetup();
    }

    private void showInitialSetup(){
        final String fp=ManagedRelay.discoveryFingerprint(this);
        new AlertDialog.Builder(this).setTitle("Thiết lập PDA")
            .setMessage("PDA tự gửi danh tính khi có mạng. Duyệt thiết bị một lần trên Manager.\n"+(fp.isEmpty()?discoveryStatus:"Mã đối chiếu: "+fp)+"\nChưa có OTP? Dùng khóa màn hình Android nếu đã được thiết lập.")
            .setNeutralButton("Wi-Fi",(d,w)->{
                try{startActivity(new Intent(Settings.Panel.ACTION_WIFI));}
                catch(Exception e){Toast.makeText(this,"Mở Wi-Fi từ thanh trạng thái Android.",Toast.LENGTH_LONG).show();}
            })
            .setNegativeButton("Đồng bộ",(d,w)->{discoverIfNeeded(true);refreshManagedSession();})
            .setPositiveButton("Cài đặt",(d,w)->{
                android.app.KeyguardManager km=(android.app.KeyguardManager)getSystemService(Context.KEYGUARD_SERVICE);
                Intent auth=km==null?null:km.createConfirmDeviceCredentialIntent("Xác thực quản trị","Dùng khóa màn hình đã thiết lập");
                if(auth!=null)startActivityForResult(auth,LOCAL_MAINTENANCE);
                else Toast.makeText(this,"Chưa có khóa màn hình. Kết nối mạng và duyệt trên Manager.",Toast.LENGTH_LONG).show();
            }).show();
    }
    @Override protected void onActivityResult(int requestCode,int resultCode,Intent data){
        super.onActivityResult(requestCode,resultCode,data);
        if(requestCode==LOCAL_MAINTENANCE&&resultCode==RESULT_OK&&!OfflineSessionJournal.enrolled(this)){
            handler.post(()->{if(!OfflineSessionJournal.enrolled(this)&&!isFinishing()){
                Prefs.beginAdminSession(this);startActivity(new Intent(this,AdminActivity.class));
            }});
        }else if(requestCode==REQ_PERMISSION_SETTINGS){
            cancelPermissionScopeExpiry();
            Prefs.clearPermissionFixSession();
            updatePermissionWarningUi();
            refreshOpenPermissionDialogIfAny();
        }
    }
    @Override public void onRequestPermissionsResult(int requestCode,String[] permissions,int[] grantResults){
        super.onRequestPermissionsResult(requestCode,permissions,grantResults);
        if(requestCode==REQ_BT_CONNECT){
            updatePermissionWarningUi();
            refreshOpenPermissionDialogIfAny();
        }
    }

    private void handleGuardPauseClick() {
        if (Prefs.isGuardPaused(this)) {
            Prefs.clearGuardPause(this);
            syncEnterprisePolicy();
            updateGuardPauseUi();
            Toast.makeText(this,
                    "Đã bật lại chống lách.", Toast.LENGTH_SHORT).show();
            return;
        }
        showGuardPauseLogin();
    }

    private void showGuardPauseLogin() {
        if(OfflineSessionJournal.reapprovalPending(this))return;
        if(AdminOtp.available(this)){
            showFleetAdminOtp("Tạm hoãn chống lách 5 phút",()->{
                Prefs.beginGuardPause(this);syncEnterprisePolicy();updateGuardPauseUi();
            });return;
        }
        showInitialSetup();
    }

    private void showFleetAdminOtp(String title,Runnable onSuccess){
        showFleetAdminOtpDialog(title,onSuccess);
    }

    AlertDialog showFleetAdminOtpDialog(String title,Runnable onSuccess){
        EditText input=new EditText(this);
        input.setId(android.R.id.edit);
        input.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        input.setSingleLine(true);input.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(6)});
        final boolean untrusted=AdminOtp.clockUntrusted(this);
        final boolean hasV21=DeviceOtpV21.available(this);
        final boolean[] recoveryMode={false};
        String initialMessage=LauncherOperationalState.otpPromptText(false,false,"");
        input.setHint("Nhập mã xác thực 6 số");
        if(untrusted||hasV21){
            try{
                String challenge=hasV21
                    ?DeviceOtpV21.recoveryChallengeForPurpose(this,DeviceOtpV21.Purpose.ADMIN)
                    :AdminOtp.recoveryChallenge(this);
                recoveryMode[0]=true;
                input.setHint("Nhập mã OTP Quản trị 6 số");
                initialMessage=hasV21
                    ?("Mục đích: Quản trị thiết bị\nMã thử thách (4 số): "+challenge+"\nNhập mã OTP 6 số cấp từ Manager cho mục đích Quản trị.")
                    :LauncherOperationalState.otpPromptText(true,true,challenge);
            }catch(Exception ignored){}
        }
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(title)
            .setMessage(initialMessage)
            .setView(input).setNegativeButton("Hủy",null).setNeutralButton("Mã khôi phục",null)
            .setPositiveButton("Mở",null).create();
        dialog.setOnShowListener(d->{
            dialog.getButton(DialogInterface.BUTTON_NEUTRAL).setOnClickListener(v->{
                try{
                    String challenge=hasV21
                        ?DeviceOtpV21.recoveryChallengeForPurpose(this,DeviceOtpV21.Purpose.ADMIN)
                        :AdminOtp.recoveryChallenge(this);
                    recoveryMode[0]=true;input.setText("");input.setHint("Nhập mã OTP Quản trị 6 số");
                    dialog.setMessage(hasV21
                        ?("Mục đích: Quản trị thiết bị\nMã thử thách (4 số): "+challenge+"\nNhập mã OTP 6 số cấp từ Manager cho mục đích Quản trị.")
                        :LauncherOperationalState.otpPromptText(AdminOtp.clockUntrusted(this),true,challenge));
                }catch(Exception e){input.setError("Không tạo được mã thử thách");}
            });
            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener(v->{
                try{
                    String code=input.getText().toString().trim();
                    boolean ok;
                    if(hasV21&&recoveryMode[0]){
                        ok=DeviceOtpV21.verifyPurposeRecovery(this,DeviceOtpV21.Purpose.ADMIN,code);
                        if(!ok&&!AdminOtp.clockUntrusted(this))ok=AdminOtp.verify(this,code,false);
                    }else{
                        ok=AdminOtp.verify(this,code,recoveryMode[0]);
                    }
                    if(ok){
                        LauncherDiagnostics.recordSecurityEvent(this,"fleet_admin_otp",true);
                        dialog.dismiss();onSuccess.run();
                    }else{
                        LauncherDiagnostics.recordSecurityEvent(this,"fleet_admin_otp",false);
                        input.setError("Mã sai, hết hạn hoặc đang tạm khóa.");
                    }
                }catch(Exception e){input.setError("Không xác thực được mã");}
            });
        });dialog.show();
        return dialog;
    }

    private final java.util.concurrent.atomic.AtomicBoolean policyQueued=new java.util.concurrent.atomic.AtomicBoolean();
    private void syncEnterprisePolicy() {
        if(DeviceControlAdapter.currentMode(this)!=DeviceControlAdapter.Mode.OWNER||!EnterprisePolicy.enabled(this)||!policyQueued.compareAndSet(false,true))return;
        final long beforeEpoch=EnterprisePolicy.stateEpoch();
        MANAGED_IO.execute(()->{
            boolean changed=false;
            try{
                DeviceControlAdapter.applyPackagePolicy(getApplicationContext());
                changed=EnterprisePolicy.stateEpoch()!=beforeEpoch;
            }finally{
                policyQueued.set(false);
            }
            if(changed){
                handler.removeCallbacks(enterpriseUiRefresh);
                handler.post(enterpriseUiRefresh);
            }
        });
    }

    private boolean isReduceMotionEnabled(){
        try{
            float scale=Settings.Global.getFloat(getContentResolver(),Settings.Global.ANIMATOR_DURATION_SCALE,1f);
            return scale<=0f;
        }catch(RuntimeException ignored){
            return false;
        }
    }
    private void stopWarningPulse(){
        if(warningPulseAnimator!=null){
            warningPulseAnimator.cancel();
            warningPulseAnimator=null;
        }
        if(permissionWarningIcon!=null)permissionWarningIcon.setAlpha(1f);
    }
    private void updatePermissionWarningUi(){
        if(permissionWarningIcon==null)return;
        boolean hiddenByLifecycle=OfflineSessionJournal.revoked(this)||OfflineSessionJournal.maintenanceLocked(this);
        boolean show=!hiddenByLifecycle&&PermissionChecklist.shouldShowWarningBadge(PermissionChecklist.evaluate(this));
        permissionWarningIcon.setVisibility(show?View.VISIBLE:View.GONE);
        if(!show||!noticeForeground||isReduceMotionEnabled()){
            stopWarningPulse();
            return;
        }
        if(warningPulseAnimator==null){
            warningPulseAnimator=android.animation.ObjectAnimator.ofFloat(permissionWarningIcon,"alpha",1f,0.52f);
            warningPulseAnimator.setDuration(900L);
            warningPulseAnimator.setRepeatMode(android.animation.ValueAnimator.REVERSE);
            warningPulseAnimator.setRepeatCount(android.animation.ValueAnimator.INFINITE);
            warningPulseAnimator.start();
        }
    }
    private boolean canOpenPermissionFlow(){
        return !isFinishing()&&!isDestroyed()
            &&!OfflineSessionJournal.revoked(this)
            &&!OfflineSessionJournal.maintenanceLocked(this)
            &&!OfflineSessionJournal.reapprovalPending(this)
            &&!LockController.gate(this)
            &&!TimedLock.active(this);
    }
    private void handlePermissionWarningClick(){
        if(!canOpenPermissionFlow()){
            Toast.makeText(this,"Không thể mở danh sách quyền trong trạng thái hiện tại.",Toast.LENGTH_SHORT).show();
            return;
        }
        if(!AdminOtp.available(this)&&!DeviceOtpV21.available(this)){
            Toast.makeText(this,"Thiết bị chưa có phương thức OTP quản trị.",Toast.LENGTH_LONG).show();
            return;
        }
        final long gen=++permissionDialogGen;
        showFleetAdminOtp("Xác thực cấp quyền thiếu",()->{
            // Reject stale OTP callback from a superseded dialog attempt.
            if(gen!=permissionDialogGen||!canOpenPermissionFlow()){
                cancelPermissionScopeExpiry();
                Prefs.clearPermissionFixSession();
                return;
            }
            boolean isOwner=EnterprisePolicy.isOwner(this);
            permissionDialogOpenedWithLease=!isOwner;
            if(!isOwner){
                // Standard mode: start 5-min guard pause ONLY if not already active (never extends lease).
                if(!Prefs.isGuardPaused(this)){
                    Prefs.beginGuardPause(this);
                    updateGuardPauseUi();
                }
            }
            // Device Owner: NEVER start global 5-min guard pause; only scoped page intents below.
            showPermissionChecklistDialog(gen);
        });
    }
    private void refreshOpenPermissionDialogIfAny(){
        if(permissionDialog==null||!permissionDialog.isShowing())return;
        if(!canOpenPermissionFlow()){
            cancelPermissionScopeExpiry();
            Prefs.clearPermissionFixSession();
            permissionDialog.dismiss();
            permissionDialog=null;
            return;
        }
        if(permissionDialogOpenedWithLease&&!Prefs.isGuardPaused(this)){
            cancelPermissionScopeExpiry();
            Prefs.clearPermissionFixSession();
            permissionDialog.dismiss();
            permissionDialog=null;
            Toast.makeText(this,"Hết phiên tạm hoãn, đã đóng danh sách quyền.",Toast.LENGTH_SHORT).show();
            return;
        }
        if(!PermissionChecklist.shouldShowWarningBadge(PermissionChecklist.evaluate(this))){
            cancelPermissionScopeExpiry();
            Prefs.clearPermissionFixSession();
            permissionDialog.dismiss();
            permissionDialog=null;
            updatePermissionWarningUi();
            Toast.makeText(this,"Đã cấp đủ quyền cần thiết.",Toast.LENGTH_SHORT).show();
            return;
        }
        long currentGen=permissionDialogGen;
        permissionDialog.dismiss();
        permissionDialog=null;
        showPermissionChecklistDialog(currentGen);
    }
    private void showPermissionChecklistDialog(final long dialogGen){
        if(!canOpenPermissionFlow()||dialogGen!=permissionDialogGen)return;
        List<PermissionChecklist.Item> all=PermissionChecklist.evaluate(this);
        DeviceSettingsPolicy.Exceptions ex=DeviceSettingsEnforcer.loadExceptions(this);
        ScrollView scroll=new ScrollView(this);
        LinearLayout container=new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setPadding(dp(16),dp(10),dp(16),dp(10));
        scroll.addView(container);

        boolean hasMissing=false;
        for(PermissionChecklist.Item item:all){
            if(item.triggersBadge&&!item.granted){
                hasMissing=true;
                container.addView(buildPermissionRow(item,dialogGen));
            }
        }
        if(!hasMissing){
            TextView ok=new TextView(this);
            ok.setText("Tất cả quyền có thể cấp đã đầy đủ.");
            ok.setTextColor(0xFF16784A);
            ok.setTextSize(14f);
            container.addView(ok);
        }

        // Direct in-Launcher disable controls for active one-way setting exceptions.
        if(ex.hasAny()){
            TextView exHeader=new TextView(this);
            exHeader.setText("Ngoại lệ đang bật (tắt để khóa lại)");
            exHeader.setTextColor(0xFF152238);
            exHeader.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
            exHeader.setTextSize(13.5f);
            exHeader.setPadding(0,dp(12),0,dp(6));
            container.addView(exHeader);
            for(DeviceSettingsPolicy.Toggle t:DeviceSettingsPolicy.Toggle.values()){
                if(ex.isToggleAllowed(t)){
                    LinearLayout erow=new LinearLayout(this);
                    erow.setOrientation(LinearLayout.HORIZONTAL);
                    erow.setGravity(Gravity.CENTER_VERTICAL);
                    erow.setPadding(0,dp(4),0,dp(4));
                    TextView lbl=new TextView(this);
                    lbl.setText(toggleLabel(t));
                    lbl.setTextColor(0xFF263445);
                    lbl.setTextSize(13.5f);
                    erow.addView(lbl,new LinearLayout.LayoutParams(0,LinearLayout.LayoutParams.WRAP_CONTENT,1f));
                    Button offBtn=new Button(this);
                    offBtn.setAllCaps(false);
                    offBtn.setText("Tắt");
                    offBtn.setMinimumHeight(dp(44));
                    offBtn.setOnClickListener(v->{
                        DeviceSettingsEnforcer.disableException(MainActivity.this,t);
                        if(permissionDialog!=null&&permissionDialog.isShowing())permissionDialog.dismiss();
                        showPermissionChecklistDialog(dialogGen);
                    });
                    erow.addView(offBtn);
                    container.addView(erow);
                }
            }
        }

        // Informational section for ROM/OS-limited or hardware-absent items (never triggers red badge).
        boolean addedNotes=false;
        for(PermissionChecklist.Item item:all){
            if(item.category==PermissionChecklist.Category.OS_OR_ROM_LIMITED
                    ||item.category==PermissionChecklist.Category.HARDWARE_ABSENT){
                if(!addedNotes){
                    TextView nh=new TextView(this);
                    nh.setText("Giới hạn hệ điều hành / phần cứng");
                    nh.setTextColor(0xFF475569);
                    nh.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
                    nh.setTextSize(12.5f);
                    nh.setPadding(0,dp(12),0,dp(4));
                    container.addView(nh);
                    addedNotes=true;
                }
                TextView note=new TextView(this);
                note.setText("• "+item.title+": "+item.effect);
                note.setTextColor(0xFF64748B);
                note.setTextSize(12f);
                note.setPadding(0,dp(2),0,dp(2));
                container.addView(note);
            }
        }

        AlertDialog d=new AlertDialog.Builder(this)
            .setTitle("Quyền cần thiết")
            .setView(scroll)
            .setPositiveButton("Đóng",null)
            .create();
        d.setOnDismissListener(ignored->{
            if(permissionDialog==d)permissionDialog=null;
        });
        permissionDialog=d;
        d.show();
    }
    private View buildPermissionRow(PermissionChecklist.Item item,final long dialogGen){
        LinearLayout card=new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(10),dp(8),dp(10),dp(8));
        card.setBackground(roundRect(0xFFFFFFFF,10f,true));
        LinearLayout.LayoutParams cardLp=new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT);
        cardLp.bottomMargin=dp(8);
        card.setLayoutParams(cardLp);

        TextView title=new TextView(this);
        String cat=item.category==PermissionChecklist.Category.RUNTIME?"Quyền ứng dụng":"Quyền đặc biệt";
        title.setText(item.title+" • "+cat);
        title.setTextColor(0xFF991B1B);
        title.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        title.setTextSize(13.5f);
        card.addView(title);

        TextView effect=new TextView(this);
        effect.setText(item.effect);
        effect.setTextColor(0xFF334155);
        effect.setTextSize(12.5f);
        effect.setPadding(0,dp(2),0,dp(6));
        card.addView(effect);

        Button open=new Button(this);
        open.setAllCaps(false);
        open.setText("bluetooth_connect".equals(item.key)?"Cấp quyền trong ứng dụng":"Mở trang cấp quyền");
        open.setMinimumHeight(dp(44));
        open.setOnClickListener(v->launchPermissionSettings(item,dialogGen));
        card.addView(open,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,dp(44)));
        return card;
    }
    private void launchPermissionSettings(PermissionChecklist.Item item,final long dialogGen){
        if(dialogGen!=permissionDialogGen||!canOpenPermissionFlow()){
            cancelPermissionScopeExpiry();
            Prefs.clearPermissionFixSession();
            return;
        }
        boolean isOwner=EnterprisePolicy.isOwner(this);
        if(!isOwner&&!Prefs.isGuardPaused(this)){
            Toast.makeText(this,"Hết phiên tạm hoãn, hãy xác thực OTP lại.",Toast.LENGTH_SHORT).show();
            refreshOpenPermissionDialogIfAny();
            return;
        }
        // Native runtime prompt for BLUETOOTH_CONNECT (API 31+) stays strictly inside Launcher.
        if("bluetooth_connect".equals(item.key)&&Build.VERSION.SDK_INT>=31){
            try{
                requestPermissions(new String[]{android.Manifest.permission.BLUETOOTH_CONNECT},REQ_BT_CONNECT);
                return;
            }catch(RuntimeException ignored){
                // Fall through to strictly scoped app details page only if prompt cannot be shown.
            }
        }
        boolean canMonitorOwner=GuardService.isConnected();
        PermissionChecklist.ScopedIntentResult scoped=
            PermissionChecklist.buildScopedSettingsIntent(this,item,isOwner,canMonitorOwner);
        if(!scoped.ok()){
            String extra;
            if("owner_overlay_api30_unbounded".equals(scoped.blockReason)){
                extra=LauncherUiDecisions.ownerOverlayBlockDetail(Build.VERSION.SDK_INT);
            }else if("owner_scope_unbounded".equals(scoped.blockReason)){
                extra="\n\nGiới hạn Device Owner: ROM/Android không cho khóa phạm vi riêng trang này, nên Launcher không mở danh sách Cài đặt chung.";
            }else{
                extra="";
            }
            new AlertDialog.Builder(this).setTitle(item.title)
                .setMessage((item.manualGuide.isEmpty()?"ROM không có trang cấp quyền riêng hợp lệ cho mục này.":item.manualGuide)+extra)
                .setPositiveButton("Đóng",null).show();
            return;
        }
        boolean began=Prefs.beginPermissionFixSession(
            this,item,scoped.resolvedPackage,scoped.resolvedClass,isOwner,dialogGen);
        if(!began){
            Toast.makeText(this,"Phiên cấp quyền đã hết hạn, hãy xác thực OTP lại.",Toast.LENGTH_SHORT).show();
            return;
        }
        PermissionChecklist.ScopeSession s=Prefs.permissionScopeSession();
        if(s==null){
            cancelPermissionScopeExpiry();
            Prefs.clearPermissionFixSession();
            return;
        }
        schedulePermissionScopeExpiry(s);
        try{
            startActivityForResult(scoped.intent,REQ_PERMISSION_SETTINGS);
        }catch(SecurityException|android.content.ActivityNotFoundException e){
            cancelPermissionScopeExpiry();
            Prefs.clearPermissionFixSession();
            new AlertDialog.Builder(this).setTitle(item.title)
                .setMessage(item.manualGuide.isEmpty()?"Không mở được trang cấp quyền trên thiết bị này.":item.manualGuide)
                .setPositiveButton("Đóng",null).show();
        }
    }
    private static String toggleLabel(DeviceSettingsPolicy.Toggle t){
        switch(t){
            case BLUETOOTH:return "Bluetooth";
            case DND:return "Không làm phiền (DND)";
            case FLASHLIGHT:return "Đèn pin";
            case AUTO_ROTATE:return "Tự động xoay";
            case BATTERY_SAVER:return "Tiết kiệm pin";
            case AIRPLANE_MODE:return "Chế độ máy bay";
            default:return t.name();
        }
    }

    private void updateGuardPauseUi() {
        if (guardPauseIcon == null) return;

        long remaining = Prefs.guardPauseRemainingMs(this);
        boolean paused = remaining > 0L;

        guardPauseIcon.setBackground(roundRect(
                paused ? 0xFFFFF3CD : 0xFFFFFFFF, 12f, true));
        guardPauseIcon.setAlpha(paused ? 1f : 0.82f);

        if (paused) {
            long seconds = (remaining + 999L) / 1000L;
            long minutes = seconds / 60L;
            long rest = seconds % 60L;
            guardPauseIcon.setContentDescription(
                    String.format(Locale.getDefault(),
                            "Đang tạm hoãn chống lách, còn %d:%02d. Chạm để bật lại.",
                            minutes, rest));
        } else {
            guardPauseIcon.setContentDescription(
                    "Tạm hoãn chống lách 5 phút");
        }
    }

    private void refreshTimeState() {
        boolean autoTime = readGlobalFlag(Settings.Global.AUTO_TIME);
        boolean autoTimeZone = readGlobalFlag(Settings.Global.AUTO_TIME_ZONE);
        boolean prevTimeInvalid = systemTimeInvalid;
        systemTimeInvalid = isSystemTimeInvalid();
        boolean tlsSkew = ManagedNetworkPolicy.isTlsSkewSuspected();

        // 3A: Honor valid automatic timezones even outside UTC+7; do not warn
        // solely because system timezone differs from Vietnam time.
        boolean showWarning = !autoTime || !autoTimeZone || systemTimeInvalid || tlsSkew;
        if (timeWarningCard != null) {
            timeWarningCard.setVisibility(showWarning ? View.VISIBLE : View.GONE);
        }
        boolean activeSession = OfflineSessionJournal.enrolled(this) && OfflineSessionJournal.active(this);
        if (appArea != null) {
            appArea.setAlpha(LauncherUiDecisions.shouldDimAppAreaForTime(systemTimeInvalid, activeSession) ? 0.55f : 1f);
        }
        if (prevTimeInvalid != systemTimeInvalid) {
            lastAllowedKey = "";
            loadAllowedApps();
        }
        if (!showWarning || timeWarningText == null) return;

        if (tlsSkew) {
            timeWarningText.setText(
                    "Ngày giờ PDA lệch quá nhiều nên chưa xác thực được kết nối bảo mật. Hãy mở Cài đặt ngày giờ và bật đồng bộ tự động.");
        } else if (systemTimeInvalid && autoTime && autoTimeZone) {
            timeWarningText.setText(
                    "Ngày giờ PDA chưa đồng bộ. Kiểm tra Wi-Fi/mạng và chờ Android cập nhật giờ tự động.");
        } else if (!autoTime && !autoTimeZone) {
            timeWarningText.setText(
                    "Hãy bật Ngày giờ tự động và Múi giờ tự động.");
        } else if (!autoTime) {
            timeWarningText.setText("Hãy bật Ngày giờ tự động.");
        } else if (!autoTimeZone) {
            timeWarningText.setText("Hãy bật Múi giờ tự động.");
        } else {
            timeWarningText.setText("Ngày giờ PDA chưa đúng. Hãy đồng bộ lại trước khi làm việc.");
        }
    }

    private boolean readGlobalFlag(String key) {
        try {
            return Settings.Global.getInt(getContentResolver(), key, 0) == 1;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isSystemTimeInvalid() {
        try {
            Calendar calendar = Calendar.getInstance(TimeZone.getTimeZone("Asia/Ho_Chi_Minh"));
            int year = calendar.get(Calendar.YEAR);
            return year < 2025 || year > 2100;
        } catch (Exception e) {
            return true;
        }
    }

    private void openWifiSettings() {
        Prefs.beginTimeFixSession(this);
        try {
            Intent intent = new Intent(Settings.ACTION_WIFI_SETTINGS);
            if (intent.resolveActivity(getPackageManager()) != null) {
                startActivity(intent);
            } else {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            }
        } catch (Exception e) {
            Prefs.clearTimeFixSession(this);
            Toast.makeText(this, "Không mở được cài đặt Wi-Fi.", Toast.LENGTH_SHORT).show();
        }
    }

    private void openDateTimeSettings() {
        Prefs.beginTimeFixSession(this);
        try {
            Intent intent = new Intent(Settings.ACTION_DATE_SETTINGS);
            if (intent.resolveActivity(getPackageManager()) != null) {
                startActivity(intent);
            } else {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            }
        } catch (Exception e) {
            Prefs.clearTimeFixSession(this);
            Toast.makeText(this, "Không mở được cài đặt ngày giờ.", Toast.LENGTH_SHORT).show();
        }
    }

    private boolean lastWifiValidated;

    private void startWifiIndicator() {
        updateWifiIndicator();
        if (wifiCallback != null) return;
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        if (cm == null) return;
        ConnectivityManager.NetworkCallback callback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network n) {
                handler.post(() -> {
                    updateWifiIndicator();
                    ManagedSync.onNetworkRestored(MainActivity.this);
                    ManagedNetworkPolicy.triggerRecovery(MainActivity.this, "network_available");
                });
            }
            @Override public void onLost(Network n) {
                lastWifiValidated = false;
                ManagedNetworkPolicy.onNetworkLost();
                handler.post(MainActivity.this::updateWifiIndicator);
            }
            @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
                boolean validated = c != null && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
                if (validated && !lastWifiValidated) {
                    lastWifiValidated = true;
                    ManagedNetworkPolicy.triggerRecovery(MainActivity.this, "network_validated");
                    handler.post(() -> UpdateManager.onNetworkAvailable(MainActivity.this));
                } else if (!validated) {
                    if (lastWifiValidated) {
                        ManagedNetworkPolicy.onNetworkLost();
                    }
                    lastWifiValidated = false;
                }
                handler.post(MainActivity.this::updateWifiIndicator);
            }
        };
        try {
            cm.registerNetworkCallback(new NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), callback);
            wifiCallback = callback;
        } catch (RuntimeException ignored) { }
    }

    private void stopWifiIndicator() {
        if (wifiCallback == null) return;
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        try { if (cm != null) cm.unregisterNetworkCallback(wifiCallback); }
        catch (RuntimeException ignored) { }
        wifiCallback = null;
    }

    private void updateWifiIndicator() {
        if (wifiIndicator == null) return;
        boolean connected = false, validated = false;
        ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
        try {
            if (cm != null) for (Network network : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue;
                connected = true;
                validated |= caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            }
        } catch (RuntimeException ignored) { }
        wifiIndicator.setImageResource(connected ? R.drawable.ic_wifi_connected : R.drawable.ic_wifi_disconnected);
        wifiIndicator.setColorFilter(validated ? 0xFF15803D : connected ? 0xFFDC2626 : 0xFF64748B);
        wifiIndicator.setContentDescription(validated ? "Wi-Fi có Internet" : connected ? "Wi-Fi chưa xác thực Internet" : "Chưa kết nối Wi-Fi");
    }

    private void updateClock() {
        updateWifiIndicator();
        if (clock != null) {
            // 3A: Prefer valid automatic system timezone; only fall back to Asia/Ho_Chi_Minh
            // when system timezone is indeterminate. Never add +7h to epoch.
            ClockPolicy.DisplayZoneDecision zoneDecision = ManagedNetworkPolicy.resolveDisplayZone();
            Long trusted = TrustedServerClock.trustedTimeMs(this);
            long epochMs = trusted != null ? trusted : System.currentTimeMillis();
            SimpleDateFormat formatter = new SimpleDateFormat(
                    "HH:mm  •  dd/MM/yyyy", Locale.getDefault());
            formatter.setTimeZone(TimeZone.getTimeZone(zoneDecision.zoneId));
            clock.setText(formatter.format(new Date(epochMs)));
        }
    }

    private boolean isCharging(Intent batteryIntent) {
        if (batteryIntent == null) return false;
        int status = batteryIntent.getIntExtra(
                BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN);
        int plugged = batteryIntent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
        // A stale CHARGING status without an attached power source is not charging.
        return plugged > 0 && status == BatteryManager.BATTERY_STATUS_CHARGING;
    }

    private void updateBatteryUi(int level, boolean charging) {
        if (battery == null) return;
        if (!Prefs.isShowBattery(this)) {
            battery.setVisibility(View.GONE);
            return;
        }

        battery.setVisibility(View.VISIBLE);
        if (charging) {
            battery.setText(level >= 0 ? ("Đang sạc " + level + "%") : "Đang sạc --%");
        } else {
            battery.setText(level >= 0 ? ("Pin " + level + "%") : "Pin --%");
        }

        if (level >= 0 && level <= 15) {
            battery.setTextColor(0xFFC62828);
        } else if (level >= 0 && level <= 30) {
            battery.setTextColor(0xFFC46A1A);
        } else {
            battery.setTextColor(0xFF16784A);
        }
    }

    private void updateDeviceIdentityUi() {
        if (deviceIdentityCard == null || deviceIdText == null
                || deviceIdHint == null || deviceBarcode == null) return;

        DeviceIdentifier.Result result = DeviceIdentifier.resolve(this);

        if (result.isAvailable()) {
            deviceIdText.setText(result.label + ": " + result.value);
            deviceIdHint.setVisibility(View.GONE);
            deviceBarcode.setVisibility(View.VISIBLE);

            if (!result.value.equals(lastDeviceBarcodeValue)) {
                try {
                    int barcodeWidth = dp(Math.max(240, screenWidthDp() - 48));
                    int barcodeHeight = dp(isCompactWidth() ? 44 : 50);
                    deviceBarcode.setImageBitmap(
                            BarcodeUtils.code128(result.value, barcodeWidth, barcodeHeight));
                    lastDeviceBarcodeValue = result.value;
                } catch (Exception e) {
                    deviceBarcode.setImageDrawable(null);
                    deviceBarcode.setVisibility(View.GONE);
                    deviceIdHint.setVisibility(View.VISIBLE);
                    deviceIdHint.setText("Đã đọc được số thiết bị nhưng chưa tạo được mã vạch");
                }
            }
            return;
        }

        lastDeviceBarcodeValue = null;
        deviceBarcode.setImageDrawable(null);
        deviceBarcode.setVisibility(View.GONE);
        deviceIdText.setText(result.label + ": Không đọc được");

        deviceIdHint.setVisibility(View.VISIBLE);
        deviceIdHint.setText("Không đọc được S/N thiết bị • chạm để thử lại");
    }

    private void updateDeviceConditionUi(){
        if(deviceConditionText==null)return;
        String state=DeviceCondition.current(this);
        String label=DeviceCondition.label(this);
        deviceConditionText.setText("Tình trạng máy: "+label);
        deviceConditionText.setTextColor(DeviceCondition.DAMAGED.equals(state)?0xFFC62828
            :DeviceCondition.SCREEN_BROKEN.equals(state)?0xFFB45309:0xFF16784A);
        deviceConditionText.setContentDescription("Tình trạng máy: "+label);
    }

    private void applyImmersive() {
        if(Build.VERSION.SDK_INT>=30){
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
            getWindow().setDecorFitsSystemWindows(false);
            WindowInsetsController c=getWindow().getInsetsController();
            if(c!=null){c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);c.hide(WindowInsets.Type.systemBars());}
        }else{
            getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LAYOUT_STABLE|View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN|View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_FULLSCREEN|View.SYSTEM_UI_FLAG_HIDE_NAVIGATION|View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY);
        }
    }

    private boolean isCompactWidth() {
        return screenWidthDp() < 390;
    }

    private int calculateTileHeightDp() {
        int width = screenWidthDp();
        int side = isCompactWidth() ? 12 : 16;
        int available = width - (side * 2) - 18;
        int cell = Math.max(88, available / GRID_COLUMNS);
        return clamp(cell + 12, 108, 124);
    }

    private int calculateIconSizeDp() {
        int width = screenWidthDp();
        int side = isCompactWidth() ? 12 : 16;
        int available = width - (side * 2) - 18;
        int cell = Math.max(88, available / GRID_COLUMNS);
        return clamp(Math.round(cell * 0.42f), 40, 50);
    }

    private int screenWidthDp() {
        DisplayMetrics dm = getResources().getDisplayMetrics();
        return Math.round(dm.widthPixels / dm.density);
    }

    private int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private GradientDrawable roundRect(int color, float radiusDp, boolean border) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp(Math.round(radiusDp)));
        if (border) g.setStroke(dp(1), 0xFFE2E7EC);
        return g;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
