package vn.supra.pdalauncher;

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
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.provider.Settings;
import android.text.InputType;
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
    private LinearLayout timeWarningCard;
    private TextView timeWarningText;
    private ImageView guardPauseIcon;
    private LinearLayout deviceIdentityCard;
    private ImageView deviceBarcode;
    private TextView deviceIdText;
    private TextView deviceIdHint;
    private String lastDeviceBarcodeValue;
    private boolean systemTimeInvalid;
    private final Handler handler = new Handler();
    private boolean batteryReceiverRegistered;
    private boolean timeReceiverRegistered;
    private String lastAllowedKey;
    private Button managedSessionButton;
    private String setupTicket;
    private long setupUntil;
    private boolean setupRunning;
    private final Runnable setupRetry=()->trySetupEnrollment();
    private static final java.util.concurrent.ExecutorService MANAGED_IO =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                Thread t=new Thread(r,"pda-managed-session");t.setDaemon(true);return t;
            });

    private final Runnable clockTick = new Runnable() {
        @Override public void run() {
            updateClock();
            updateGuardPauseUi();
            syncEnterprisePolicy();
            ManagedNetworkPolicy.maintain(MainActivity.this,false);
            syncManaged(false);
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
            LauncherDiagnostics.onBatteryChanged(MainActivity.this, intent);
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LauncherDiagnostics.initialize(this);
        acceptSetupIntent(getIntent());
        buildUi();
        updateDeviceIdentityUi();
        DeviceRegistryClient.syncIfNeeded(this);
        UpdateManager.checkOnLaunch(this);
        applyImmersive();
    }

    @Override protected void onNewIntent(Intent intent){
        super.onNewIntent(intent);acceptSetupIntent(intent);trySetupEnrollment();
    }
    private void acceptSetupIntent(Intent intent){
        if(intent==null)return;
        String ticket=intent.getStringExtra("pdam_setup_ticket");intent.removeExtra("pdam_setup_ticket");
        if(ticket!=null&&ticket.matches("[0-9a-f]{64}")&&!OfflineSessionJournal.enrolled(this)){
            setupTicket=ticket;setupUntil=android.os.SystemClock.elapsedRealtime()+600_000L;
        }
    }
    private void trySetupEnrollment(){
        if(setupTicket==null||setupRunning||isFinishing()||isDestroyed())return;
        if(OfflineSessionJournal.enrolled(this)){setupTicket=null;return;}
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
                if(ok||OfflineSessionJournal.enrolled(this)){
                    setupTicket=null;refreshManagedSession();loadAllowedApps();ManagedSync.schedule(this);
                }else{handler.removeCallbacks(setupRetry);handler.postDelayed(setupRetry,10_000L);}
            });
        });
    }

    @Override protected void onResume() {
        super.onResume();
        Prefs.clearTimeFixSession(this);
        syncEnterprisePolicy();
        loadAllowedApps();
        refreshManagedSession();
        ManagedSync.schedule(this);
        syncManaged(false);
        refreshTimeState();
        updateDeviceIdentityUi();
        updateGuardPauseUi();
        DeviceRegistryClient.retryPending(this);
        trySetupEnrollment();
        LauncherDiagnostics.onLauncherForeground(this);
        UpdateManager.checkOnLaunch(this);
        applyImmersive();

        handler.removeCallbacks(clockTick);
        handler.post(clockTick);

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
        super.onPause();
        handler.removeCallbacks(clockTick);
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

        LinearLayout titleBlock = new LinearLayout(this);
        titleBlock.setOrientation(LinearLayout.VERTICAL);

        TextView title = new TextView(this);
        title.setText("Launcher PDA");
        title.setTextSize(compact ? 19f : 21f);
        title.setTextColor(0xFF152238);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.END);
        titleBlock.addView(title, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        TextView version = new TextView(this);
        version.setText("Phiên bản " + BuildConfig.VERSION_NAME);
        version.setTextSize(compact ? 10.5f : 11f);
        version.setTextColor(0xFF64748B);
        version.setSingleLine(true);
        titleBlock.addView(version, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        topRow.addView(titleBlock, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        int settingsSize = dp(compact ? 42 : 44);

        ImageView update = new ImageView(this);
        update.setImageResource(android.R.drawable.ic_popup_sync);
        update.setPadding(dp(10), dp(10), dp(10), dp(10));
        update.setBackground(roundRect(0xFFFFFFFF, 12f, true));
        update.setContentDescription("Kiểm tra cập nhật");
        update.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                UpdateManager.check(MainActivity.this, true);
            }
        });
        LinearLayout.LayoutParams updateLp =
                new LinearLayout.LayoutParams(settingsSize, settingsSize);
        updateLp.setMargins(0, 0, dp(7), 0);
        topRow.addView(update, updateLp);

        guardPauseIcon = new ImageView(this);
        guardPauseIcon.setImageResource(android.R.drawable.ic_media_pause);
        guardPauseIcon.setPadding(dp(11), dp(11), dp(11), dp(11));
        guardPauseIcon.setBackground(roundRect(0xFFFFFFFF, 12f, true));
        guardPauseIcon.setContentDescription("Tạm hoãn chống lách 5 phút");
        guardPauseIcon.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { handleGuardPauseClick(); }
        });
        LinearLayout.LayoutParams pauseLp =
                new LinearLayout.LayoutParams(settingsSize, settingsSize);
        pauseLp.setMargins(0, 0, dp(7), 0);
        topRow.addView(guardPauseIcon, pauseLp);

        ImageView settings = new ImageView(this);
        settings.setImageResource(android.R.drawable.ic_menu_preferences);
        settings.setPadding(dp(10), dp(10), dp(10), dp(10));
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
        metaRow.setPadding(brandSize + dp(9), dp(4), 0, dp(9));

        clock = new TextView(this);
        clock.setTextSize(compact ? 13f : 14f);
        clock.setTextColor(0xFF475569);
        clock.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        clock.setSingleLine(true);
        clock.setEllipsize(TextUtils.TruncateAt.END);
        metaRow.addView(clock, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        battery = new TextView(this);
        battery.setGravity(Gravity.CENTER);
        battery.setTextSize(compact ? 11.5f : 12f);
        battery.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        battery.setPadding(dp(9), dp(5), dp(9), dp(5));
        battery.setBackground(roundRect(0xFFFFFFFF, 12f, true));
        metaRow.addView(battery, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        root.addView(metaRow);

        managedSessionButton = new Button(this);
        managedSessionButton.setAllCaps(false);
        managedSessionButton.setTextSize(compact ? 12f : 14f);
        managedSessionButton.setVisibility(View.GONE);
        managedSessionButton.setOnClickListener(v -> showManagedActions());
        root.addView(managedSessionButton);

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
        footer.setText("Phát triển hệ thống - tamnv2 | Pick Pack 1291");
        footer.setTextSize(compact ? 9f : 9.5f);
        footer.setTextColor(0xFF94A3B8);
        footer.setGravity(Gravity.END);
        footer.setSingleLine(true);
        footer.setEllipsize(TextUtils.TruncateAt.END);
        footer.setPadding(0, dp(4), 0, 0);
        root.addView(footer, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

        setContentView(root);
    }

    private void refreshManagedSession() {
        if (managedSessionButton == null) return;
        if (!OfflineSessionJournal.enrolled(this)) {
            managedSessionButton.setVisibility(View.GONE);return;
        }
        managedSessionButton.setVisibility(View.VISIBLE);
        try {
            OfflineSessionState state=OfflineSessionJournal.current(this);
            {
                org.json.JSONObject local=OfflineSessionJournal.syncState(this);
                if(local.optBoolean("conflict"))managedSessionButton.setText("Phiên xung đột • Liên hệ quản trị");
                else if(local.has("return_ack"))managedSessionButton.setText("Đã khóa • Chờ xác nhận trả PDA");
                else managedSessionButton.setText(state.active() ? "Đang sử dụng • " + state.employee :
                    "Nhập mã nhân viên");
                managedSessionButton.setEnabled(true);
            }
        } catch(Exception e) {
            managedSessionButton.setText("Lỗi trạng thái quản lý • Liên hệ quản trị");
            managedSessionButton.setEnabled(false);
        }
    }
    private void syncManaged(boolean manual) {
        ManagedSync.run(this,manual,ok -> runOnUiThread(() -> {
            if(isFinishing()||isDestroyed())return;
            refreshManagedSession();loadAllowedApps();
            if(manual)Toast.makeText(this,ok?"Đã đồng bộ":"Chưa đồng bộ được",Toast.LENGTH_SHORT).show();
        }));
    }
    private void showManagedActions() {
        try {
            if(OfflineSessionJournal.current(this).active() ||
                    OfflineSessionJournal.syncState(this).has("return_ack")) {
                syncManaged(true);return;
            }
        }catch(Exception e){managedError();return;}
        final EditText employee=new EditText(this);employee.setSingleLine(true);
        employee.setHint("Mã nhân viên");
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Nhận PDA").setView(employee)
            .setNegativeButton("Hủy",null).setNeutralButton("Mượn offline",null)
            .setPositiveButton("Xác nhận",null).create();
        dialog.setOnShowListener(d -> {
            dialog.getButton(DialogInterface.BUTTON_NEUTRAL).setOnClickListener(v -> {
                String code=employee.getText().toString().trim();
                if(!code.matches("[A-Za-z0-9_-]{1,64}")){employee.setError("Mã nhân viên không hợp lệ");return;}
                dialog.dismiss();requestOfflineSession(code);
            });
            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener(v -> {
                String code=employee.getText().toString().trim();
                if(!code.matches("[A-Za-z0-9_-]{1,64}")){employee.setError("Mã nhân viên không hợp lệ");return;}
                dialog.dismiss();
                android.net.ConnectivityManager cm=(android.net.ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
                if(cm==null||cm.getActiveNetwork()==null){requestOfflineSession(code);return;}
                managedSessionButton.setEnabled(false);
                MANAGED_IO.execute(() -> {
                    try{
                        ManagedRelay.borrow(getApplicationContext(),code);
                        try{EnterprisePolicy.sync(getApplicationContext());}catch(RuntimeException ignored){}
                        runOnUiThread(()->{if(!isFinishing()&&!isDestroyed()){refreshManagedSession();loadAllowedApps();}});
                    }catch(ManagedRelay.Rejected e){
                        runOnUiThread(()->{
                            if(isFinishing()||isDestroyed())return;
                            refreshManagedSession();
                            String message=e.status==404?"Mã nhân viên không hợp lệ hoặc đã ngừng hoạt động":
                                e.status==409?"PDA đang được mượn hoặc vượt giới hạn":"Service chưa chấp nhận yêu cầu";
                            Toast.makeText(this,message,Toast.LENGTH_LONG).show();
                        });
                    }catch(Exception e){managedError();}
                });
            });
        });
        dialog.show();
    }

    private void requestOfflineSession(String code) {
        if(!ManagedAccess.enforcementReady(this)){
            Toast.makeText(this,"Cần bật Launcher mặc định và chế độ bảo vệ trước khi mở khóa.",Toast.LENGTH_LONG).show();return;
        }
        managedSessionButton.setEnabled(false);
        MANAGED_IO.execute(() -> {
            try {
                OfflineSessionJournal.borrowLocal(getApplicationContext(),code);
                try{EnterprisePolicy.sync(getApplicationContext());}catch(RuntimeException ignored){}
                runOnUiThread(() -> {
                    if(isFinishing()||isDestroyed())return;
                    refreshManagedSession();loadAllowedApps();
                    Toast.makeText(this,"Đã mượn offline • Chờ đồng bộ",Toast.LENGTH_SHORT).show();
                });
            } catch(IllegalArgumentException e) {
                runOnUiThread(() -> {
                    if(isFinishing()||isDestroyed())return;
                    refreshManagedSession();
                    Toast.makeText(this,"Mã nhân viên không có trong dữ liệu local.",Toast.LENGTH_LONG).show();
                });
            } catch(Exception e) {managedError();}
        });
    }

    private void managedError() {
        runOnUiThread(() -> {
            if(isFinishing()||isDestroyed())return;
            refreshManagedSession();
            Toast.makeText(this,"Không thể xử lý phiên. Liên hệ quản trị.",Toast.LENGTH_LONG).show();
        });
    }
    private void showOfflineResponse(String challenge) {
        final EditText otp=new EditText(this);
        otp.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        otp.setSingleLine(true);otp.setHint("OTP 8 số");
        otp.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(8)});
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle("Mã yêu cầu: "+challenge)
                .setMessage("Gửi mã yêu cầu cho quản trị viên. Nhập OTP được cấp riêng cho PDA này.")
                .setView(otp).setNegativeButton("Hủy",null).setPositiveButton("Xác thực",null).create();
        dialog.setOnShowListener(d -> dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener(v -> {
            String response=otp.getText().toString().trim();
            if(!response.matches("[0-9]{8}")) {otp.setError("Nhập đủ 8 số");return;}
            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setEnabled(false);
            MANAGED_IO.execute(() -> {
                try {
                    OfflineSessionState state=OfflineSessionJournal.verify(getApplicationContext(),response);
                    runOnUiThread(() -> {
                        if(isFinishing()||isDestroyed())return;
                        refreshManagedSession();
                        if(state.active()) {
                            dialog.dismiss();syncEnterprisePolicy();loadAllowedApps();syncManaged(true);
                        } else if(state.failures>=OfflineSessionState.MAX_FAILURES) {
                            dialog.dismiss();
                            Toast.makeText(this,"Nhập sai quá giới hạn. Thử lại sau 5 phút.",Toast.LENGTH_LONG).show();
                        } else {
                            otp.setText("");otp.setError("OTP không hợp lệ");
                            if(dialog.isShowing())dialog.getButton(DialogInterface.BUTTON_POSITIVE).setEnabled(true);
                        }
                    });
                } catch(Exception e) {runOnUiThread(() -> {if(!isFinishing()&&!isDestroyed())dialog.dismiss();});managedError();}
            });
        }));
        dialog.show();
    }

    private void loadAllowedApps() {
        if (appArea == null) return;

        Set<String> allowed = ManagedAccess.effectivePackages(this);
        List<String> allowedSorted = new ArrayList<String>(allowed);
        Collections.sort(allowedSorted);
        List<ResolveInfo> apps = queryLauncherApps();
        List<String> installedKeys = new ArrayList<>();
        for (ResolveInfo r : apps) {
            if (r.activityInfo != null)
                installedKeys.add(r.activityInfo.packageName + "/" + r.activityInfo.name);
        }
        Collections.sort(installedKeys);
        String allowedKey = TextUtils.join("|", allowedSorted) + "\\n" + TextUtils.join("|", installedKeys);
        if (allowedKey.equals(lastAllowedKey) && appArea.getChildCount() > 0) return;
        appArea.removeAllViews();
        lastAllowedKey = allowedKey;
        List<ResolveInfo> visible = new ArrayList<ResolveInfo>();
        Set<String> seen = new HashSet<String>();

        for (ResolveInfo r : apps) {
            if (r.activityInfo == null) continue;
            String pkg = r.activityInfo.packageName;
            if (pkg.equals(getPackageName())) continue;
            if (seen.add(pkg)) visible.add(r);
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

        List<ResolveInfo> approvedApps=new ArrayList<>(),lockedApps=new ArrayList<>();
        for(ResolveInfo app:visible){
            if(allowed.contains(app.activityInfo.packageName))approvedApps.add(app);else lockedApps.add(app);
        }
        visible=approvedApps;

        final int tileHeight = calculateTileHeightDp();
        LinearLayout row = null;

        for (int index = 0; index < visible.size(); index++) {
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

        int remainder = visible.size() % GRID_COLUMNS;
        if (row != null && remainder != 0) {
            for (int i = remainder; i < GRID_COLUMNS; i++) {
                LinearLayout.LayoutParams filler = new LinearLayout.LayoutParams(0, dp(1), 1f);
                filler.setMargins(dp(3), 0, dp(3), 0);
                row.addView(new View(this), filler);
            }
        }
        if(!lockedApps.isEmpty()){
            Button folder=new Button(this);
            folder.setAllCaps(false);folder.setTextSize(isCompactWidth()?12f:14f);
            folder.setText("Ứng dụng không được phê duyệt ("+lockedApps.size()+")");
            folder.setOnClickListener(v->{
                String[] names=new String[lockedApps.size()];
                for(int i=0;i<names.length;i++)names[i]=String.valueOf(lockedApps.get(i).loadLabel(getPackageManager()));
                new AlertDialog.Builder(this).setTitle("Ứng dụng không được phê duyệt")
                    .setItems(names,(d,i)->Toast.makeText(this,"Ứng dụng đang khóa",Toast.LENGTH_SHORT).show())
                    .setPositiveButton("Đóng",null).show();
            });
            appArea.addView(folder,new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT));
        }
    }

    private View createTile(final ResolveInfo info) {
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
        Drawable drawable = info.loadIcon(getPackageManager());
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
        final boolean approved = ManagedAccess.mayLaunch(this,pkg);
        if (!approved) {
            icon.setAlpha(0.35f);
            label.setAlpha(0.55f);
        }
        tile.setContentDescription(String.valueOf(info.loadLabel(getPackageManager()))
                + (approved ? "" : " — chưa được phê duyệt"));
        tile.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                // Re-read current policy at launch; an old tile cannot grant access.
                if (!ManagedAccess.mayLaunch(MainActivity.this,pkg)) {
                    Toast.makeText(MainActivity.this, "Ứng dụng đang khóa hoặc chưa được phê duyệt.", Toast.LENGTH_SHORT).show();
                    return;
                }
                if (isSystemTimeInvalid() && !OfflineSessionJournal.active(MainActivity.this)) {
                    refreshTimeState();
                    Toast.makeText(MainActivity.this,
                            "Ngày giờ PDA chưa đúng. Hãy đồng bộ ngày giờ trước.",
                            Toast.LENGTH_LONG).show();
                    return;
                }
                try {
                    Intent launch = getPackageManager().getLaunchIntentForPackage(pkg);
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
        List<ResolveInfo> result = new ArrayList<ResolveInfo>(
                getPackageManager().queryIntentActivities(i, PackageManager.MATCH_ALL));
        Collections.sort(result, new Comparator<ResolveInfo>() {
            @Override public int compare(ResolveInfo a, ResolveInfo b) {
                return String.valueOf(a.loadLabel(getPackageManager()))
                        .compareToIgnoreCase(String.valueOf(b.loadLabel(getPackageManager())));
            }
        });
        return result;
    }

    private void showAdminLogin() {
        if(AdminOtp.available(this)){
            showFleetAdminOtp("Cài đặt quản trị",()->{
                Prefs.beginAdminSession(this);
                startActivity(new Intent(this,AdminActivity.class));
            });return;
        }
        final EditText input = new EditText(this);
        input.setHint("Mã 4 số hôm nay hoặc mật khẩu khẩn cấp");
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        input.setPadding(dp(16), dp(6), dp(16), dp(6));

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Cài đặt quản trị")
                .setMessage("Mã quản trị đổi lúc 05:00 mỗi ngày theo giờ Việt Nam. Quên mã có thể gửi lại qua email quản trị.")
                .setView(input)
                .setNegativeButton("Hủy", null)
                .setNeutralButton("Gửi lại mã", null)
                .setPositiveButton("Mở", null)
                .create();

        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override public void onShow(DialogInterface d) {
                final Button openButton = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
                final Button resetButton = dialog.getButton(AlertDialog.BUTTON_NEUTRAL);

                openButton.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        verifyAdminCredential(
                                input,
                                dialog,
                                openButton,
                                "admin_login",
                                new Runnable() {
                                    @Override public void run() {
                                        Prefs.beginAdminSession(MainActivity.this);
                                        startActivity(new Intent(MainActivity.this, AdminActivity.class));
                                    }
                                });
                    }
                });

                resetButton.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        requestDailyPasswordReset(dialog, resetButton);
                    }
                });

                refreshDailyPasswordStatus(dialog, resetButton);
            }
        });
        dialog.show();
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
        if(AdminOtp.available(this)){
            showFleetAdminOtp("Tạm hoãn chống lách 5 phút",()->{
                Prefs.beginGuardPause(this);syncEnterprisePolicy();updateGuardPauseUi();
            });return;
        }
        final EditText input = new EditText(this);
        input.setHint("Mã 4 số hôm nay hoặc mật khẩu khẩn cấp");
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        input.setPadding(dp(16), dp(6), dp(16), dp(6));

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Tạm hoãn chống lách 5 phút")
                .setMessage("Nhập mã quản trị hôm nay hoặc mật khẩu khẩn cấp. Trong 5 phút, Launcher sẽ không tự kéo về màn hình chính khi mở Cài đặt hoặc trình cài ứng dụng.")
                .setView(input)
                .setNegativeButton("Hủy", null)
                .setPositiveButton("Tạm hoãn", null)
                .create();

        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override public void onShow(DialogInterface d) {
                final Button pauseButton = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
                pauseButton.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) {
                        verifyAdminCredential(
                                input,
                                dialog,
                                pauseButton,
                                "guard_pause",
                                new Runnable() {
                                    @Override public void run() {
                                        Prefs.beginGuardPause(MainActivity.this);
                                        syncEnterprisePolicy();
                                        updateGuardPauseUi();
                                        Toast.makeText(MainActivity.this,
                                                "Đã tạm hoãn chống lách trong 5 phút.",
                                                Toast.LENGTH_LONG).show();
                                    }
                                });
                    }
                });
            }
        });
        dialog.show();
    }

    private void showFleetAdminOtp(String title,Runnable onSuccess){
        EditText input=new EditText(this);
        input.setSingleLine(true);input.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        input.setHint("OTP 6 số hoặc mã khôi phục 8 số");
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(title)
            .setMessage("Nhập OTP 30 giây trên PDA Manager. Nếu đồng hồ PDA sai, chọn Mã khôi phục.")
            .setView(input).setNegativeButton("Hủy",null).setNeutralButton("Mã khôi phục",null)
            .setPositiveButton("Mở",null).create();
        dialog.setOnShowListener(d->{
            dialog.getButton(DialogInterface.BUTTON_NEUTRAL).setOnClickListener(v->{
                try{
                    String challenge=AdminOtp.challenge(this);
                    dialog.setMessage("Mã yêu cầu: "+challenge+"\\nChọn PDA này trên Manager, nhập mã yêu cầu và sinh mã khôi phục 8 số.");
                }catch(Exception e){input.setError("Không tạo được mã yêu cầu");}
            });
            dialog.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener(v->{
                try{
                    if(AdminOtp.verify(this,input.getText().toString().trim())){
                        LauncherDiagnostics.recordSecurityEvent(this,"fleet_admin_otp",true);
                        dialog.dismiss();onSuccess.run();
                    }else{
                        LauncherDiagnostics.recordSecurityEvent(this,"fleet_admin_otp",false);
                        input.setError("Mã sai, hết hạn hoặc đang tạm khóa.");
                    }
                }catch(Exception e){input.setError("Không xác thực được OTP");}
            });
        });dialog.show();
    }

    private void verifyAdminCredential(
            final EditText input,
            final AlertDialog dialog,
            final Button actionButton,
            final String eventName,
            final Runnable onSuccess) {
        final String value = input.getText().toString().trim();

        if (TimeCodeVerifier.verify(value)) {
            LauncherDiagnostics.recordSecurityEvent(this, eventName, true);
            dialog.dismiss();
            onSuccess.run();
            return;
        }

        if (!value.matches("\\d{4}")) {
            LauncherDiagnostics.recordSecurityEvent(this, eventName, false);
            input.setError("Nhập mã ngày gồm 4 chữ số hoặc mật khẩu khẩn cấp.");
            return;
        }

        actionButton.setEnabled(false);
        LauncherPasswordClient.verify(this, value, new LauncherPasswordClient.Callback() {
            @Override public void onResult(LauncherPasswordClient.Result result) {
                actionButton.setEnabled(true);
                if (result.requestOk && result.valid) {
                    LauncherDiagnostics.recordSecurityEvent(MainActivity.this, eventName, true);
                    dialog.dismiss();
                    onSuccess.run();
                    return;
                }

                LauncherDiagnostics.recordSecurityEvent(MainActivity.this, eventName, false);
                if ("too_many_attempts".equalsIgnoreCase(result.error) || result.retryAfterSeconds > 0) {
                    input.setError("Sai quá nhiều lần. Thử lại sau "
                            + formatCooldown(result.retryAfterSeconds) + ".");
                } else if ("device_not_registered".equalsIgnoreCase(result.error)
                        || "PDA_NOT_REGISTERED".equalsIgnoreCase(result.error)) {
                    input.setError("PDA chưa đồng bộ danh tính. Kết nối mạng rồi thử lại hoặc dùng mật khẩu khẩn cấp.");
                } else if (!result.requestOk) {
                    input.setError("Không xác thực được mã ngày. Kiểm tra mạng hoặc dùng mật khẩu khẩn cấp.");
                } else {
                    input.setError("Mã quản trị hôm nay không đúng.");
                }
            }
        });
    }

    private void refreshDailyPasswordStatus(
            final AlertDialog dialog,
            final Button resetButton) {
        LauncherPasswordClient.status(this, new LauncherPasswordClient.Callback() {
            @Override public void onResult(LauncherPasswordClient.Result result) {
                if (!result.requestOk) return;
                StringBuilder message = new StringBuilder(
                        "Mã quản trị đổi lúc 05:00 mỗi ngày theo giờ Việt Nam.");
                if (!result.operationalDate.isEmpty()) {
                    message.append("\nMã ngày: ").append(result.operationalDate);
                }
                if (!result.validUntilVn.isEmpty()) {
                    message.append(" • hiệu lực đến ").append(result.validUntilVn);
                }
                if (result.resetCooldownSeconds > 0) {
                    message.append("\nCó thể gửi lại sau ")
                            .append(formatCooldown(result.resetCooldownSeconds))
                            .append(".");
                }
                dialog.setMessage(message.toString());
                applyResetCooldown(resetButton, result.resetCooldownSeconds);
            }
        });
    }

    private void requestDailyPasswordReset(
            final AlertDialog dialog,
            final Button resetButton) {
        resetButton.setEnabled(false);
        resetButton.setText("Đang gửi...");
        LauncherPasswordClient.reset(this, new LauncherPasswordClient.Callback() {
            @Override public void onResult(LauncherPasswordClient.Result result) {
                LauncherDiagnostics.recordOperationalEvent(
                        MainActivity.this,
                        "admin_code_reset",
                        result.requestOk ? "sent" : (result.error.isEmpty() ? "failed" : result.error));

                if (result.requestOk) {
                    Toast.makeText(MainActivity.this,
                            "Đã gửi mã quản trị mới tới tam95.supra@gmail.com.",
                            Toast.LENGTH_LONG).show();
                    refreshDailyPasswordStatus(dialog, resetButton);
                    applyResetCooldown(resetButton,
                            Math.max(result.resetCooldownSeconds, 15 * 60));
                    return;
                }

                if ("reset_cooldown".equalsIgnoreCase(result.error)
                        || result.resetCooldownSeconds > 0) {
                    applyResetCooldown(resetButton, result.resetCooldownSeconds);
                    Toast.makeText(MainActivity.this,
                            "Chưa thể gửi lại. Còn "
                                    + formatCooldown(result.resetCooldownSeconds) + ".",
                            Toast.LENGTH_LONG).show();
                    return;
                }

                resetButton.setEnabled(true);
                resetButton.setText("Gửi lại mã");
                if ("MAIL_SEND_FAILED".equalsIgnoreCase(result.error)) {
                    Toast.makeText(MainActivity.this,
                            "Email chưa gửi thành công. Hệ thống sẽ tự thử lại; có thể dùng mật khẩu khẩn cấp.",
                            Toast.LENGTH_LONG).show();
                } else if ("device_not_registered".equalsIgnoreCase(result.error)
                        || "PDA_NOT_REGISTERED".equalsIgnoreCase(result.error)) {
                    Toast.makeText(MainActivity.this,
                            "PDA chưa đồng bộ danh tính. Kết nối mạng rồi thử lại.",
                            Toast.LENGTH_LONG).show();
                } else {
                    Toast.makeText(MainActivity.this,
                            "Không gửi lại được mã. Kiểm tra mạng rồi thử lại.",
                            Toast.LENGTH_LONG).show();
                }
            }
        });
    }

    private void applyResetCooldown(final Button button, int seconds) {
        if (button == null) return;
        final int remaining = Math.max(0, seconds);
        if (remaining <= 0) {
            button.setEnabled(true);
            button.setText("Gửi lại mã");
            return;
        }

        button.setEnabled(false);
        button.setText("Gửi lại sau " + formatCooldown(remaining));
        handler.postDelayed(new Runnable() {
            @Override public void run() {
                if (!button.isAttachedToWindow()) return;
                button.setEnabled(true);
                button.setText("Gửi lại mã");
            }
        }, remaining * 1000L);
    }

    private String formatCooldown(int seconds) {
        int value = Math.max(0, seconds);
        if (value < 60) return value + " giây";
        int minutes = (value + 59) / 60;
        return minutes + " phút";
    }

    private void syncEnterprisePolicy() {
        if (!EnterprisePolicy.enabled(this)) return;
        try { EnterprisePolicy.sync(this); }
        catch (RuntimeException e) {
            android.util.Log.e("LauncherEnterprise", "Native policy reconciliation failed", e);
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
        boolean vietnamTimeZone = isVietnamTimeZone();
        systemTimeInvalid = isSystemTimeInvalid();

        boolean showWarning = !autoTime || !autoTimeZone || !vietnamTimeZone || systemTimeInvalid;
        if (timeWarningCard != null) {
            timeWarningCard.setVisibility(showWarning ? View.VISIBLE : View.GONE);
        }
        if (appArea != null) {
            appArea.setAlpha(systemTimeInvalid ? 0.55f : 1f);
        }
        if (!showWarning || timeWarningText == null) return;

        if (systemTimeInvalid && autoTime && autoTimeZone) {
            timeWarningText.setText(
                    "Ngày giờ PDA chưa đồng bộ. Kiểm tra Wi-Fi/mạng và chờ Android cập nhật giờ tự động.");
        } else if (!autoTime && !autoTimeZone) {
            timeWarningText.setText(
                    "Hãy bật Ngày giờ tự động và Múi giờ tự động.");
        } else if (!autoTime) {
            timeWarningText.setText("Hãy bật Ngày giờ tự động.");
        } else if (!autoTimeZone) {
            timeWarningText.setText("Hãy bật Múi giờ tự động.");
        } else if (!vietnamTimeZone) {
            timeWarningText.setText(
                    "Múi giờ PDA chưa phải UTC+07:00. Launcher vẫn dùng giờ Việt Nam cho mã quản trị; hãy chỉnh lại múi giờ thiết bị.");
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

    private boolean isVietnamTimeZone() {
        try {
            TimeZone zone = TimeZone.getDefault();
            long now = System.currentTimeMillis();
            return zone.getOffset(now) == 7 * 60 * 60 * 1000;
        } catch (Exception e) {
            return false;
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

    private void updateClock() {
        if (clock != null) {
            SimpleDateFormat formatter = new SimpleDateFormat(
                    "HH:mm  •  dd/MM/yyyy", Locale.getDefault());
            formatter.setTimeZone(TimeZone.getTimeZone("Asia/Ho_Chi_Minh"));
            clock.setText(formatter.format(new Date()));
        }
    }

    private boolean isCharging(Intent batteryIntent) {
        if (batteryIntent == null) return false;
        int status = batteryIntent.getIntExtra(
                BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN);
        int plugged = batteryIntent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
        return plugged > 0
                || status == BatteryManager.BATTERY_STATUS_CHARGING
                || status == BatteryManager.BATTERY_STATUS_FULL;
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
            deviceIdHint.setText("Quét mã vạch hoặc đọc trực tiếp số thiết bị");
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
                    deviceIdHint.setText("Đã đọc được số thiết bị nhưng chưa tạo được mã vạch");
                }
            }
            return;
        }

        lastDeviceBarcodeValue = null;
        deviceBarcode.setImageDrawable(null);
        deviceBarcode.setVisibility(View.GONE);
        deviceIdText.setText(result.label + ": Không đọc được");

        deviceIdHint.setText("Không đọc được S/N thiết bị • chạm để thử lại");
    }

    private void applyImmersive() {
        getWindow().setFlags(
                WindowManager.LayoutParams.FLAG_FULLSCREEN,
                WindowManager.LayoutParams.FLAG_FULLSCREEN);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            WindowInsetsController controller = getWindow().getInsetsController();
            if (controller != null) {
                controller.hide(WindowInsets.Type.statusBars() | WindowInsets.Type.navigationBars());
                controller.setSystemBarsBehavior(
                        WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            getWindow().getDecorView().setSystemUiVisibility(
                    View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY |
                    View.SYSTEM_UI_FLAG_FULLSCREEN |
                    View.SYSTEM_UI_FLAG_HIDE_NAVIGATION |
                    View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN |
                    View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION |
                    View.SYSTEM_UI_FLAG_LAYOUT_STABLE);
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
