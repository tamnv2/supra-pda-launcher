package vn.supra.pdalauncher;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ComponentName;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.InputType;
import android.text.TextUtils;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.View;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.Button;
import android.widget.CompoundButton;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class AdminActivity extends Activity {
    private static final int REQUEST_UNINSTALL_APP = 3210;
    private Set<String> allowed;
    private TextView statusLauncher;
    private TextView statusGuard;
    private TextView enterpriseStatus;
    private TextView leaseSubtitle;
    private final android.os.Handler leaseHandler = new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable leaseTick = new Runnable() {
        @Override public void run() {
            if (isFinishing() || isDestroyed()) return;
            long remaining = Prefs.adminRemainingMs();
            if (remaining <= 0L) {
                Prefs.clearAdminSession(AdminActivity.this);
                DeviceControlAdapter.applyPackagePolicy(AdminActivity.this);
                Toast.makeText(AdminActivity.this, "Hết thời hạn bảo trì, đã khóa lại.", Toast.LENGTH_SHORT).show();
                finish();
                return;
            }
            if (leaseSubtitle != null) {
                leaseSubtitle.setText("v" + BuildConfig.VERSION_NAME + " • Phiên bảo trì còn " + MaintenanceLease.formatRemaining(remaining));
            }
            leaseHandler.postDelayed(this, 1000L);
        }
    };
    private LinearLayout uninstallList;
    private AlertDialog approvalDialog;
    private long approvalDialogGen;
    private final List<Runnable> approvalRowRefreshers = new ArrayList<>();
    private final Runnable approvalUiRefresh = this::refreshApprovalRows;
    private final android.content.SharedPreferences.OnSharedPreferenceChangeListener journalUiListener =
        (prefs, key) -> {
            if (isFinishing() || isDestroyed()) return;
            leaseHandler.removeCallbacks(approvalUiRefresh);
            leaseHandler.post(approvalUiRefresh);
        };
    private boolean packageReceiverRegistered;
    private final android.content.BroadcastReceiver packageReceiver=new android.content.BroadcastReceiver(){
        @Override public void onReceive(Context c,Intent event){
            ManagedApps.invalidateReport();
            if(approvalDialog!=null&&approvalDialog.isShowing()){approvalDialog.dismiss();showAppApproval();}
            refreshUninstallableApps();
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!Prefs.isAdminSession(this) || OfflineSessionJournal.revoked(this)) { finish(); return; }
        allowed = Prefs.getAllowed(this);
        buildUi();
    }

    @Override protected void onResume() {
        super.onResume();
        if(!Prefs.isAdminSession(this) || OfflineSessionJournal.revoked(this)){finish();return;}
        refreshStatus();
        leaseHandler.removeCallbacks(leaseTick);
        leaseHandler.post(leaseTick);
        OfflineSessionJournal.prefs(this).registerOnSharedPreferenceChangeListener(journalUiListener);
        if(!packageReceiverRegistered){
            if(android.os.Build.VERSION.SDK_INT>=33)registerReceiver(packageReceiver,AndroidAppState.changes(),Context.RECEIVER_NOT_EXPORTED);
            else registerReceiver(packageReceiver,AndroidAppState.changes());
            packageReceiverRegistered=true;
        }
    }
    @Override protected void onPause(){
        leaseHandler.removeCallbacks(leaseTick);
        leaseHandler.removeCallbacks(approvalUiRefresh);
        OfflineSessionJournal.prefs(this).unregisterOnSharedPreferenceChangeListener(journalUiListener);
        if(packageReceiverRegistered){unregisterReceiver(packageReceiver);packageReceiverRegistered=false;}
        if(approvalDialog!=null){approvalDialog.dismiss();approvalDialog=null;}
        approvalRowRefreshers.clear();
        super.onPause();
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_UNINSTALL_APP) {
            Prefs.clearUninstallSession(this);
            refreshUninstallableApps();
            Toast.makeText(this,
                    resultCode == Activity.RESULT_OK ? "Đã gỡ cài đặt." : "Đã đóng trình gỡ cài đặt.",
                    Toast.LENGTH_SHORT).show();
        }
    }

    @Override public void onBackPressed() {
        Prefs.clearAdminSession(this);
        super.onBackPressed();
    }

    private void buildUi() {
        final boolean compact = isCompactWidth();

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setOverScrollMode(View.OVER_SCROLL_NEVER);
        scroll.setBackgroundColor(0xFFF5F7FA);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int side = dp(compact ? 12 : 16);
        root.setPadding(side, dp(12), side, dp(22));
        scroll.addView(root);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(0, 0, 0, dp(14));

        ImageView logo = new ImageView(this);
        logo.setImageDrawable(getApplicationInfo().loadIcon(getPackageManager()));
        logo.setScaleType(ImageView.ScaleType.CENTER_CROP);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(compact ? 44 : 48), dp(compact ? 44 : 48));
        logoLp.setMargins(0, 0, dp(12), 0);
        header.addView(logo, logoLp);

        LinearLayout titleBox = new LinearLayout(this);
        titleBox.setOrientation(LinearLayout.VERTICAL);
        TextView title = new TextView(this);
        title.setText("Cài đặt quản trị");
        title.setTextSize(compact ? 19f : 21f);
        title.setTextColor(0xFF152238);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.END);
        leaseSubtitle = new TextView(this);
        leaseSubtitle.setText("v" + BuildConfig.VERSION_NAME);
        leaseSubtitle.setTextSize(compact ? 11f : 12f);
        leaseSubtitle.setTextColor(0xFF718096);
        titleBox.addView(title);
        titleBox.addView(leaseSubtitle);
        header.addView(titleBox, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        ImageView close = new ImageView(this);
        close.setImageResource(android.R.drawable.ic_menu_close_clear_cancel);
        close.setPadding(dp(12), dp(12), dp(12), dp(12));
        close.setBackground(cardBackground(0xFFFFFFFF, 14f));
        close.setContentDescription("Đóng quản trị");
        close.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                BluetoothDiagnosticExport.revokeAndCleanup(AdminActivity.this, "admin_logout");
                Prefs.clearAdminSession(AdminActivity.this);
                finish();
            }
        });
        header.addView(close, new LinearLayout.LayoutParams(dp(compact ? 42 : 46), dp(compact ? 42 : 46)));
        root.addView(header);

        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.HORIZONTAL);
        statusCard.setPadding(dp(14), dp(12), dp(14), dp(12));
        statusCard.setGravity(Gravity.CENTER_VERTICAL);
        statusCard.setBackground(cardBackground(0xFFFFFFFF, 16f));
        statusLauncher = statusChip("Màn hình chính");
        statusGuard = statusChip("Chống lách");
        statusLauncher.setOnClickListener(v->{if(!isDefaultHome())openSystemSettings(Settings.ACTION_HOME_SETTINGS);});
        statusGuard.setOnClickListener(v->{if(!EnterprisePolicy.isOwner(this)&&!GuardService.isConnected())openSystemSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS);});
        statusCard.addView(statusLauncher, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        statusCard.addView(statusGuard, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        statusLp.setMargins(0, 0, 0, dp(18));
        root.addView(statusCard, statusLp);

        enterpriseStatus=new TextView(this);
        enterpriseStatus.setTextSize(12f);enterpriseStatus.setPadding(dp(10),dp(4),dp(10),dp(12));
        root.addView(enterpriseStatus);
        root.addView(actionRow(android.R.drawable.ic_menu_view,"Quản lý ứng dụng",v->showAppApproval()));
        root.addView(actionRow(R.drawable.ic_supra_settings,"Cài đặt PDA",v->openSystemSettings(Settings.ACTION_SETTINGS)));
        root.addView(actionRow(android.R.drawable.ic_menu_preferences,"Wi-Fi & Ngày giờ",v->openSystemSettings(Settings.ACTION_WIFI_SETTINGS)));
        root.addView(actionRow(android.R.drawable.ic_menu_manage,"Gỡ lỗi Wi-Fi",v->
            openSystemSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
        LinearLayout maintenance=new LinearLayout(this);maintenance.setOrientation(LinearLayout.VERTICAL);
        maintenance.setVisibility(View.GONE);
        root.addView(actionRow(android.R.drawable.ic_menu_manage,"Bảo trì thiết bị",v->
            maintenance.setVisibility(maintenance.getVisibility()==View.VISIBLE?View.GONE:View.VISIBLE)));
        root.addView(maintenance);
        maintenance.addView(actionRow(android.R.drawable.ic_menu_manage,"Ghép nối Offline OTP",v->showManagedPairing()));
        maintenance.addView(actionRow(android.R.drawable.ic_dialog_email,"Hộp thông báo",v->{
            org.json.JSONObject next=NoticeInbox.next(this);
            if(next==null){
                Toast.makeText(this,"Không có thông báo chưa đọc",Toast.LENGTH_SHORT).show();
            }else{
                NoticeOverlayService.refresh(this);
                new AlertDialog.Builder(this).setTitle("Thông báo từ Chuyên viên")
                    .setMessage(next.optString("text","")).setPositiveButton("Đóng",null).show();
            }
        }));
        maintenance.addView(actionRow(android.R.drawable.ic_menu_info_details,"Nhật ký chẩn đoán",v->
            new AlertDialog.Builder(this).setTitle("Nhật ký chẩn đoán")
                .setMessage(LauncherDiagnostics.uploadStatusText(this))
                .setNeutralButton("Gửi log thủ công",(d,w)->{
                    Toast.makeText(this,"Đang gửi log chẩn đoán…",Toast.LENGTH_SHORT).show();
                    LauncherDiagnostics.uploadManualNow(this,()->runOnUiThread(()->{
                        if(!isFinishing()&&!isDestroyed()){
                            Toast.makeText(this,"Đã hoàn tất lượt gửi log thủ công",Toast.LENGTH_SHORT).show();
                        }
                    }));
                })
                .setNegativeButton("Gửi log qua Bluetooth",(d,w)->promptBluetoothExportOtp())
                .setPositiveButton("Đóng",null).show()));
        if(EnterprisePolicy.isOwner(this)){
            maintenance.addView(actionRow(android.R.drawable.ic_secure,"Kiểm tra chính sách quản trị",v->
                enterpriseAction("Chính sách",()->EnterprisePolicy.ensureOwnerDefaults(this))));
            maintenance.addView(actionRow(android.R.drawable.ic_menu_delete,"Thu hồi Device Owner",v->
                new AlertDialog.Builder(this).setTitle("Thu hồi quyền Launcher")
                    .setMessage("Chỉ thu hồi quyền Launcher và chính sách của Launcher. Không reset PDA.")
                    .setNegativeButton("Hủy",null).setPositiveButton("Thu hồi",(d,w)->enterpriseAction("Thu hồi",()->EnterprisePolicy.relinquish(this))).show()));
        }
        TextView foot=new TextView(this);foot.setText("v"+BuildConfig.VERSION_NAME+" • Phát triển hệ thống bởi tamnv2 - Pick Pack 1291");
        foot.setGravity(Gravity.CENTER);foot.setTextSize(11f);foot.setPadding(0,dp(18),0,0);root.addView(foot);
        setContentView(scroll);
    }

    private void promptBluetoothExportOtp(){
        if(!Prefs.isAdminSession(this)||isFinishing()||isDestroyed()){finish();return;}
        boolean clockUntrusted=AdminOtp.clockUntrusted(this);
        String challenge="";
        if(clockUntrusted){
            try{
                challenge=DeviceOtpV21.available(this)
                    ?DeviceOtpV21.recoveryChallengeForPurpose(this,DeviceOtpV21.Purpose.ADMIN)
                    :AdminOtp.recoveryChallenge(this);
            }catch(Exception ignored){challenge="";}
        }
        final boolean recoveryMode=clockUntrusted;
        EditText input=new EditText(this);
        input.setInputType(android.text.InputType.TYPE_CLASS_NUMBER|android.text.InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        input.setHint(recoveryMode?"Nhập OTP khôi phục 6 số (ADMIN)":"Nhập OTP quản trị 6 số (Manager/GA)");
        String msg=recoveryMode
            ?(challenge.isEmpty()
                ?"Giờ máy chưa xác minh và không tạo được mã thử thách 4 số."
                :"Giờ máy chưa xác minh. Đọc mã thử thách 4 số cho quản trị: " + challenge + "\nSau đó nhập mã khôi phục 6 số (ADMIN) để mở tạm Bluetooth tối đa 5 phút.")
            :"Nhập mã OTP 6 số hợp lệ để đóng gói log đã che thông tin nhạy cảm và mở tạm Bluetooth tối đa 5 phút (không ảnh hưởng lịch Drive).";
        AlertDialog dialog=new AlertDialog.Builder(this)
            .setTitle("Xác thực gửi log qua Bluetooth")
            .setMessage(msg)
            .setView(input)
            .setNegativeButton("Hủy",null)
            .setPositiveButton("Xác nhận",null)
            .create();
        dialog.setOnShowListener(di->dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(btn->{
            String code=input.getText().toString().trim();
            UnifiedOtpVerifier.Result res=UnifiedOtpVerifier.verify(
                getApplicationContext(),UnifiedOtpVerifier.Purpose.ADMIN,code,recoveryMode,"","","");
            if(!res.valid){
                input.setError(res.userMessage.isEmpty()?"OTP không hợp lệ":res.userMessage);
                return;
            }
            dialog.dismiss();
            startBluetoothDiagnosticExport();
        }));
        dialog.show();
    }

    private void startBluetoothDiagnosticExport(){
        BluetoothDiagnosticExport.ExportLaunchResult launch=
            BluetoothDiagnosticExport.beginAuthenticatedExport(this);
        if(!launch.ok||launch.bluetoothIntent==null){
            Toast.makeText(this,launch.errorMessage.isEmpty()
                ?"Không thể xuất log qua Bluetooth":launch.errorMessage,Toast.LENGTH_LONG).show();
            return;
        }
        try{
            startActivity(launch.bluetoothIntent);
        }catch(Exception err){
            BluetoothDiagnosticExport.revokeAndCleanup(this,"launch_failed");
            Toast.makeText(this,"Không mở được màn hình chọn thiết bị Bluetooth.",Toast.LENGTH_LONG).show();
            return;
        }
        if(!isFinishing()&&!isDestroyed()){
            new AlertDialog.Builder(this)
                .setTitle("Đang xuất log qua Bluetooth")
                .setMessage("Đã đóng gói " + launch.exportedLogCount
                    + " tệp log (đã che bí mật). Bluetooth chỉ mở tạm tối đa 5 phút và không xóa log gốc.\n"
                    + "Sau khi máy nhận hoàn tất, bấm nút bên dưới để khóa lại Bluetooth và xóa tệp tạm.")
                .setCancelable(false)
                .setNegativeButton("Hủy & xóa tệp tạm",(d,w)->{
                    BluetoothDiagnosticExport.revokeAndCleanup(this,"admin_cancelled");
                    Toast.makeText(this,"Đã hủy và khôi phục chính sách Bluetooth.",Toast.LENGTH_SHORT).show();
                })
                .setPositiveButton("Hoàn tất & khóa lại Bluetooth",(d,w)->{
                    BluetoothDiagnosticExport.revokeAndCleanup(this,"admin_finished");
                    Toast.makeText(this,"Đã khóa lại Bluetooth và dọn tệp tạm.",Toast.LENGTH_SHORT).show();
                })
                .show();
        }
    }

    private void showAppApproval(){
        if(!Prefs.isAdminSession(this)||isFinishing()||isDestroyed()){finish();return;}
        final long gen = ++approvalDialogGen;
        approvalRowRefreshers.clear();
        ScrollView scroll=new ScrollView(this);
        LinearLayout list=new LinearLayout(this);list.setOrientation(LinearLayout.VERTICAL);scroll.addView(list);
        Set<String> seen=new HashSet<>();
        for(ResolveInfo r:queryLauncherApps()){
            if(r.activityInfo==null)continue;
            String pkg=r.activityInfo.packageName;
            if(!pkg.equals(getPackageName())&&seen.add(pkg))list.addView(appRow(r,pkg,gen));
        }
        AlertDialog d=new AlertDialog.Builder(this).setTitle("Quản lý ứng dụng").setView(scroll)
            .setPositiveButton("Đóng",null).create();
        d.setOnDismissListener(ignored -> {
            if(approvalDialog==d){approvalDialog=null;approvalRowRefreshers.clear();}
        });
        approvalDialog=d;
        d.show();
    }

    private void refreshApprovalRows(){
        if(isFinishing()||isDestroyed()||approvalDialog==null||!approvalDialog.isShowing())return;
        for(Runnable r:new ArrayList<>(approvalRowRefreshers))r.run();
    }

    private Set<String> pendingPolicyEventIds(String pkg){
        Set<String> ids=new HashSet<>();
        if(!OfflineSessionJournal.enrolled(this))return ids;
        try{
            org.json.JSONArray q=OfflineSessionJournal.pendingPolicy(this);
            for(int i=0;i<q.length();i++){
                org.json.JSONObject e=q.optJSONObject(i);
                if(e!=null&&pkg.equals(e.optString("package_name",""))){
                    String id=e.optString("event_id","");
                    if(!id.isEmpty())ids.add(id);
                }
            }
        }catch(Exception ignored){}
        return ids;
    }

    private View appRow(final ResolveInfo info, final String pkg, final long dialogGen) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(isCompactWidth() ? 10 : 13), dp(9), dp(isCompactWidth() ? 9 : 11), dp(9));
        row.setBackground(cardBackground(0xFFFFFFFF, 14f));

        ImageView icon = new ImageView(this);
        Drawable d = info.loadIcon(getPackageManager());
        icon.setImageDrawable(d);
        icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(isCompactWidth() ? 40 : 44), dp(isCompactWidth() ? 40 : 44));
        iconLp.setMargins(0, 0, dp(12), 0);
        row.addView(icon, iconLp);

        final CharSequence baseLabel = info.loadLabel(getPackageManager());
        final TextView name = new TextView(this);
        name.setTextSize(isCompactWidth() ? 13f : 14f);
        name.setTextColor(0xFF263445);
        name.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        name.setMaxLines(2);
        name.setEllipsize(TextUtils.TruncateAt.END);
        name.setIncludeFontPadding(false);
        row.addView(name, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        final Switch toggle = new Switch(this);
        toggle.setContentDescription("Cho phép hiển thị " + baseLabel);
        final boolean[] restoring={false};
        final Runnable refreshRow = () -> {
            restoring[0]=true;
            try{
                boolean enrolled=OfflineSessionJournal.enrolled(AdminActivity.this);
                boolean androidEnabled=AndroidAppState.hasEnabledLauncher(AdminActivity.this,pkg);
                AndroidAppState.LaunchState state=AndroidAppState.launchState(AdminActivity.this,pkg);
                boolean trackedSuspended=state==AndroidAppState.LaunchState.SUSPENDED
                    &&EnterprisePolicy.isTrackedSuspendedByLauncher(AdminActivity.this,pkg);
                boolean denied=enrolled&&AppAccessDecision.isDeniedPackage(pkg,OfflineSessionJournal.packageDeny(AdminActivity.this));
                boolean pending=enrolled&&!pendingPolicyEventIds(pkg).isEmpty();
                boolean effectiveApproved=enrolled
                    ?ManagedApps.stillMatches(AdminActivity.this,pkg,OfflineSessionJournal.approved(AdminActivity.this))
                    :allowed.contains(pkg);
                String appStatus=LauncherUiDecisions.formatAdminAppStatus(
                    androidEnabled,state.code(),trackedSuspended,enrolled,denied,pending,effectiveApproved);
                name.setText(String.valueOf(baseLabel)+appStatus);
                toggle.setEnabled(androidEnabled);
                toggle.setChecked(androidEnabled&&effectiveApproved);
            }finally{
                restoring[0]=false;
            }
        };
        approvalRowRefreshers.add(refreshRow);
        refreshRow.run();

        toggle.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if(restoring[0])return;
                if(!AndroidAppState.hasEnabledLauncher(AdminActivity.this,pkg)){
                    refreshRow.run();return;
                }
                if(!Prefs.isAdminSession(AdminActivity.this)){
                    refreshRow.run();finish();return;
                }
                if(OfflineSessionJournal.enrolled(AdminActivity.this)){
                    final String deviceAtClick=Prefs.getRegistryDeviceKey(AdminActivity.this);
                    final long adminDeadlineAtClick=Prefs.adminSessionDeadlineElapsed();
                    final OfflineSessionJournal.LocalPolicyOutcomeEvent outcomeBefore=OfflineSessionJournal.lastLocalPolicyOutcome();
                    final long seqBefore=outcomeBefore==null?0L:outcomeBefore.seq;
                    try{
                        // Exact id created atomically at enqueue; null/empty means no-op, never inferred from queue tail.
                        String queuedId=OfflineSessionJournal.queueLocalPolicy(AdminActivity.this,pkg,isChecked);
                        final String eventId=queuedId==null?"":queuedId;
                        final boolean newlyQueued=!eventId.isEmpty();
                        final boolean denied=AppAccessDecision.isDeniedPackage(pkg,OfflineSessionJournal.packageDeny(AdminActivity.this));
                        final boolean effectiveAllowed=ManagedApps.stillMatches(AdminActivity.this,pkg,OfflineSessionJournal.approved(AdminActivity.this));
                        LauncherUiDecisions.LocalToggleOutcome outcome=LauncherUiDecisions.classifyLocalToggleOutcome(
                            isChecked,effectiveAllowed,denied,newlyQueued,false);
                        if(EnterprisePolicy.enabled(AdminActivity.this)){
                            try{EnterprisePolicy.sync(AdminActivity.this);}
                            catch(RuntimeException syncErr){
                                LauncherDiagnostics.recordOperationalEvent(AdminActivity.this,"admin_policy_sync","deferred");
                            }
                        }
                        refreshRow.run();
                        Toast.makeText(AdminActivity.this,
                            LauncherUiDecisions.localToggleMessage(outcome,isChecked),Toast.LENGTH_LONG).show();
                        ManagedSync.run(AdminActivity.this,true,ok->runOnUiThread(()->{
                            if(isFinishing()||isDestroyed())return;
                            if(!deviceAtClick.equals(Prefs.getRegistryDeviceKey(AdminActivity.this)))return;
                            // Refresh the effective state even if the original dialog was closed or replaced.
                            if(approvalDialog!=null&&approvalDialog.isShowing())refreshApprovalRows();
                            LauncherUiDecisions.LocalPolicyOutcomeInbox.Entry after=
                                OfflineSessionJournal.takeLocalPolicyOutcome(deviceAtClick,eventId,pkg);
                            // Toast only for the same dialog generation, device and admin session.
                            boolean sameDialog=dialogGen==approvalDialogGen;
                            boolean sameAdminSession=Prefs.isAdminSession(AdminActivity.this)
                                    &&Prefs.adminSessionDeadlineElapsed()==adminDeadlineAtClick;
                            if(sameDialog&&sameAdminSession
                                    &&after!=null&&after.seq>seqBefore&&after.conflict){
                                Toast.makeText(AdminActivity.this,
                                    LauncherUiDecisions.localToggleMessage(
                                        LauncherUiDecisions.LocalToggleOutcome.CONFLICT_REVERTED,isChecked),
                                    Toast.LENGTH_LONG).show();
                            }else if(sameDialog&&sameAdminSession
                                    &&after==null&&!ok&&newlyQueued&&!eventId.isEmpty()){
                                Toast.makeText(AdminActivity.this,
                                    "Chưa đồng bộ được máy chủ; yêu cầu đang chờ gửi lại.",Toast.LENGTH_SHORT).show();
                            }
                        }));
                    }catch(Exception e){
                        refreshRow.run();
                        Toast.makeText(AdminActivity.this,"Không lưu được chính sách. Kiểm tra phiên quản trị.",Toast.LENGTH_LONG).show();
                    }
                    return;
                }
                if (isChecked) allowed.add(pkg); else allowed.remove(pkg);
                Prefs.setAllowed(AdminActivity.this, allowed);
                refreshRow.run();
                if (EnterprisePolicy.enabled(AdminActivity.this)) enterpriseAction("Đồng bộ ứng dụng",()->EnterprisePolicy.approveToggle(AdminActivity.this,pkg,isChecked));
                Toast.makeText(AdminActivity.this,
                        isChecked ? "Đã cho phép hiển thị" : "Đã ẩn ứng dụng",
                        Toast.LENGTH_SHORT).show();
            }
        });
        row.addView(toggle, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        return row;
    }

    private void refreshUninstallableApps() {
        if (uninstallList == null) return;
        uninstallList.removeAllViews();

        List<ApplicationInfo> apps = new ArrayList<ApplicationInfo>();
        try {
            for (ApplicationInfo info : getPackageManager().getInstalledApplications(PackageManager.GET_META_DATA)) {
                if (info == null) continue;
                if (!isSafeCleanupCandidate(info)) continue;
                apps.add(info);
            }
        } catch (Exception e) {
            Toast.makeText(this, "Không đọc được danh sách ứng dụng.", Toast.LENGTH_SHORT).show();
        }

        Collections.sort(apps, new Comparator<ApplicationInfo>() {
            @Override public int compare(ApplicationInfo a, ApplicationInfo b) {
                return String.valueOf(a.loadLabel(getPackageManager()))
                        .compareToIgnoreCase(String.valueOf(b.loadLabel(getPackageManager())));
            }
        });

        if (apps.isEmpty()) {
            TextView none = new TextView(this);
            none.setText("Không có ứng dụng cài thêm để gỡ.");
            none.setTextSize(isCompactWidth() ? 12f : 13f);
            none.setTextColor(0xFF718096);
            none.setPadding(dp(14), dp(16), dp(14), dp(16));
            none.setBackground(cardBackground(0xFFFFFFFF, 14f));
            uninstallList.addView(none);
            return;
        }

        for (final ApplicationInfo info : apps) {
            View row = uninstallRow(info);
            LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            rowLp.setMargins(0, 0, 0, dp(8));
            uninstallList.addView(row, rowLp);
        }
    }

    private boolean isSafeCleanupCandidate(ApplicationInfo info) {
        if (info == null || info.packageName == null) return false;
        if (getPackageName().equals(info.packageName)) return false;

        int flags = info.flags;
        if ((flags & ApplicationInfo.FLAG_SYSTEM) != 0) return false;
        if ((flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0) return false;

        Intent launch = getPackageManager().getLaunchIntentForPackage(info.packageName);
        if (launch == null) return false;

        ResolveInfo resolved = getPackageManager().resolveActivity(
                launch, PackageManager.MATCH_DEFAULT_ONLY);
        return resolved != null && resolved.activityInfo != null;
    }

    private View uninstallRow(final ApplicationInfo info) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(isCompactWidth() ? 10 : 13), dp(9), dp(isCompactWidth() ? 9 : 11), dp(9));
        row.setBackground(cardBackground(0xFFFFFFFF, 14f));

        ImageView icon = new ImageView(this);
        try { icon.setImageDrawable(info.loadIcon(getPackageManager())); }
        catch (Exception ignored) { icon.setImageResource(android.R.drawable.sym_def_app_icon); }
        icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(
                dp(isCompactWidth() ? 38 : 42), dp(isCompactWidth() ? 38 : 42));
        iconLp.setMargins(0, 0, dp(12), 0);
        row.addView(icon, iconLp);

        TextView name = new TextView(this);
        name.setText(info.loadLabel(getPackageManager()));
        name.setTextSize(isCompactWidth() ? 12.8f : 13.8f);
        name.setTextColor(0xFF263445);
        name.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        name.setMaxLines(2);
        name.setEllipsize(TextUtils.TruncateAt.END);
        name.setIncludeFontPadding(false);
        row.addView(name, new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        Button uninstall = new Button(this);
        uninstall.setText("Gỡ");
        uninstall.setAllCaps(false);
        uninstall.setTextSize(isCompactWidth() ? 11.5f : 12.5f);
        uninstall.setMinWidth(0);
        uninstall.setMinimumWidth(0);
        uninstall.setPadding(dp(12), 0, dp(12), 0);
        uninstall.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                confirmUninstall(info);
            }
        });
        row.addView(uninstall, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, dp(isCompactWidth() ? 40 : 42)));
        return row;
    }

    private void confirmUninstall(final ApplicationInfo info) {
        final CharSequence label = info.loadLabel(getPackageManager());
        new AlertDialog.Builder(this)
                .setTitle("Gỡ cài đặt ứng dụng")
                .setMessage("Gỡ \"" + label + "\" khỏi PDA?")
                .setNegativeButton("Hủy", null)
                .setPositiveButton("Gỡ", new DialogInterface.OnClickListener() {
                    @Override public void onClick(DialogInterface dialog, int which) {
                        launchUninstall(info.packageName);
                    }
                })
                .show();
    }

    private void launchUninstall(String packageName) {
        Prefs.beginAdminSession(this);
        Prefs.clearUninstallSession(this);

        Intent uninstall = new Intent(Intent.ACTION_UNINSTALL_PACKAGE);
        uninstall.setData(Uri.parse("package:" + packageName));
        uninstall.putExtra(Intent.EXTRA_RETURN_RESULT, true);

        ResolveInfo handler = getPackageManager().resolveActivity(
                uninstall, PackageManager.MATCH_DEFAULT_ONLY);

        if (handler == null || handler.activityInfo == null) {
            uninstall = new Intent(Intent.ACTION_DELETE);
            uninstall.setData(Uri.parse("package:" + packageName));
            handler = getPackageManager().resolveActivity(
                    uninstall, PackageManager.MATCH_DEFAULT_ONLY);
        }

        if (handler == null || handler.activityInfo == null) {
            Toast.makeText(this,
                    "PDA không tìm thấy trình gỡ cài đặt.",
                    Toast.LENGTH_LONG).show();
            return;
        }

        Prefs.beginUninstallSession(this, handler.activityInfo.packageName);

        try {
            startActivityForResult(uninstall, REQUEST_UNINSTALL_APP);
        } catch (Exception e) {
            Prefs.clearUninstallSession(this);
            Toast.makeText(this,
                    "Không mở được trình gỡ cài đặt: " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    private View section(String title) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(2), dp(20), dp(2), dp(10));

        TextView t = new TextView(this);
        t.setText(title);
        t.setTextSize(isCompactWidth() ? 15.5f : 16.5f);
        t.setTextColor(0xFF203040);
        t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        box.addView(t);
        return box;
    }

    private View actionRow(int iconRes, String title, View.OnClickListener listener) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(isCompactWidth() ? 10 : 13), dp(11), dp(isCompactWidth() ? 10 : 13), dp(11));
        row.setBackground(cardBackground(0xFFFFFFFF, 14f));
        row.setOnClickListener(listener);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowLp.setMargins(0, 0, 0, dp(8));
        row.setLayoutParams(rowLp);

        ImageView icon = new ImageView(this);
        icon.setImageResource(iconRes);
        icon.setPadding(dp(5), dp(5), dp(5), dp(5));
        GradientDrawable iconBg = new GradientDrawable();
        iconBg.setColor(0xFFEAF1FF);
        iconBg.setCornerRadius(dp(12));
        icon.setBackground(iconBg);
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(isCompactWidth() ? 38 : 42), dp(isCompactWidth() ? 38 : 42));
        iconLp.setMargins(0, 0, dp(12), 0);
        row.addView(icon, iconLp);

        LinearLayout textBox = new LinearLayout(this);
        textBox.setOrientation(LinearLayout.VERTICAL);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextSize(isCompactWidth() ? 13f : 14f);
        t.setMaxLines(2);
        t.setEllipsize(TextUtils.TruncateAt.END);
        t.setIncludeFontPadding(false);
        t.setTextColor(0xFF263445);
        t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        textBox.addView(t);
        row.addView(textBox, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        TextView arrow = new TextView(this);
        arrow.setText("›");
        arrow.setTextSize(30f);
        arrow.setTextColor(0xFFA1ACB8);
        arrow.setGravity(Gravity.CENTER);
        row.addView(arrow, new LinearLayout.LayoutParams(dp(28), dp(44)));
        return row;
    }

    private View toggleRow(String title, boolean checked, CompoundButton.OnCheckedChangeListener listener) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(isCompactWidth() ? 10 : 13), dp(11), dp(isCompactWidth() ? 9 : 11), dp(11));
        row.setBackground(cardBackground(0xFFFFFFFF, 14f));
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowLp.setMargins(0, 0, 0, dp(8));
        row.setLayoutParams(rowLp);

        TextView t = new TextView(this);
        t.setText(title);
        t.setTextSize(isCompactWidth() ? 13f : 14f);
        t.setMaxLines(2);
        t.setEllipsize(TextUtils.TruncateAt.END);
        t.setIncludeFontPadding(false);
        t.setTextColor(0xFF263445);
        t.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        row.addView(t, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        Switch toggle = new Switch(this);
        toggle.setChecked(checked);
        toggle.setOnCheckedChangeListener(listener);
        row.addView(toggle);
        return row;
    }

    private void openSystemSettings(String action) {
        if(!Prefs.isAdminSession(this)){finish();return;}
        try {
            Intent intent = new Intent(action);
            if (intent.resolveActivity(getPackageManager()) != null) {
                startActivity(intent);
            } else {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            }
        } catch (Exception e) {
            startActivity(new Intent(Settings.ACTION_SETTINGS));
        }
    }

    private TextView statusChip(String label) {
        TextView t = new TextView(this);
        t.setText(label);
        t.setTextSize(12.5f);
        t.setGravity(Gravity.CENTER);
        t.setPadding(dp(8), dp(8), dp(8), dp(8));
        return t;
    }

    private void showManagedPairing() {
        if(!Prefs.isAdminSession(this))return;
        if(OfflineSessionJournal.enrolled(this)) {
            new AlertDialog.Builder(this).setTitle("PDA đã đăng ký")
                .setMessage("Không tự thay khóa thiết bị khi còn phiên quản lý. Liên hệ quản trị để thu hồi đúng quy trình.")
                .setPositiveButton("OK",null).show();return;
        }
        final String device=Prefs.getRegistryDeviceKey(this);
        if(!device.matches("[0-9a-f]{64}")){
            Toast.makeText(this,"Cần đăng ký serial với service trước.",Toast.LENGTH_LONG).show();return;
        }
        EditText input=new EditText(this);
        input.setGravity(android.view.Gravity.START | android.view.Gravity.CENTER_VERTICAL);
        input.setSingleLine(true);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(129)});
        input.setHint("Mã ghép nối từ Manager");
        AlertDialog d=new AlertDialog.Builder(this).setTitle("Đăng ký PDA")
            .setMessage("Đối chiếu DeviceKey trên EXE trước khi đăng ký. Mã ghép nối gồm hai khóa riêng, chỉ nhập tại PDA này.\n\n"+device)
            .setView(input).setNegativeButton("Hủy",null).setPositiveButton("Đăng ký",null).create();
        d.setOnShowListener(dialog -> d.getButton(DialogInterface.BUTTON_POSITIVE).setOnClickListener(v -> {
            String raw=input.getText().toString().trim();
            if(!raw.matches("[0-9a-f]{64}:[0-9a-f]{64}")) {input.setError("Mã ghép nối không hợp lệ");return;}
            if(!Prefs.isAdminSession(this)){d.dismiss();return;}
            d.getButton(DialogInterface.BUTTON_POSITIVE).setEnabled(false);
            input.setText("");
            new Thread(()->{
                boolean success=false;
                try{
                    ManagedRelay.pair(getApplicationContext(),raw.substring(0,64),raw.substring(65));
                    ManagedSync.schedule(getApplicationContext());
                    ManagedSync.run(getApplicationContext(),true,null);
                    success=true;
                }catch(Exception ignored){}
                final boolean ok=success;
                runOnUiThread(()->{
                    if(isFinishing()||isDestroyed())return;
                    d.dismiss();
                    Toast.makeText(this,ok?"Đã đăng ký Manager":"Chưa đăng ký được. Kiểm tra service và mã ghép nối.",Toast.LENGTH_LONG).show();
                    if(ok)finish();
                });
            },"managed-enroll").start();
        }));
        d.show();
        if(d.getWindow()!=null)d.getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
    }

    private void enterpriseAction(String label,Runnable action) {
        try {
            if(!Prefs.isAdminSession(this))throw new IllegalStateException("Phiên quản trị hết hạn");
            action.run();
        } catch(RuntimeException e) {
            new AlertDialog.Builder(this).setTitle(label).setMessage(e.toString()).setPositiveButton("OK",null).show();
        }
        refreshStatus();
    }

    private void refreshStatus() {
        if (enterpriseStatus != null) enterpriseStatus.setText(EnterprisePolicy.status(this));
        if (statusLauncher != null) {
            boolean on = isDefaultHome();
            statusLauncher.setText("Màn hình chính\n" + (on ? "ĐÃ CHỌN" : "CHẠM ĐỂ CHỌN"));
            statusLauncher.setTextColor(on ? 0xFF16784A : 0xFFC46A1A);
        }
        if (statusGuard != null) {
            boolean owner = EnterprisePolicy.isOwner(this);
            boolean on = owner ? EnterprisePolicy.enabled(this) : GuardService.isConnected();
            statusGuard.setText((owner ? "Device Owner" : "Chống lách") + "\n" + (on ? "ĐÃ BẬT" : (owner?"CHƯA BẬT":"CHẠM ĐỂ BẬT")));
            statusGuard.setTextColor(on ? 0xFF16784A : 0xFFC46A1A);
        }
    }

    private List<ResolveInfo> queryLauncherApps() {
        Intent i = new Intent(Intent.ACTION_MAIN);
        i.addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> list = new ArrayList<ResolveInfo>(getPackageManager().queryIntentActivities(i, PackageManager.MATCH_DISABLED_COMPONENTS));
        Collections.sort(list, new Comparator<ResolveInfo>() {
            @Override public int compare(ResolveInfo a, ResolveInfo b) {
                return String.valueOf(a.loadLabel(getPackageManager())).compareToIgnoreCase(String.valueOf(b.loadLabel(getPackageManager())));
            }
        });
        return list;
    }

    private boolean isDefaultHome() {
        Intent i = new Intent(Intent.ACTION_MAIN);
        i.addCategory(Intent.CATEGORY_HOME);
        ResolveInfo r = getPackageManager().resolveActivity(i, PackageManager.MATCH_DEFAULT_ONLY);
        return r != null && r.activityInfo != null && getPackageName().equals(r.activityInfo.packageName);
    }

    private boolean isGuardEnabled() {
        String enabled = Settings.Secure.getString(getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        if (enabled == null) return false;
        ComponentName me = new ComponentName(this, GuardService.class);
        return enabled.toLowerCase().contains(me.flattenToString().toLowerCase());
    }

    private GradientDrawable cardBackground(int color, float radiusDp) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color);
        g.setCornerRadius(dp((int) radiusDp));
        g.setStroke(dp(1), 0xFFE1E7ED);
        return g;
    }

    private boolean isCompactWidth() {
        DisplayMetrics dm = getResources().getDisplayMetrics();
        int widthDp = Math.round(dm.widthPixels / dm.density);
        return widthDp < 390;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
