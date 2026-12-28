package vn.supra.pdalauncher;

import android.accessibilityservice.AccessibilityService;
import android.content.Context;
import android.content.BroadcastReceiver;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.view.accessibility.AccessibilityEvent;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class GuardService extends AccessibilityService {
    private static volatile boolean connected;
    private static volatile GuardService active;
    private SharedPreferences.OnSharedPreferenceChangeListener managedListener,lockListener;
    private BroadcastReceiver batteryTelemetryReceiver;
    private BroadcastReceiver settingsPolicyReceiver;
    private android.database.ContentObserver settingsContentObserver;
    private boolean lastOverlayGranted;
    private String lastMeaningfulPackage,lastMeaningfulClass="";
    private long ownerScopeGen=-1L;
    private boolean ownerScopeConfirmed;
    private long ownerScopeUnverifiedSince;
    private String ownerScopeLastPkg="";
    private PermissionChecklist.ScopeSession ownerScopeSession;
    private Runnable ownerScopeDeadlineRunnable;
    private void cancelOwnerScopeDeadline(){
        if(ownerScopeDeadlineRunnable!=null){
            maintenanceHandler.removeCallbacks(ownerScopeDeadlineRunnable);
            ownerScopeDeadlineRunnable=null;
        }
    }
    private void resetOwnerScopeTracking(){
        cancelOwnerScopeDeadline();
        ownerScopeSession=null;
        ownerScopeGen=-1L;
        ownerScopeConfirmed=false;
        ownerScopeUnverifiedSince=0L;
        ownerScopeLastPkg="";
    }
    private void bindOwnerScopeSession(PermissionChecklist.ScopeSession scope){
        if(scope==null)return;
        if(ownerScopeSession==scope){
            if(ownerScopeDeadlineRunnable==null)scheduleOwnerScopeDeadline(scope);
            return;
        }
        resetOwnerScopeTracking();
        ownerScopeSession=scope;
        ownerScopeGen=scope.dialogGeneration;
        scheduleOwnerScopeDeadline(scope);
    }
    private void scheduleOwnerScopeDeadline(final PermissionChecklist.ScopeSession bound){
        if(!connected||bound==null||ownerScopeSession!=bound)return;
        cancelOwnerScopeDeadline();
        long now=android.os.SystemClock.elapsedRealtime();
        long deadline=LauncherUiDecisions.scopeDeadlineElapsed(
                bound.startedElapsed,bound.expiresElapsed,ownerScopeConfirmed,ownerScopeUnverifiedSince);
        long delay=deadline-now;
        if(delay<1L)delay=1L;
        final Runnable check=new Runnable(){@Override public void run(){
            if(ownerScopeDeadlineRunnable!=this)return;
            if(!connected||ownerScopeSession!=bound)return;
            ownerScopeDeadlineRunnable=null;
            enforceOwnerScopeDeadline(bound);
        }};
        ownerScopeDeadlineRunnable=check;
        maintenanceHandler.postDelayed(check,delay);
    }
    private void enforceOwnerScopeDeadline(final PermissionChecklist.ScopeSession bound){
        if(!connected||bound==null||ownerScopeSession!=bound)return;
        if(Prefs.peekPermissionScopeSession()!=bound){
            // Old/superseded scope: drop only local tracking; never clear or HOME for a new session.
            resetOwnerScopeTracking();
            return;
        }
        long now=android.os.SystemClock.elapsedRealtime();
        if(bound.isActive(now)){
            long deadline=LauncherUiDecisions.scopeDeadlineElapsed(
                    bound.startedElapsed,bound.expiresElapsed,ownerScopeConfirmed,ownerScopeUnverifiedSince);
            if(deadline>0L&&now<deadline){
                scheduleOwnerScopeDeadline(bound);
                return;
            }
        }
        boolean locked=LockController.gate(this)||TimedLock.active(this);
        LauncherUiDecisions.ScopeEventVerdict verdict=bound.evaluateEvent(
                now,
                Prefs.getRegistryDeviceKey(this),
                OfflineSessionJournal.revoked(this),
                OfflineSessionJournal.maintenanceLocked(this),
                locked,
                connected,
                ownerScopeUnverifiedSince>0L,
                ownerScopeLastPkg,
                "",
                ownerScopeConfirmed,
                ownerScopeUnverifiedSince);
        if(verdict==LauncherUiDecisions.ScopeEventVerdict.ALLOW_CONFIRMED
                ||verdict==LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE){
            scheduleOwnerScopeDeadline(bound);
            return;
        }
        String leftPkg=ownerScopeLastPkg;
        Prefs.clearPermissionFixSessionIf(bound);
        resetOwnerScopeTracking();
        if(leftPkg==null||!getPackageName().equals(leftPkg))performGlobalAction(GLOBAL_ACTION_HOME);
    }
    static void onPermissionFixSessionStarted(final PermissionChecklist.ScopeSession scope){
        final GuardService svc=active;
        if(svc==null||scope==null||!connected||!scope.isOwner)return;
        if(!EnterprisePolicy.isOwner(svc))return;
        svc.maintenanceHandler.post(new Runnable(){@Override public void run(){
            if(!connected||active!=svc)return;
            PermissionChecklist.ScopeSession current=Prefs.peekPermissionScopeSession();
            if(current!=scope)return;
            svc.bindOwnerScopeSession(scope);
        }});
    }
    private final android.os.Handler maintenanceHandler=new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable activeSync=new Runnable(){public void run(){
        if(!connected)return;
        if(releaseRequested()){disableSelf();return;}
        android.os.PowerManager pm=(android.os.PowerManager)getSystemService(Context.POWER_SERVICE);
        if(OfflineSessionJournal.revoked(GuardService.this))ManagedEvents.stop();
        else if(pm!=null&&pm.isInteractive()&&OfflineSessionJournal.enrolled(GuardService.this)&&EnterprisePolicy.isDefaultHome(GuardService.this))
            {ScreenPresence.reconcile(GuardService.this,true);ChargeEvents.observeIntent(GuardService.this,BatteryTelemetry.sticky(GuardService.this),null);ManagedEvents.tick(GuardService.this,null);ManagedSync.run(GuardService.this,false,null);}
        else if(OfflineSessionJournal.enrolled(GuardService.this)){ScreenPresence.reconcile(GuardService.this,false);}
        if(!OfflineSessionJournal.revoked(GuardService.this)){
            TimedLock.reconcile(GuardService.this);
            LockController.reconcile(GuardService.this);
            // Commit expired 5-min guard pause lease & enforce one-way settings even in other apps.
            DeviceSettingsEnforcer.tick(GuardService.this);
            boolean overlayNow=android.os.Build.VERSION.SDK_INT<23||android.provider.Settings.canDrawOverlays(GuardService.this);
            if(overlayNow&&!lastOverlayGranted&&NoticeInbox.hasPendingNotice(GuardService.this)){
                NoticeOverlayService.refresh(GuardService.this);
            }
            lastOverlayGranted=overlayNow;
        }
        if(EnterprisePolicy.isOwner(GuardService.this)&&ownerScopeGen>=0L&&!Prefs.isPermissionFixSession()){
            String leftPkg=ownerScopeLastPkg;
            resetOwnerScopeTracking();
            if(leftPkg!=null&&!leftPkg.isEmpty()&&!leftPkg.equals(getPackageName())){
                performGlobalAction(GLOBAL_ACTION_HOME);
            }
        }
        if(EnterprisePolicy.isOwner(GuardService.this)){
            long now=android.os.SystemClock.elapsedRealtime();
            PermissionChecklist.ScopeSession current=Prefs.peekPermissionScopeSession();
            if(current==null){
                if(ownerScopeSession!=null){
                    String leftPkg=ownerScopeLastPkg;
                    resetOwnerScopeTracking();
                    if(leftPkg!=null&&!leftPkg.isEmpty()&&!leftPkg.equals(getPackageName())){
                        performGlobalAction(GLOBAL_ACTION_HOME);
                    }
                }
            }else{
                if(ownerScopeSession!=current)bindOwnerScopeSession(current);
                if(ownerScopeSession==current){
                    long deadline=LauncherUiDecisions.scopeDeadlineElapsed(
                            current.startedElapsed,current.expiresElapsed,ownerScopeConfirmed,ownerScopeUnverifiedSince);
                    if(!current.isActive(now)||(deadline>0L&&now>=deadline)){
                        enforceOwnerScopeDeadline(current);
                    }else if(ownerScopeDeadlineRunnable==null){
                        scheduleOwnerScopeDeadline(current);
                    }
                }
            }
        }
        maintenanceHandler.postDelayed(this,5000L);
    }};
    private final Runnable maintenanceExpiry=()->{
        if(Prefs.isAdminSession(this)){scheduleMaintenanceExpiry();return;}
        enforceManagedRevocation();
    };
    private void scheduleMaintenanceExpiry(){
        maintenanceHandler.removeCallbacks(maintenanceExpiry);
        long remaining=Prefs.adminRemainingMs();
        if(remaining>0)maintenanceHandler.postDelayed(maintenanceExpiry,remaining+20);
        else enforceManagedRevocation();
    }
    private Set<String> allowedPackages = Collections.emptySet();
    private Set<String> imePackages = Collections.emptySet();
    private SharedPreferences.OnSharedPreferenceChangeListener preferenceListener;

    @Override protected void onServiceConnected() {
        super.onServiceConnected();
        if(releaseRequested()){disableSelf();return;}
        active=this;connected=true;
        ScreenPresence.ensureRegistered(this);
        reloadAllowedPackages();
        reloadInputMethodPackages();

        preferenceListener = new SharedPreferences.OnSharedPreferenceChangeListener() {
            @Override public void onSharedPreferenceChanged(
                    SharedPreferences sharedPreferences, String key) {
                if (Prefs.KEY_ALLOWED.equals(key)) reloadAllowedPackages();
                if (Prefs.KEY_ADMIN_UNTIL.equals(key)) scheduleMaintenanceExpiry();
            }
        };
        Prefs.preferences(this).registerOnSharedPreferenceChangeListener(preferenceListener);
        managedListener=(prefs,key)->{if(releaseRequested())disableSelf();else enforceManagedRevocation();};
        OfflineSessionJournal.prefs(this).registerOnSharedPreferenceChangeListener(managedListener);
        lockListener=(prefs,key)->enforceTimedLock();
        getSharedPreferences("managed_timed_lock",Context.MODE_PRIVATE).registerOnSharedPreferenceChangeListener(lockListener);
        scheduleMaintenanceExpiry();
        if(batteryTelemetryReceiver==null){
            batteryTelemetryReceiver=new BroadcastReceiver(){
                @Override public void onReceive(Context context,Intent intent){ChargeEvents.observeIntent(getApplicationContext(),intent,null);}
            };
            try{
                if(android.os.Build.VERSION.SDK_INT>=33)registerReceiver(batteryTelemetryReceiver,new IntentFilter(Intent.ACTION_BATTERY_CHANGED),Context.RECEIVER_NOT_EXPORTED);
                else registerReceiver(batteryTelemetryReceiver,new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            }catch(RuntimeException ignored){ /* sticky-battery telemetry is best effort */ }
        }
        if(settingsPolicyReceiver==null){
            settingsPolicyReceiver=new BroadcastReceiver(){
                @Override public void onReceive(Context context,Intent intent){
                    if(intent==null||RingerPolicy.isSelfEnforcing())return;
                    String action=intent.getAction()==null?"":intent.getAction();
                    DeviceSettingsEnforcer.onSettingEvent(getApplicationContext(),action);
                }
            };
            IntentFilter sf=new IntentFilter();
            sf.addAction(android.media.AudioManager.RINGER_MODE_CHANGED_ACTION);
            sf.addAction("android.media.VOLUME_CHANGED_ACTION");
            sf.addAction(android.bluetooth.BluetoothAdapter.ACTION_STATE_CHANGED);
            if(android.os.Build.VERSION.SDK_INT>=23)sf.addAction(android.app.NotificationManager.ACTION_INTERRUPTION_FILTER_CHANGED);
            sf.addAction(android.os.PowerManager.ACTION_POWER_SAVE_MODE_CHANGED);
            sf.addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED);
            try{
                if(android.os.Build.VERSION.SDK_INT>=33)registerReceiver(settingsPolicyReceiver,sf,Context.RECEIVER_NOT_EXPORTED);
                else registerReceiver(settingsPolicyReceiver,sf);
            }catch(RuntimeException ignored){ }
        }
        if(settingsContentObserver==null){
            settingsContentObserver=new android.database.ContentObserver(maintenanceHandler){
                @Override public void onChange(boolean selfChange){
                    if(!RingerPolicy.isSelfEnforcing()){
                        DeviceSettingsEnforcer.onSettingEvent(getApplicationContext(),"content_setting_changed");
                    }
                }
            };
            try{
                getContentResolver().registerContentObserver(
                    android.provider.Settings.System.getUriFor(android.provider.Settings.System.ACCELEROMETER_ROTATION),
                    false,settingsContentObserver);
                getContentResolver().registerContentObserver(
                    android.provider.Settings.Global.getUriFor(android.provider.Settings.Global.AIRPLANE_MODE_ON),
                    false,settingsContentObserver);
            }catch(RuntimeException ignored){ }
        }
        lastOverlayGranted=android.os.Build.VERSION.SDK_INT<23||android.provider.Settings.canDrawOverlays(this);
        maintenanceHandler.removeCallbacks(activeSync);maintenanceHandler.post(activeSync);
    }

    static boolean isConnected(){return connected;}
    static void requestMaintenanceRelease(){
        GuardService s=active;if(s!=null)s.maintenanceHandler.post(()->{if(s.releaseRequested())s.disableSelf();});
    }

    @Override public void onDestroy() {
        connected=false;if(active==this)active=null;
        resetOwnerScopeTracking();
        maintenanceHandler.removeCallbacks(maintenanceExpiry);maintenanceHandler.removeCallbacks(activeSync);
        if(settingsContentObserver!=null){try{getContentResolver().unregisterContentObserver(settingsContentObserver);}catch(RuntimeException ignored){ }settingsContentObserver=null;}
        if(settingsPolicyReceiver!=null){try{unregisterReceiver(settingsPolicyReceiver);}catch(RuntimeException ignored){ }settingsPolicyReceiver=null;}
        if(batteryTelemetryReceiver!=null){try{unregisterReceiver(batteryTelemetryReceiver);}catch(RuntimeException ignored){ }batteryTelemetryReceiver=null;}
        if(lockListener!=null){getSharedPreferences("managed_timed_lock",Context.MODE_PRIVATE).unregisterOnSharedPreferenceChangeListener(lockListener);lockListener=null;}
        if(managedListener!=null){OfflineSessionJournal.prefs(this).unregisterOnSharedPreferenceChangeListener(managedListener);managedListener=null;}
        if (preferenceListener != null) {
            try {
                Prefs.preferences(this)
                        .unregisterOnSharedPreferenceChangeListener(preferenceListener);
            } catch (Exception ignored) { }
            preferenceListener = null;
        }
        super.onDestroy();
    }

    private boolean releaseRequested(){
        if(!OfflineSessionJournal.maintenanceLocked(this))return false;
        try{org.json.JSONObject m=OfflineSessionJournal.maintenance(this);return m!=null&&m.optBoolean("policy_released")&&!EnterprisePolicy.ownerPresentVerified(this);}
        catch(Exception e){return false;}
    }
    private LauncherUiDecisions.ScopeEventVerdict handleOwnerScopeNoise(boolean isWindowStateChanged, String pkg, String className) {
        PermissionChecklist.ScopeSession scope = Prefs.permissionScopeSession();
        if (scope == null) return LauncherUiDecisions.ScopeEventVerdict.BLOCK_AND_HOME;
        if (scope != ownerScopeSession) {
            bindOwnerScopeSession(scope);
        }
        boolean locked = LockController.gate(this) || TimedLock.active(this);
        long nowElapsed = android.os.SystemClock.elapsedRealtime();
        LauncherUiDecisions.ScopeEventVerdict verdict = scope.evaluateEvent(
                nowElapsed,
                Prefs.getRegistryDeviceKey(this),
                OfflineSessionJournal.revoked(this),
                OfflineSessionJournal.maintenanceLocked(this),
                locked,
                connected,
                isWindowStateChanged,
                pkg,
                className,
                ownerScopeConfirmed,
                ownerScopeUnverifiedSince);
        if (verdict == LauncherUiDecisions.ScopeEventVerdict.ALLOW_CONFIRMED) {
            ownerScopeConfirmed = true;
            ownerScopeUnverifiedSince = 0L;
            ownerScopeLastPkg = pkg;
            scheduleOwnerScopeDeadline(scope);
            return verdict;
        }
        if (verdict == LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE) {
            if (isWindowStateChanged && ownerScopeUnverifiedSince <= 0L) {
                ownerScopeUnverifiedSince = nowElapsed;
            }
            scheduleOwnerScopeDeadline(scope);
            return verdict;
        }
        return verdict;
    }

    @Override public void onAccessibilityEvent(AccessibilityEvent event) {
        if(releaseRequested()){disableSelf();return;}
        if (event == null || event.getPackageName() == null) return;
        String pkg = event.getPackageName().toString();
        String className = event.getClassName() == null ? "" : event.getClassName().toString();

        // Dedicated strict check for an active Owner permission-fix session BEFORE the early Owner return.
        // Outside a scoped permission session, Owner continues returning early unchanged.
        if (EnterprisePolicy.isOwner(this)) {
            if (pkg.equals(getPackageName())) {
                resetOwnerScopeTracking();
                return;
            }
            if (Prefs.isPermissionFixSession() && !pkg.equals(getPackageName()) && !isAlwaysAllowedSystem(pkg)) {
                boolean isWindowStateChanged = event.getEventType() == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED;
                LauncherUiDecisions.ScopeEventVerdict verdict =
                        handleOwnerScopeNoise(isWindowStateChanged, pkg, className);
                if (verdict == LauncherUiDecisions.ScopeEventVerdict.IGNORE_NOISE) {
                    return;
                }
                // Fail closed through the existing pinned-screen guard: any non-confirmed event
                // gets an empty class, which never matches a scoped target, so the guard denies it.
                if (verdict != LauncherUiDecisions.ScopeEventVerdict.ALLOW_CONFIRMED) {
                    className = "";
                }
                if (!Prefs.allowsScopedSettingsScreen(this, pkg, className)) {
                    resetOwnerScopeTracking();
                    Prefs.clearPermissionFixSession();
                    performGlobalAction(GLOBAL_ACTION_HOME);
                }
            }
            return;
        }
        // Never run the legacy HOME loop when our HOME is not active.
        if (!EnterprisePolicy.isDefaultHome(this)) return;

        if(OfflineSessionJournal.revoked(this)){
            if(pkg.equals(getPackageName())||isAlwaysAllowedSystem(pkg)||"com.android.settings".equals(pkg)
                ||isInstallerPackage(pkg)||isHomePackage(pkg)||isEmergencyDialerPackage(pkg)){lastMeaningfulPackage=pkg;return;}
            performGlobalAction(GLOBAL_ACTION_HOME);return;
        }

        if (TimedLock.active(this)&&!pkg.equals(getPackageName())&&!isAlwaysAllowedSystem(pkg)&&!RemoteApkInstall.confirmationAllowed(this,pkg,className)&&!(isInstallerPackage(pkg)&&Prefs.isUpdateSession(this))){performGlobalAction(GLOBAL_ACTION_HOME);return;}
        if (Prefs.isGuardPaused(this)) {
            return;
        }

        if (pkg.equals(getPackageName())) {
            lastMeaningfulPackage = pkg;
            return;
        }

        if (isAlwaysAllowedSystem(pkg)) return;
        if(RemoteApkInstall.confirmationAllowed(this,pkg,className)){lastMeaningfulPackage=pkg;lastMeaningfulClass=className;return;}
        // Before management enrollment, allow only the network panel and
        // Android's own credential confirmation, not arbitrary settings.
        if(!OfflineSessionJournal.enrolled(this)&&"com.android.settings".equals(pkg)
                &&(className.contains("PanelActivity")||className.contains("ConfirmDeviceCredential")||className.contains("ConfirmLock")))return;

        // Explicit, authenticated maintenance only. No foreground-origin
        // inference is used to grant an employee access to an unapproved app.
        if(Prefs.isAdminSession(this)){lastMeaningfulPackage=pkg;return;}

        boolean allowedApp = OfflineSessionJournal.enrolled(this) ? ManagedAccess.mayLaunch(this,pkg) : allowedPackages.contains(pkg);
        if (allowedApp) {
            lastMeaningfulPackage = pkg;
            Prefs.clearUpdateSession(this);
            return;
        }

        if (isInstallerPackage(pkg)) {
            if (Prefs.isUpdateSession(this) || isAllowedUpdateOrigin()) {
                Prefs.beginUpdateSession(this);
                lastMeaningfulPackage = pkg;
                return;
            }
        }

        if ("com.android.settings".equals(pkg)) {
            if (Prefs.isUpdateSession(this)
                    || (isExternalSourcesScreen(className) && isAllowedUpdateOrigin())) {
                Prefs.beginUpdateSession(this);
                lastMeaningfulPackage = pkg;
                return;
            }
        }

        if (Prefs.isUninstallPackageAllowed(this, pkg)) return;
        if (Prefs.isTimeFixSession(this) && "com.android.settings".equals(pkg)) return;
        if (Prefs.allowsScopedSettingsScreen(this, pkg, className)) return;

        Prefs.clearUninstallSession(this);
        Prefs.clearUpdateSession(this);
        lastMeaningfulPackage = pkg;
        performGlobalAction(GLOBAL_ACTION_HOME);
    }

    private void enforceTimedLock(){if (EnterprisePolicy.isOwner(this) || !EnterprisePolicy.isDefaultHome(this)) return;if(TimedLock.active(this)&&!trustedInstallerForeground())performGlobalAction(GLOBAL_ACTION_HOME);}
    private boolean trustedInstallerForeground(){
        return lastMeaningfulPackage!=null&&(RemoteApkInstall.confirmationAllowed(this,lastMeaningfulPackage,lastMeaningfulClass)
            ||(isInstallerPackage(lastMeaningfulPackage)&&Prefs.isUpdateSession(this)));
    }
    private void enforceManagedRevocation() {
        if (EnterprisePolicy.isOwner(this) || !EnterprisePolicy.isDefaultHome(this)) return;
        boolean guardPaused=Prefs.isGuardPaused(this)&&!TimedLock.active(this);
        if(OfflineSessionJournal.revoked(this)){
            String foreground=lastMeaningfulPackage;
            if(foreground!=null&&!foreground.equals(getPackageName())
                &&!isAlwaysAllowedSystem(foreground)&&!"com.android.settings".equals(foreground)
                &&!isInstallerPackage(foreground)&&!isHomePackage(foreground)
                &&!isEmergencyDialerPackage(foreground)
                &&!ManagedAccess.mayLaunch(this,foreground))
                performGlobalAction(GLOBAL_ACTION_HOME);
            return;
        }
        if(guardPaused)return;
        String foreground=lastMeaningfulPackage;
        if(trustedInstallerForeground())return;
        if(foreground!=null&&!foreground.equals(getPackageName())&&!isAlwaysAllowedSystem(foreground)
            &&!ManagedAccess.mayLaunch(this,foreground)&&
            (!Prefs.isAdminSession(this)||TimedLock.active(this))){
            lastMeaningfulPackage=getPackageName();
            performGlobalAction(GLOBAL_ACTION_HOME);
        }
    }

    @Override public boolean onUnbind(android.content.Intent intent) {
        connected=false;if(active==this)active=null;
        resetOwnerScopeTracking();
        return super.onUnbind(intent);
    }

    @Override public void onInterrupt() { }

    private boolean isAlwaysAllowedSystem(String pkg) {
        if ("com.android.systemui".equals(pkg)) return true;
        if ("com.android.permissioncontroller".equals(pkg)) return true;
        if ("com.google.android.permissioncontroller".equals(pkg)) return true;
        if ("com.android.documentsui".equals(pkg)) return true;
        if ("com.google.android.documentsui".equals(pkg)) return true;
        return imePackages.contains(pkg);
    }

    private boolean isAllowedUpdateOrigin() {
        return lastMeaningfulPackage != null
                && (OfflineSessionJournal.enrolled(this) ? ManagedAccess.mayLaunch(this,lastMeaningfulPackage) : allowedPackages.contains(lastMeaningfulPackage));
    }

    private void reloadAllowedPackages() {
        allowedPackages = Collections.unmodifiableSet(
                new HashSet<String>(Prefs.getAllowed(this)));
    }

    private void reloadInputMethodPackages() {
        Set<String> packages = new HashSet<String>();
        try {
            InputMethodManager imm =
                    (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
            if (imm != null) {
                List<InputMethodInfo> list = imm.getInputMethodList();
                if (list != null) {
                    for (InputMethodInfo info : list) {
                        if (info != null && info.getPackageName() != null) {
                            packages.add(info.getPackageName());
                        }
                    }
                }
            }
        } catch (Exception ignored) { }
        imePackages = Collections.unmodifiableSet(packages);
    }

    private boolean isInstallerPackage(String pkg) {
        return "com.android.packageinstaller".equals(pkg)
                || "com.google.android.packageinstaller".equals(pkg);
    }
    private boolean isHomePackage(String pkg) {
        for(android.content.pm.ResolveInfo r:getPackageManager().queryIntentActivities(
                new android.content.Intent(android.content.Intent.ACTION_MAIN).addCategory(android.content.Intent.CATEGORY_HOME),0))
            if(r.activityInfo!=null&&pkg.equals(r.activityInfo.packageName))return true;
        return false;
    }
    private boolean isEmergencyDialerPackage(String pkg) {
        return "com.android.phone".equals(pkg)||"com.android.dialer".equals(pkg)
                ||"com.google.android.dialer".equals(pkg)||"com.android.emergency".equals(pkg)
                ||"com.android.server.telecom".equals(pkg);
    }

    private boolean isExternalSourcesScreen(String className) {
        String name = className == null ? "" : className.toLowerCase();
        return name.contains("external")
                || name.contains("unknownsource")
                || name.contains("unknown_source")
                || name.contains("installunknown");
    }

    private boolean isAdminSystemPackage(String pkg) {
        return "com.android.settings".equals(pkg)
                || "com.android.packageinstaller".equals(pkg)
                || "com.google.android.packageinstaller".equals(pkg);
    }
}
