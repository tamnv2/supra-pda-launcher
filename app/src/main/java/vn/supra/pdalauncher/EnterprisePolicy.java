package vn.supra.pdalauncher;

import android.app.admin.DevicePolicyManager;
import android.content.*;
import android.content.pm.*;
import android.os.Build;
import java.util.*;

/** Native policies only on explicitly enrolled, administrator-approved devices. */
final class EnterprisePolicy {
    private static final String PREF = "enterprise_policy";
    private static final String ENABLED = "enabled";
    private static final String OWNED = "suspended_by_launcher";
    private static final String APPROVED = "approved_packages";
    private static final String ERROR = "policy_error";
    private static final String FAILED_PKGS = "policy_failed_packages";
    private static final String EXTERNAL_PKGS = "external_suspended_packages";
    private static final java.util.concurrent.atomic.AtomicLong STATE_EPOCH = new java.util.concurrent.atomic.AtomicLong();
    private EnterprisePolicy() {}
    private static DevicePolicyManager dpm(Context c) {
        return (DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
    }
    private static ComponentName admin(Context c) { return new ComponentName(c, LauncherAdminReceiver.class); }
    static SharedPreferences prefs(Context c) { return c.getSharedPreferences(PREF, Context.MODE_PRIVATE); }
    static long stateEpoch() { return STATE_EPOCH.get(); }
    static long bumpStateEpoch() { return STATE_EPOCH.incrementAndGet(); }
    static boolean isTrackedSuspendedByLauncher(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        return journal(c).contains(pkg);
    }
    static boolean isOwnPolicyFailed(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        return prefs(c).getStringSet(FAILED_PKGS, Collections.emptySet()).contains(pkg);
    }
    static boolean isVerifiedExternalSuspension(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return false;
        return prefs(c).getStringSet(EXTERNAL_PKGS, Collections.emptySet()).contains(pkg);
    }
    static boolean hasPendingPolicyError(Context c) {
        SharedPreferences p = prefs(c);
        return p.getBoolean(ERROR, false) || !p.getStringSet(FAILED_PKGS, Collections.emptySet()).isEmpty();
    }
    static boolean isOwner(Context c) {
        try { return Build.VERSION.SDK_INT >= 29 && dpm(c) != null && dpm(c).isDeviceOwnerApp(c.getPackageName()); }
        catch (RuntimeException e) { return false; }
    }
    static boolean enabled(Context c) { return isOwner(c) && prefs(c).getBoolean(ENABLED,false); }
    static boolean isDefaultHome(Context c) {
        try {
            ResolveInfo home=c.getPackageManager().resolveActivity(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),PackageManager.MATCH_DEFAULT_ONLY);
            return home != null && home.activityInfo != null && c.getPackageName().equals(home.activityInfo.packageName);
        } catch(RuntimeException e) { return false; }
    }
    private static void requireAdmin(Context c) {
        if(!isOwner(c) || !Prefs.isAdminSession(c) || OfflineSessionJournal.maintenanceLocked(c)) throw new IllegalStateException("Cần Device Owner và phiên quản trị hợp lệ");
    }
    static String status(Context c) {
        return !isOwner(c) ? "Standard / Accessibility" : (enabled(c) ? "Device Owner / Android API" : "Device Owner / chờ bật chính sách") + (prefs(c).getBoolean(ERROR,false) ? " • Lỗi chính sách, kiểm tra hoàn tác" : "");
    }
    private static Set<String> journal(Context c) {
        return new HashSet<>(prefs(c).getStringSet(OWNED, Collections.emptySet()));
    }
    private static void save(Context c,Set<String> set) {
        if(!prefs(c).edit().putStringSet(OWNED,new HashSet<>(set)).commit()) throw new IllegalStateException("Không ghi được nhật ký hoàn tác");
        STATE_EPOCH.incrementAndGet();
    }
    /** Only user-installed launchable packages; never system apps, current home, IME or device admins. */
    static Set<String> candidates(Context c) {
        PackageManager pm=c.getPackageManager();
        Set<String> protectedPkgs=new HashSet<>(AppAccessDecision.PROTECTED_PACKAGES); protectedPkgs.add(c.getPackageName());
        List<ComponentName> admins=dpm(c).getActiveAdmins();
        if(admins!=null) for(ComponentName a:admins) protectedPkgs.add(a.getPackageName());
        for(ResolveInfo r:pm.queryIntentActivities(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),0))
            if(r.activityInfo!=null) protectedPkgs.add(r.activityInfo.packageName);
        android.view.inputmethod.InputMethodManager imm=(android.view.inputmethod.InputMethodManager)c.getSystemService(Context.INPUT_METHOD_SERVICE);
        if(imm!=null) for(android.view.inputmethod.InputMethodInfo i:imm.getInputMethodList()) protectedPkgs.add(i.getPackageName());
        Set<String> result=new TreeSet<>();
        for(ResolveInfo r:pm.queryIntentActivities(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),0)) {
            if(r.activityInfo==null || r.activityInfo.applicationInfo==null) continue;
            ApplicationInfo a=r.activityInfo.applicationInfo;
            if((a.flags & (ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0 || protectedPkgs.contains(a.packageName))continue;
            result.add(a.packageName);
        }
        return result;
    }
    static Set<String> preview(Context c) {
        requireAdmin(c);Set<String> set=candidates(c);set.removeAll(Prefs.getAllowed(c));return set;
    }
    static void activate(Context c,Set<String> approved) {
        requireAdmin(c);
        // Only packages shown in the administrator's confirmation may be suspended.
        Set<String> eligible=preview(c);eligible.retainAll(approved);
        if(!prefs(c).edit().putStringSet(APPROVED,new HashSet<>(eligible)).putBoolean(ENABLED,true).putBoolean(ERROR,false).commit())throw new IllegalStateException("Không lưu được chế độ");
        sync(c);
    }
    /** Only called after an authenticated setup ticket was redeemed and
     * the local journal was committed; never an exported admin command. */
    static synchronized void ensureOwnerDefaults(Context c){
        if(!isOwner(c)||OfflineSessionJournal.maintenanceLocked(c)||OfflineSessionJournal.revoked(c))return;
        DevicePolicyManager policy=dpm(c);
        if(!isDefaultHome(c)||!prefs(c).getBoolean("owner_defaults",false)){
            IntentFilter filter=new IntentFilter(Intent.ACTION_MAIN);
            filter.addCategory(Intent.CATEGORY_HOME);filter.addCategory(Intent.CATEGORY_DEFAULT);
            policy.addPersistentPreferredActivity(admin(c),filter,new ComponentName(c,MainActivity.class));
        }
        if(!isDefaultHome(c))throw new IllegalStateException("Persistent HOME not verified");
        if(c.checkSelfPermission(android.Manifest.permission.READ_PHONE_STATE)!=PackageManager.PERMISSION_GRANTED)
            policy.setPermissionGrantState(admin(c),c.getPackageName(),android.Manifest.permission.READ_PHONE_STATE,DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED);
        // Isolate clock/timezone policy errors from persistent HOME and guard setup.
        try{
            if(Build.VERSION.SDK_INT>=30){
                if(!policy.getAutoTimeEnabled(admin(c)))policy.setAutoTimeEnabled(admin(c),true);
                if(!policy.getAutoTimeZoneEnabled(admin(c)))policy.setAutoTimeZoneEnabled(admin(c),true);
            }else{
                if(!policy.getAutoTimeRequired())policy.setAutoTimeRequired(admin(c),true);
            }
        }catch(RuntimeException e){
            LauncherDiagnostics.recordOperationalEvent(c,"managed_clock","owner_defaults_clock_rejected");
        }
        if(!prefs(c).getBoolean("owner_defaults",false)){
            policy.setStatusBarDisabled(admin(c),false);
            prefs(c).edit().putBoolean("owner_defaults",true).apply();
        }
        if(OfflineSessionJournal.enrolled(c)&&!enabled(c))activateManagedProvisioned(c);
    }
    /** Restore only an existing managed HOME assignment after our own APK replacement.
     * Never re-enroll, clear maintenance, suspend packages or change session state here. */
    static synchronized boolean recoverHomeAfterUpdate(Context c){
        if(!isOwner(c)||OfflineSessionJournal.maintenanceLocked(c)||OfflineSessionJournal.revoked(c))return false;
        if(!OfflineSessionJournal.enrolled(c)&&!prefs(c).getBoolean("owner_defaults",false))return false;
        if(isDefaultHome(c)&&prefs(c).getBoolean("owner_defaults",false))return true;
        IntentFilter filter=new IntentFilter(Intent.ACTION_MAIN);
        filter.addCategory(Intent.CATEGORY_HOME);filter.addCategory(Intent.CATEGORY_DEFAULT);
        dpm(c).addPersistentPreferredActivity(admin(c),filter,new ComponentName(c,MainActivity.class));
        return isDefaultHome(c);
    }
    static void activateManagedProvisioned(Context c){
        if(!isOwner(c)||!isDefaultHome(c)||!OfflineSessionJournal.enrolled(c)||OfflineSessionJournal.maintenanceLocked(c)||OfflineSessionJournal.revoked(c))
            throw new IllegalStateException("Managed provisioning not ready");
        IntentFilter filter=new IntentFilter(Intent.ACTION_MAIN);filter.addCategory(Intent.CATEGORY_HOME);filter.addCategory(Intent.CATEGORY_DEFAULT);
        dpm(c).addPersistentPreferredActivity(admin(c),filter,new ComponentName(c,MainActivity.class));
        if(!isDefaultHome(c))throw new IllegalStateException("Persistent HOME not verified");
        if(!prefs(c).edit().putBoolean(ENABLED,true).putBoolean(ERROR,false).commit())
            throw new IllegalStateException("Provisioning policy persist failed");
        sync(c);
    }
    static void approveToggle(Context c,String pkg,boolean allowed) {
        requireAdmin(c);
        Set<String> set=new HashSet<>(prefs(c).getStringSet(APPROVED,Collections.emptySet()));
        if(allowed) set.remove(pkg); else if(candidates(c).contains(pkg)) set.add(pkg);
        if(!prefs(c).edit().putStringSet(APPROVED,set).commit())throw new IllegalStateException("Không lưu được danh sách quản trị");
        sync(c);
    }
    static void grantPhone(Context c) {
        requireAdmin(c);
        if(!dpm(c).setPermissionGrantState(admin(c),c.getPackageName(),android.Manifest.permission.READ_PHONE_STATE,DevicePolicyManager.PERMISSION_GRANT_STATE_GRANTED))
            throw new IllegalStateException("Android từ chối cấp quyền đọc số thiết bị");
    }
    static void setHome(Context c) {
        requireAdmin(c);
        IntentFilter filter=new IntentFilter(Intent.ACTION_MAIN);filter.addCategory(Intent.CATEGORY_HOME);filter.addCategory(Intent.CATEGORY_DEFAULT);
        dpm(c).addPersistentPreferredActivity(admin(c),filter,new ComponentName(c,MainActivity.class));
        if(!isDefaultHome(c))throw new IllegalStateException("Chưa xác minh được HOME");
    }
    static void clearHome(Context c) {
        requireAdmin(c);dpm(c).clearPackagePersistentPreferredActivities(admin(c),c.getPackageName());
    }
    interface ReconcileOps {
        boolean isOwner();
        boolean isPackageInstalled(String pkg);
        boolean isPackageSuspended(String pkg) throws PackageManager.NameNotFoundException;
        boolean setPackageSuspended(String pkg, boolean suspended);
        void saveTracked(Set<String> tracked);
        void saveDiagnostics(Set<String> failedPkgs, Set<String> externalPkgs, boolean hadError);
        void recordEvent(String event, String detail);
        long currentEpoch();
    }

    static final class ReconcileResult {
        final Set<String> tracked;
        final Set<String> failed;
        final Set<String> externalSuspended;
        final Set<String> recoveredUntracked;
        final boolean abortedStaleEpoch;

        ReconcileResult(Set<String> tracked, Set<String> failed, Set<String> externalSuspended,
                        Set<String> recoveredUntracked, boolean abortedStaleEpoch) {
            this.tracked = tracked;
            this.failed = failed;
            this.externalSuspended = externalSuspended;
            this.recoveredUntracked = recoveredUntracked;
            this.abortedStaleEpoch = abortedStaleEpoch;
        }
    }

    /**
     * Pure, epoch-checked reconciliation core comparing authoritative desired policy,
     * own tracked journal, eligible packages, and actual PackageManager state.
     * For Owner devices, attempts supported DPM unsuspend of own restrictions on eligible
     * allowed packages even when tracking was lost, then verifies via readback.
     */
    static ReconcileResult reconcileCore(
            long expectedEpoch,
            Set<String> eligibleCandidates,
            Set<String> desiredToSuspend,
            Set<String> initialTracked,
            boolean guardPausedNoTimedLock,
            ReconcileOps ops) {
        Set<String> tracked = new HashSet<>(initialTracked);
        Set<String> failed = new HashSet<>();
        Set<String> externalSuspended = new HashSet<>();
        Set<String> recoveredUntracked = new HashSet<>();

        if (!ops.isOwner()) {
            return new ReconcileResult(tracked, failed, externalSuspended, recoveredUntracked, false);
        }
        if (ops.currentEpoch() != expectedEpoch) {
            return new ReconcileResult(tracked, failed, externalSuspended, recoveredUntracked, true);
        }

        // Filter out protected packages unconditionally from both suspend and unsuspend sets.
        Set<String> safeEligible = new HashSet<>();
        for (String pkg : eligibleCandidates) {
            if (pkg != null && !pkg.isEmpty() && !AppAccessDecision.isProtectedPackage(pkg)) {
                safeEligible.add(pkg);
            }
        }
        Set<String> safeDesiredSuspend = new HashSet<>();
        if (!guardPausedNoTimedLock) {
            for (String pkg : desiredToSuspend) {
                if (safeEligible.contains(pkg)) safeDesiredSuspend.add(pkg);
            }
        }

        // 1. Release all tracked packages that are no longer desired to be suspended.
        for (String pkg : new HashSet<>(tracked)) {
            if (ops.currentEpoch() != expectedEpoch) {
                return new ReconcileResult(tracked, failed, externalSuspended, recoveredUntracked, true);
            }
            if (safeDesiredSuspend.contains(pkg)) continue;
            if (!ops.isPackageInstalled(pkg)) {
                tracked.remove(pkg);
                ops.saveTracked(tracked);
                continue;
            }
            boolean ok = false;
            try {
                ok = ops.setPackageSuspended(pkg, false);
            } catch (RuntimeException ignored) {
                ok = false;
            }
            if (!ok) {
                failed.add(pkg);
                ops.recordEvent("enterprise_policy", "unsuspend_tracked_failed");
                continue;
            }
            try {
                boolean stillSuspended = ops.isPackageSuspended(pkg);
                tracked.remove(pkg);
                ops.saveTracked(tracked);
                if (stillSuspended) {
                    externalSuspended.add(pkg);
                    ops.recordEvent("enterprise_policy", "still_suspended_after_owner_unsuspend");
                }
            } catch (PackageManager.NameNotFoundException e) {
                tracked.remove(pkg);
                ops.saveTracked(tracked);
            } catch (RuntimeException e) {
                failed.add(pkg);
                ops.recordEvent("enterprise_policy", "unsuspend_readback_failed");
            }
        }

        // 2. Reconcile eligible allowed packages that are STILL actually suspended (lost/stale tracking).
        for (String pkg : safeEligible) {
            if (ops.currentEpoch() != expectedEpoch) {
                return new ReconcileResult(tracked, failed, externalSuspended, recoveredUntracked, true);
            }
            if (safeDesiredSuspend.contains(pkg) || tracked.contains(pkg) || failed.contains(pkg)) continue;
            boolean actualSuspended;
            try {
                actualSuspended = ops.isPackageSuspended(pkg);
            } catch (PackageManager.NameNotFoundException e) {
                continue;
            } catch (RuntimeException e) {
                continue;
            }
            if (!actualSuspended) continue;

            // Attempt Owner-only DPM unsuspend of our own restriction; never alters other admin/system authority.
            boolean ok = false;
            try {
                ok = ops.setPackageSuspended(pkg, false);
            } catch (RuntimeException ignored) {
                ok = false;
            }
            if (!ok) {
                failed.add(pkg);
                ops.recordEvent("enterprise_policy", "unsuspend_untracked_failed");
                continue;
            }
            try {
                boolean stillSuspended = ops.isPackageSuspended(pkg);
                if (stillSuspended) {
                    externalSuspended.add(pkg);
                    ops.recordEvent("enterprise_policy", "untracked_still_suspended_external");
                } else {
                    recoveredUntracked.add(pkg);
                    ops.recordEvent("enterprise_policy", "untracked_unsuspend_recovered");
                }
            } catch (PackageManager.NameNotFoundException ignored) {
            } catch (RuntimeException e) {
                failed.add(pkg);
                ops.recordEvent("enterprise_policy", "unsuspend_untracked_readback_failed");
            }
        }

        // 3. Apply desired suspensions for eligible blocked packages.
        for (String pkg : safeDesiredSuspend) {
            if (ops.currentEpoch() != expectedEpoch) {
                return new ReconcileResult(tracked, failed, externalSuspended, recoveredUntracked, true);
            }
            try {
                if (ops.isPackageSuspended(pkg)) {
                    // Already suspended; do not claim external suspension unless already tracked.
                    continue;
                }
                tracked.add(pkg);
                ops.saveTracked(tracked); // durable journal before mutation
                boolean ok = false;
                try {
                    ok = ops.setPackageSuspended(pkg, true);
                } catch (RuntimeException ignored) {
                    ok = false;
                }
                if (!ok) {
                    tracked.remove(pkg);
                    ops.saveTracked(tracked);
                    failed.add(pkg);
                    ops.recordEvent("enterprise_policy", "suspend_failed");
                }
            } catch (PackageManager.NameNotFoundException e) {
                tracked.remove(pkg);
                ops.saveTracked(tracked);
            } catch (RuntimeException e) {
                failed.add(pkg);
                ops.recordEvent("enterprise_policy", "suspend_check_failed");
            }
        }

        ops.saveDiagnostics(failed, externalSuspended, !failed.isEmpty());
        return new ReconcileResult(tracked, failed, externalSuspended, recoveredUntracked, false);
    }

    static synchronized void sync(Context c) {
        if(OfflineSessionJournal.revoked(c))return;
        if(!enabled(c))return;
        if(OfflineSessionJournal.maintenanceLocked(c))return;
        reconcile(c);
    }
    private static void reconcile(Context c) {
        long epoch = STATE_EPOCH.incrementAndGet();
        boolean guardPausedNoTimedLock = Prefs.isGuardPaused(c) && !TimedLock.active(c);
        Set<String> eligible = candidates(c);
        Set<String> desired = new HashSet<>(prefs(c).getStringSet(APPROVED, Collections.emptySet()));
        desired.retainAll(eligible);
        desired.removeAll(Prefs.getAllowed(c));
        if (OfflineSessionJournal.enrolled(c) || OfflineSessionJournal.reapprovalPending(c)) {
            desired = new HashSet<>(eligible);
            desired.removeAll(ManagedAccess.effectivePackages(c));
        }
        ReconcileOps ops = new ReconcileOps() {
            @Override public boolean isOwner() { return EnterprisePolicy.isOwner(c); }
            @Override public boolean isPackageInstalled(String pkg) {
                try { c.getPackageManager().getPackageInfo(pkg, 0); return true; }
                catch (PackageManager.NameNotFoundException | RuntimeException e) { return false; }
            }
            @Override public boolean isPackageSuspended(String pkg) throws PackageManager.NameNotFoundException {
                return c.getPackageManager().isPackageSuspended(pkg);
            }
            @Override public boolean setPackageSuspended(String pkg, boolean suspended) {
                String[] failures = dpm(c).setPackagesSuspended(admin(c), new String[]{pkg}, suspended);
                return failures == null || failures.length == 0;
            }
            @Override public void saveTracked(Set<String> tracked) {
                if (!prefs(c).edit().putStringSet(OWNED, new HashSet<>(tracked)).commit()) {
                    throw new IllegalStateException("Không ghi được nhật ký hoàn tác");
                }
            }
            @Override public void saveDiagnostics(Set<String> failedPkgs, Set<String> externalPkgs, boolean hadError) {
                prefs(c).edit()
                        .putStringSet(FAILED_PKGS, new HashSet<>(failedPkgs))
                        .putStringSet(EXTERNAL_PKGS, new HashSet<>(externalPkgs))
                        .putBoolean(ERROR, hadError)
                        .commit();
            }
            @Override public void recordEvent(String event, String detail) {
                LauncherDiagnostics.recordOperationalEvent(c, event, detail);
            }
            @Override public long currentEpoch() { return STATE_EPOCH.get(); }
        };
        reconcileCore(epoch, eligible, desired, journal(c), guardPausedNoTimedLock, ops);
    }
    private static void releaseOne(Context c,Set<String> tracked,String pkg) {
        try {
            c.getPackageManager().getPackageInfo(pkg,0);
            String[] failures=dpm(c).setPackagesSuspended(admin(c),new String[]{pkg},false);
            if(failures.length!=0)throw new IllegalStateException("Không mở khóa được "+pkg);
        } catch(PackageManager.NameNotFoundException ignored) {}
        tracked.remove(pkg);save(c,tracked);
    }
    static synchronized void releasePackages(Context c) {
        if(!isOwner(c))return;
        Set<String> tracked=journal(c);RuntimeException failure=null;
        for(String pkg:new HashSet<>(tracked))try{releaseOne(c,tracked,pkg);}catch(RuntimeException e){failure=e;}
        if(failure!=null)throw failure;
    }
    private static void deactivateInternal(Context c) {
        if(!prefs(c).edit().putBoolean(ENABLED,false).commit())throw new IllegalStateException("Không lưu được chế độ");
        STATE_EPOCH.incrementAndGet();
        releasePackages(c);
        prefs(c).edit().remove(APPROVED).putBoolean(ERROR,false).commit();
    }
    static void deactivate(Context c) { requireAdmin(c);deactivateInternal(c); }
    static void relinquish(Context c) {
        requireAdmin(c);
        if(OfflineSessionJournal.enrolled(c))throw new IllegalStateException("PDA quản lý: thu hồi từ Manager sau xác minh phiên");
        deactivateInternal(c);clearHome(c);dpm(c).clearDeviceOwnerApp(c.getPackageName());
    }
    /** Only the non-exported authenticated relay invokes this path after a
     * one-shot server claim and durable local session lock. */
    static synchronized void releaseVerifiedMaintenance(Context c,String requestId,long deadline)throws Exception{
        {
            org.json.JSONObject m=OfflineSessionJournal.maintenance(c);
            if(android.os.SystemClock.elapsedRealtime()>=deadline||m==null||!requestId.equals(m.getString("requestId"))||!"EXECUTING".equals(m.getString("phase"))||
                !dpm(c).isDeviceOwnerApp(c.getPackageName())||!hasSystemHome(c))
                throw new IllegalStateException("Maintenance prerequisites not met");
        }
        boolean repair=OfflineSessionJournal.maintenance(c).optBoolean("repair_v2");
        ComponentName systemHome=repair?selectSystemHome(c):null;
        if(repair&&systemHome==null)throw new IllegalStateException("No unambiguous Android HOME");
        deactivateInternal(c);
        if(!journal(c).isEmpty())throw new IllegalStateException("Suspension journal not empty");
        dpm(c).clearPackagePersistentPreferredActivities(admin(c),c.getPackageName());
        if(repair){
            IntentFilter filter=new IntentFilter(Intent.ACTION_MAIN);
            filter.addCategory(Intent.CATEGORY_HOME);filter.addCategory(Intent.CATEGORY_DEFAULT);
            dpm(c).setStatusBarDisabled(admin(c),false);
            dpm(c).addPersistentPreferredActivity(admin(c),filter,systemHome);
            if(!systemHomeVerified(c))throw new IllegalStateException("Android HOME assignment not verified");
        }
        if(Build.VERSION.SDK_INT==29)dpm(c).setAutoTimeRequired(admin(c),false);
        if(android.os.SystemClock.elapsedRealtime()>=deadline)throw new IllegalStateException("Maintenance lease expired");
        android.net.ConnectivityManager network=(android.net.ConnectivityManager)c.getSystemService(Context.CONNECTIVITY_SERVICE);
        if(network==null||network.getActiveNetwork()==null)throw new IllegalStateException("Maintenance network unavailable");
        // Commit before clearDeviceOwnerApp, which can terminate the process.
        OfflineSessionJournal.maintenancePhase(c,requestId,"EXECUTING",true);
        dpm(c).clearDeviceOwnerApp(c.getPackageName());
        if(dpm(c).isDeviceOwnerApp(c.getPackageName()))throw new IllegalStateException("Owner remains");
        if(dpm(c).isAdminActive(admin(c)))dpm(c).removeActiveAdmin(admin(c));
    }
    /** Recovery after a verified owner clear; never clears owner again. */
    static synchronized void finishReleasedMaintenance(Context c,String requestId)throws Exception{
        org.json.JSONObject m=OfflineSessionJournal.maintenance(c);
        if(m==null||!requestId.equals(m.getString("requestId"))||!m.optBoolean("policy_released")
            ||(!"EXECUTING".equals(m.optString("phase"))&&!"REVOKE_PARTIAL".equals(m.optString("phase")))
            ||ownerPresentVerified(c))return;
        if(adminPresentVerified(c))dpm(c).removeActiveAdmin(admin(c));
    }
    private static boolean systemHomeCandidate(Context c,ResolveInfo r){
        return r!=null&&r.activityInfo!=null&&r.activityInfo.exported&&r.activityInfo.applicationInfo!=null&&!c.getPackageName().equals(r.activityInfo.packageName)&&
            (r.activityInfo.applicationInfo.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0&&AndroidAppState.activityEnabled(c,r.activityInfo);
    }
    static boolean systemHomeVerified(Context c){
        Intent home=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME);
        ResolveInfo resolved=c.getPackageManager().resolveActivity(home,PackageManager.MATCH_DEFAULT_ONLY);
        if(!systemHomeCandidate(c,resolved))return false;
        ComponentName actual=new ComponentName(resolved.activityInfo.packageName,resolved.activityInfo.name);
        for(ResolveInfo r:c.getPackageManager().queryIntentActivities(home,PackageManager.MATCH_DEFAULT_ONLY))
            if(systemHomeCandidate(c,r)&&actual.equals(new ComponentName(r.activityInfo.packageName,r.activityInfo.name)))return true;
        return false;
    }
    private static ComponentName selectSystemHome(Context c){
        Intent home=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME);
        if(systemHomeVerified(c)){
            ResolveInfo r=c.getPackageManager().resolveActivity(home,PackageManager.MATCH_DEFAULT_ONLY);
            return new ComponentName(r.activityInfo.packageName,r.activityInfo.name);
        }
        Set<ComponentName> candidates=new HashSet<>();
        for(ResolveInfo r:c.getPackageManager().queryIntentActivities(home,PackageManager.MATCH_DEFAULT_ONLY))if(systemHomeCandidate(c,r))candidates.add(new ComponentName(r.activityInfo.packageName,r.activityInfo.name));
        return candidates.size()==1?candidates.iterator().next():null;
    }
    static boolean hasSystemHome(Context c){
        for(ResolveInfo r:c.getPackageManager().queryIntentActivities(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),0)){
            if(r.activityInfo!=null&&r.activityInfo.exported&&r.activityInfo.applicationInfo!=null&&
                !c.getPackageName().equals(r.activityInfo.packageName)&&
                (r.activityInfo.applicationInfo.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0&&
                AndroidAppState.activityEnabled(c,r.activityInfo))return true;
        }
        return false;
    }
    static boolean ownerPresentVerified(Context c){return dpm(c).isDeviceOwnerApp(c.getPackageName());}
    static boolean adminPresentVerified(Context c){return dpm(c).isAdminActive(admin(c));}
    /** Revocation is server-authorized and already persisted before this call. */
    static synchronized boolean releaseRevokedOwner(Context c){
        if(!isOwner(c))return true;
        try{
            deactivateInternal(c);
            dpm(c).clearPackagePersistentPreferredActivities(admin(c),c.getPackageName());
            ComponentName systemHome=selectSystemHome(c);
            if(systemHome!=null){
                IntentFilter filter=new IntentFilter(Intent.ACTION_MAIN);
                filter.addCategory(Intent.CATEGORY_HOME);filter.addCategory(Intent.CATEGORY_DEFAULT);
                dpm(c).addPersistentPreferredActivity(admin(c),filter,systemHome);
            }
            dpm(c).clearDeviceOwnerApp(c.getPackageName());
            return !ownerPresentVerified(c);
        }catch(RuntimeException e){
            LauncherDiagnostics.recordOperationalEvent(c,"enterprise_policy","revoked_owner_release_failed");
            return false;
        }
    }

}
