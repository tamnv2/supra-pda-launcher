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
    private EnterprisePolicy() {}
    private static DevicePolicyManager dpm(Context c) {
        return (DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
    }
    private static ComponentName admin(Context c) { return new ComponentName(c, LauncherAdminReceiver.class); }
    private static SharedPreferences prefs(Context c) { return c.getSharedPreferences(PREF, Context.MODE_PRIVATE); }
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
        if(!isOwner(c) || !Prefs.isAdminSession(c)) throw new IllegalStateException("Cần Device Owner và phiên quản trị hợp lệ");
    }
    static String status(Context c) {
        return !isOwner(c) ? "Standard / Accessibility" : enabled(c) ? "Device Owner / Android API" : "Device Owner / chờ bật chính sách";
    }
    private static Set<String> journal(Context c) {
        return new HashSet<>(prefs(c).getStringSet(OWNED, Collections.emptySet()));
    }
    private static void save(Context c,Set<String> set) {
        if(!prefs(c).edit().putStringSet(OWNED,new HashSet<>(set)).commit()) throw new IllegalStateException("Không ghi được nhật ký hoàn tác");
    }
    /** Only user-installed launchable packages; never system apps, current home, IME or device admins. */
    static Set<String> candidates(Context c) {
        PackageManager pm=c.getPackageManager();
        Set<String> protectedPkgs=new HashSet<>(); protectedPkgs.add(c.getPackageName());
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
    static String preview(Context c) {
        requireAdmin(c);Set<String> set=candidates(c);set.removeAll(Prefs.getAllowed(c));
        return set.isEmpty() ? "Không có ứng dụng người dùng cần khóa." : android.text.TextUtils.join("\n",set);
    }
    static void activate(Context c) {
        requireAdmin(c);
        if(!prefs(c).edit().putBoolean(ENABLED,true).commit())throw new IllegalStateException("Không lưu được chế độ");
        try { sync(c); } catch(RuntimeException e) { deactivateInternal(c);throw e; }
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
    static synchronized void sync(Context c) {
        if(!enabled(c))return;
        if(Prefs.isGuardPaused(c)) { releasePackages(c);return; }
        Set<String> desired=candidates(c);desired.removeAll(Prefs.getAllowed(c));
        Set<String> tracked=journal(c);
        for(String pkg:new HashSet<>(tracked)) if(!desired.contains(pkg)) releaseOne(c,tracked,pkg);
        for(String pkg:desired) {
            try {
                // Do not claim a suspension previously applied by another authority.
                if(c.getPackageManager().isPackageSuspended(pkg))continue;
                tracked.add(pkg);save(c,tracked); // journal before mutation for recovery
                String[] failures=dpm(c).setPackagesSuspended(admin(c),new String[]{pkg},true);
                if(failures.length!=0) {tracked.remove(pkg);save(c,tracked);throw new IllegalStateException("Android từ chối khóa "+pkg);}
            } catch(PackageManager.NameNotFoundException e) {tracked.remove(pkg);save(c,tracked);}
        }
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
        prefs(c).edit().putBoolean(ENABLED,false).commit();
        releasePackages(c);
    }
    static void deactivate(Context c) { requireAdmin(c);deactivateInternal(c); }
    static void relinquish(Context c) {
        requireAdmin(c);deactivateInternal(c);clearHome(c);dpm(c).clearDeviceOwnerApp(c.getPackageName());
    }
}
