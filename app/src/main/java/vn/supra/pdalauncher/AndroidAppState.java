package vn.supra.pdalauncher;
import android.content.*;
import android.content.pm.*;
import android.os.Build;

/** Android enabled state is independent of business approval or suspension. */
final class AndroidAppState {
    private AndroidAppState(){}
    static boolean enabledSetting(int setting,boolean manifestEnabled){
        return setting==PackageManager.COMPONENT_ENABLED_STATE_ENABLED ||
            (setting==PackageManager.COMPONENT_ENABLED_STATE_DEFAULT && manifestEnabled);
    }
    static boolean activityEnabled(Context c,ActivityInfo info){
        if(info==null||info.applicationInfo==null)return false;
        try{
            PackageManager pm=c.getPackageManager();
            ApplicationInfo app=pm.getApplicationInfo(info.packageName,PackageManager.MATCH_DISABLED_COMPONENTS);
            if(!enabledSetting(pm.getApplicationEnabledSetting(info.packageName),app.enabled))return false;
            ComponentName component=new ComponentName(info.packageName,info.name);
            ActivityInfo fresh=pm.getActivityInfo(component,PackageManager.MATCH_DISABLED_COMPONENTS);
            return enabledSetting(pm.getComponentEnabledSetting(component),fresh.enabled);
        }catch(PackageManager.NameNotFoundException|RuntimeException e){return false;}
    }
    // Settings defaults are valid only for the OEM-installed system package.
    static boolean systemSettings(Context c){
        try{
            ApplicationInfo app=c.getPackageManager().getApplicationInfo("com.android.settings",0);
            return (app.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0;
        }catch(PackageManager.NameNotFoundException|RuntimeException e){return false;}
    }
    static java.util.List<ResolveInfo> visibleApps(Context c){
        PackageManager pm=c.getPackageManager();java.util.List<ResolveInfo> list=new java.util.ArrayList<>(pm.queryIntentActivities(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),0));
        boolean settings=false;for(ResolveInfo r:list)if(r.activityInfo!=null&&"com.android.settings".equals(r.activityInfo.packageName)&&activityEnabled(c,r.activityInfo)){settings=true;break;}
        if(!settings){ResolveInfo r=pm.resolveActivity(new Intent(android.provider.Settings.ACTION_SETTINGS).setPackage("com.android.settings"),0);if(r!=null&&activityEnabled(c,r.activityInfo))list.add(r);}
        list.removeIf(r->!activityEnabled(c,r.activityInfo)||("com.android.settings".equals(r.activityInfo.packageName)&&!systemSettings(c)));return list;
    }
    static boolean hasEnabledLauncher(Context c,String pkg){
        if("com.android.settings".equals(pkg)&&!systemSettings(c))return false;
        try{
            Intent intent=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(pkg);
            for(ResolveInfo r:c.getPackageManager().queryIntentActivities(intent,PackageManager.MATCH_DISABLED_COMPONENTS))
                if(activityEnabled(c,r.activityInfo))return true;
            if("com.android.settings".equals(pkg)){ResolveInfo r=c.getPackageManager().resolveActivity(new Intent(android.provider.Settings.ACTION_SETTINGS).setPackage(pkg),0);return r!=null&&activityEnabled(c,r.activityInfo);}
        }catch(RuntimeException ignored){}
        return false;
    }
    enum LaunchState {
        LAUNCHABLE,
        DISABLED_OR_MISSING,
        SUSPENDED,
        UNVERIFIED;

        int code(){
            switch(this){
                case LAUNCHABLE: return LauncherUiDecisions.LAUNCH_STATE_LAUNCHABLE;
                case SUSPENDED: return LauncherUiDecisions.LAUNCH_STATE_SUSPENDED;
                case UNVERIFIED: return LauncherUiDecisions.LAUNCH_STATE_UNVERIFIED;
                default: return LauncherUiDecisions.LAUNCH_STATE_DISABLED_OR_MISSING;
            }
        }
    }
    static LaunchState launchState(Context c,String pkg){
        if(!hasEnabledLauncher(c,pkg))return LaunchState.DISABLED_OR_MISSING;
        if(Build.VERSION.SDK_INT<24)return LaunchState.LAUNCHABLE;
        try{return c.getPackageManager().isPackageSuspended(pkg)?LaunchState.SUSPENDED:LaunchState.LAUNCHABLE;}
        catch(PackageManager.NameNotFoundException e){return LaunchState.DISABLED_OR_MISSING;}
        catch(RuntimeException e){return LaunchState.UNVERIFIED;}
    }
    static boolean launchable(Context c,String pkg){
        return launchState(c,pkg)==LaunchState.LAUNCHABLE;
    }
    static IntentFilter changes(){
        IntentFilter filter=new IntentFilter();
        filter.addAction(Intent.ACTION_PACKAGE_ADDED);filter.addAction(Intent.ACTION_PACKAGE_CHANGED);
        filter.addAction(Intent.ACTION_PACKAGE_REMOVED);filter.addAction(Intent.ACTION_PACKAGE_REPLACED);
        filter.addDataScheme("package");return filter;
    }
}
