package vn.supra.pdalauncher;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ApplicationInfo;
import android.net.Uri;
import android.os.Build;
import android.widget.Toast;
import java.io.File;
import java.io.FileInputStream;
import java.io.OutputStream;

/** Owner-only self-update. Caller has already verified hash, signer and version. */
final class SelfUpdateInstaller {
    private static final String ACTION="vn.supra.pdalauncher.SELF_UPDATE_RESULT";
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences("self_update_install",Context.MODE_PRIVATE);}
    static boolean eligible(Context c){
        return EnterprisePolicy.isOwner(c)&&OfflineSessionJournal.enrolled(c)&&!OfflineSessionJournal.maintenanceLocked(c);
    }
    private static void event(Context c,String status){
        LauncherDiagnostics.recordOperationalEvent(c,"self_update",status);
    }
    static synchronized void clearCompleted(Context c){
        if(prefs(c).getInt("from",-1)<BuildConfig.VERSION_CODE)prefs(c).edit().clear().commit();
    }
    static synchronized void install(Context c,File apk)throws Exception{
        if(!eligible(c))throw new IllegalStateException("Device Owner không còn hợp lệ");
        // Verify the existing HOME policy before replacing the active launcher.
        if(!EnterprisePolicy.recoverHomeAfterUpdate(c))
            throw new IllegalStateException("Chưa xác minh được SUPRA HOME; liên hệ quản trị");
        PackageInstaller pi=c.getPackageManager().getPackageInstaller();
        int prior=prefs(c).getInt("session",-1);
        if(prior>=0&&pi.getSessionInfo(prior)!=null)throw new IllegalStateException("Đang cài đặt bản cập nhật");
        PackageInstaller.SessionParams params=new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(c.getPackageName());params.setSize(apk.length());
        if(Build.VERSION.SDK_INT>=31)params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED);
        int sid=pi.createSession(params);
        boolean commitAttempted=false;
        try(PackageInstaller.Session session=pi.openSession(sid)){
            try(FileInputStream in=new FileInputStream(apk);OutputStream out=session.openWrite("base.apk",0,apk.length())){
                byte[] buffer=new byte[32768];int n;
                while((n=in.read(buffer))!=-1)out.write(buffer,0,n);
                session.fsync(out);
            }
            if(!eligible(c))throw new IllegalStateException("Device Owner không còn hợp lệ");
            if(!prefs(c).edit().putInt("session",sid).putInt("from",BuildConfig.VERSION_CODE).commit())
                throw new IllegalStateException("Không lưu được phiên cài đặt");
            Intent result=new Intent(c,SelfUpdateResultReceiver.class).setAction(ACTION)
                .setData(Uri.parse("supra-self-update:"+sid));
            int flags=PendingIntent.FLAG_UPDATE_CURRENT;
            if(Build.VERSION.SDK_INT>=31)flags|=PendingIntent.FLAG_MUTABLE;
            PendingIntent callback=PendingIntent.getBroadcast(c,sid,result,flags);
            Prefs.beginUpdateSession(c);
            commitAttempted=true;
            session.commit(callback.getIntentSender());
            event(c,"install_committed");
        }catch(Exception e){
            if(!commitAttempted){
                try{pi.abandonSession(sid);}catch(RuntimeException ignored){}
                prefs(c).edit().clear().commit();
            }
            throw e;
        }
    }
    static synchronized void onResult(Context c,Intent result){
        int sid=prefs(c).getInt("session",-1);
        if(sid<0||!ACTION.equals(result.getAction())||result.getData()==null||
            !Integer.toString(sid).equals(result.getData().getSchemeSpecificPart())||
            sid!=result.getIntExtra(PackageInstaller.EXTRA_SESSION_ID,-2))return;
        int status=result.getIntExtra(PackageInstaller.EXTRA_STATUS,PackageInstaller.STATUS_FAILURE);
        if(status==PackageInstaller.STATUS_PENDING_USER_ACTION){
            try{
                if(!eligible(c))throw new IllegalStateException("Owner unavailable");
                Intent next=result.getParcelableExtra(Intent.EXTRA_INTENT);
                ResolveInfo r=next==null?null:c.getPackageManager().resolveActivity(next,PackageManager.MATCH_DEFAULT_ONLY);
                if(r==null||r.activityInfo==null||!r.activityInfo.exported||
                    (r.activityInfo.applicationInfo.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))==0)
                    throw new IllegalStateException("Installer confirmation not verified");
                next.setComponent(new android.content.ComponentName(r.activityInfo.packageName,r.activityInfo.name));
                next.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                c.startActivity(next);event(c,"confirmation_requested");
            }catch(RuntimeException e){
                try{c.getPackageManager().getPackageInstaller().abandonSession(sid);}catch(RuntimeException ignored){}
                prefs(c).edit().clear().commit();Prefs.clearUpdateSession(c);event(c,"confirmation_unavailable");
                Toast.makeText(c,"Không mở được xác nhận cài đặt. Hãy thử cập nhật lại.",Toast.LENGTH_LONG).show();
            }
            return;
        }
        prefs(c).edit().clear().commit();Prefs.clearUpdateSession(c);
        event(c,status==PackageInstaller.STATUS_SUCCESS?"install_success":"install_status_"+status);
        if(status!=PackageInstaller.STATUS_SUCCESS)
            Toast.makeText(c,"Cập nhật chưa thành công. Hãy thử lại.",Toast.LENGTH_LONG).show();
    }
}
