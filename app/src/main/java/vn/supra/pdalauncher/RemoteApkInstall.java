package vn.supra.pdalauncher;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.*;
import android.content.pm.*;
import android.net.Uri;
import android.os.Build;
import android.os.SystemClock;
import android.util.Base64;
import org.json.*;
import java.io.*;
import java.security.MessageDigest;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

/** Business APK jobs use the existing authenticated sync channel. No independent polling. */
final class RemoteApkInstall {
    private static final String PREF="remote_apk_v1";
    private static final int CHUNK=96*1024,MAX=64*1024*1024;
    private static final AtomicBoolean RUNNING=new AtomicBoolean();
    private static final ExecutorService IO=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"pda-apk-transfer");t.setDaemon(true);return t;});
    private static Intent confirmation;
    private static String confirmationJob="",confirmationPackage="",confirmationClass="";
    private static long confirmationUntil=0,confirmationOfferUntil=0;
    private RemoteApkInstall(){}
    interface Transport{JSONObject call(String operation,JSONObject body)throws Exception;}
    static final class Invalid extends Exception{Invalid(String code){super(code);}}
    private static boolean removal(JSONObject m){return "REMOVE".equals(m.optString("action"));}
    static void validateManifest(JSONObject m,String own)throws Exception{
        String id=m.getString("job_id"),pkg=m.getString("package_name");
        long size=m.getLong("byte_size"),version=m.getLong("version_code"),remaining=m.getLong("remaining_ms");
        boolean remove=removal(m);
        if((m.has("action")&&!remove&&!"INSTALL".equals(m.optString("action")))||!id.matches("[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")||
            !pkg.matches("[A-Za-z0-9_]+(\\.[A-Za-z0-9_]+)+")||pkg.length()>200||pkg.equals(own)||version<1||
            (remove?(size!=0||!m.getString("sha256").matches("0{64}")||"downloading".equals(m.optString("status"))):(size<1||size>MAX))||m.getInt("chunk_bytes")!=CHUNK||m.getInt("chunk_count")!=(size+CHUNK-1)/CHUNK||
            !m.getString("sha256").matches("[a-f0-9]{64}")||!m.getString("cert_hash").matches("[a-f0-9]{64}")||
            remaining<=0||remaining>86400000L||!m.getString("status").matches("pending|downloading|installing|awaiting_confirmation"))
            throw new Invalid("INVALID_APK_MANIFEST");
    }
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREF,Context.MODE_PRIVATE);}
    // Read-only fence, no remote worker monitor acquisition from the loan journal.
    static boolean removalInProgress(Context c){
        try{String raw=prefs(c).getString("job","");if(raw.isEmpty())return false;
            JSONObject j=new JSONObject(raw);return removal(j)&&j.optString("phase").matches("claiming|installing|awaiting_confirmation|verify");
        }catch(Exception e){return true;}
    }
    private static synchronized JSONObject read(Context c)throws Exception{
        String v=prefs(c).getString("job","");return v.isEmpty()?null:new JSONObject(v);
    }
    private static synchronized void save(Context c,JSONObject j)throws Exception{
        if(!prefs(c).edit().putString("job",j.toString()).commit())throw new IOException("APK journal write");
    }
    private static File file(Context c){return new File(c.getCacheDir(),"remote-apk-v1.apk");}
    private static synchronized void clear(Context c,JSONObject j){
        if(j!=null&&j.optInt("session",-1)>=0)try{c.getPackageManager().getPackageInstaller().abandonSession(j.optInt("session"));}catch(Exception ignored){}
        prefs(c).edit().remove("job").commit();file(c).delete();
        confirmation=null;confirmationJob="";confirmationPackage="";confirmationClass="";confirmationUntil=0;confirmationOfferUntil=0;
    }
    static synchronized boolean idleForDeletion(Context c)throws Exception{return !RUNNING.get()&&read(c)==null;}
    private static boolean idle(Context c){
        try{return OfflineSessionJournal.enrolled(c)&&!OfflineSessionJournal.maintenanceLocked(c)&&!OfflineSessionJournal.reapprovalPending(c)&&!TimedLock.active(c)&&
            !OfflineSessionJournal.current(c).active()&&OfflineSessionJournal.pending(c).length()==0&&OfflineSessionJournal.pendingPolicy(c).length()==0;}
        catch(Exception e){return false;}
    }
    private static JSONObject receipt(JSONObject j,String status)throws Exception{
        return new JSONObject().put("job_id",j.getString("job_id")).put("status",status).put("error_code",j.optString("error_code"))
            .put("installed_version",j.optLong("installed_version",-1)).put("installed_cert",j.optString("installed_cert"))
            .put("absent_verified",removal(j)&&"removed".equals(status)&&j.optBoolean("absent_verified"));
    }
    private static boolean terminal(String status){return status.matches("installed|skipped|failed|declined|removed");}
    private static void report(Transport t,JSONObject j,String status)throws Exception{
        JSONObject reply=t.call("apk-result",receipt(j,status));
        if(!status.equals(reply.optString("status")))throw new IOException("APK receipt mismatch");
    }
    private static long version(PackageInfo p){return Build.VERSION.SDK_INT>=28?p.getLongVersionCode():p.versionCode;}
    private static int flags(){return Build.VERSION.SDK_INT>=28?(PackageManager.GET_SIGNING_CERTIFICATES|PackageManager.GET_SIGNATURES):PackageManager.GET_SIGNATURES;}
    private static PackageInfo installed(Context c,String pkg)throws Exception{
        try{return c.getPackageManager().getPackageInfo(pkg,flags());}catch(PackageManager.NameNotFoundException e){return null;}
    }
    static String fileHash(File f)throws Exception{
        MessageDigest d=MessageDigest.getInstance("SHA-256");
        try(InputStream in=new FileInputStream(f)){byte[] b=new byte[32768];int n;while((n=in.read(b))!=-1)d.update(b,0,n);}
        return ManagedApps.hex(d.digest());
    }
    static void verifyArchive(Context c,File f,JSONObject j)throws Exception{
        if(f.length()!=j.getLong("byte_size")||!fileHash(f).equals(j.getString("sha256")))throw new Invalid("APK_HASH_MISMATCH");
        PackageInfo p=c.getPackageManager().getPackageArchiveInfo(f.getAbsolutePath(),flags());
        if(p==null||!j.getString("package_name").equals(p.packageName)||version(p)!=j.getLong("version_code")||!ManagedApps.cert(p).equals(j.getString("cert_hash")))
            throw new Invalid("APK_IDENTITY_MISMATCH");
        if(p.applicationInfo!=null&&(p.applicationInfo.flags&ApplicationInfo.FLAG_TEST_ONLY)!=0)
            throw new Invalid("APK_TEST_ONLY_DENIED");
    }
    private static void finish(Context c,JSONObject j,String status,String error,PackageInfo p)throws Exception{
        j.put("phase",status).put("error_code",error);
        if(p!=null)j.put("installed_version",version(p)).put("installed_cert",ManagedApps.cert(p));
        if("removed".equals(status))j.put("absent_verified",true);
        save(c,j);file(c).delete();
    }
    private static boolean installedMatches(Context c,JSONObject j,boolean atLeast)throws Exception{
        PackageInfo p=installed(c,j.getString("package_name"));
        if(removal(j)){
            if(p!=null)return false;
            finish(c,j,"removed","",null);ManagedApps.invalidateReport();return true;
        }
        if(p==null||!ManagedApps.cert(p).equals(j.getString("cert_hash")))return false;
        long v=version(p),expected=j.getLong("version_code");
        if(atLeast?v>=expected:v==expected){finish(c,j,atLeast?"skipped":"installed","",p);return true;}
        return false;
    }
    static void accept(Context context,JSONObject server,Transport transport){
        Context c=context.getApplicationContext();
        if(!RUNNING.compareAndSet(false,true))return;
        IO.execute(()->{
            try{run(c,server,transport);}
            catch(Exception e){LauncherDiagnostics.recordOperationalEvent(c,"remote_apk","retry_required");}
            finally{RUNNING.set(false);}
        });
    }
    // Synchronous worker entry, also exercised with a synthetic authenticated transport in instrumentation.
    static void run(Context c,JSONObject server,Transport t)throws Exception{
        String key=server.getString("device_key");
        if(!key.equals(OfflineSessionJournal.current(c).deviceKey))return;
        JSONObject j=read(c);
        JSONArray jobs=server.optJSONArray("apk_jobs");
        JSONObject m=jobs==null||jobs.length()==0?null:jobs.getJSONObject(0);
        if(j!=null&&!key.equals(j.optString("device_key"))){clear(c,j);j=null;}
        if(j!=null&&terminal(j.optString("phase"))){
            try{report(t,j,j.getString("phase"));}catch(ManagedRelay.Rejected e){if(e.status!=404&&e.status!=409)throw e;}
            boolean same=m!=null&&j.optString("job_id").equals(m.optString("job_id"));
            clear(c,j);j=null;if(same)return;
        }
        if(j!=null){
            // A committed installer can complete while the PDA is locked, offline or its job expires.
            // Verify and acknowledge that result before considering a new job or discarding the journal.
            String local=j.optString("phase");
            if(local.equals("verify")){
                if(!installedMatches(c,j,false))finish(c,j,"failed","INSTALL_NOT_VERIFIED",null);
            }else if(local.equals("installing")||local.equals("awaiting_confirmation")){
                if(!installedMatches(c,j,false)&&server.optLong("server_now_ms")>=j.optLong("install_deadline",Long.MAX_VALUE)){
                    try{c.getPackageManager().getPackageInstaller().abandonSession(j.optInt("session",-1));}catch(Exception ignored){}
                    if(!installedMatches(c,j,false))finish(c,j,"failed","INSTALL_RESULT_MISSING",null);
                }
            }
            if(terminal(j.optString("phase"))){
                report(t,j,j.getString("phase"));clear(c,j);return;
            }
            // Never abandon a committed session merely because a newer job is advertised.
            if((local.equals("installing")||local.equals("awaiting_confirmation"))&&
                (m==null||!j.optString("job_id").equals(m.optString("job_id"))))return;
            if(m==null){
                if(removal(j)&&"claiming".equals(local)||server.optLong("server_now_ms")>=j.optLong("expires_at",Long.MAX_VALUE))clear(c,j);
                return;
            }
        }
        if(m==null||!idle(c))return;
        validateManifest(m,c.getPackageName());
        String id=m.getString("job_id"),wire=m.getString("status");
        if(j!=null&&!id.equals(j.optString("job_id"))){clear(c,j);j=null;}
        if(j==null){
            j=new JSONObject(m.toString()).put("device_key",key).put("phase","new");save(c,j);
        }
        // Manifest is immutable across retries; do not trust a changed payload.
        if(removal(j)!=removal(m))throw new Invalid("APK_MANIFEST_CHANGED");
        for(String field:new String[]{"job_id","package_name","version_code","sha256","cert_hash","byte_size","chunk_count"})
            if(!j.getString(field).equals(m.getString(field)))throw new Invalid("APK_MANIFEST_CHANGED");
        String phase=j.optString("phase");
        if(terminal(phase))return;
        if(phase.equals("verify")){
            if(!installedMatches(c,j,false))finish(c,j,"failed","INSTALL_NOT_VERIFIED",null);
        }else if(phase.equals("installing")||phase.equals("awaiting_confirmation")){
            if(!installedMatches(c,j,false)){
                if(phase.equals("awaiting_confirmation")&&!wire.equals("awaiting_confirmation"))report(t,j,"awaiting_confirmation");
                // PackageInstaller may remove its session before the callback or the
                // updated PackageManager snapshot becomes visible. Only the bounded
                // deadline or an explicit failure receipt can close it as failed.
                return;
            }
        }else if(wire.equals("installing")||wire.equals("awaiting_confirmation")){
            // Lost local journal after reinstall: verify actual install, never blindly recommit.
            if(!installedMatches(c,j,false))finish(c,j,"failed","LOCAL_INSTALL_STATE_LOST",null);
        }else{
            try{
                if(removal(j)){
                    if(m.optBoolean("receipt_only")){finish(c,j,"failed","REMOVE_CLAIM_EXPIRED",null);report(t,j,"failed");clear(c,j);return;}
                    if(installedMatches(c,j,false)){report(t,j,"removed");clear(c,j);return;}
                    remove(c,j,t,server.getLong("server_now_ms")+Math.min(m.getLong("remaining_ms"),300000L),SystemClock.elapsedRealtime()+Math.min(m.getLong("remaining_ms"),300000L));
                    return;
                }
                PackageInfo p=installed(c,j.getString("package_name"));
                if(p!=null){
                    if(p.applicationInfo!=null&&(p.applicationInfo.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0)
                        throw new Invalid("SYSTEM_PACKAGE_DENIED");
                    android.app.admin.DevicePolicyManager d=(android.app.admin.DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
                    java.util.List<ComponentName> admins=d==null?null:d.getActiveAdmins();
                    if(admins!=null)for(ComponentName admin:admins)if(p.packageName.equals(admin.getPackageName()))throw new Invalid("ADMIN_PACKAGE_DENIED");
                    if(!ManagedApps.cert(p).equals(j.getString("cert_hash")))throw new Invalid("SIGNER_MISMATCH");
                    if(installedMatches(c,j,true)){report(t,j,"skipped");clear(c,j);return;}
                }
                j.put("phase","downloading");save(c,j);
                report(t,j,"downloading");
                long size=j.getLong("byte_size"),deadline=SystemClock.elapsedRealtime()+m.getLong("remaining_ms");
                File f=file(c);
                try(RandomAccessFile out=new RandomAccessFile(f,"rw")){
                    long offset=out.length();if(offset>size)offset=0;
                    if(offset!=size)offset=offset/CHUNK*CHUNK;
                    out.setLength(offset);out.seek(offset);
                    for(int i=(int)(offset/CHUNK);offset<size;i++){
                        if(!idle(c)||SystemClock.elapsedRealtime()>=deadline)return;
                        JSONObject response=t.call("apk-chunk",new JSONObject().put("job_id",id).put("chunk_index",i));
                        byte[] data;
                        try{data=Base64.decode(response.getString("data"),Base64.NO_WRAP);}catch(Exception e){throw new Invalid("APK_CHUNK_INVALID");}
                        if(response.getInt("chunk_index")!=i||data.length!=Math.min(CHUNK,size-offset))throw new Invalid("APK_CHUNK_INVALID");
                        out.write(data);out.getFD().sync();offset+=data.length;
                    }
                }
                verifyArchive(c,f,j);
                if(!idle(c)||SystemClock.elapsedRealtime()>=deadline)return;
                install(c,j,f,t,server.getLong("server_now_ms")+Math.min(m.getLong("remaining_ms"),300000L),Math.min(deadline,SystemClock.elapsedRealtime()+300000L));
                return;
            }catch(Invalid e){finish(c,j,"failed",e.getMessage(),null);}
        }
        if(terminal(j.optString("phase"))){report(t,j,j.getString("phase"));clear(c,j);}
    }
    private static boolean removeIdle(Context c){
        try{return idle(c)&&OfflineSessionJournal.reapprovalLocalIdle(c)&&EnterprisePolicy.isOwner(c)&&!Prefs.isAdminSession(c)&&!Prefs.isGuardPaused(c);}
        catch(Exception e){return false;}
    }
    static boolean protectedRemovalName(String name,String own){
        String pkg=name.toLowerCase(java.util.Locale.ROOT);
        return name.equals(own)||pkg.startsWith("com.android.")||pkg.startsWith("com.google.android.")||
            pkg.startsWith("com.newland.")||pkg.startsWith("com.urovo.")||pkg.startsWith("com.nlscan.")||
            pkg.contains("scanner")||pkg.contains("barcode")||pkg.contains("scanservice")||pkg.contains("keyboard")||pkg.contains("inputmethod");
    }
    private static void verifyRemoval(Context c,JSONObject j)throws Exception{
        String pkg=j.getString("package_name");
        if(!removeIdle(c))throw new Invalid("PDA_NOT_IDLE_OR_OWNER");
        PackageManager pm=c.getPackageManager();PackageInfo p=installed(c,pkg);
        if(p==null)throw new Invalid("APK_REMOVE_STATE_CHANGED");
        if(protectedRemovalName(pkg,c.getPackageName())||p.applicationInfo==null||
            (p.applicationInfo.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0||
            !AndroidAppState.hasEnabledLauncher(c,pkg))throw new Invalid("PROTECTED_PACKAGE");
        if(!ManagedApps.cert(p).equals(j.getString("cert_hash"))||version(p)!=j.getLong("version_code"))
            throw new Invalid("APK_REMOVE_IDENTITY_CHANGED");
        android.app.admin.DevicePolicyManager d=(android.app.admin.DevicePolicyManager)c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        if(d==null)throw new Invalid("PDA_OWNER_REQUIRED");
        java.util.List<ComponentName> admins=d.getActiveAdmins();
        if(admins!=null)for(ComponentName admin:admins)if(pkg.equals(admin.getPackageName()))throw new Invalid("ADMIN_PACKAGE_DENIED");
        Intent home=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).setPackage(pkg);
        if(!pm.queryIntentActivities(home,PackageManager.MATCH_DISABLED_COMPONENTS).isEmpty())throw new Invalid("HOME_PACKAGE_DENIED");
        for(String action:new String[]{"android.view.InputMethod","android.accessibilityservice.AccessibilityService","android.net.VpnService"})
            if(!pm.queryIntentServices(new Intent(action).setPackage(pkg),PackageManager.MATCH_DISABLED_COMPONENTS).isEmpty())
                throw new Invalid("PROTECTED_SERVICE_PACKAGE");
    }
    private static void remove(Context c,JSONObject j,Transport t,long deadline,long elapsedDeadline)throws Exception{
        verifyRemoval(c,j);
        if(SystemClock.elapsedRealtime()>=elapsedDeadline)throw new Invalid("APK_JOB_INACTIVE");
        // Persist the local loan fence before contacting the server. If the
        // claim reply is lost, reconciliation verifies the exact wire state;
        // it never recommits a possibly executed uninstall.
        j.put("phase","claiming");save(c,j);
        report(t,j,"installing");
        j.put("phase","installing").put("install_deadline",deadline).put("install_elapsed_deadline",elapsedDeadline);save(c,j);
        try{
            synchronized(OfflineSessionJournal.class){
            verifyRemoval(c,j);
            if(SystemClock.elapsedRealtime()>=elapsedDeadline)throw new Invalid("APK_JOB_INACTIVE");
            Intent callback=new Intent(c,RemoteApkResultReceiver.class).setAction("vn.supra.pdalauncher.APK_RESULT")
                .setData(Uri.parse("supra-apk-result:"+j.getString("job_id")));
            int pf=PendingIntent.FLAG_UPDATE_CURRENT;if(Build.VERSION.SDK_INT>=31)pf|=PendingIntent.FLAG_MUTABLE;
            PendingIntent pending=PendingIntent.getBroadcast(c,0,callback,pf);
            c.getPackageManager().getPackageInstaller().uninstall(new VersionedPackage(j.getString("package_name"),j.getLong("version_code")),pending.getIntentSender());
            }
        }catch(Invalid e){finish(c,j,"failed",e.getMessage(),null);}
        catch(Exception e){finish(c,j,"failed","REMOVE_COMMIT_FAILED",null);}
    }
    private static void install(Context c,JSONObject j,File f,Transport t,long installDeadline,long elapsedDeadline)throws Exception{
        PackageInstaller pi=c.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params=new PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(j.getString("package_name"));params.setSize(f.length());
        if(Build.VERSION.SDK_INT>=31)params.setRequireUserAction(EnterprisePolicy.isOwner(c)?PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED:PackageInstaller.SessionParams.USER_ACTION_REQUIRED);
        // No verifier/Play Protect bypass, no uninstall or downgrade.
        int sid=pi.createSession(params);
        try(PackageInstaller.Session session=pi.openSession(sid)){
            try(InputStream in=new FileInputStream(f);OutputStream out=session.openWrite("base.apk",0,f.length())){
                byte[] buf=new byte[32768];int n;while((n=in.read(buf))!=-1)out.write(buf,0,n);session.fsync(out);
            }
            if(!idle(c)||SystemClock.elapsedRealtime()>=elapsedDeadline){pi.abandonSession(sid);return;}
            // Server authorization precedes the actual commit; journal before mutation.
            report(t,j,"installing");
            j.put("phase","installing").put("session",sid).put("install_deadline",installDeadline).put("install_elapsed_deadline",elapsedDeadline);save(c,j);
            if(!idle(c)||SystemClock.elapsedRealtime()>=elapsedDeadline){pi.abandonSession(sid);finish(c,j,"failed","PDA_NOT_IDLE_OR_EXPIRED",null);return;}
            Intent callback=new Intent(c,RemoteApkResultReceiver.class).setAction("vn.supra.pdalauncher.APK_RESULT")
                .setData(Uri.parse("supra-apk-result:"+j.getString("job_id")));
            int pf=PendingIntent.FLAG_UPDATE_CURRENT;
            if(Build.VERSION.SDK_INT>=31)pf|=PendingIntent.FLAG_MUTABLE;
            PendingIntent pending=PendingIntent.getBroadcast(c,sid,callback,pf);
            session.commit(pending.getIntentSender());
        }catch(Exception e){
            try{pi.abandonSession(sid);}catch(Exception ignored){}
            if("installing".equals(j.optString("phase")))finish(c,j,"failed","INSTALL_COMMIT_FAILED",null);
            else throw e;
        }
    }
    static synchronized void onResult(Context c,Intent event){
        try{
            JSONObject j=read(c);if(j==null||terminal(j.optString("phase"))||
                !"vn.supra.pdalauncher.APK_RESULT".equals(event.getAction())||event.getData()==null||
                !j.getString("job_id").equals(event.getData().getSchemeSpecificPart())||
                (!removal(j)&&j.optInt("session",-1)!=event.getIntExtra(PackageInstaller.EXTRA_SESSION_ID,-2)))return;
            if(removal(j)){
                String pkg=event.getStringExtra(PackageInstaller.EXTRA_PACKAGE_NAME);
                if(pkg!=null&&!pkg.equals(j.optString("package_name")))return;
            }
            int status=event.getIntExtra(PackageInstaller.EXTRA_STATUS,PackageInstaller.STATUS_FAILURE);
            if(status==PackageInstaller.STATUS_PENDING_USER_ACTION){
                Intent next=event.getParcelableExtra(Intent.EXTRA_INTENT);
                if(next==null){finish(c,j,"failed","CONFIRMATION_MISSING",null);}
                else{
                    ResolveInfo resolved=c.getPackageManager().resolveActivity(next,0);
                    if(resolved==null||resolved.activityInfo==null||resolved.activityInfo.applicationInfo==null||
                        (resolved.activityInfo.applicationInfo.flags&(ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))==0){
                        finish(c,j,"failed","CONFIRMATION_UNTRUSTED",null);
                    }else{
                        confirmationOfferUntil=j.optLong("install_elapsed_deadline",0);
                        confirmation=next;confirmationJob=j.getString("job_id");confirmationPackage=resolved.activityInfo.packageName;
                        confirmationClass=resolved.activityInfo.name;j.put("phase","awaiting_confirmation");save(c,j);
                    }
                }
            }else if(status==PackageInstaller.STATUS_SUCCESS){j.put("phase","verify");save(c,j);}
            else finish(c,j,status==PackageInstaller.STATUS_FAILURE_ABORTED?"declined":"failed","INSTALL_STATUS_"+Math.max(0,status),null);
            ManagedSync.invalidate(c);
        }catch(Exception ignored){LauncherDiagnostics.recordOperationalEvent(c,"remote_apk","callback_invalid");}
    }
    static synchronized void showConfirmation(Activity c){
        if(confirmation==null||c.isFinishing()||c.isDestroyed()||!idle(c))return;
        try{
            JSONObject j=read(c);if(j==null||!confirmationJob.equals(j.optString("job_id"))||!"awaiting_confirmation".equals(j.optString("phase")))return;
            long now=SystemClock.elapsedRealtime();
            if(!withinDeadline(now,confirmationOfferUntil)){
                try{c.getPackageManager().getPackageInstaller().abandonSession(j.optInt("session",-1));}catch(Exception ignored){}
                confirmation=null;confirmationUntil=0;finish(c,j,"failed","CONFIRMATION_EXPIRED",null);ManagedSync.invalidate(c);return;
            }
            if(removal(j)){
                try{verifyRemoval(c,j);}catch(Exception changed){finish(c,j,"failed","APK_REMOVE_IDENTITY_CHANGED",null);confirmation=null;ManagedSync.invalidate(c);return;}
            }
            Intent next=confirmation;confirmation=null;confirmationUntil=Math.min(confirmationOfferUntil,now+180000L);
            try{c.startActivity(next);}catch(RuntimeException e){finish(c,j,"failed","CONFIRMATION_UNAVAILABLE",null);ManagedSync.invalidate(c);}
        }catch(Exception ignored){}
    }
    static boolean withinDeadline(long now,long deadline){return now>=0&&deadline>now;}
    static synchronized boolean confirmationAllowed(Context c,String pkg,String cls){
        return withinDeadline(SystemClock.elapsedRealtime(),confirmationUntil)&&idle(c)&&pkg.equals(confirmationPackage)&&cls.equals(confirmationClass);
    }
}
