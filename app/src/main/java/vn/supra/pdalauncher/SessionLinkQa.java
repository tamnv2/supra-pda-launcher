package vn.supra.pdalauncher;

import android.content.*;
import android.content.pm.*;
import android.net.Uri;
import android.os.Bundle;
import org.json.JSONObject;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** QA-only Active SSO. Uses existing authenticated relay sync/borrow events;
 * never opens/unlocks the QA app, and never sends a credential by broadcast. */
final class SessionLinkQa {
    static final String PACKAGE="vn.supra.sessionlinktest";
    private static final String AUTHORITY=PACKAGE+".sessionlink.qa";
    private static final Uri URI=Uri.parse("content://"+AUTHORITY);
    private static final ExecutorService IO=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"pda-session-link-qa");t.setDaemon(true);return t;});
    private static final AtomicReference<Runnable> REMOTE=new AtomicReference<>();
    private static final AtomicBoolean LOCAL=new AtomicBoolean(),RUNNING=new AtomicBoolean();
    private static final AtomicBoolean ALLOWED=new AtomicBoolean(false);
    private static String deniedLoan="";
    private static long deniedUntil=0;
    interface Transport{JSONObject call(String operation,JSONObject body)throws Exception;}
    private SessionLinkQa(){}
    private static boolean configured(){return BuildConfig.SESSION_LINK_QA_CERT.matches("[a-f0-9]{64}");}
    static boolean trustedPackage(Context c){
        if(!configured()||android.os.Build.VERSION.SDK_INT<29)return false;
        try{
            PackageInfo info=c.getPackageManager().getPackageInfo(PACKAGE,PackageManager.GET_SIGNING_CERTIFICATES);
            return BuildConfig.SESSION_LINK_QA_CERT.equals(ManagedApps.cert(info));
        }catch(Exception e){return false;}
    }
    private static Bundle qa(Context c,String method,Bundle value){
        if(!trustedPackage(c))return null;
        try{
            ProviderInfo provider=c.getPackageManager().resolveContentProvider(AUTHORITY,0);
            if(provider==null||!PACKAGE.equals(provider.packageName))return null;
            return c.getContentResolver().call(URI,method,null,value);
        }catch(Exception e){return null;}
    }
    static Bundle loan(Context c){
        Bundle b=new Bundle();
        synchronized(OfflineSessionJournal.class){
            try{
                boolean enrolled=OfflineSessionJournal.enrolled(c);
                b.putBoolean("managed",enrolled||OfflineSessionJournal.reapprovalPending(c));
                b.putBoolean("retired",OwnerMaintenance.handedOver(c)&&!EnterprisePolicy.ownerPresentVerified(c));
                if(!enrolled)return b;
                JSONObject j=OfflineSessionJournal.syncState(c);OfflineSessionState state=OfflineSessionJournal.current(c);
                boolean active=state.active()&&!j.optBoolean("conflict")&&!j.has("return_ack")&&!j.has("discard_ack")
                    &&!OfflineSessionJournal.maintenanceLocked(c)&&!OfflineSessionJournal.reapprovalPending(c);
                b.putBoolean("active",active);b.putBoolean("verified",active&&j.getJSONArray("pending").length()==0);
                if(active){b.putString("loan_id",state.session);b.putString("employee_code",state.employee);b.putLong("loan_rev",j.getLong("loan_rev"));}
            }catch(Exception e){b.clear();b.putBoolean("managed",true);b.putBoolean("active",false);}
        }
        return b;
    }
    // Bind the local app session to the authoritative loan AND its employee.
    // Employee code is an identifier, not an authentication credential.
    static boolean matchesLocalLoan(Bundle loan,Bundle link){
        return loan!=null&&link!=null&&loan.getBoolean("active")&&loan.getBoolean("verified")&&
            loan.getLong("loan_rev",-1)==link.getLong("loan_rev",-2)&&!loan.getString("loan_id","").isEmpty()&&
            loan.getString("loan_id","").equals(link.getString("loan_id",""))&&
            !loan.getString("employee_code","").isEmpty()&&
            loan.getString("employee_code","").equalsIgnoreCase(link.getString("employee_code",""));
    }
    private static boolean matches(Bundle loan,Bundle link){return matchesLocalLoan(loan,link);}
    private static boolean matches(Bundle loan,JSONObject link){
        return link!=null&&loan.getBoolean("active")&&loan.getBoolean("verified")&&
            loan.getLong("loan_rev",-1)==link.optLong("loan_rev",-2)&&loan.getString("loan_id","").equals(link.optString("loan_id"));
    }
    private static boolean exact(Bundle local,JSONObject remote){
        return local!=null&&remote!=null&&local.getString("grant_id","").equals(remote.optString("grant_id"))&&
            local.getString("loan_id","").equals(remote.optString("loan_id"))&&local.getLong("generation",-1)==remote.optLong("generation",-2);
    }
    private static JSONObject base(Bundle loan)throws Exception{
        return new JSONObject().put("loan_id",loan.getString("loan_id")).put("loan_rev",loan.getLong("loan_rev"))
            .put("package_name",PACKAGE).put("cert_hash",BuildConfig.SESSION_LINK_QA_CERT);
    }
    private static JSONObject stopBody(JSONObject link)throws Exception{
        return new JSONObject().put("grant_id",link.getString("grant_id")).put("loan_id",link.getString("loan_id")).put("generation",link.getLong("generation"));
    }
    private static Bundle grantBundle(JSONObject grant)throws Exception{
        Bundle b=new Bundle();
        for(String key:new String[]{"loan_id","grant_id","employee_code","device_id","firebase_custom_token"})b.putString(key,grant.getString(key));
        b.putLong("loan_rev",grant.getLong("loan_rev"));b.putLong("generation",grant.getLong("generation"));return b;
    }
    private static void localReconcile(Context c){
        Bundle state=qa(c,"state",null);
        if(state==null||state.getString("grant_id","").isEmpty())return;
        if(!matches(loan(c),state))qa(c,"end",state);
    }
    static void localChanged(Context context){
        if(!configured()||!ALLOWED.get())return;Context c=context.getApplicationContext();
        LOCAL.set(true);drain(c);
    }
    static void accept(Context context,JSONObject server,Transport transport){
        if(!configured())return;Context c=context.getApplicationContext();
        boolean allowed=server!=null&&server.optBoolean("session_link_allowed",false);
        ALLOWED.set(allowed);
        if(!allowed){REMOTE.set(()->endLocal(c));drain(c);return;}
        JSONObject view=server.optJSONObject("session_link_qa");
        REMOTE.set(()->reconcile(c,view,transport));drain(c);
    }
    static void revoke(Context context){
        ALLOWED.set(false);LOCAL.set(false);
        if(!configured())return;
        Context c=context.getApplicationContext();
        REMOTE.set(()->endLocal(c));drain(c);
    }
    private static void endLocal(Context c){
        if(!trustedPackage(c))return;
        Bundle state=qa(c,"state",null);
        if(state!=null&&!state.getString("grant_id","").isEmpty())qa(c,"end",state);
    }
    private static void drain(Context c){
        if(!RUNNING.compareAndSet(false,true))return;
        IO.execute(()->{
            try{
                for(;;){
                    boolean local=LOCAL.getAndSet(false);Runnable remote=REMOTE.getAndSet(null);
                    if(!local&&remote==null)break;
                    if(local)localReconcile(c);
                    if(remote!=null)remote.run();
                }
            }finally{RUNNING.set(false);if(LOCAL.get()||REMOTE.get()!=null)drain(c);}
        });
    }
    private static void reconcile(Context c,JSONObject view,Transport t){
        if(!trustedPackage(c))return;
        if(!ALLOWED.get()){endLocal(c);return;}
        Bundle loan=loan(c),state=qa(c,"state",null);
        if(state==null)return; // OS may suspend the package; do not lift suspension.
        if(!matches(loan,state)&&!state.getString("grant_id","").isEmpty())qa(c,"end",state);
        if(!loan.getBoolean("verified"))return; // Never authenticate provisional offline borrow.
        String id=loan.getString("loan_id","");
        if(id.equals(deniedLoan)&&android.os.SystemClock.elapsedRealtime()<deniedUntil)return;
        try{
            if(view!=null&&!matches(loan,view))view=null;
            if(view==null&&matches(loan,state))view=t.call("session-link-status",new JSONObject());
            if(view!=null&&matches(loan,view)){
                String remote=view.optString("state");
                if("ENDED".equals(remote)||"SUPPRESSED".equals(remote)){
                    if(exact(state,view))qa(c,"end",state);return;
                }
                if("CLAIMED".equals(remote)||"LINKED".equals(remote)){
                    if(!exact(state,view)){
                        // Lost token delivery/OS blocked after claim. Never
                        // consume a second grant or claim the login succeeded.
                        t.call("session-link-stop",stopBody(view));return;
                    }
                    String local=state.getString("state","");
                    if("LINKED".equals(local)&&"CLAIMED".equals(remote)){
                        t.call("session-link-ack",base(loan).put("grant_id",view.getString("grant_id")).put("generation",view.getLong("generation")));
                    }else if("FAILED".equals(local)||"SUPPRESSED".equals(local)||"ENDED".equals(local)){
                        t.call("session-link-stop",stopBody(view));
                    }
                    return;
                }
            }
            if(matches(loan,state)&&!"NONE".equals(state.getString("state","NONE")))return;
            JSONObject prepare=t.call("session-link-prepare",base(loan));
            if(!matches(loan,prepare)||!"PREPARED".equals(prepare.optString("state"))||!matches(loan(c),prepare)||qa(c,"state",null)==null)return;
            JSONObject grant=t.call("session-link-consume",base(loan).put("grant_id",prepare.getString("grant_id")));
            if(!matches(loan,grant)||!prepare.getString("grant_id").equals(grant.optString("grant_id"))||
                !"CLAIMED".equals(grant.optString("state"))||grant.optLong("generation",0)<=0||
                !loan.getString("employee_code","").equalsIgnoreCase(grant.optString("employee_code"))){
                if(matches(loan,grant)&&grant.optLong("generation",0)>0)t.call("session-link-stop",stopBody(grant));return;
            }
            if(!matches(loan(c),grant)){t.call("session-link-stop",stopBody(grant));return;}
            Bundle response=qa(c,"start",grantBundle(grant));
            String accepted=response==null?"":response.getString("state","");
            if(!"PENDING".equals(accepted)&&!"LINKED".equals(accepted))t.call("session-link-stop",stopBody(grant));
        }catch(ManagedRelay.Rejected e){
            // No QA grant or duplicate/denied loan: bounded cooldown on existing ticks.
            deniedLoan=id;deniedUntil=android.os.SystemClock.elapsedRealtime()+60_000L;
        }catch(Exception e){
            deniedLoan=id;deniedUntil=android.os.SystemClock.elapsedRealtime()+30_000L;
        }
    }
}
