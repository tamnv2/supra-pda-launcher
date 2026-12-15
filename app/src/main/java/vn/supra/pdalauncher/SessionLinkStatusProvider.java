package vn.supra.pdalauncher;

import android.content.*;
import android.database.Cursor;
import android.net.Uri;
import android.os.Binder;
import android.os.Bundle;

/** Only the explicitly pinned QA package can inspect its local loan or hint sync. */
public final class SessionLinkStatusProvider extends ContentProvider {
    @Override public boolean onCreate(){return true;}
    @Override public Bundle call(String method,String arg,Bundle extras){
        Context c=getContext();
        if(c==null||!SessionLinkQa.PACKAGE.equals(getCallingPackage())||!SessionLinkQa.trustedPackage(c))throw new SecurityException("QA caller not trusted");
        try{if(c.getPackageManager().getPackageInfo(SessionLinkQa.PACKAGE,0).applicationInfo.uid!=Binder.getCallingUid())throw new SecurityException("QA UID mismatch");}
        catch(android.content.pm.PackageManager.NameNotFoundException e){throw new SecurityException("QA app missing");}
        long identity=Binder.clearCallingIdentity();
        try{
            if("loan".equals(method))return SessionLinkQa.loan(c);
            if("changed".equals(method)){ManagedSync.invalidate(c);return new Bundle();}
            throw new SecurityException("Unsupported operation");
        }finally{Binder.restoreCallingIdentity(identity);}
    }
    @Override public Cursor query(Uri u,String[] p,String s,String[] a,String o){throw new SecurityException();}
    @Override public String getType(Uri u){return null;}
    @Override public Uri insert(Uri u,ContentValues v){throw new SecurityException();}
    @Override public int update(Uri u,ContentValues v,String s,String[] a){throw new SecurityException();}
    @Override public int delete(Uri u,String s,String[] a){throw new SecurityException();}
}
