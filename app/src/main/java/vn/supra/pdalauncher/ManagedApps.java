package vn.supra.pdalauncher;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.os.Build;
import org.json.JSONArray;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** Only a policy bound to the currently installed signing identity can grant access. */
final class ManagedApps {
    private ManagedApps(){}
    static String hex(byte[] bytes){
        char[] out=new char[bytes.length*2], digits="0123456789abcdef".toCharArray();
        for(int i=0;i<bytes.length;i++){int n=bytes[i]&255;out[i*2]=digits[n>>>4];out[i*2+1]=digits[n&15];}
        return new String(out);
    }
    static byte[] unhex(String value){
        if(value==null||!value.matches("[0-9a-f]{64}"))throw new IllegalArgumentException("Invalid key");
        byte[] out=new byte[32];
        for(int i=0;i<out.length;i++)out[i]=(byte)Integer.parseInt(value.substring(i*2,i*2+2),16);
        return out;
    }
    static String hash(byte[] b)throws Exception{return hex(MessageDigest.getInstance("SHA-256").digest(b));}
    static String cert(PackageInfo info)throws Exception{
        Signature[] signers=Build.VERSION.SDK_INT>=28?
            (info.signingInfo==null?null:info.signingInfo.getApkContentsSigners()):info.signatures;
        if(signers==null||signers.length==0)signers=info.signatures;
        if(signers==null||signers.length==0)throw new IllegalStateException("Missing signer");
        List<String> hashes=new ArrayList<>();
        for(Signature s:signers)hashes.add(hash(s.toByteArray()));
        Collections.sort(hashes);
        return hashes.size()==1?hashes.get(0):hash(String.join(":",hashes).getBytes(StandardCharsets.US_ASCII));
    }
    static JSONArray snapshot(Context c)throws Exception{
        PackageManager pm=c.getPackageManager();
        List<ResolveInfo> apps=AndroidAppState.visibleApps(c);
        TreeMap<String,JSONObject> result=new TreeMap<>();
        for(ResolveInfo app:apps){
            if(app.activityInfo==null||!AndroidAppState.activityEnabled(c,app.activityInfo))continue;
            String pkg=app.activityInfo.packageName;
            if(pkg.equals(c.getPackageName())||result.containsKey(pkg))continue;
            try{
                PackageInfo info=pm.getPackageInfo(pkg,Build.VERSION.SDK_INT>=28?PackageManager.GET_SIGNING_CERTIFICATES:PackageManager.GET_SIGNATURES);
                long version=Build.VERSION.SDK_INT>=28?info.getLongVersionCode():info.versionCode;
                String label=String.valueOf(app.loadLabel(pm));
                result.put(pkg,new JSONObject().put("package_name",pkg).put("cert_hash",cert(info))
                    .put("label",label.substring(0,Math.min(label.length(),200))).put("version_code",version));
            }catch(PackageManager.NameNotFoundException ignored){}
        }
        return new JSONArray(result.values());
    }
    static boolean defaultBusinessApp(String pkg,String cert){
        return ("com.supra.fulfillment.prod".equals(pkg)&&"91dc66cfe45d1bd8713a29601ccd72c37a089a009505783c42ea8f90ed8dd03c".equals(cert))
            ||("com.ov.sft_rural.prod".equals(pkg)&&"0c0fba12123f6f1b4974336050c6820902cd7dd61fc358ae825b16a4c023a509".equals(cert))
            ||("cd.cc.supra.inventory.beta".equals(pkg)&&"cd428e9a816eb5ba2f10d4ef4d1d415a3d04cdc2f88362be7a316290c3a3992b".equals(cert))
            // AndroidAppState accepts this package only when it is an OEM system app.
            ||("com.android.settings".equals(pkg)&&cert!=null&&cert.matches("[0-9a-f]{64}"));
    }
    static boolean defaultInstalled(Context c,String pkg){
        if(!AndroidAppState.hasEnabledLauncher(c,pkg))return false;
        try{
            PackageInfo info=c.getPackageManager().getPackageInfo(pkg,Build.VERSION.SDK_INT>=28?PackageManager.GET_SIGNING_CERTIFICATES:PackageManager.GET_SIGNATURES);
            return defaultBusinessApp(pkg,cert(info));
        }catch(Exception e){return false;}
    }
    static Set<String> approved(String device,JSONArray policy,JSONArray apps)throws Exception{
        Map<String,Boolean> global=new HashMap<>(),local=new HashMap<>();
        for(int i=0;i<policy.length();i++){
            JSONObject p=policy.getJSONObject(i);String scope=p.getString("device_key");
            String pkg=p.getString("package_name"),cert=p.getString("cert_hash");
            int allow=p.getInt("allowed");
            if((!scope.isEmpty()&&!scope.equals(device))||!cert.matches("[0-9a-f]{64}")||(allow!=0&&allow!=1))
                throw new IllegalArgumentException("Invalid policy");
            Map<String,Boolean> map=scope.isEmpty()?global:local;
            if(map.put(pkg+":"+cert,allow==1)!=null)throw new IllegalArgumentException("Duplicate policy");
        }
        Set<String> out=new HashSet<>();
        for(int i=0;i<apps.length();i++){
            JSONObject a=apps.getJSONObject(i);
            String pkg=a.getString("package_name"),id=pkg+":"+a.getString("cert_hash");
            if(Boolean.TRUE.equals(local.containsKey(id)?local.get(id):global.containsKey(id)?global.get(id):defaultBusinessApp(pkg,a.getString("cert_hash"))))out.add(id);
        }
        return out;
    }
    static boolean stillMatches(Context c,String pkg,Set<String> approved){
        if(!AndroidAppState.hasEnabledLauncher(c,pkg))return false;
        try{
            PackageInfo info=c.getPackageManager().getPackageInfo(pkg,Build.VERSION.SDK_INT>=28?
                PackageManager.GET_SIGNING_CERTIFICATES:PackageManager.GET_SIGNATURES);
            return approved.contains(pkg+":"+cert(info));
        }catch(Exception e){return false;}
    }
}
