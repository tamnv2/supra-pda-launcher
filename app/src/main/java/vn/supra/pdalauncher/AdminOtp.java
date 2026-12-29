package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyProtection;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** Fleet TOTP, with a device-bound, single-use, clock-independent recovery
 * challenge. Never widen time acceptance to compensate for an unknown clock. */
final class AdminOtp {
    private static final String ALIAS="supra_admin_otp_";
    private static final long STEP=30_000L,LOCK=300_000L,MAX_ANCHOR=7*24*60*60_000L;
    private AdminOtp(){}
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences("managed_admin_otp",Context.MODE_PRIVATE);}
    private static int boot(Context c){return Settings.Global.getInt(c.getContentResolver(),Settings.Global.BOOT_COUNT,-1);}
    static long version(Context c){return prefs(c).getLong("version",0);}
    private static KeyStore ks()throws Exception{KeyStore k=KeyStore.getInstance("AndroidKeyStore");k.load(null);return k;}
    private static SecretKey key(Context c)throws Exception{
        SecretKey k=(SecretKey)ks().getKey(ALIAS+version(c),null);
        if(k==null)throw new IllegalStateException("OTP key missing");return k;
    }
    static SecretKey loadKeyForVerifier(Context c)throws Exception{return key(c);}
    static boolean available(Context c){return version(c)>0||DeviceOtpV21.available(c);}
    static synchronized void clearForDeletion(Context c)throws Exception{
        long old=version(c);
        if(old>0)ks().deleteEntry(ALIAS+old);
        UnifiedOtpVerifier.clearForDeletion(c);
        if(!prefs(c).edit().clear().commit())throw new IllegalStateException("OTP cleanup failed");
    }
    static synchronized void observe(Context c,org.json.JSONObject remote)throws Exception{
        SharedPreferences p=prefs(c);long next=remote.optLong("fleet_version",0),old=version(c);
        if(next<old)throw new IllegalStateException("Stale OTP version");
        if(next>old){
            byte[] secret=ManagedApps.unhex(remote.getString("fleet_secret"));
            try{
                KeyStore k=ks();
                k.setEntry(ALIAS+next,new KeyStore.SecretKeyEntry(new SecretKeySpec(secret,"HmacSHA256")),
                    new KeyProtection.Builder(KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY)
                    .setDigests(KeyProperties.DIGEST_SHA256).build());
                if(!p.edit().putLong("version",next).remove("last_step").remove("challenge").remove("used_challenges").commit())
                    throw new IllegalStateException("OTP persist failed");
                if(old>0)try{k.deleteEntry(ALIAS+old);}catch(Exception ignored){}
            }finally{java.util.Arrays.fill(secret,(byte)0);}
        }
        long epoch=remote.optLong("server_now_ms",0);
        int boot=boot(c);
        if(epoch>=1704067200000L&&epoch<=4102444800000L&&boot>=0)
            if(!p.edit().putLong("anchor",epoch).putLong("anchor_elapsed",SystemClock.elapsedRealtime())
                .putInt("anchor_boot",boot).commit())throw new IllegalStateException("Clock anchor persist failed");
    }
    static Long trustedTimeMs(Context c){
        SharedPreferences p=prefs(c);int b=boot(c);
        long delta=SystemClock.elapsedRealtime()-p.getLong("anchor_elapsed",-1);
        long epoch=p.getLong("anchor",0);
        if(b<0||p.getInt("anchor_boot",-2)!=b||epoch<=0||delta<0||delta>MAX_ANCHOR)return null;
        return epoch+delta;
    }
    static boolean clockUntrusted(Context c){
        return UnifiedOtpVerifier.isClockUntrusted(c);
    }
    static synchronized String recoveryChallenge(Context c)throws Exception{
        if(DeviceOtpV21.available(c))return DeviceOtpV21.recoveryChallenge(c);
        return challenge(c);
    }
    private static byte[] mac(SecretKey key,byte[] message)throws Exception{
        Mac m=Mac.getInstance("HmacSHA256");m.init(key);return m.doFinal(message);
    }
    static String totp(SecretKey key,long step)throws Exception{
        byte[] h=mac(key,ByteBuffer.allocate(8).putLong(step).array());
        int o=h[h.length-1]&15;
        int code=((h[o]&127)<<24)|((h[o+1]&255)<<16)|((h[o+2]&255)<<8)|(h[o+3]&255);
        return String.format(Locale.ROOT,"%06d",code%1_000_000);
    }
    // Derive a separate SHA1-compatible seed without exporting the Keystore
    // fleet/recovery key, including on already-enrolled devices.
    static String authenticatorTotp(SecretKey fleet,long step)throws Exception{
        byte[] seed=mac(fleet,"SUPRA-PDA-AUTHENTICATOR-FLEET-V1".getBytes(StandardCharsets.US_ASCII));
        try{
            Mac m=Mac.getInstance("HmacSHA1");m.init(new SecretKeySpec(seed,"HmacSHA1"));
            byte[] h=m.doFinal(ByteBuffer.allocate(8).putLong(step).array());
            int o=h[h.length-1]&15;
            int code=((h[o]&127)<<24)|((h[o+1]&255)<<16)|((h[o+2]&255)<<8)|(h[o+3]&255);
            return String.format(Locale.ROOT,"%06d",code%1_000_000);
        }finally{java.util.Arrays.fill(seed,(byte)0);}
    }
    static String recovery(SecretKey key,String device,String challenge)throws Exception{
        byte[] h=mac(key,("SUPRA-PDA-ADMIN-RECOVERY-V2\n"+device+"\n"+challenge).getBytes(StandardCharsets.US_ASCII));
        long n=0;for(int i=0;i<8;i++)n=(n*256+(h[i]&255))%1_000_000L;
        return String.format(Locale.ROOT,"%06d",n);
    }
    private static boolean same(String a,String b){
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.US_ASCII),b.getBytes(StandardCharsets.US_ASCII));
    }
    static synchronized String challenge(Context c)throws Exception{
        SharedPreferences p=prefs(c);String current=p.getString("challenge","");long elapsed=SystemClock.elapsedRealtime();
        if(current.matches("[0-9]{4}")&&p.getInt("challenge_boot",-2)==boot(c)&&elapsed>=p.getLong("challenge_elapsed",-1)&&elapsed-p.getLong("challenge_elapsed",-1)<=LOCK)return current;
        java.util.BitSet used=java.util.BitSet.valueOf(android.util.Base64.decode(p.getString("used_challenges",""),android.util.Base64.NO_WRAP));
        if(used.cardinality()>=10000)throw new IllegalStateException("Recovery codes exhausted; rotate fleet key");
        int start=new java.security.SecureRandom().nextInt(10000),index=used.nextClearBit(start);if(index>=10000)index=used.nextClearBit(0);used.set(index);
        String n=String.format(Locale.ROOT,"%04d",index);
        if(!p.edit().putString("used_challenges",android.util.Base64.encodeToString(used.toByteArray(),android.util.Base64.NO_WRAP)).commit())throw new IllegalStateException("Recovery nonce persist failed");
        if(!p.edit().putString("challenge",n).putLong("challenge_elapsed",SystemClock.elapsedRealtime())
            .putInt("challenge_boot",boot(c)).commit())throw new IllegalStateException("Challenge persist failed");
        return n;
    }
    static synchronized boolean verify(Context c,String supplied)throws Exception{return verify(c,supplied,false);}
    static synchronized boolean verify(Context c,String supplied,boolean recoveryMode)throws Exception{
        UnifiedOtpVerifier.Result res=UnifiedOtpVerifier.verify(
            c,UnifiedOtpVerifier.Purpose.ADMIN,supplied,recoveryMode,"","","");
        return res.valid;
    }
}
