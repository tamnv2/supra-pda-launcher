package vn.supra.pdalauncher;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.security.KeyStore;
import java.nio.charset.StandardCharsets;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Device-local authenticated encryption for the separate relay credential. */
final class ManagedCredential {
    private static final String ALIAS="supra_pda_relay_aes_v1";
    private static final String PREF="managed_relay_credential";
    private ManagedCredential(){}
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences(PREF,Context.MODE_PRIVATE);}
    private static SecretKey key(boolean create) throws Exception {
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);
        SecretKey k=(SecretKey)ks.getKey(ALIAS,null);
        if(k==null&&create){
            KeyGenerator g=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            g.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).build());
            k=g.generateKey();
        }
        if(k==null)throw new IllegalStateException("Missing credential key");
        return k;
    }
    static synchronized void clearForDeletion(Context c)throws Exception{
        if(!prefs(c).edit().clear().commit())throw new IllegalStateException("Credential cleanup failed");
        KeyStore ks=KeyStore.getInstance("AndroidKeyStore");ks.load(null);ks.deleteEntry(ALIAS);
    }
    static synchronized void store(Context c,String device,String token) throws Exception {
        if(!device.matches("[0-9a-f]{64}")||!token.matches("[0-9a-f]{64}"))throw new IllegalArgumentException();
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(device.getBytes(StandardCharsets.US_ASCII));
        byte[] raw=cipher.doFinal(token.getBytes(StandardCharsets.US_ASCII));
        if(!prefs(c).edit().putString("device",device)
            .putString("iv",Base64.encodeToString(cipher.getIV(),Base64.NO_WRAP))
            .putString("cipher",Base64.encodeToString(raw,Base64.NO_WRAP)).commit())
            throw new IllegalStateException("Credential persist failed");
    }
    static synchronized void storeDirectory(Context c,String device,org.json.JSONArray codes) throws Exception {
        if(!device.matches("[0-9a-f]{64}")||codes.length()>10000)throw new IllegalArgumentException("Invalid directory");
        java.util.Set<String> seen=new java.util.HashSet<>();
        for(int i=0;i<codes.length();i++){
            String code=codes.getString(i);
            if(!code.matches("[A-Za-z0-9._-]{1,64}")||!seen.add(code.toLowerCase(java.util.Locale.ROOT)))
                throw new IllegalArgumentException("Invalid employee directory");
        }
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,key(true));
        cipher.updateAAD(("directory:"+device).getBytes(StandardCharsets.US_ASCII));
        byte[] raw=cipher.doFinal(codes.toString().getBytes(StandardCharsets.UTF_8));
        if(!prefs(c).edit().putString("directory_device",device)
            .putString("directory_iv",Base64.encodeToString(cipher.getIV(),Base64.NO_WRAP))
            .putString("directory_cipher",Base64.encodeToString(raw,Base64.NO_WRAP)).commit())
            throw new IllegalStateException("Directory persist failed");
    }
    static synchronized String localEmployee(Context c,String device,String requested) throws Exception {
        SharedPreferences p=prefs(c);
        if(!device.equals(p.getString("directory_device","")))throw new IllegalStateException("Employee directory not synchronized");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.decode(p.getString("directory_iv",""),Base64.NO_WRAP)));
        cipher.updateAAD(("directory:"+device).getBytes(StandardCharsets.US_ASCII));
        byte[] raw=cipher.doFinal(Base64.decode(p.getString("directory_cipher",""),Base64.NO_WRAP));
        try{
            org.json.JSONArray codes=new org.json.JSONArray(new String(raw,StandardCharsets.UTF_8));
            for(int i=0;i<codes.length();i++){
                String code=codes.getString(i);if(code.equalsIgnoreCase(requested))return code;
            }
            return null;
        }finally{java.util.Arrays.fill(raw,(byte)0);}
    }
    static synchronized String load(Context c,String device) throws Exception {
        SharedPreferences p=prefs(c);
        if(!device.equals(p.getString("device","")))throw new IllegalStateException("Credential identity mismatch");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.decode(p.getString("iv",""),Base64.NO_WRAP)));
        cipher.updateAAD(device.getBytes(StandardCharsets.US_ASCII));
        byte[] raw=cipher.doFinal(Base64.decode(p.getString("cipher",""),Base64.NO_WRAP));
        try {
            String token=new String(raw,StandardCharsets.US_ASCII);
            if(!token.matches("[0-9a-f]{64}"))throw new IllegalStateException("Invalid credential");
            return token;
        } finally {java.util.Arrays.fill(raw,(byte)0);}
    }
}
