package vn.supra.pdalauncher;

public final class OfflineUnlockCodeTest {
    public static void main(String[] args) throws Exception {
        byte[] key = new byte[32];
        for (int i=0;i<key.length;i++) key[i]=(byte)i;
        String device = "a".repeat(64), challenge = "0123456789012345";
        String expected = "00370867";
        if (!expected.equals(OfflineUnlockCode.response(key,device,challenge,"NV001")))
            throw new AssertionError("Cross-language test vector mismatch");
        if (!OfflineUnlockCode.matches(key,device,challenge,"NV001",expected))
            throw new AssertionError("Valid code rejected");
        if (OfflineUnlockCode.matches(key,"b".repeat(64),challenge,"NV001",expected) ||
            OfflineUnlockCode.matches(key,device,challenge,"NV002",expected) ||
            OfflineUnlockCode.matches(key,device,"1123456789012345","NV001",expected) ||
            OfflineUnlockCode.matches(key,device,challenge,"NV001","bad"))
            throw new AssertionError("Incorrect code accepted");
        for (int i=0;i<100;i++) if (!OfflineUnlockCode.newChallenge().matches("[0-9]{16}"))
            throw new AssertionError("Malformed challenge");
        System.out.println("OfflineUnlockCode test vector PASS");
    }
}
