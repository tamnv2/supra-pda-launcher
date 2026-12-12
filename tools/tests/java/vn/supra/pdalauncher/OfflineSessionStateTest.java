package vn.supra.pdalauncher;

import javax.crypto.spec.SecretKeySpec;

public final class OfflineSessionStateTest {
    public static void main(String[] args) throws Exception {
        byte[] bytes=new byte[32];
        for(int i=0;i<bytes.length;i++)bytes[i]=(byte)i;
        SecretKeySpec key=new SecretKeySpec(bytes,"HmacSHA256");
        String device="a".repeat(64);
        OfflineSessionState s=OfflineSessionState.empty(device).request("NV001",100);
        String otp=OfflineUnlockCode.response(key,device,s.challenge,s.employee);
        String invalid=otp.equals("00000000")?"11111111":"00000000";
        s=s.verify(key,invalid,101).request("NV002",102);
        if(s.failures!=1)throw new AssertionError("Regenerating challenge resets rate limit");
        s=s.verify(key,"bad",103).verify(key,"bad",104);
        if(s.failures!=3 || s.blockedUntil!=300104L)throw new AssertionError("Missing lockout");
        s=s.request("NV001",105);
        if(s.failures!=3 || !s.employee.equals("NV002"))throw new AssertionError("Lockout bypass");
        s=s.observe(10);
        if(s.blockedUntil!=300010L)throw new AssertionError("Reboot did not preserve lockout");
        s=s.request("NV001",300010);
        otp=OfflineUnlockCode.response(key,device,s.challenge,s.employee);
        s=s.verify(key,otp,300011);
        if(!s.active()||!s.challenge.isEmpty()||s.failures!=0)throw new AssertionError("Not consumed");
        String session=s.session;
        if(!s.request("NV002",4000000).session.equals(session))throw new AssertionError("Active session replaced");
        if(!s.returned("other",4000001).active())throw new AssertionError("Wrong session returned");
        s=s.returned(session,4000002);
        if(s.active()||!s.employee.isEmpty())throw new AssertionError("Return failed");
        if(s.verify(key,otp,4000003).active())throw new AssertionError("Replay after return");
        System.out.println("Offline session state PASS");
    }
}
