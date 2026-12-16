package vn.supra.pdalauncher;

import android.os.Bundle;
import org.junit.Test;
import static org.junit.Assert.*;

/** Pure loan-identity regression for the five owner-selected existing codes.
 * Does not create accounts, use live tokens, bypass QA scope or write business data. */
public class SessionLinkExistingEmployeeTest {
    private Bundle fixture(String employee, String loanId, long revision, boolean active, boolean verified) {
        Bundle b=new Bundle();
        b.putString("employee_code",employee);
        b.putString("loan_id",loanId);
        b.putLong("loan_rev",revision);
        b.putBoolean("active",active);
        b.putBoolean("verified",verified);
        return b;
    }
    @Test public void existingEmployeeCodesAndSwitchFence(){
        String[] codes={"100","200","300","400","500"};
        for(int i=0;i<codes.length;i++){
            Bundle loan=fixture(codes[i],"loan-"+i,i+1,true,true);
            assertTrue(SessionLinkQa.matchesLocalLoan(loan,new Bundle(loan)));
            for(String other:codes) if(!codes[i].equals(other))
                assertFalse(SessionLinkQa.matchesLocalLoan(loan,fixture(other,"loan-"+i,i+1,true,true)));
            assertFalse(SessionLinkQa.matchesLocalLoan(fixture(codes[i],"loan-"+i,i+1,false,true),loan));
            assertFalse(SessionLinkQa.matchesLocalLoan(fixture(codes[i],"loan-"+i,i+1,true,false),loan));
            assertFalse(SessionLinkQa.matchesLocalLoan(fixture(codes[i],"loan-"+i,i+2,true,true),loan));
            assertFalse(SessionLinkQa.matchesLocalLoan(fixture(codes[i],"new-loan",i+1,true,true),loan));
            assertFalse(SessionLinkQa.matchesLocalLoan(loan,null));
        }
    }
}
