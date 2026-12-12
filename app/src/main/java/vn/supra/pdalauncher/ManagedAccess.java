package vn.supra.pdalauncher;

import android.content.Context;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** Enrolled devices trust only authenticated service policy, not legacy local toggles. */
final class ManagedAccess {
    private ManagedAccess() {}
    static boolean enforcementReady(Context c){
        if(!EnterprisePolicy.isDefaultHome(c)||Prefs.isGuardPaused(c))return false;
        return EnterprisePolicy.isOwner(c)?EnterprisePolicy.enabled(c):GuardService.isConnected();
    }
    static boolean sessionAllows(Context c) {
        return !OfflineSessionJournal.enrolled(c) || OfflineSessionJournal.active(c);
    }
    static Set<String> effectivePackages(Context c) {
        if(!sessionAllows(c))return Collections.emptySet();
        if(!OfflineSessionJournal.enrolled(c))return Prefs.getAllowed(c);
        Set<String> result=new HashSet<>();
        Set<String> approved=OfflineSessionJournal.approved(c);
        for(String id:approved){
            int colon=id.lastIndexOf(':');
            if(colon>0){
                String pkg=id.substring(0,colon);
                if(ManagedApps.stillMatches(c,pkg,approved))result.add(pkg);
            }
        }
        return result;
    }
    static boolean mayLaunch(Context c,String pkg) {
        if(!sessionAllows(c))return false;
        return OfflineSessionJournal.enrolled(c)?
            ManagedApps.stillMatches(c,pkg,OfflineSessionJournal.approved(c)):Prefs.getAllowed(c).contains(pkg);
    }
}
