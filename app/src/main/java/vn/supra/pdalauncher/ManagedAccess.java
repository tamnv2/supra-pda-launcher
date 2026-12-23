package vn.supra.pdalauncher;

import android.content.Context;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** Enrolled devices trust only authenticated service policy, not legacy local toggles. */
final class ManagedAccess {
    private ManagedAccess() {}
    static boolean enforcementReady(Context c){
        if(OfflineSessionJournal.maintenanceLocked(c)||!EnterprisePolicy.isDefaultHome(c)||Prefs.isGuardPaused(c))return false;
        return EnterprisePolicy.isOwner(c)?EnterprisePolicy.enabled(c):GuardService.isConnected();
    }
    static boolean sessionAllows(Context c) {
        return !TimedLock.active(c)&&!LockController.gate(c)&&!OfflineSessionJournal.reapprovalPending(c)&&!OfflineSessionJournal.maintenanceLocked(c)&&(!OfflineSessionJournal.enrolled(c) || OfflineSessionJournal.active(c));
    }
    static Set<String> effectivePackages(Context c) {
        if(!sessionAllows(c))return Collections.emptySet();
        return policyPackages(c);
    }
    /** UI grouping only: never grants launch permission or bypasses a lock. */
    static Set<String> policyPackages(Context c) {
        if(!OfflineSessionJournal.enrolled(c)){
            Set<String> enabled=new HashSet<>(Prefs.getAllowed(c));
            enabled.removeIf(pkg->!AndroidAppState.hasEnabledLauncher(c,pkg));return enabled;
        }
        Set<String> result=new HashSet<>();
        Set<String> approved=OfflineSessionJournal.approved(c);
        Set<String> deny=OfflineSessionJournal.packageDeny(c);
        for(String id:approved){
            int colon=id.lastIndexOf(':');
            if(colon>0){
                String pkg=id.substring(0,colon);
                if(!AppAccessDecision.isDeniedPackage(pkg,deny)&&ManagedApps.stillMatches(c,pkg,approved))result.add(pkg);
            }
        }
        return result;
    }
    static boolean mayLaunch(Context c,String pkg) {
        boolean enrolled=OfflineSessionJournal.enrolled(c);
        boolean approvedByPolicy=enrolled
            ?ManagedApps.stillMatches(c,pkg,OfflineSessionJournal.approved(c))
            :Prefs.getAllowed(c).contains(pkg);
        Set<String> deny=enrolled?OfflineSessionJournal.packageDeny(c):Collections.emptySet();
        return AppAccessDecision.evaluate(
            pkg,
            sessionAllows(c),
            AndroidAppState.launchable(c,pkg),
            approvedByPolicy,
            deny
        ).allowed;
    }
}
