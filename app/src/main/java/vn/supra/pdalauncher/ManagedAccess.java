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
    /** Shared UI/click inspection grounded in AppAccessDecision.evaluate. */
    static LauncherUiDecisions.LaunchDecision inspectLaunch(Context c,String pkg,boolean systemTimeInvalid) {
        boolean enrolled=OfflineSessionJournal.enrolled(c);
        boolean activeSession=false;
        boolean sessionConflict=false;
        if(enrolled){
            try{
                OfflineSessionState s=OfflineSessionJournal.current(c);
                activeSession=s.active();
                sessionConflict=OfflineSessionJournal.hasConflict(c);
            }catch(Exception ignored){
                activeSession=false;
                sessionConflict=false;
            }
        }
        boolean locked=TimedLock.active(c)||LockController.gate(c);
        boolean maintenanceOrReapproval=OfflineSessionJournal.reapprovalPending(c)||OfflineSessionJournal.maintenanceLocked(c);
        AndroidAppState.LaunchState state=AndroidAppState.launchState(c,pkg);
        boolean trackedSuspended=state==AndroidAppState.LaunchState.SUSPENDED
            &&(EnterprisePolicy.isTrackedSuspendedByLauncher(c,pkg)
               ||EnterprisePolicy.isOwnPolicyFailed(c,pkg));
        boolean verifiedExternalSuspended=state==AndroidAppState.LaunchState.SUSPENDED
            &&EnterprisePolicy.isVerifiedExternalSuspension(c,pkg);
        boolean approvedByPolicy=enrolled
            ?ManagedApps.stillMatches(c,pkg,OfflineSessionJournal.approved(c))
            :Prefs.getAllowed(c).contains(pkg);
        Set<String> deny=enrolled?OfflineSessionJournal.packageDeny(c):Collections.emptySet();
        return LauncherUiDecisions.classifyLaunchDecision(
            pkg,
            enrolled,
            activeSession,
            sessionConflict,
            locked,
            maintenanceOrReapproval,
            state.code(),
            trackedSuspended,
            verifiedExternalSuspended,
            approvedByPolicy,
            deny,
            systemTimeInvalid
        );
    }
}
