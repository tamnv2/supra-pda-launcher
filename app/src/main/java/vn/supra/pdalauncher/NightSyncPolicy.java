package vn.supra.pdalauncher;

import android.content.Context;

/** Vietnam warehouse quiet hours. Never infer idle from a failed journal read. */
final class NightSyncPolicy {
    private NightSyncPolicy(){}
    static boolean quietHours(long utcMillis){
        long day=24*60*60_000L;
        return ((utcMillis%day+7*60*60_000L+day)%day)<5*60*60_000L;
    }
    static boolean pause(Context c){
        if(!quietHours(System.currentTimeMillis())||!OfflineSessionJournal.enrolled(c))return false;
        try {
            // Existing work must finish; an uncertain state is not available.
            if(Prefs.isAdminSession(c)||Prefs.isGuardPaused(c)||OfflineSessionJournal.reapprovalPending(c)
                ||OfflineSessionJournal.deletionResetRevision(c)>0||TimedLock.active(c)
                ||!OfflineSessionJournal.reapprovalLocalIdle(c)||!RemoteApkInstall.idleForDeletion(c)
                ||NoticeInbox.hasPendingReceipts(c))return false;
            return true;
        }catch(Exception e){return false;}
    }
}
