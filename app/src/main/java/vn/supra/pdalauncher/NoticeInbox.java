package vn.supra.pdalauncher;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Text-only inbox. A locally dismissed notice stays dismissed after process restart.
 * No execution, links, external intents, or network access on the main thread. */
final class NoticeInbox {
    private static final int MAX_DISMISSED_IDS=200;
    private static final int MAX_REVOKED_IDS=200;
    private static volatile String lastSurfaceReason="idle";
    private NoticeInbox(){}
    static String lastSurfaceReason(){return lastSurfaceReason;}
    static void setLastSurfaceReason(String reason){
        if(reason!=null&&reason.matches("[a-z0-9_]{1,48}"))lastSurfaceReason=reason;
    }
    static boolean hasPendingNotice(Context c){return c!=null&&next(c)!=null;}
    interface Transport{JSONObject call(String operation,JSONObject body)throws Exception;}
    static final class MergeResult{
        final JSONArray items;
        final Set<String> dismissedIds;
        MergeResult(JSONArray items,Set<String> dismissedIds){this.items=items;this.dismissedIds=dismissedIds;}
    }
    static final class RevokeResult{
        final JSONArray items;
        final Set<String> revokedIds;
        final Set<String> pendingRevokeAcks;
        final List<String> affectedIds;
        RevokeResult(JSONArray items,Set<String> revokedIds,Set<String> pendingRevokeAcks,List<String> affectedIds){
            this.items=items;this.revokedIds=revokedIds;this.pendingRevokeAcks=pendingRevokeAcks;this.affectedIds=affectedIds;
        }
    }
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences("managed_notice_v1",Context.MODE_PRIVATE);}
    private static int boot(Context c){return android.provider.Settings.Global.getInt(c.getContentResolver(),"boot_count",-1);}
    private static String device(Context c){return OfflineSessionJournal.enrolled(c)?Prefs.getRegistryDeviceKey(c):"";}
    private static JSONArray read(Context c,String device){
        if(device.isEmpty()||!device.equals(prefs(c).getString("device","")))return new JSONArray();
        try{return new JSONArray(prefs(c).getString("items","[]"));}catch(Exception e){return new JSONArray();}
    }
    private static Set<String> readIdSet(Context c,String device,String prefKey){
        Set<String> out=new LinkedHashSet<>();
        if(device.isEmpty()||!device.equals(prefs(c).getString("device","")))return out;
        try{
            JSONArray a=new JSONArray(prefs(c).getString(prefKey,"[]"));
            for(int i=0;i<a.length();i++){
                String id=canonicalMessageId(a.optString(i,""));
                if(validId(id))out.add(id);
            }
        }catch(Exception ignored){}
        return out;
    }
    private static Set<String> readDismissed(Context c,String device){return readIdSet(c,device,"dismissed_ids");}
    private static Set<String> readRevoked(Context c,String device){return readIdSet(c,device,"revoked_ids");}
    private static Set<String> readPendingRevokeAcks(Context c,String device){return readIdSet(c,device,"pending_revoke_acks");}
    private static JSONArray boundedIdArray(Set<String> ids,int max){
        JSONArray arr=new JSONArray();
        if(ids!=null){
            List<String> list=new ArrayList<>(ids);
            int start=Math.max(0,list.size()-max);
            for(int i=start;i<list.size();i++)arr.put(list.get(i));
        }
        return arr;
    }
    private static void save(Context c,String device,JSONArray rows,Set<String> dismissed)throws Exception{
        saveAll(c,device,rows,dismissed,readRevoked(c,device),readPendingRevokeAcks(c,device));
    }
    private static void saveAll(Context c,String device,JSONArray rows,Set<String> dismissed,Set<String> revoked,Set<String> pendingRevokeAcks)throws Exception{
        if(!prefs(c).edit().putString("device",device).putString("items",rows.toString())
            .putString("dismissed_ids",boundedIdArray(dismissed,MAX_DISMISSED_IDS).toString())
            .putString("revoked_ids",boundedIdArray(revoked,MAX_REVOKED_IDS).toString())
            .putString("pending_revoke_acks",boundedIdArray(pendingRevokeAcks,MAX_REVOKED_IDS).toString()).commit())
            throw new IllegalStateException("Notice persistence failed");
    }
    private static JSONObject find(JSONArray items,String id){
        String canonical=canonicalMessageId(id);
        for(int i=0;i<items.length();i++){JSONObject r=items.optJSONObject(i);if(r!=null&&canonical.equals(canonicalMessageId(r.optString("message_id",""))))return r;}
        return null;
    }
    static String canonicalMessageId(String raw){return raw==null?"":raw.trim().toLowerCase(Locale.ROOT);}
    static boolean validId(String id){return id!=null&&id.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");}
    static MergeResult mergeSnapshot(JSONArray prior,Set<String> priorDismissed,JSONArray incoming,long now,int boot,boolean replaceAll)throws Exception{
        return mergeSnapshot(prior,priorDismissed,java.util.Collections.emptySet(),incoming,now,boot,replaceAll);
    }
    static MergeResult mergeSnapshot(JSONArray prior,Set<String> priorDismissed,Set<String> priorRevoked,JSONArray incoming,long now,int boot,boolean replaceAll)throws Exception{
        if(incoming==null||incoming.length()>20)throw new IllegalArgumentException("Invalid notice snapshot");
        Set<String> dismissed=new LinkedHashSet<>();
        if(priorDismissed!=null){
            for(String id:priorDismissed){String cId=canonicalMessageId(id);if(validId(cId))dismissed.add(cId);}
        }
        Set<String> revoked=new LinkedHashSet<>();
        if(priorRevoked!=null){
            for(String id:priorRevoked){String cId=canonicalMessageId(id);if(validId(cId))revoked.add(cId);}
        }
        Map<String,JSONObject> priorById=new LinkedHashMap<>();
        if(prior!=null){
            for(int i=0;i<prior.length();i++){
                JSONObject r=prior.optJSONObject(i);if(r==null)continue;
                String id=canonicalMessageId(r.optString("message_id",""));
                if(!validId(id))continue;
                if(r.optInt("stage",0)>=2)dismissed.add(id);
                if(revoked.contains(id)&&r.optInt("stage",0)<2)continue;
                priorById.put(id,r);
            }
        }
        Map<String,JSONObject> merged=new LinkedHashMap<>();
        if(!replaceAll)merged.putAll(priorById);
        for(int i=0;i<incoming.length();i++){
            JSONObject row=incoming.getJSONObject(i);
            String id=canonicalMessageId(row.optString("message_id",""));
            String text=row.optString("text","");
            long remaining=row.optLong("remaining_ms",0L);
            if(!validId(id)||text.trim().isEmpty()||text.length()>500||remaining>86400000L)throw new IllegalArgumentException("Invalid notice");
            if(revoked.contains(id)){
                // Revoked message must never re-appear from a stale snapshot.
                merged.remove(id);
                continue;
            }
            boolean incomingDismissed=row.optBoolean("dismissed",false);
            if(incomingDismissed){
                dismissed.add(id);
                merged.remove(id);
                continue;
            }
            if(remaining<=0){
                merged.remove(id);
                continue;
            }
            JSONObject old=priorById.get(id);
            JSONObject existing=merged.get(id);
            long deadline=now+remaining;
            if(old!=null&&old.optInt("boot",-2)==boot&&boot>=0)deadline=Math.min(deadline,old.optLong("deadline",deadline));
            if(existing!=null&&existing.optInt("boot",-2)==boot&&boot>=0)deadline=Math.min(deadline,existing.optLong("deadline",deadline));
            int stage=old==null?0:old.optInt("stage",0);
            int ack=old==null?0:old.optInt("ack",0);
            boolean fallbackSent=old!=null&&old.optBoolean("fallback_sent",false);
            boolean fallbackAck=old!=null&&old.optBoolean("fallback_ack",false);
            boolean displayedSeen=old!=null&&old.optBoolean("displayed_seen",old.optInt("stage",0)==1);
            boolean deferredSent=old!=null&&old.optBoolean("deferred_sent",false);
            boolean deferredAck=old!=null&&old.optBoolean("deferred_ack",false);
            String deferredReason=old==null?"":old.optString("deferred_reason","");
            String deferredSurface=old==null?"":old.optString("deferred_surface","");
            String deferredAckedReason=old==null?"":old.optString("deferred_acked_reason","");
            String deferredAckedSurface=old==null?"":old.optString("deferred_acked_surface","");
            String displayedReason=old==null?"":old.optString("displayed_reason","");
            String displayedSurface=old==null?"":old.optString("displayed_surface","");
            boolean serverExpired=old!=null&&old.optBoolean("server_expired",false);
            boolean dismissedBlocked=old!=null&&old.optBoolean("dismissed_blocked",false);
            if(existing!=null){
                stage=Math.max(stage,existing.optInt("stage",0));
                ack=Math.max(ack,existing.optInt("ack",0));
                fallbackSent=fallbackSent||existing.optBoolean("fallback_sent",false);
                fallbackAck=fallbackAck||existing.optBoolean("fallback_ack",false);
                displayedSeen=displayedSeen||existing.optBoolean("displayed_seen",existing.optInt("stage",0)==1);
                deferredSent=deferredSent||existing.optBoolean("deferred_sent",false);
                deferredAck=deferredAck||existing.optBoolean("deferred_ack",false);
                if(deferredReason.isEmpty())deferredReason=existing.optString("deferred_reason","");
                if(deferredSurface.isEmpty())deferredSurface=existing.optString("deferred_surface","");
                if(deferredAckedReason.isEmpty())deferredAckedReason=existing.optString("deferred_acked_reason","");
                if(deferredAckedSurface.isEmpty())deferredAckedSurface=existing.optString("deferred_acked_surface","");
                if(displayedReason.isEmpty())displayedReason=existing.optString("displayed_reason","");
                if(displayedSurface.isEmpty())displayedSurface=existing.optString("displayed_surface","");
                serverExpired=serverExpired||existing.optBoolean("server_expired",false);
                dismissedBlocked=dismissedBlocked||existing.optBoolean("dismissed_blocked",false);
            }
            if(row.optBoolean("fallback_notified",false)){fallbackSent=true;fallbackAck=true;}
            if(row.optBoolean("displayed",false)){stage=Math.max(stage,1);ack=Math.max(ack,1);displayedSeen=true;dismissedBlocked=false;}
            if(dismissed.contains(id)||stage>=2){
                stage=2;
                dismissed.add(id);
            }
            merged.put(id,new JSONObject().put("message_id",id).put("text",text).put("deadline",deadline).put("boot",boot)
                .put("stage",stage).put("ack",ack)
                .put("fallback_sent",fallbackSent).put("fallback_ack",fallbackAck)
                .put("displayed_seen",displayedSeen)
                .put("deferred_sent",deferredSent).put("deferred_ack",deferredAck)
                .put("deferred_reason",deferredReason).put("deferred_surface",deferredSurface)
                .put("deferred_acked_reason",deferredAckedReason).put("deferred_acked_surface",deferredAckedSurface)
                .put("displayed_reason",displayedReason).put("displayed_surface",displayedSurface)
                .put("server_expired",serverExpired).put("dismissed_blocked",dismissedBlocked));
        }
        while(dismissed.size()>MAX_DISMISSED_IDS){
            String first=dismissed.iterator().next();
            dismissed.remove(first);
        }
        return new MergeResult(new JSONArray(merged.values()),dismissed);
    }
    static RevokeResult applyRevocationsToState(JSONArray prior,Set<String> priorRevoked,Set<String> priorPendingAcks,JSONArray revokedNotices){
        Set<String> revoked=new LinkedHashSet<>();
        if(priorRevoked!=null)for(String id:priorRevoked){String cId=canonicalMessageId(id);if(validId(cId))revoked.add(cId);}
        Set<String> pendingAcks=new LinkedHashSet<>();
        if(priorPendingAcks!=null)for(String id:priorPendingAcks){String cId=canonicalMessageId(id);if(validId(cId))pendingAcks.add(cId);}
        Set<String> newlyRevoked=new LinkedHashSet<>();
        List<String> affected=new ArrayList<>();
        if(revokedNotices!=null){
            for(int i=0;i<revokedNotices.length();i++){
                JSONObject item=revokedNotices.optJSONObject(i);
                String id=item!=null?canonicalMessageId(item.optString("message_id","")):canonicalMessageId(revokedNotices.optString(i,""));
                if(!validId(id))continue;
                boolean isNew=revoked.add(id);
                if(isNew)pendingAcks.add(id);
                newlyRevoked.add(id);
                affected.add(id);
            }
        }
        JSONArray kept=new JSONArray();
        if(prior!=null){
            for(int i=0;i<prior.length();i++){
                JSONObject r=prior.optJSONObject(i);
                if(r==null)continue;
                String id=canonicalMessageId(r.optString("message_id",""));
                if(revoked.contains(id)){
                    // Keep only if user already tapped "Đã đọc" (stage>=2) and dismissed receipt is not yet acked.
                    if(r.optInt("stage",0)>=2&&r.optInt("ack",0)<2)kept.put(r);
                    else if(!affected.contains(id))affected.add(id);
                    continue;
                }
                kept.put(r);
            }
        }
        while(revoked.size()>MAX_REVOKED_IDS){
            String first=revoked.iterator().next();
            revoked.remove(first);
        }
        return new RevokeResult(kept,revoked,pendingAcks,affected);
    }
    static synchronized List<String> applyRevocations(Context c,JSONArray revokedNotices)throws Exception{
        String key=device(c);
        if(key.isEmpty()||revokedNotices==null||revokedNotices.length()==0)return java.util.Collections.emptyList();
        RevokeResult res=applyRevocationsToState(read(c,key),readRevoked(c,key),readPendingRevokeAcks(c,key),revokedNotices);
        saveAll(c,key,res.items,readDismissed(c,key),res.revokedIds,res.pendingRevokeAcks);
        return res.affectedIds;
    }
    static synchronized void accept(Context c,JSONArray incoming)throws Exception{
        String key=device(c);if(!key.isEmpty()&&incoming!=null)acceptForDevice(c,key,incoming);
    }
    static synchronized void acceptForDevice(Context c,String key,JSONArray incoming)throws Exception{
        if(!key.matches("[0-9a-f]{64}")||incoming==null||incoming.length()>20)throw new IllegalArgumentException("Invalid notice snapshot");
        Set<String> revoked=readRevoked(c,key);
        MergeResult res=mergeSnapshot(read(c,key),readDismissed(c,key),revoked,incoming,SystemClock.elapsedRealtime(),boot(c),true);
        saveAll(c,key,res.items,res.dismissedIds,revoked,readPendingRevokeAcks(c,key));
    }
    static synchronized void mergeOneForDevice(Context c,String key,JSONObject incoming)throws Exception{
        if(!key.matches("[0-9a-f]{64}")||incoming==null)throw new IllegalArgumentException("Invalid notice");
        Set<String> revoked=readRevoked(c,key);
        MergeResult res=mergeSnapshot(read(c,key),readDismissed(c,key),revoked,new JSONArray().put(incoming),SystemClock.elapsedRealtime(),boot(c),false);
        saveAll(c,key,res.items,res.dismissedIds,revoked,readPendingRevokeAcks(c,key));
    }
    private static boolean live(Context c,JSONObject row){int current=boot(c);return current>=0&&row.optInt("boot",-2)==current&&SystemClock.elapsedRealtime()<row.optLong("deadline",0);}
    static synchronized JSONObject next(Context c){return nextForDevice(c,device(c));}
    static synchronized JSONObject nextForDevice(Context c,String key){
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);Set<String> revoked=readRevoked(c,key);
        for(int i=0;i<rows.length();i++){
            JSONObject r=rows.optJSONObject(i);
            String id=r==null?"":canonicalMessageId(r.optString("message_id",""));
            if(r!=null&&r.optInt("stage")<2&&!dismissed.contains(id)&&!revoked.contains(id)&&live(c,r))return r;
        }
        return null;
    }
    static synchronized int pendingDisplayCount(Context c){return pendingDisplayCountForDevice(c,device(c));}
    static synchronized int pendingDisplayCountForDevice(Context c,String key){
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);Set<String> revoked=readRevoked(c,key);
        int count=0;
        for(int i=0;i<rows.length();i++){
            JSONObject r=rows.optJSONObject(i);
            String id=r==null?"":canonicalMessageId(r.optString("message_id",""));
            if(r!=null&&r.optInt("stage")<2&&!dismissed.contains(id)&&!revoked.contains(id)&&live(c,r))count++;
        }
        return count;
    }
    static synchronized boolean markFallbackNotified(Context c,String id){return markFallbackNotifiedForDevice(c,device(c),id);}
    static synchronized boolean markFallbackNotifiedForDevice(Context c,String key,String id){
        String canonical=canonicalMessageId(id);
        if(key.isEmpty()||!validId(canonical))return false;
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);
        JSONObject r=find(rows,canonical);
        if(r==null||!live(c,r)||r.optInt("stage")>=2)return false;
        if(r.optBoolean("fallback_sent",false)||r.optBoolean("displayed_seen",r.optInt("stage")==1))return false;
        try{r.put("fallback_sent",true);save(c,key,rows,dismissed);return true;}catch(Exception e){return false;}
    }
    static synchronized boolean markDeferred(Context c,String id,String reason,String surface){return markDeferredForDevice(c,device(c),id,reason,surface);}
    static synchronized boolean markDeferredForDevice(Context c,String key,String id,String reason,String surface){
        String canonical=canonicalMessageId(id);
        if(key.isEmpty()||!validId(canonical))return false;
        String rsn=ShiftContract.sanitizeReason(reason);
        String surf=ShiftContract.sanitizeSurface(surface);
        if(!"DEFERRED_NO_PERMISSION".equals(surf)&&!"SUPPRESSED_LOCK_OR_MAINTENANCE".equals(surf))return false;
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);Set<String> revoked=readRevoked(c,key);
        if(dismissed.contains(canonical)||revoked.contains(canonical))return false;
        JSONObject r=find(rows,canonical);
        if(r==null||!live(c,r)||r.optBoolean("server_expired",false)||r.optInt("stage",0)>=1||r.optBoolean("displayed_seen",false))return false;
        String prevRsn=r.optString("deferred_reason","");
        String prevSurf=r.optString("deferred_surface","");
        if(r.optBoolean("deferred_sent",false)&&prevRsn.equals(rsn)&&prevSurf.equals(surf))return false;
        try{
            r.put("deferred_sent",true)
                .put("deferred_reason",rsn)
                .put("deferred_surface",surf)
                .put("deferred_ack",false);
            save(c,key,rows,dismissed);
            return true;
        }catch(Exception e){return false;}
    }
    static synchronized boolean markDisplayed(Context c,String id,String reason,String surface){return markDisplayedForDevice(c,device(c),id,reason,surface);}
    static synchronized boolean markDisplayedForDevice(Context c,String key,String id,String reason,String surface){
        String canonical=canonicalMessageId(id);
        if(key.isEmpty()||!validId(canonical))return false;
        String rsn=ShiftContract.sanitizeReason(reason);
        String surf=ShiftContract.sanitizeSurface(surface);
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);
        JSONObject r=find(rows,canonical);
        if(r==null||!live(c,r))return false;
        try{
            r.put("displayed_seen",true).put("displayed_reason",rsn).put("displayed_surface",surf).put("dismissed_blocked",false);
            if(r.optInt("stage",0)<1)r.put("stage",1);
            save(c,key,rows,dismissed);
            return true;
        }catch(Exception e){return false;}
    }
    /** Pure explicit-READ helper: marks stage=2 ONLY when live, not revoked, not server-expired. */
    static boolean applyExplicitUserReadToState(
            JSONArray rows, Set<String> dismissed, Set<String> revoked,
            String id, long nowElapsed, int currentBoot) {
        String canonical = canonicalMessageId(id);
        if (!validId(canonical) || rows == null) return false;
        if (revoked != null && revoked.contains(canonical)) return false;
        JSONObject r = find(rows, canonical);
        if (r == null || r.optBoolean("server_expired", false)) return false;
        boolean isLive = currentBoot >= 0 && r.optInt("boot", -2) == currentBoot
                && nowElapsed < r.optLong("deadline", 0L);
        if (!isLive) return false;
        try {
            r.put("explicit_user_read", true);
            if (r.optInt("stage", 0) < 2) r.put("stage", 2);
            if (dismissed != null) dismissed.add(canonical);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /** Pure pending-dismissed selector: sends dismissed/READ ONLY for explicit user acknowledgment,
     *  never for displayed, hidden, revoked, expired, activity destruction, or delivery. */
    static boolean shouldSendDismissedAck(JSONObject row, Set<String> revoked) {
        if (row == null) return false;
        String id = canonicalMessageId(row.optString("message_id", ""));
        if (!validId(id)) return false;
        if (revoked != null && revoked.contains(id)) return false;
        if (row.optBoolean("server_expired", false)) return false;
        if (row.optBoolean("dismissed_blocked", false)) return false;
        return row.optInt("stage", 0) >= 2
                && row.optBoolean("explicit_user_read", true)
                && row.optInt("ack", 0) < 2;
    }

    static synchronized boolean mark(Context c,String id,int stage){return markForDevice(c,device(c),id,stage);}
    static synchronized boolean markForDevice(Context c,String key,String id,int stage){
        String canonical=canonicalMessageId(id);
        if(key.isEmpty()||!validId(canonical)||stage<1||stage>2)return false;
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);Set<String> revoked=readRevoked(c,key);
        if(stage==2){
            if(!applyExplicitUserReadToState(rows,dismissed,revoked,canonical,SystemClock.elapsedRealtime(),boot(c)))return false;
            try{save(c,key,rows,dismissed);return true;}catch(Exception e){return false;}
        }
        JSONObject r=find(rows,canonical);
        if(r==null||!live(c,r)||revoked.contains(canonical)||r.optBoolean("server_expired",false))return false;
        try{r.put("displayed_seen",true).put("dismissed_blocked",false);}catch(Exception ignored){}
        if(r.optInt("stage")>=1){
            try{save(c,key,rows,dismissed);}catch(Exception ignored){}
            return true;
        }
        try{r.put("stage",1);save(c,key,rows,dismissed);return true;}catch(Exception e){return false;}
    }
    enum SurfaceDecision {
        SUPPRESSED_LOCK_OR_MAINTENANCE,
        IN_APP_DIALOG,
        OVERLAY,
        NOTIFICATION_FALLBACK,
        DEFERRED_NO_PERMISSION
    }
    /** Pure single-surface arbitration: at most one box surface per notice.
     *  Never falls back to status-bar notifications with notice text or Read action. */
    static SurfaceDecision decideSurface(
            boolean hasNotice,
            boolean revoked,
            boolean securityOrTimedLocked,
            boolean maintenanceLocked,
            boolean launcherForeground,
            boolean canDrawOverlays,
            boolean notificationsEnabled){
        if(!hasNotice||revoked||securityOrTimedLocked||maintenanceLocked){
            return SurfaceDecision.SUPPRESSED_LOCK_OR_MAINTENANCE;
        }
        if(launcherForeground)return SurfaceDecision.IN_APP_DIALOG;
        if(canDrawOverlays)return SurfaceDecision.OVERLAY;
        return SurfaceDecision.DEFERRED_NO_PERMISSION;
    }
    private static synchronized List<JSONObject> pending(Context c,String key,boolean noticeDisplayV1Supported){
        List<JSONObject> out=new ArrayList<>();JSONArray rows=read(c,key);Set<String> revoked=readRevoked(c,key);
        for(int i=0;i<rows.length();i++){
            JSONObject r=rows.optJSONObject(i);
            if(r==null||r.optBoolean("server_expired",false))continue;
            String id=canonicalMessageId(r.optString("message_id",""));
            if(revoked.contains(id))continue;
            boolean isLive=live(c,r);
            boolean needDeferred=noticeDisplayV1Supported&&isLive
                &&r.optBoolean("deferred_sent",false)
                &&!r.optBoolean("displayed_seen",r.optInt("stage",0)==1)
                &&r.optInt("stage",0)<2&&r.optInt("ack",0)<1
                &&(!r.optBoolean("deferred_ack",false)
                    ||!r.optString("deferred_reason","").equals(r.optString("deferred_acked_reason",""))
                    ||!r.optString("deferred_surface","").equals(r.optString("deferred_acked_surface","")));
            boolean needDismissed=shouldSendDismissedAck(r,revoked);
            boolean needFallback=isLive&&r.optBoolean("fallback_sent",false)&&!r.optBoolean("fallback_ack",false)&&r.optInt("ack")<1;
            boolean needDisplayed=isLive&&r.optBoolean("displayed_seen",r.optInt("stage")==1)&&r.optInt("ack")<1;
            if(needDeferred||needFallback||needDisplayed||needDismissed)out.add(r);
        }
        return out;
    }
    private static synchronized void confirmDeferred(Context c,String key,String id,String reason,String surface,int ackStage,boolean markRevoked)throws Exception{
        if(!key.equals(device(c)))return;
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);Set<String> revoked=readRevoked(c,key);Set<String> pendingRevAcks=readPendingRevokeAcks(c,key);
        String canonical=canonicalMessageId(id);
        JSONObject r=find(rows,canonical);if(r==null)return;
        r.put("deferred_ack",true).put("deferred_acked_reason",reason).put("deferred_acked_surface",surface);
        if(ackStage>=1){r.put("displayed_seen",true).put("ack",Math.max(ackStage,r.optInt("ack",0)));}
        if(ackStage>=2){r.put("stage",2);dismissed.add(canonical);}
        if(markRevoked){revoked.add(canonical);pendingRevAcks.add(canonical);}
        saveAll(c,key,rows,dismissed,revoked,pendingRevAcks);
    }
    private static synchronized void markServerExpired(Context c,String key,String id)throws Exception{
        if(!key.equals(device(c)))return;
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);
        JSONObject r=find(rows,canonicalMessageId(id));if(r==null)return;
        r.put("server_expired",true);
        save(c,key,rows,dismissed);
    }
    private static synchronized void markDismissedBlocked(Context c,String key,String id)throws Exception{
        if(!key.equals(device(c)))return;
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);
        JSONObject r=find(rows,canonicalMessageId(id));if(r==null)return;
        r.put("dismissed_blocked",true);
        save(c,key,rows,dismissed);
    }
    private static synchronized void confirm(Context c,String key,String id,int stage,boolean fallbackAcked)throws Exception{
        if(!key.equals(device(c)))return;
        JSONArray rows=read(c,key);Set<String> dismissed=readDismissed(c,key);
        String canonical=canonicalMessageId(id);
        JSONObject r=find(rows,canonical);if(r==null)return;
        if(fallbackAcked)r.put("fallback_ack",true);
        if(stage>=2)dismissed.add(canonical);
        if(stage>0)r.put("ack",Math.max(stage,r.optInt("ack")));
        save(c,key,rows,dismissed);
    }
    private static synchronized void confirmRevokeAck(Context c,String key,String id)throws Exception{
        if(!key.equals(device(c)))return;
        Set<String> pendingAcks=readPendingRevokeAcks(c,key);
        if(pendingAcks.remove(canonicalMessageId(id))){
            saveAll(c,key,read(c,key),readDismissed(c,key),readRevoked(c,key),pendingAcks);
        }
    }
    static boolean hasPendingReceipts(Context c){String key=device(c);return !key.isEmpty()&&(!pending(c,key,OfflineSessionJournal.noticeDisplayV1Supported(c)).isEmpty()||!readPendingRevokeAcks(c,key).isEmpty());}
    static void flush(Context c,Transport transport)throws Exception{flush(c,transport,false);}
    static void flush(Context c,Transport transport,boolean noticeDisplayV1Supported)throws Exception{
        String key=device(c);if(key.isEmpty())return;
        for(String revId:new ArrayList<>(readPendingRevokeAcks(c,key))){
            try{
                JSONObject answer=transport.call("notice-ack",new JSONObject().put("message_id",revId).put("stage","revoked_ack"));
                String status=answer.optString("status");
                if(revId.equals(canonicalMessageId(answer.optString("message_id","")))
                        &&("revoked_ack".equals(status)||"dismissed".equals(status)||"revoked".equals(status))){
                    confirmRevokeAck(c,key,revId);
                }
            }catch(ManagedRelay.Rejected rejected){
                if(rejected.status==409&&("NOTICE_NOT_DELIVERED".equals(rejected.code)||"NOTICE_NOT_REVOKED".equals(rejected.code))){
                    confirmRevokeAck(c,key,revId);
                }else{
                    throw rejected;
                }
            }
        }
        for(JSONObject r:pending(c,key,noticeDisplayV1Supported)){
            String id=canonicalMessageId(r.getString("message_id"));
            int ack=r.optInt("ack",0);
            if(noticeDisplayV1Supported&&r.optBoolean("deferred_sent",false)
                    &&!r.optBoolean("displayed_seen",r.optInt("stage",0)==1)
                    &&r.optInt("stage",0)<2&&ack<1
                    &&(!r.optBoolean("deferred_ack",false)
                        ||!r.optString("deferred_reason","").equals(r.optString("deferred_acked_reason",""))
                        ||!r.optString("deferred_surface","").equals(r.optString("deferred_acked_surface","")))){
                String dReason=r.optString("deferred_reason","");
                String dSurface=r.optString("deferred_surface","");
                try{
                    JSONObject answer=transport.call("notice-ack",ShiftContract.buildNoticeAckPayload(id,"deferred",true,dReason,dSurface));
                    String status=answer.optString("status");
                    if(!id.equals(canonicalMessageId(answer.optString("message_id","")))
                            ||!("deferred".equals(status)||"displayed".equals(status)||"dismissed".equals(status)||"revoked".equals(status)))
                        throw new IllegalStateException("Notice receipt mismatch");
                    if("revoked".equals(status)){confirmDeferred(c,key,id,dReason,dSurface,0,true);continue;}
                    int confirmed="dismissed".equals(status)?2:"displayed".equals(status)?1:0;
                    confirmDeferred(c,key,id,dReason,dSurface,confirmed,false);
                    ack=Math.max(ack,confirmed);
                    if("dismissed".equals(status))continue;
                }catch(ManagedRelay.Rejected rejected){
                    if(rejected.status==409&&"NOTICE_EXPIRED".equals(rejected.code)){markServerExpired(c,key,id);continue;}
                    throw rejected;
                }
            }
            if(r.optBoolean("fallback_sent",false)&&!r.optBoolean("fallback_ack",false)&&ack<1){
                try{
                    JSONObject answer=transport.call("notice-ack",new JSONObject().put("message_id",id).put("stage","fallback_notified"));
                    String status=answer.optString("status");
                    if(!id.equals(canonicalMessageId(answer.optString("message_id","")))
                            ||!("fallback_notified".equals(status)||"displayed".equals(status)||"dismissed".equals(status)||"revoked".equals(status)))
                        throw new IllegalStateException("Notice receipt mismatch");
                    if("revoked".equals(status)){confirm(c,key,id,0,true);continue;}
                    int confirmed="dismissed".equals(status)?2:"displayed".equals(status)?1:0;
                    confirm(c,key,id,confirmed,true);
                    ack=Math.max(ack,confirmed);
                    if("dismissed".equals(status))continue;
                }catch(ManagedRelay.Rejected rejected){
                    if(rejected.status==409&&"NOTICE_EXPIRED".equals(rejected.code)){markServerExpired(c,key,id);continue;}
                    throw rejected;
                }
            }
            if(r.optBoolean("displayed_seen",r.optInt("stage")==1)&&ack<1){
                try{
                    JSONObject answer=transport.call("notice-ack",ShiftContract.buildNoticeAckPayload(
                        id,"displayed",noticeDisplayV1Supported,
                        r.optString("displayed_reason",""),r.optString("displayed_surface","")));
                    String status=answer.optString("status");
                    if(!id.equals(canonicalMessageId(answer.optString("message_id","")))
                            ||!("displayed".equals(status)||"dismissed".equals(status)||"revoked".equals(status)))
                        throw new IllegalStateException("Notice receipt mismatch");
                    if("revoked".equals(status)){
                        Set<String> rev=readRevoked(c,key);rev.add(id);
                        saveAll(c,key,read(c,key),readDismissed(c,key),rev,readPendingRevokeAcks(c,key));
                        continue;
                    }
                    int confirmed="dismissed".equals(status)?2:1;
                    confirm(c,key,id,confirmed,false);
                    ack=Math.max(ack,confirmed);
                    if("dismissed".equals(status))continue;
                }catch(ManagedRelay.Rejected rejected){
                    if(rejected.status==409&&"NOTICE_EXPIRED".equals(rejected.code)){markServerExpired(c,key,id);continue;}
                    throw rejected;
                }
            }
            if(shouldSendDismissedAck(r,readRevoked(c,key))&&ack<2){
                try{
                    JSONObject answer=transport.call("notice-ack",new JSONObject().put("message_id",id).put("stage","dismissed"));
                    String status=answer.optString("status");
                    if(!id.equals(canonicalMessageId(answer.optString("message_id","")))||!("dismissed".equals(status)||"revoked".equals(status)))
                        throw new IllegalStateException("Notice receipt mismatch");
                    confirm(c,key,id,2,false);
                }catch(ManagedRelay.Rejected rejected){
                    if(rejected.status==409&&"NOTICE_EXPIRED".equals(rejected.code)){markServerExpired(c,key,id);continue;}
                    if(rejected.status==409&&"NOTICE_NOT_DISPLAYED".equals(rejected.code)){markDismissedBlocked(c,key,id);continue;}
                    throw rejected;
                }
            }
        }
    }
}
