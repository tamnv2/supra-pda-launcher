package vn.supra.pdalauncher;

import android.content.Context;
import org.json.JSONArray;
import org.json.JSONObject;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;

/** V2 command receipt: ACK first, then EXECUTED/FAILED with the actual lock layer. */
final class V2Commands {
    interface Transport {JSONObject call(String action,JSONObject body)throws Exception;}
    private V2Commands(){}

    static String canonical(String raw){
        String type=raw==null?"":raw.trim().toUpperCase(Locale.ROOT);
        if("LOCK_DEVICE".equals(type))return "LOCK";
        if("UNLOCK_DEVICE".equals(type))return "UNLOCK";
        if("NOTICE".equals(type))return "NOTIFY";
        return type;
    }
    private static String type(JSONObject command){
        String type=canonical(command.optString("command_type",command.optString("type","")));
        if("LOCK".equals(type)){
            JSONObject payload=command.optJSONObject("payload");
            if(payload!=null){
                String action=payload.optString("action","").toUpperCase(Locale.ROOT);
                String lockLevel=payload.optString("lock_level","").toUpperCase(Locale.ROOT);
                if("UNLOCK".equals(action)||"UNLOCK_DEVICE".equals(action)||"UNLOCKED".equals(action)||
                    "UNLOCKED".equals(lockLevel)||payload.optBoolean("unlock",false))return "UNLOCK";
            }
        }
        return type;
    }
    private static boolean known(String type){
        return "LOCK".equals(type)||"UNLOCK".equals(type)||"SECURITY_LOCK".equals(type)||
            "REASSIGN_REVOKE_LOCK".equals(type)||"RECALL_LOAN".equals(type)||"NOTIFY".equals(type);
    }
    private static JSONObject observed(Context c)throws Exception{
        OfflineSessionState state=OfflineSessionJournal.current(c);
        return new JSONObject().put("session",state.active()?state.session:"")
            .put("revision",OfflineSessionJournal.syncState(c).optLong("loan_rev",0L));
    }
    private static String expectedSession(JSONObject command,JSONObject observed)throws Exception{
        return command.optString("expected_loan_session_id",
            command.optString("current_loan_session_id",observed.getString("session")));
    }
    private static long expectedRevision(JSONObject command,JSONObject observed)throws Exception{
        return command.optLong("expected_revision",command.optLong("revision",observed.getLong("revision")));
    }
    private static boolean conditionMatches(JSONObject command,JSONObject observed)throws Exception{
        String expected=expectedSession(command,observed);
        long expectedRevision=expectedRevision(command,observed);
        return expected.equals(observed.optString("session"))&&expectedRevision==observed.optLong("revision");
    }

    /** Priority 1: unconditional security lock, regardless of loan condition. */
    static void processSecurity(Context c,JSONObject server,Transport transport)throws Exception{
        JSONArray commands=server.optJSONArray("commands");if(commands==null)return;
        for(int i=0;i<commands.length();i++){
            JSONObject command=commands.optJSONObject(i);if(command==null)continue;
            if("SECURITY_LOCK".equals(type(command)))execute(c,command,transport);
        }
    }
    /** An explicit unlock must stay executable while the security lock is active. */
    static void processUnlockOnly(Context c,JSONObject server,Transport transport)throws Exception{
        JSONArray commands=server.optJSONArray("commands");if(commands==null)return;
        for(int i=0;i<commands.length();i++){
            JSONObject command=commands.optJSONObject(i);if(command==null)continue;
            if("UNLOCK".equals(type(command)))execute(c,command,transport);
        }
    }
    /** Priority 3: non-security commands only after the offline journal is clean. */
    static void processPending(Context c,JSONObject server,Transport transport)throws Exception{
        JSONArray commands=server.optJSONArray("commands");if(commands==null)return;
        for(int i=0;i<commands.length();i++){
            JSONObject command=commands.optJSONObject(i);if(command==null)continue;
            String type=type(command);
            if("SECURITY_LOCK".equals(type)||!known(type))continue;
            execute(c,command,transport);
        }
    }
    private static void execute(Context c,JSONObject command,Transport transport)throws Exception{
        String id=command.optString("command_id");if(id.isEmpty())return;
        String type=type(command);boolean security="SECURITY_LOCK".equals(type);
        JSONObject stored=OfflineSessionJournal.commandResult(c,id);
        JSONObject observed=stored!=null
            ?new JSONObject().put("session",stored.optString("observed_loan_session_id",""))
                .put("revision",stored.optLong("observed_revision",0L))
            :observed(c);
        String observedSession=observed.getString("session");long observedRevision=observed.getLong("revision");
        JSONObject ack=new JSONObject().put("command_id",id).put("stage","ACK");
        if(!security)ack.put("observed_loan_session_id",observedSession).put("observed_revision",observedRevision);
        JSONObject ackAnswer=transport.call("command-ack",ack);
        if(stored!=null){
            // RESULT was already committed with the local revocation. A lost
            // packet must replay that exact idempotent RESULT, not re-check the
            // condition against the now-empty session and report mismatch.
            transport.call("command-ack",stored);
            OfflineSessionJournal.clearCommandResult(c,id);
            return;
        }
        if(!security&&!ackAnswer.optBoolean("condition_matched",true)){
            LauncherDiagnostics.recordSecurityEvent(c,"command_condition_mismatch",false);
            return;
        }
        // Re-read the durable local session/revision AFTER the ACK round-trip.
        // The pre-ACK snapshot is not authoritative: a new MNV may have been
        // borrowed while ACK was in flight. The synchronized revocation below
        // checks the same expected condition atomically before deleting.
        JSONObject current=observed(c);
        if(!security&&!conditionMatches(command,current)){
            finish(transport,id,false,"CONDITION_MISMATCH",LockController.FAILED,current);
            return;
        }
        String conditionSession=expectedSession(command,current);
        long conditionRevision=expectedRevision(command,current);
        String layer=LockController.NONE;boolean executed=true;String error="";
        try{
            if("LOCK".equals(type)){
                layer=LockController.lock(c,false,id,reason(command));
                executed=LockController.FULL_DO.equals(layer)||LockController.LIMITED_OVERLAY.equals(layer);
                if(!executed)error="LOCK_FAILED";
            }else if("SECURITY_LOCK".equals(type)){
                layer=LockController.lock(c,true,id,reason(command));
                executed=LockController.FULL_DO.equals(layer)||LockController.LIMITED_OVERLAY.equals(layer);
                if(!executed)error="LOCK_FAILED";
            }else if("UNLOCK".equals(type)){
                layer=LockController.unlock(c);
            }else if("REASSIGN_REVOKE_LOCK".equals(type)){
                boolean revoked=OfflineSessionJournal.revokeSessionIfMatches(c,id,conditionSession,conditionRevision,null);
                if(!revoked){
                    executed=false;error="CONDITION_MISMATCH";layer=LockController.FAILED;
                }else{
                    layer=LockController.lock(c,false,id,reason(command));
                    executed=LockController.FULL_DO.equals(layer)||LockController.LIMITED_OVERLAY.equals(layer);
                    if(!executed)error="LOCK_FAILED";
                }
            }else if("RECALL_LOAN".equals(type)){
                // Backend recall only revokes the stale loan session. It must
                // not lock the device or push it into waiting approval. Persist
                // the RESULT in the same commit as deleting the local session.
                JSONObject committed=resultPayload(id,true,"",LockController.NONE,current);
                boolean revoked=OfflineSessionJournal.revokeSessionIfMatches(c,id,conditionSession,conditionRevision,committed);
                if(!revoked){executed=false;error="CONDITION_MISMATCH";layer=LockController.FAILED;}
            }else if("NOTIFY".equals(type)){
                deliverNotice(c,id,command.optJSONObject("payload"));
            }
        }catch(RuntimeException e){
            executed=false;error="LOCK_FAILED";
            if("LOCK".equals(type)||"UNLOCK".equals(type)||"SECURITY_LOCK".equals(type)||"REASSIGN_REVOKE_LOCK".equals(type)||"RECALL_LOAN".equals(type))layer=LockController.FAILED;
        }
        if("LOCK".equals(type)||"SECURITY_LOCK".equals(type)||"REASSIGN_REVOKE_LOCK".equals(type)){
            if(executed&&!(LockController.FULL_DO.equals(layer)||LockController.LIMITED_OVERLAY.equals(layer))){
                executed=false;error="LOCK_FAILED";layer=LockController.FAILED;
            }
        }
        if("SECURITY_LOCK".equals(type)||"LOCK".equals(type)||"REASSIGN_REVOKE_LOCK".equals(type)){
            LauncherDiagnostics.recordSecurityEvent(c,"command_"+type.toLowerCase(Locale.ROOT),executed);
        }
        finish(transport,id,executed,error,layer,current);
        if("RECALL_LOAN".equals(type)&&executed)OfflineSessionJournal.clearCommandResult(c,id);
    }
    private static JSONObject resultPayload(String id,boolean executed,String error,String layer,JSONObject observed)throws Exception{
        JSONObject result=new JSONObject().put("command_id",id).put("stage","RESULT")
            .put("status",executed?"EXECUTED":"FAILED")
            .put("outcome",executed?"EXECUTED":"FAILED").put("lock_level",layer)
            .put("observed_loan_session_id",observed.getString("session"))
            .put("observed_revision",observed.getLong("revision"))
            .put("result",new JSONObject().put("lock_level",layer));
        if(!executed&&error!=null&&!error.isEmpty())result.put("error_code",error);
        return result;
    }
    private static void finish(Transport transport,String id,boolean executed,String error,String layer,JSONObject observed)throws Exception{
        transport.call("command-ack",resultPayload(id,executed,error,layer,observed));
    }
    static boolean isConditionalRevocation(JSONObject command){
        if(command==null)return false;
        String type=type(command);
        return "REASSIGN_REVOKE_LOCK".equals(type)||"RECALL_LOAN".equals(type);
    }
    /** True when a conditional recall/reassign command must be handled before
     * any newer snapshot revision may erase the local session. */
    static boolean hasConditionalRevocation(JSONObject server){
        JSONArray commands=server==null?null:server.optJSONArray("commands");
        if(commands==null)return false;
        for(int i=0;i<commands.length();i++)
            if(isConditionalRevocation(commands.optJSONObject(i)))return true;
        return false;
    }
    /** True when the server snapshot carries a command of the given canonical type. */
    static boolean hasCommand(JSONObject server,String target){
        JSONArray commands=server==null?null:server.optJSONArray("commands");
        if(commands==null)return false;
        for(int i=0;i<commands.length();i++){
            JSONObject command=commands.optJSONObject(i);
            if(command!=null&&target.equals(type(command)))return true;
        }
        return false;
    }
    private static String reason(JSONObject command){
        JSONObject payload=command.optJSONObject("payload");
        String reason=payload==null?"":payload.optString("reason",payload.optString("message",""));
        if(reason.length()>200)reason=reason.substring(0,200);
        return reason;
    }
    private static void deliverNotice(Context c,String commandId,JSONObject payload)throws Exception{
        if(payload==null)throw new IllegalArgumentException("Missing notice payload");
        String text=payload.optString("text",payload.optString("message","")).trim();
        if(text.isEmpty()||text.length()>500)throw new IllegalArgumentException("Invalid notice text");
        String messageId=payload.optString("message_id","");
        if(!messageId.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))
            messageId=UUID.nameUUIDFromBytes(("notify:"+commandId).getBytes(StandardCharsets.UTF_8)).toString();
        long remaining=payload.optLong("remaining_ms",payload.optLong("ttl_ms",60_000L));
        if(remaining<=0)remaining=60_000L;
        if(remaining>86_400_000L)remaining=86_400_000L;
        JSONArray incoming=new JSONArray().put(new JSONObject().put("message_id",messageId)
            .put("text",text).put("remaining_ms",remaining));
        NoticeInbox.acceptForDevice(c,OfflineSessionJournal.current(c).deviceKey,incoming);
        NoticeOverlayService.refresh(c);
    }
    /** Flush local EXIT/HANDOVER entries idempotently; a 409 priority guard keeps them. */
    static void flushJournal(Context c,Transport transport)throws Exception{
        JSONArray entries=OfflineSessionJournal.offlineJournal(c);if(entries.length()==0)return;
        try{
            JSONObject answer=transport.call("offline-journal",new JSONObject().put("entries",entries));
            OfflineSessionJournal.acknowledgeOfflineJournal(c,answer);
        }catch(ManagedRelay.Rejected rejected){
            if(rejected.status==409&&("SECURITY_LOCK_PRIORITY".equals(rejected.code)||"JOURNAL_SESSION_MISMATCH".equals(rejected.code))){
                LauncherDiagnostics.recordOperationalEvent(c,"managed_offline_journal",rejected.code);
                return;
            }
            throw rejected;
        }
    }
}
