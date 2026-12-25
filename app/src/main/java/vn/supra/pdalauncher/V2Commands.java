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
        JSONObject syncState=OfflineSessionJournal.syncState(c);
        long rev=syncState.has("loan_rev")?syncState.optLong("loan_rev",-1L):-1L;
        return new JSONObject().put("session",state.active()?state.session:"")
            .put("employee",state.active()?state.employee:"")
            .put("revision",rev);
    }
    static String sessionPresence(JSONObject payload){
        if(payload==null||!payload.has("observed_loan_session_id")||payload.isNull("observed_loan_session_id"))return "missing";
        Object raw=payload.opt("observed_loan_session_id");
        if(!(raw instanceof String))return "missing";
        return ((String)raw).isEmpty()?"empty":"present";
    }
    static long readObservedRevision(JSONObject payload){
        if(payload==null||!payload.has("observed_revision")||payload.isNull("observed_revision"))return -1L;
        Object raw=payload.opt("observed_revision");
        if(!(raw instanceof Number))return -1L;
        if(raw instanceof Double||raw instanceof Float){
            double d=((Number)raw).doubleValue();
            if(Double.isNaN(d)||Double.isInfinite(d)||Math.floor(d)!=d)return -1L;
        }
        long rev=((Number)raw).longValue();
        return rev>=0L?rev:-1L;
    }
    static boolean hasValidObservedCondition(JSONObject payload){
        return !"missing".equals(sessionPresence(payload))&&readObservedRevision(payload)>=0L;
    }
    private static boolean isConditionRequiredRejection(ManagedRelay.Rejected rejected){
        return rejected!=null&&rejected.status==400
            &&BorrowErrorMapper.COMMAND_CONDITION_REQUIRED.equals(rejected.code);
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
    interface PendingResultStore {
        java.util.Map<String,JSONObject> pendingResults()throws Exception;
        void recordTombstone(String commandId)throws Exception;
        default void recordDiagnostic(String detail){}
    }
    private static boolean isConfirmedMissingOrTerminal(ManagedRelay.Rejected rejected){
        return rejected.status==404||"COMMAND_NOT_FOUND".equals(rejected.code)
            ||"COMMAND_ALREADY_TERMINAL".equals(rejected.code);
    }
    private static boolean isUnclearSequenceConflict(ManagedRelay.Rejected rejected){
        return rejected.status==409
            &&("COMMAND_NOT_ACKED".equals(rejected.code)||"COMMAND_NOT_SENT".equals(rejected.code));
    }
    static JSONObject buildReconcileAck(String id,JSONObject payload)throws Exception{
        JSONObject ack=new JSONObject().put("command_id",id).put("stage","ACK");
        if(!"missing".equals(sessionPresence(payload))){
            ack.put("observed_loan_session_id",payload.optString("observed_loan_session_id",""));
        }
        long rev=readObservedRevision(payload);
        if(rev>=0L){
            ack.put("observed_revision",rev);
        }
        return ack;
    }
    /** Replay any durable RESULT whose server response was lost (even if the command
     * already transitioned to terminal state and disappeared from pending commands). */
    static boolean flushPendingResults(Context c,Transport transport)throws Exception{
        return flushPendingResults(new PendingResultStore(){
            @Override public java.util.Map<String,JSONObject> pendingResults()throws Exception{
                return OfflineSessionJournal.pendingCommandResults(c);
            }
            @Override public void recordTombstone(String commandId)throws Exception{
                OfflineSessionJournal.recordCommandTombstone(c,commandId);
            }
            @Override public void recordDiagnostic(String detail){
                LauncherDiagnostics.recordOperationalEvent(c,"v2_command_result",detail);
            }
        },transport);
    }
    static boolean flushPendingResults(PendingResultStore store,Transport transport)throws Exception{
        java.util.Map<String,JSONObject> pending=store.pendingResults();
        if(pending.isEmpty())return false;
        boolean flushed=false;
        for(java.util.Map.Entry<String,JSONObject> entry:pending.entrySet()){
            String id=entry.getKey();
            JSONObject payload=entry.getValue();
            String cmdType=canonical(payload.optString("command_type",payload.optString("type","UNKNOWN")));
            if(cmdType.isEmpty())cmdType="UNKNOWN";
            if(!"SECURITY_LOCK".equals(cmdType)&&!hasValidObservedCondition(payload)){
                // Never fabricate revision 0 or expected_loan_session_id for a legacy
                // stored RESULT missing observed fields; preserve it and isolate.
                store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                    "command-ack","RESULT",cmdType,"PENDING_RESULT",0,
                    "MISSING_OBSERVED_CONDITION","",readObservedRevision(payload),
                    sessionPresence(payload),"isolated"));
                continue;
            }
            try{
                JSONObject answer=transport.call("command-ack",payload);
                if(isTerminalAckState(answer)){
                    store.recordTombstone(id);
                    flushed=true;
                }else{
                    store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                        "command-ack","RESULT",cmdType,answer.optString("state","UNKNOWN"),200,
                        "NON_TERMINAL_RESULT","",readObservedRevision(payload),
                        sessionPresence(payload),"kept_durable"));
                }
            }catch(ManagedRelay.Rejected rejected){
                if(isConfirmedMissingOrTerminal(rejected)){
                    store.recordTombstone(id);
                    flushed=true;
                }else if(isConditionRequiredRejection(rejected)){
                    // Keep RESULT durable and isolate this command so independent
                    // commands continue without dropping evidence.
                    store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                        "command-ack","RESULT",cmdType,"PENDING_RESULT",rejected.status,
                        rejected.code,rejected.correlationId,readObservedRevision(payload),
                        sessionPresence(payload),"isolated"));
                }else if(isUnclearSequenceConflict(rejected)){
                    // 409 COMMAND_NOT_ACKED / COMMAND_NOT_SENT does not prove terminal state.
                    // Reconcile once with ACK for the exact command_id & observed session/revision;
                    // keep RESULT durable if still unclear so we neither drop it nor block later commands.
                    if("COMMAND_NOT_ACKED".equals(rejected.code)){
                        if(reconcileUnackedResult(store,transport,id,payload)){
                            flushed=true;
                        }
                    }else{
                        store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                            "command-ack","RESULT",cmdType,"PENDING_RESULT",rejected.status,
                            rejected.code,rejected.correlationId,readObservedRevision(payload),
                            sessionPresence(payload),"kept_durable"));
                    }
                }else{
                    throw rejected;
                }
            }
        }
        return flushed;
    }
    private static boolean reconcileUnackedResult(PendingResultStore store,Transport transport,String id,JSONObject payload)throws Exception{
        String cmdType=canonical(payload.optString("command_type",payload.optString("type","UNKNOWN")));
        if(cmdType.isEmpty())cmdType="UNKNOWN";
        try{
            JSONObject ackAnswer=transport.call("command-ack",buildReconcileAck(id,payload));
            if(isTerminalAckState(ackAnswer)){
                store.recordTombstone(id);
                return true;
            }
            String ackState=ackAnswer.optString("state",ackAnswer.optString("status","")).trim().toUpperCase(Locale.ROOT);
            if("ACKED".equals(ackState)&&ackAnswer.optBoolean("condition_matched",true)){
                try{
                    JSONObject replayAnswer=transport.call("command-ack",payload);
                    if(isTerminalAckState(replayAnswer)){
                        store.recordTombstone(id);
                        return true;
                    }
                    store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                        "command-ack","RESULT",cmdType,replayAnswer.optString("state","UNKNOWN"),200,
                        "RECONCILE_NON_TERMINAL","",readObservedRevision(payload),
                        sessionPresence(payload),"kept_durable"));
                    return false;
                }catch(ManagedRelay.Rejected replayRejected){
                    if(isConfirmedMissingOrTerminal(replayRejected)){
                        store.recordTombstone(id);
                        return true;
                    }
                    if(isUnclearSequenceConflict(replayRejected)||isConditionRequiredRejection(replayRejected)){
                        store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                            "command-ack","RESULT",cmdType,"ACKED",replayRejected.status,
                            replayRejected.code,replayRejected.correlationId,readObservedRevision(payload),
                            sessionPresence(payload),isConditionRequiredRejection(replayRejected)?"isolated":"kept_durable"));
                        return false;
                    }
                    throw replayRejected;
                }
            }
            store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                "command-ack","ACK",cmdType,ackState.isEmpty()?"UNKNOWN":ackState,200,
                "RECONCILE_PENDING","",readObservedRevision(payload),
                sessionPresence(payload),"kept_durable"));
            return false;
        }catch(ManagedRelay.Rejected ackRejected){
            if(isConfirmedMissingOrTerminal(ackRejected)){
                store.recordTombstone(id);
                return true;
            }
            if(isUnclearSequenceConflict(ackRejected)||isConditionRequiredRejection(ackRejected)){
                store.recordDiagnostic(BorrowErrorMapper.formatCommandDiagnostic(
                    "command-ack","ACK",cmdType,"SENT",ackRejected.status,
                    ackRejected.code,ackRejected.correlationId,readObservedRevision(payload),
                    sessionPresence(payload),isConditionRequiredRejection(ackRejected)?"isolated":"kept_durable"));
                return false;
            }
            throw ackRejected;
        }
    }
    /** Priority 3: non-security commands only after the offline journal is clean. */
    static void processPending(Context c,JSONObject server,Transport transport)throws Exception{
        JSONArray commands=server.optJSONArray("commands");if(commands==null)return;
        for(int i=0;i<commands.length();i++){
            JSONObject command=commands.optJSONObject(i);if(command==null)continue;
            String type=type(command);
            if("SECURITY_LOCK".equals(type)||!known(type))continue;
            try{
                execute(c,command,transport);
            }catch(ManagedRelay.Rejected rejected){
                if(isConditionRequiredRejection(rejected)){
                    // Isolate this command without dropping holds/results so
                    // independent commands and sync flows can continue.
                    String state=command.optString("state","UNKNOWN").trim().toUpperCase(Locale.ROOT);
                    long rev=-1L;String sessPresence="missing";
                    try{
                        JSONObject obs=observed(c);
                        rev=obs.optLong("revision",-1L);
                        sessPresence=obs.optString("session","").isEmpty()?"empty":"present";
                    }catch(Exception ignored){}
                    LauncherDiagnostics.recordOperationalEvent(c,"v2_command_ack",
                        BorrowErrorMapper.formatCommandDiagnostic(
                            "command-ack","ACK",type,state,rejected.status,rejected.code,
                            rejected.correlationId,rev,sessPresence,"isolated"));
                    continue;
                }
                throw rejected;
            }
        }
    }
    static boolean isTerminalAckState(JSONObject ackAnswer){
        if(ackAnswer==null)return false;
        String state=ackAnswer.optString("state",ackAnswer.optString("status","")).trim().toUpperCase(Locale.ROOT);
        return "EXECUTED".equals(state)||"FAILED".equals(state)||"EXPIRED".equals(state)||"SUPERSEDED".equals(state);
    }
    static boolean shouldExecuteAfterAck(boolean security,JSONObject ackAnswer,boolean tombstoned){
        if(tombstoned||ackAnswer==null)return false;
        if(isTerminalAckState(ackAnswer))return false;
        if(ackAnswer.has("execute_allowed")&&!ackAnswer.optBoolean("execute_allowed",false))return false;
        if(!security&&!ackAnswer.optBoolean("condition_matched",true))return false;
        // Allow retry when backend already recorded ACKED and returned execute_allowed=true.
        if(ackAnswer.optBoolean("duplicate",false)){
            String state=ackAnswer.optString("state",ackAnswer.optString("status","")).trim().toUpperCase(Locale.ROOT);
            return "ACKED".equals(state)&&ackAnswer.optBoolean("execute_allowed",false);
        }
        return true;
    }
    private static void execute(Context c,JSONObject command,Transport transport)throws Exception{
        String id=command.optString("command_id");if(id.isEmpty())return;
        String type=type(command);boolean security="SECURITY_LOCK".equals(type);
        JSONObject stored=OfflineSessionJournal.commandResult(c,id);
        boolean tombstoned=OfflineSessionJournal.isCommandTombstoned(c,id);
        if(stored==null&&tombstoned)return;
        JSONObject observed;
        if(stored!=null){
            if(!security&&!hasValidObservedCondition(stored)){
                LauncherDiagnostics.recordOperationalEvent(c,"v2_command_ack",
                    BorrowErrorMapper.formatCommandDiagnostic(
                        "command-ack","ACK",type,command.optString("state","UNKNOWN").trim().toUpperCase(Locale.ROOT),
                        0,"MISSING_OBSERVED_CONDITION","",readObservedRevision(stored),
                        sessionPresence(stored),"isolated"));
                return;
            }
            observed=new JSONObject()
                .put("session",stored.optString("observed_loan_session_id",""))
                .put("revision",readObservedRevision(stored));
        }else{
            observed=observed(c);
        }
        String observedSession=observed.getString("session");long observedRevision=observed.getLong("revision");
        if(!security&&observedRevision<0L){
            LauncherDiagnostics.recordOperationalEvent(c,"v2_command_ack",
                BorrowErrorMapper.formatCommandDiagnostic(
                    "command-ack","ACK",type,command.optString("state","UNKNOWN").trim().toUpperCase(Locale.ROOT),
                    0,"MISSING_OBSERVED_CONDITION","",observedRevision,
                    observedSession.isEmpty()?"empty":"present","isolated"));
            return;
        }
        JSONObject ack=new JSONObject().put("command_id",id).put("stage","ACK");
        if(!security)ack.put("observed_loan_session_id",observedSession).put("observed_revision",observedRevision);
        JSONObject ackAnswer=transport.call("command-ack",ack);
        if(stored!=null){
            // RESULT was already committed with the local revocation. A lost
            // packet must replay that exact idempotent RESULT, not re-check the
            // condition against the now-empty session and report mismatch.
            if(!isTerminalAckState(ackAnswer))transport.call("command-ack",stored);
            OfflineSessionJournal.recordCommandTombstone(c,id);
            return;
        }
        if(!shouldExecuteAfterAck(security,ackAnswer,tombstoned)){
            if(!security&&ackAnswer!=null&&!ackAnswer.optBoolean("condition_matched",true)){
                LauncherDiagnostics.recordSecurityEvent(c,"command_condition_mismatch",false);
            }
            if(isTerminalAckState(ackAnswer))OfflineSessionJournal.recordCommandTombstone(c,id);
            return;
        }
        // Re-read the durable local session/revision AFTER the ACK round-trip.
        // The pre-ACK snapshot is not authoritative: a new MNV may have been
        // borrowed while ACK was in flight. The synchronized revocation below
        // checks the same expected condition atomically before deleting.
        JSONObject current=observed(c);
        if(!security&&!conditionMatches(command,current)){
            finish(transport,id,type,false,"CONDITION_MISMATCH",LockController.FAILED,current,false,false);
            OfflineSessionJournal.recordCommandTombstone(c,id);
            return;
        }
        String conditionSession=expectedSession(command,current);
        long conditionRevision=expectedRevision(command,current);
        String layer=LockController.NONE;boolean executed=true;String error="";
        Boolean sessionRevoked=null,lockApplied=null;
        try{
            if("LOCK".equals(type)||"SECURITY_LOCK".equals(type)){
                // L10: Permanent/indefinite lock is disabled operationally. Reject
                // cleanly so an older EXE cannot trap a 0.4.15 device permanently.
                executed=false;error="PERMANENT_LOCK_DISABLED";layer=LockController.FAILED;
            }else if("UNLOCK".equals(type)){
                layer=LockController.unlock(c);
            }else if("REASSIGN_REVOKE_LOCK".equals(type)){
                boolean revoked=OfflineSessionJournal.revokeSessionIfMatches(c,id,conditionSession,conditionRevision,null);
                sessionRevoked=revoked;
                if(!revoked){
                    lockApplied=false;executed=false;error="CONDITION_MISMATCH";layer=LockController.FAILED;
                }else{
                    SessionRevokeHandoff.notifyRevoked(c,type,current.optString("session",""),current.optString("employee",""),id);
                    layer=LockController.lock(c,false,id,reason(command));
                    boolean locked=LockController.FULL_DO.equals(layer)||LockController.LIMITED_OVERLAY.equals(layer);
                    lockApplied=locked;executed=locked;
                    if(!executed){error="LOCK_FAILED";layer=LockController.FAILED;}
                }
            }else if("RECALL_LOAN".equals(type)){
                // Backend recall only revokes the stale loan session. It must
                // not lock the device, push it into waiting approval, or log out
                // Báo hàng 1291. Persist RESULT in the same commit as clearing.
                JSONObject committed=resultPayload(id,type,true,"",LockController.NONE,current,true,false);
                boolean revoked=OfflineSessionJournal.revokeSessionIfMatches(c,id,conditionSession,conditionRevision,committed);
                sessionRevoked=revoked;lockApplied=false;
                if(!revoked){executed=false;error="CONDITION_MISMATCH";layer=LockController.FAILED;}
            }else if("NOTIFY".equals(type)){
                deliverNotice(c,id,command.optJSONObject("payload"));
            }
        }catch(RuntimeException e){
            executed=false;error="LOCK_FAILED";
            if("REASSIGN_REVOKE_LOCK".equals(type)||"RECALL_LOAN".equals(type)){
                if(sessionRevoked==null)sessionRevoked=false;
                if(lockApplied==null)lockApplied=false;
            }
            if("LOCK".equals(type)||"UNLOCK".equals(type)||"SECURITY_LOCK".equals(type)||"REASSIGN_REVOKE_LOCK".equals(type)||"RECALL_LOAN".equals(type))layer=LockController.FAILED;
        }
        if("LOCK".equals(type)||"SECURITY_LOCK".equals(type)||"REASSIGN_REVOKE_LOCK".equals(type)){
            if(executed&&!(LockController.FULL_DO.equals(layer)||LockController.LIMITED_OVERLAY.equals(layer))){
                executed=false;error="LOCK_FAILED";layer=LockController.FAILED;
                if("REASSIGN_REVOKE_LOCK".equals(type))lockApplied=false;
            }
        }
        if("SECURITY_LOCK".equals(type)||"LOCK".equals(type)||"REASSIGN_REVOKE_LOCK".equals(type)){
            LauncherDiagnostics.recordSecurityEvent(c,"command_"+type.toLowerCase(Locale.ROOT),executed);
        }
        finish(transport,id,type,executed,error,layer,current,sessionRevoked,lockApplied);
        OfflineSessionJournal.recordCommandTombstone(c,id);
    }
    static JSONObject resultPayload(String id,String type,boolean executed,String error,String layer,JSONObject observed,Boolean sessionRevoked,Boolean lockApplied)throws Exception{
        JSONObject inner=new JSONObject().put("lock_level",layer);
        JSONObject result=new JSONObject().put("command_id",id).put("stage","RESULT")
            .put("status",executed?"EXECUTED":"FAILED")
            .put("outcome",executed?"EXECUTED":"FAILED").put("lock_level",layer)
            .put("observed_loan_session_id",observed.getString("session"))
            .put("observed_revision",observed.getLong("revision"))
            .put("result",inner);
        if("RECALL_LOAN".equals(type)||"REASSIGN_REVOKE_LOCK".equals(type)){
            boolean revoked=sessionRevoked!=null&&sessionRevoked;
            boolean locked=lockApplied!=null&&lockApplied;
            inner.put("session_revoked",revoked).put("lock_applied",locked);
            result.put("session_revoked",revoked).put("lock_applied",locked);
        }
        if(!executed&&error!=null&&!error.isEmpty())result.put("error_code",error);
        return result;
    }
    private static void finish(Transport transport,String id,String type,boolean executed,String error,String layer,JSONObject observed,Boolean sessionRevoked,Boolean lockApplied)throws Exception{
        transport.call("command-ack",resultPayload(id,type,executed,error,layer,observed,sessionRevoked,lockApplied));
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
        String messageId=NoticeInbox.canonicalMessageId(payload.optString("message_id",""));
        if(!NoticeInbox.validId(messageId))
            messageId=UUID.nameUUIDFromBytes(("notify:"+commandId).getBytes(StandardCharsets.UTF_8)).toString();
        boolean hasRemaining=payload.has("remaining_ms")||payload.has("ttl_ms");
        long remaining=payload.optLong("remaining_ms",payload.optLong("ttl_ms",60_000L));
        if(hasRemaining&&remaining<=0)return;
        if(remaining>86_400_000L)remaining=86_400_000L;
        JSONObject incoming=new JSONObject().put("message_id",messageId)
            .put("text",text).put("remaining_ms",remaining);
        if(payload.optBoolean("dismissed",false))incoming.put("dismissed",true);
        NoticeInbox.mergeOneForDevice(c,OfflineSessionJournal.current(c).deviceKey,incoming);
        NoticeOverlayService.refresh(c);
    }
    static boolean isRetryableJournalRejection(int status,String code){
        if(status==429||status==503)return true;
        if(status==409){
            return "SECURITY_LOCK_PRIORITY".equals(code)
                ||"JOURNAL_SESSION_MISMATCH".equals(code)
                ||"TRUSTED_TIME_REQUIRED".equals(code);
        }
        return false;
    }
    /** Flush local EXIT/HANDOVER entries idempotently; retryable 409/429/503 guards keep them durable. */
    static void flushJournal(Context c,Transport transport)throws Exception{
        JSONArray entries=OfflineSessionJournal.offlineJournal(c);if(entries.length()==0)return;
        try{
            JSONObject answer=transport.call("offline-journal",new JSONObject().put("entries",entries));
            TrustedServerClock.observe(c,answer);
            OfflineSessionJournal.acknowledgeOfflineJournal(c,answer);
        }catch(ManagedRelay.Rejected rejected){
            if(isRetryableJournalRejection(rejected.status,rejected.code)){
                LauncherDiagnostics.recordOperationalEvent(c,"managed_offline_journal",
                    rejected.code.isEmpty()?("HTTP_"+rejected.status):rejected.code);
                return;
            }
            throw rejected;
        }
    }
}
