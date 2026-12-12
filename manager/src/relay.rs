//! Authenticated transport for the existing Inventory PDA Manager relay.
//! Calls belong on a worker thread; never persist or log bearer tokens.
use crate::{directory::Employee,store::{Apply,LoanEvent,Store}};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::{json,Value};
use std::{cell::RefCell,io::Read,time::{Duration,Instant}};

const BASE:&str="https://inventory.supra.cc.cd";
const MAX_BODY:u64=16*1024*1024;
#[derive(Debug,PartialEq,Eq)]
pub enum RelayError {Auth,Transport,Http(u16),Malformed,LocalStorage,HistoryBootstrap}
fn client()->Result<Client,RelayError>{
    Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15))
        .build().map_err(|_|RelayError::Transport)
}
fn decode(r:reqwest::blocking::Response)->Result<Value,RelayError>{
    let status=r.status().as_u16();
    if status==401||status==403{return Err(RelayError::Auth);}
    if !(200..300).contains(&status){return Err(RelayError::Http(status));}
    let mut bytes=Vec::new();
    r.take(MAX_BODY+1).read_to_end(&mut bytes).map_err(|_|RelayError::Transport)?;
    if bytes.len() as u64>MAX_BODY{return Err(RelayError::Malformed);}
    serde_json::from_slice(&bytes).map_err(|_|RelayError::Malformed)
}
struct Session{bearer:String,refresh:Option<String>,renew_at:Option<Instant>}
impl Session{
    fn from_reply(reply:&Value)->Result<Self,RelayError>{
        let read=|k:&str|reply.get(k).and_then(Value::as_str).filter(|v|!v.is_empty()&&v.len()<=16384).map(str::to_owned).ok_or(RelayError::Malformed);
        let expires=reply.get("expires_in").and_then(Value::as_u64).filter(|v|(60..=86400).contains(v)).ok_or(RelayError::Malformed)?;
        Ok(Self{bearer:read("id_token")?,refresh:Some(read("refresh_token")?),renew_at:Some(Instant::now()+Duration::from_secs(expires.saturating_sub(60).max(1)))})
    }
}
pub struct RelayClient{http:Client,session:RefCell<Session>,client_id:String}
#[derive(Deserialize)]
struct WireEvent {seq:i64,event:WireLoan}
#[derive(Deserialize)]
struct WireLoan {
    id:String,device:String,revision:i64,session:String,employee:String,
    name:String,contractor:String,at:i64,returned:bool,
}
#[derive(Deserialize)]
struct SyncPage {events:Vec<WireEvent>,devices:Vec<Value>,state_cursor:i64,policy_rev:i64,more:bool}
impl RelayClient{
    /// Existing privileged Agent login does not replace a Web/PDA session.
    /// Only eligible existing Inventory accounts are accepted by the server.
    pub fn login_privileged(username:&str,proof:&str,client_id:String)->Result<Self,RelayError>{
        let http=client()?;
        let body=serde_json::to_vec(&json!({"username":username,"password":proof})).map_err(|_|RelayError::Malformed)?;
        let reply=decode(http.post(format!("{BASE}/api/auth/privileged-agent-login"))
            .header("Content-Type","application/json").body(body).send().map_err(|_|RelayError::Transport)?)?;
        Ok(Self{http,session:RefCell::new(Session::from_reply(&reply)?),client_id})
    }
    pub fn from_authenticated_agent_token(bearer:String,client_id:String)->Result<Self,RelayError>{
        if bearer.trim().is_empty(){return Err(RelayError::Auth);}
        Ok(Self{http:client()?,session:RefCell::new(Session{bearer,refresh:None,renew_at:None}),client_id})
    }
    fn renew_if_due(&self)->Result<(),RelayError>{
        let mut session=self.session.borrow_mut();
        if !session.renew_at.is_some_and(|t|Instant::now()>=t){return Ok(());}
        let refresh=session.refresh.as_ref().ok_or(RelayError::Auth)?;
        let raw=serde_json::to_vec(&json!({"refresh_token":refresh})).map_err(|_|RelayError::Malformed)?;
        let reply=decode(self.http.post(format!("{BASE}/api/auth/refresh")).header("Content-Type","application/json").body(raw).send().map_err(|_|RelayError::Transport)?)?;
        *session=Session::from_reply(&reply)?;
        Ok(())
    }
    fn call(&self,operation:&str,mut body:Value)->Result<Value,RelayError>{
        self.renew_if_due()?;
        body["client_id"]=json!(self.client_id);
        let raw=serde_json::to_vec(&body).map_err(|_|RelayError::Malformed)?;
        decode(self.http.post(format!("{BASE}/api/agent/pda-manager/v1/{operation}"))
            .bearer_auth(&self.session.borrow().bearer).header("Content-Type","application/json")
            .body(raw).send().map_err(|_|RelayError::Transport)?)
    }
    pub fn register(&self,store:&Store)->Result<(),RelayError>{
        let cursor=store.history_cursor().map_err(|_|RelayError::LocalStorage)?;
        let reply=match self.call("register",json!({"history_cursor":cursor})){
            Err(RelayError::Http(409))=>return Err(RelayError::HistoryBootstrap),other=>other?,
        };
        let ack=reply.get("ack_seq").and_then(Value::as_i64).ok_or(RelayError::Malformed)?;
        if ack<0||ack>cursor{return Err(RelayError::HistoryBootstrap);}
        store.save_setting("relay_registered",b"1").map_err(|_|RelayError::LocalStorage)
    }
    pub fn employee(&self,code:&str)->Result<Option<Employee>,RelayError>{
        let value=match self.call("employee",json!({"employee_code":code})){
            Err(RelayError::Http(404))=>return Ok(None),other=>other?,
        };
        let user=value.get("employee").ok_or(RelayError::Malformed)?;
        let read=|name:&str|user.get(name).and_then(Value::as_str).map(str::to_owned).ok_or(RelayError::Malformed);
        let result=Employee{code:read("employee_code")?,name:read("display_name")?,contractor:read("contractor_name")?};
        if !result.code.eq_ignore_ascii_case(code.trim())||result.name.trim().is_empty(){return Err(RelayError::Malformed);}
        Ok(Some(result))
    }
    pub fn enroll(&self,device_key:&str,credential_hash:&str)->Result<Value,RelayError>{
        self.call("enroll",json!({"device_key":device_key,"credential_hash":credential_hash}))
    }
    pub fn set_limit(&self,employee_code:&str,max_devices:u32)->Result<Value,RelayError>{
        self.call("limit",json!({"employee_code":employee_code,"max_devices":max_devices}))
    }
    pub fn set_policy(&self,device_key:&str,package_name:&str,cert_hash:&str,allowed:bool,expected_revision:i64)->Result<Value,RelayError>{
        self.call("policy",json!({"device_key":device_key,"package_name":package_name,"cert_hash":cert_hash,"allowed":allowed,"expected_revision":expected_revision}))
    }
    pub fn resolve_conflict(&self,device_key:&str,session:&str,expected_revision:i64)->Result<Value,RelayError>{
        self.call("resolve-conflict",json!({"device_key":device_key,"session":session,"expected_revision":expected_revision}))
    }
    pub fn return_pda(&self,device_key:&str,session:&str,expected_revision:i64)->Result<Value,RelayError>{
        self.call("return",json!({"device_key":device_key,"session":session,"expected_revision":expected_revision}))
    }
    /// Acknowledge only after durable local event application and snapshot commit.
    /// A missing history baseline is not silently skipped.
    pub fn pull(&self,store:&mut Store)->Result<(bool,i64),RelayError>{
        let cursor=store.state_cursor().map_err(|_|RelayError::LocalStorage)?;
        let page:SyncPage=serde_json::from_value(self.call("sync",json!({"state_cursor":cursor}))?).map_err(|_|RelayError::Malformed)?;
        if page.events.len()>100||page.devices.len()>100||page.state_cursor<cursor{return Err(RelayError::Malformed);}
        let history=store.history_cursor().map_err(|_|RelayError::LocalStorage)?;
        let mut last=0i64;
        for wire in page.events{
            if wire.seq<=0||(last>0&&last.checked_add(1)!=Some(wire.seq))||
                (last==0&&wire.seq>history.saturating_add(1)){return Err(RelayError::HistoryBootstrap);}
            let e=wire.event;
            let loan=LoanEvent{id:&e.id,device:&e.device,revision:e.revision,session:&e.session,employee:&e.employee,name:&e.name,contractor:&e.contractor,at:e.at,returned:e.returned};
            match store.apply_loan(&loan).map_err(|_|RelayError::LocalStorage)?{
                Apply::Applied if wire.seq>history=>{},
                Apply::Duplicate=>{},
                Apply::Applied=>return Err(RelayError::HistoryBootstrap),
                Apply::Gap|Apply::Conflict=>return Err(RelayError::HistoryBootstrap),
            }
            last=wire.seq;
        }
        store.save_device_page(cursor,page.state_cursor,&page.devices).map_err(|_|RelayError::LocalStorage)?;
        if last>history{store.advance_history_cursor(history,last).map_err(|_|RelayError::LocalStorage)?;}
        if last>0{self.call("ack",json!({"seq":last}))?;}
        Ok((page.more,page.policy_rev))
    }
}

#[cfg(test)]
mod session_tests{
    use super::*;
    #[test]
    fn renewal_reply_requires_all_credentials_and_bounded_lifetime(){
        let reply=json!({"id_token":"synthetic-id","refresh_token":"synthetic-refresh","expires_in":3600});
        let s=Session::from_reply(&reply).unwrap();
        assert_eq!(s.bearer,"synthetic-id");
        assert!(s.renew_at.unwrap()>Instant::now());
        for bad in [json!({"id_token":"x","expires_in":3600}),json!({"id_token":"x","refresh_token":"y","expires_in":0}),json!({"id_token":"x","refresh_token":"y","expires_in":999999})]{
            assert!(Session::from_reply(&bad).is_err());
        }
    }
}
