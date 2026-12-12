//! Read-only Inventory employee lookup. Use only from an authorized EXE
//! worker thread with a valid interactive management bearer token. Never
//! provision the token to PDAs or persist/log it in this module.
use reqwest::blocking::Client;
use serde::Deserialize;
use std::{io::Read, time::Duration};

const URL: &str = "https://inventory.supra.cc.cd/api/admin/users";
const PAGE: usize = 200;
const MAX_PAGES: usize = 10;
const MAX_BYTES: u64 = 1_048_576;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Employee {
    pub code: String,
    pub name: String,
    pub contractor: String,
}
#[derive(Deserialize)]
struct User {
    employee_code: Option<String>,
    display_name: String,
    contractor_name: Option<String>,
    status: String,
}
#[derive(Deserialize)]
struct Page {
    items: Vec<User>,
    count: usize,
    total: usize,
    limit: usize,
    offset: usize,
}
#[derive(Debug, PartialEq, Eq)]
pub enum LookupError {
    InvalidCode, Auth, Transport, InvalidResponse, Incomplete, Ambiguous,
}
fn valid_code(code: &str) -> bool {
    !code.is_empty() && code.len() <= 64 &&
        code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn scan_page(p: Page, requested: &str, offset: usize, previous_total: Option<usize>,
             found: &mut Option<Employee>) -> Result<usize, LookupError> {
    if p.offset != offset || p.limit != PAGE || p.items.len() != p.count ||
        p.count > PAGE || p.count != p.total.saturating_sub(offset).min(PAGE) ||
        previous_total.is_some_and(|n| n != p.total) {
        return Err(LookupError::Incomplete);
    }
    for user in p.items {
        let Some(code) = user.employee_code else { continue };
        if !code.eq_ignore_ascii_case(requested) || user.status != "ACTIVE" { continue }
        if found.is_some() { return Err(LookupError::Ambiguous); }
        if user.display_name.trim().is_empty() || !valid_code(&code) {
            return Err(LookupError::InvalidResponse);
        }
        *found = Some(Employee {code, name:user.display_name, contractor:user.contractor_name.unwrap_or_default()});
    }
    Ok(p.total)
}
pub struct Directory(Client);
impl Directory {
    pub fn new() -> Result<Self, LookupError> {
        Client::builder().https_only(true).redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(12))
            .build().map(Self).map_err(|_| LookupError::Transport)
    }
    pub fn lookup(&self, code: &str, bearer: &str) -> Result<Option<Employee>, LookupError> {
        let code = code.trim();
        if !valid_code(code) { return Err(LookupError::InvalidCode); }
        if bearer.trim().is_empty() { return Err(LookupError::Auth); }
        let mut found=None;
        let mut total=None;
        for i in 0..MAX_PAGES {
            let offset=i*PAGE;
            let response=self.0.get(URL).bearer_auth(bearer)
                .query(&[("query",code),("status","ACTIVE"),("limit","200"),("offset",&offset.to_string())])
                .header("Accept","application/json").send().map_err(|_| LookupError::Transport)?;
            match response.status().as_u16() {
                200=>{}, 401|403=>return Err(LookupError::Auth),
                _=>return Err(LookupError::Transport),
            }
            let mut bytes=Vec::new();
            response.take(MAX_BYTES+1).read_to_end(&mut bytes).map_err(|_| LookupError::Transport)?;
            if bytes.len() as u64 > MAX_BYTES {return Err(LookupError::InvalidResponse);}
            let p:Page=serde_json::from_slice(&bytes).map_err(|_| LookupError::InvalidResponse)?;
            let n=scan_page(p,code,offset,total,&mut found)?;
            total=Some(n);
            if offset+PAGE>=n {return Ok(found);}
        }
        Err(LookupError::Incomplete)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn parse(s:&str)->Page {serde_json::from_str(s).unwrap()}
    #[test]
    fn exact_active_match_and_missing_contractor() {
        let p=parse(r#"{"items":[{"employee_code":"NV0012","display_name":"Other","contractor_name":"Test","status":"ACTIVE"},{"employee_code":"nv001","display_name":"Synthetic","contractor_name":null,"status":"ACTIVE"},{"employee_code":"NV001","display_name":"Disabled","status":"DISABLED"}],"count":3,"total":3,"limit":200,"offset":0}"#);
        let mut found=None;
        assert_eq!(scan_page(p,"NV001",0,None,&mut found),Ok(3));
        assert_eq!(found.unwrap(),Employee{code:"nv001".into(),name:"Synthetic".into(),contractor:String::new()});
    }
    #[test]
    fn reject_ambiguous_or_incomplete() {
        let p=parse(r#"{"items":[{"employee_code":"NV001","display_name":"A","status":"ACTIVE"},{"employee_code":"nv001","display_name":"B","status":"ACTIVE"}],"count":2,"total":2,"limit":200,"offset":0}"#);
        assert_eq!(scan_page(p,"NV001",0,None,&mut None),Err(LookupError::Ambiguous));
        let p=parse(r#"{"items":[],"count":0,"total":1,"limit":200,"offset":0}"#);
        assert_eq!(scan_page(p,"NV001",0,None,&mut None),Err(LookupError::Incomplete));
        assert!(!valid_code("%"));
    }
}
