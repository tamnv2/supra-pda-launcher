//! The approved dark dashboard is the actual desktop UI, not a background image
//! or a skin on the previous Win32 ListView. All controls are Rust widgets.
include!("dashboard_worker.rs");
#[path="dashboard_model.rs"]
mod model;
#[path="adb_panel.rs"]
mod adb_panel;
// Spec Mục 12 Phase 1: hide remote APK install/remove UI while keeping the
// signed-package module, routes and legacy commands compiled for compatibility.
const REMOTE_APK_UI_ENABLED:bool=false;
const ROW_H1:f32=30.0;
const ROW_H2:f32=34.0;
const AUTO_REASON_FORCE_RETURN:&str="[Manager tự ghi] Xác nhận buộc trả PDA";
const AUTO_REASON_FORCE_RECALL:&str="[Manager tự ghi] Xác nhận gọi PDA về chờ duyệt lại";
const AUTO_REASON_SOFT_DELETE:&str="[Manager tự ghi] Xác nhận xóa PDA thành tombstone";
const AUTO_REASON_LAUNCHER_HANDOVER:&str="[Manager tự ghi] Xác nhận bàn giao Launcher";
const AUTO_REASON_LAUNCHER_REVOKE:&str="[Manager tự ghi] Xác nhận thu hồi Launcher";
const AUTO_REASON_EMERGENCY_DELETE:&str="[Manager tự ghi] Xác nhận thu hồi khẩn cấp PDA";
const AUTO_REASON_FORCE_RETURN_IMMEDIATE:&str="[Manager tự ghi] Xác nhận thoát phiên mượn ngay trên server";
const AUTO_REASON_RECALL_BATCH:&str="[Manager tự ghi] Xác nhận thu hồi phiên mượn hàng loạt";
const AUTO_REASON_REASSIGN:&str="[Manager tự ghi] Xác nhận chuyển máy cưỡng chế";
const AUTO_REASON_NOTICE_REVOKE:&str="[Manager tự ghi] Xác nhận thu hồi thông báo";
fn auto_reason_for_force_op(op:&str)->&'static str{
    match op{
        "force-return"=>AUTO_REASON_FORCE_RETURN,
        "force-recall"=>AUTO_REASON_FORCE_RECALL,
        "soft-delete"=>AUTO_REASON_SOFT_DELETE,
        "launcher-handover"=>AUTO_REASON_LAUNCHER_HANDOVER,
        _=>AUTO_REASON_LAUNCHER_REVOKE,
    }
}
use model::{AppRow,AppState,KpiFilter,apps_for,asset_selection_id,stage,identity,pending};
use egui::{Color32 as C,RichText as T,Vec2,Align,Layout,Stroke,Sense};
use crate::lock::{AttemptResult,UnlockMethod};
use supra_pda_manager_core::{
    hello::{HelloAttemptTracker,WindowsHello},
    session_gate::{HelloOutcome,LockReason,unlock_with_fallback,verify_hello},
    v2_contract::{CommandState,LockLevel},ui_prefs,
};
// 0 chưa kiểm, 3 đang kiểm, 1 có Windows Hello, 2 không; kiểm một lần ở luồng nền.
static HELLO_STATE:std::sync::atomic::AtomicU8=std::sync::atomic::AtomicU8::new(0);
fn hello_available(ctx:&egui::Context)->bool{
    use std::sync::atomic::Ordering::SeqCst;
    if HELLO_STATE.compare_exchange(0,3,SeqCst,SeqCst).is_ok(){
        let ctx=ctx.clone();
        thread::spawn(move||{
            let ok=supra_pda_manager_core::session_gate::HelloVerifier::status(&WindowsHello::default())==supra_pda_manager_core::session_gate::HelloStatus::Available;
            HELLO_STATE.store(if ok{1}else{2},SeqCst);ctx.request_repaint();
        });
    }
    HELLO_STATE.load(SeqCst)==1
}

// Paint one glyph at a time so the GUI text cache never retains a copy
// of the transfer code or makes it selectable for copying.
fn paint_pairing_digits(ui:&mut egui::Ui,digits:&[u8]){
    let font=egui::FontId::monospace(16.0);
    let (rect,_)=ui.allocate_exact_size(Vec2::new(10.0*digits.len() as f32,21.0),Sense::hover());
    for (index,digit) in digits.iter().enumerate(){
        ui.painter().text(rect.left_top()+Vec2::new(index as f32*10.0,0.0),
            egui::Align2::LEFT_TOP,*digit as char,font.clone(),white());
    }
}

std::thread_local!{static LIGHT_UI:std::cell::Cell<bool>=const{std::cell::Cell::new(true)};}
fn is_light()->bool{LIGHT_UI.with(|v|v.get())}
// 1B: Shared Light/Dark semantic tokens (WCAG AA >= 4.5:1 normal text).
fn bg()->C{if is_light(){C::from_rgb(244,246,250)}else{C::from_rgb(16,23,34)}}
fn side()->C{if is_light(){C::from_rgb(236,239,245)}else{C::from_rgb(20,28,41)}}
fn panel()->C{if is_light(){C::from_rgb(255,255,255)}else{C::from_rgb(24,34,48)}}
fn border()->C{if is_light(){C::from_rgb(220,227,237)}else{C::from_rgb(48,64,84)}}
fn ui_header()->C{if is_light(){C::from_rgb(235,240,247)}else{C::from_rgb(33,46,64)}}
fn select()->C{if is_light(){C::from_rgb(230,232,251)}else{C::from_rgb(41,50,89)}}
fn purple()->C{if is_light(){C::from_rgb(79,70,229)}else{C::from_rgb(79,70,229)}}
fn accent()->C{if is_light(){C::from_rgb(79,70,229)}else{C::from_rgb(129,140,248)}}
fn white()->C{if is_light(){C::from_rgb(24,34,48)}else{C::from_rgb(230,237,245)}}
fn ui_muted()->C{if is_light(){C::from_rgb(82,97,117)}else{C::from_rgb(168,181,199)}}
fn green()->C{if is_light(){C::from_rgb(4,120,87)}else{C::from_rgb(52,211,153)}}
fn amber()->C{if is_light(){C::from_rgb(161,98,7)}else{C::from_rgb(251,191,36)}}
fn red()->C{if is_light(){C::from_rgb(185,28,28)}else{C::from_rgb(248,113,113)}}
#[derive(Clone,Copy,PartialEq,Eq)]
enum UiMode{Light,Dark,Auto}
impl UiMode{
    fn name(self)->&'static str{match self{Self::Light=>"light",Self::Dark=>"dark",Self::Auto=>"auto"}}
    fn icon(self)->&'static str{match self{Self::Light=>"sun",Self::Dark=>"moon",Self::Auto=>"auto-theme"}}
    fn tooltip(self)->&'static str{match self{Self::Light=>"Giao diện sáng",Self::Dark=>"Giao diện tối",Self::Auto=>"Tự động theo giờ (06:00–18:00 sáng)"}}
    fn light(self)->bool{match self{Self::Light=>true,Self::Dark=>false,Self::Auto=>{use chrono::Timelike;let hour=chrono::Local::now().hour();(6..18).contains(&hour)}}}
    fn load()->Self{use winreg::{RegKey,enums::HKEY_CURRENT_USER};let value=RegKey::predef(HKEY_CURRENT_USER).open_subkey("Software\\SUPRA\\PDA Manager").and_then(|k|k.get_value::<String,_>("UiMode")).unwrap_or_default();match value.as_str(){"dark"=>Self::Dark,"contrast"|"auto"=>Self::Auto,_=>Self::Light}}
    fn save(self)->std::io::Result<()>{use winreg::{RegKey,enums::HKEY_CURRENT_USER};let (key,_)=RegKey::predef(HKEY_CURRENT_USER).create_subkey("Software\\SUPRA\\PDA Manager")?;key.set_value("UiMode",&self.name())}
}

const IDLE_LOCK_VALUE:&str="IdleLockMinutes";
fn load_idle_lock_minutes()->u32{
    use winreg::{RegKey,enums::HKEY_CURRENT_USER};
    let value=RegKey::predef(HKEY_CURRENT_USER).open_subkey("Software\\SUPRA\\PDA Manager").and_then(|k|k.get_value::<u32,_>(IDLE_LOCK_VALUE)).unwrap_or(crate::lock::DEFAULT_IDLE_MINUTES);
    crate::lock::normalize_idle_minutes(value)
}
fn save_idle_lock_minutes(minutes:u32)->std::io::Result<()>{
    use winreg::{RegKey,enums::HKEY_CURRENT_USER};
    let (key,_)=RegKey::predef(HKEY_CURRENT_USER).create_subkey("Software\\SUPRA\\PDA Manager")?;
    key.set_value(IDLE_LOCK_VALUE,&crate::lock::normalize_idle_minutes(minutes))
}
fn load_idle_lock_minutes_from(path:&std::path::Path)->u32{
    let raw=std::fs::read_to_string(path).ok().and_then(|s|s.trim().parse::<u32>().ok()).unwrap_or(crate::lock::DEFAULT_IDLE_MINUTES);
    crate::lock::normalize_idle_minutes(raw)
}
fn save_idle_lock_minutes_to(path:&std::path::Path,minutes:u32)->std::io::Result<()>{
    if let Some(parent)=path.parent(){std::fs::create_dir_all(parent)?;}
    std::fs::write(path,crate::lock::normalize_idle_minutes(minutes).to_string())
}
fn lock_retry_text(ms:i64)->String{let seconds=((ms.max(0)+999)/1000) as u64;format!("{} phút {:02} giây",seconds/60,seconds%60)}

// One classification drives display, filtering and sorting. Use one clock snapshot per list.
fn device_status(r:&Value,at:i64)->(u8,&'static str,C){
    if let Some(st)=r.get("status").and_then(Value::as_str).and_then(v2_contract::DeviceStatus::parse){
        let blue=C::from_rgb(if is_light(){35}else{125},if is_light(){84}else{174},if is_light(){168}else{255});
        return match st{
            v2_contract::DeviceStatus::PendingApproval=>(3,st.label(),amber()),
            v2_contract::DeviceStatus::Available=>(2,st.label(),green()),
            v2_contract::DeviceStatus::InUse=>(1,st.label(),blue),
            v2_contract::DeviceStatus::Damaged=>(10,st.label(),red()),
            v2_contract::DeviceStatus::InRepair=>(10,st.label(),amber()),
        };
    }
    if pending(r){
        if number(r,"delete_pending")==1{(3,"Chờ xóa",amber())}else if number(r,"reapproval")==1{(3,"Chờ duyệt",amber())}else if number(r,"recovery")==1{(6,"Chờ khôi phục",amber())}else{(3,"Chờ duyệt",amber())}
    }else{
        let lv=model::classify_timed_lock(r,at);
        if lv.is_active(){(9,if lv.is_indefinite(){"Khóa vô thời hạn"}else{"Đã khóa ứng dụng"},red())}
        else if lv.command_status==model::TimedLockCommandStatus::PendingDelivery{(7,"Chờ PDA nhận",amber())}
        else if lv.command_status==model::TimedLockCommandStatus::Received{(8,"Chờ áp dụng",amber())}
        else if lv.command_status==model::TimedLockCommandStatus::UnlockQueued{(8,"Chờ mở khóa",amber())}
        else if !string(r,"conflict_session").is_empty(){(4,"Xung đột",red())}
        else if number(r,"return_pending")!=0{(5,"Chờ trả",amber())}
        else if let Some(life)=model::lifecycle_text(r){
            let blue=C::from_rgb(if is_light(){35}else{125},if is_light(){84}else{174},if is_light(){168}else{255});
            match life{
                "Khả dụng"=>(2,"Khả dụng",green()),
                "Đang mượn"=>(1,"Đang mượn",blue),
                "Chờ trả"=>(5,"Chờ trả",amber()),
                "Chờ sửa"=>(10,"Hư hỏng / chờ hoặc đang sửa",amber()),
                "Chờ duyệt"=>(3,"Chờ duyệt",amber()),
                "Đã khóa ứng dụng"=>(9,"Đã khóa ứng dụng",red()),
                "Đã ngừng sử dụng"=>(11,"Đã ngừng sử dụng",ui_muted()),
                _=>(0,"Chưa xác nhận",ui_muted()),
            }
        }
        else if string(r,"session").is_empty()&&(model::damaged(r)||repair_blocks_availability(r)){(10,"Hư hỏng / chờ hoặc đang sửa",amber())}
        else if string(r,"session").is_empty(){(2,"Khả dụng",green())}
        else{(1,"Đang mượn",C::from_rgb(if is_light(){35}else{125},if is_light(){84}else{174},if is_light(){168}else{255}))}
    }
}
// A recent authenticated HTTP sample is evidence of contact, not proof of a live socket.
fn telemetry_contact(r:&Value,at:i64,manager_online:bool)->(&'static str,C,i64){
    if !pending(r)&&model::connectivity_text(r,at).is_some(){
        let last=r.get("last_sync_at").and_then(Value::as_i64).unwrap_or(0);
        if !manager_online{return ("Chưa rõ",ui_muted(),if last>0{at.saturating_sub(last).max(0)}else{-1});}
        if last<=0||last>at.saturating_add(60_000){return ("—",ui_muted(),-1);}
        let age=at.saturating_sub(last).max(0);
        let online=model::connectivity_text(r,at)==Some("Trực tuyến");
        return (if online{"Online"}else{"Offline"},if online{green()}else{ui_muted()},age);
    }
    let contact=r.get("telemetry_v1").and_then(|t|t.get("contact_at")).and_then(Value::as_i64).unwrap_or(0);
    if pending(r)||contact<=0||contact>at.saturating_add(60_000){return ("—",ui_muted(),-1);}
    let age=at.saturating_sub(contact).max(0);
    if !manager_online{return ("Chưa rõ",ui_muted(),age);}
    if age<=5*60_000{("Online",green(),age)}
    // Scheduled rest is not proof that the device is connected or powered off.
    else if night_hours(at)&&night_fleet_idle(std::slice::from_ref(r),at){("Giờ nghỉ",ui_muted(),age)}
    else if age<30*60_000{("Chờ xác nhận",amber(),age)}
    else{("Offline",ui_muted(),age)}
}
fn telemetry_battery(r:&Value,fresh:bool)->(String,C){
    if pending(r)||model::manual_asset_only(r){return ("—".into(),ui_muted());}
    let Some(p)=v2_contract::measured_battery(r)else{return ("—".into(),ui_muted());};
    let charging=r.get("telemetry_v1").and_then(|t|t.get("charging")).and_then(Value::as_bool)==Some(true);
    (format!("{}{}%",if charging&&fresh{"Sạc "}else{""},p),if !fresh{ui_muted()}else if p<=15{red()}else if p<=25{amber()}else{green()})
}
fn v2_presence_cell(
    r:&Value,
    at:i64,
    manager_online:bool,
    live:&BTreeMap<String,Presence>,
    live_screen:&BTreeMap<String,ScreenPresence>,
)->(&'static str,C,i64){
    if pending(r){return ("—",ui_muted(),-1);}
    if model::manual_asset_only(r){return ("Thủ công",ui_muted(),-1);}
    if !manager_online{return ("Chưa rõ",ui_muted(),-1);}
    let key=string(r,"device_key");
    let screen_opt=live_screen.get(key).cloned().or_else(||r.get("screen_presence").and_then(|v|ScreenPresence::from_wire(v,at)));
    if let Some(sp)=screen_opt{
        let online=sp.is_online_at(at);
        let age=if sp.last_active_at>0{sp.estimated_server_now(at).saturating_sub(sp.last_active_at).max(0)}else{-1};
        return (if online{"Online"}else{"Offline"},if online{green()}else{ui_muted()},age);
    }
    // Legacy Launcher without screen_presence capability: fall back to technical connectivity (Online/Offline only).
    if let Some(p)=live.get(key){
        return match p{
            Presence::Online|Presence::Grace=>("Online",green(),0),
            Presence::Offline=>("Offline",ui_muted(),-1),
        };
    }
    let (lbl,col,age)=telemetry_contact(r,at,manager_online);
    match lbl{
        "Online"=>("Online",col,age),
        "Chưa rõ"=>("Chưa rõ",col,age),
        "—"=>("—",col,age),
        _=>("Offline",ui_muted(),age),
    }
}
fn format_local_hms(ms:i64)->Option<String>{
    if ms<=0{return None;}
    chrono::DateTime::from_timestamp_millis(ms).map(|dt|dt.with_timezone(&chrono::Local).format("%H:%M:%S %d/%m").to_string())
}
fn v2_presence_tooltip(
    r:&Value,
    at:i64,
    manager_online:bool,
    live:&BTreeMap<String,Presence>,
    live_screen:&BTreeMap<String,ScreenPresence>,
)->String{
    if pending(r){return "Thiết bị đang chờ duyệt.".into();}
    if model::manual_asset_only(r){return "Tài sản nhập thủ công — chưa liên kết Launcher.".into();}
    if !manager_online{return "Mất kết nối tới Service — trạng thái màn hình: Chưa rõ.".into();}
    let key=string(r,"device_key");
    let tech_online=live.get(key).map(|p|!matches!(p,Presence::Offline))
        .unwrap_or_else(||model::connectivity_text(r,at)==Some("Trực tuyến"));
    let tech_label=if tech_online{"Trực tuyến"}else{"Ngoại tuyến"};
    let last_sync_txt=r.get("last_sync_at").and_then(Value::as_i64).and_then(format_local_hms);
    let screen_opt=live_screen.get(key).cloned().or_else(||r.get("screen_presence").and_then(|v|ScreenPresence::from_wire(v,at)));
    if let Some(sp)=screen_opt{
        let mut lines=Vec::new();
        let state_txt=if sp.is_online_at(at){"Online"}else{"Offline"};
        let scr_txt=if sp.interactive{"Màn hình đang bật"}else{"Màn hình đang tắt"};
        lines.push(format!("Kết nối (màn hình): {state_txt} • {scr_txt}"));
        if let Some(ts)=format_local_hms(sp.last_active_at){
            lines.push(format!("Hoạt động màn hình cuối: {ts}"));
        }
        if !sp.interactive{
            if let Some(off_at)=sp.off_since_at{
                let elapsed_s=sp.estimated_server_now(at).saturating_sub(off_at).max(0)/1000;
                if let Some(ts)=format_local_hms(off_at){
                    lines.push(format!("Tắt màn hình lúc: {ts} ({elapsed_s} giây)"));
                }
            }
        }
        let mut tech_line=format!("Kết nối kỹ thuật với Service: {tech_label}");
        if let Some(ts)=last_sync_txt{tech_line.push_str(&format!(" (đồng bộ cuối: {ts})"));}
        lines.push(tech_line);
        lines.join("\n")
    }else{
        let mut lines=vec![
            format!("Nguồn: kết nối kỹ thuật (Launcher cũ chưa hỗ trợ trạng thái màn hình)"),
            format!("Kết nối kỹ thuật với Service: {tech_label}"),
        ];
        if let Some(ts)=last_sync_txt{lines.push(format!("Đồng bộ cuối: {ts}"));}
        lines.join("\n")
    }
}
fn v2_battery_cell(r:&Value,fresh:bool,live:&BTreeMap<String,Battery>)->(String,C,Option<u64>){
    if pending(r)||model::manual_asset_only(r){return ("—".into(),ui_muted(),None);}
    let key=string(r,"device_key");
    if let Some(b)=live.get(key){
        let txt=format!("{}{}%",if b.charging{"Sạc "}else{""},b.pct);
        let col=if b.pct<=15{red()}else if b.pct<=25{amber()}else{green()};
        return (txt,col,Some(b.revision));
    }
    let (txt,col)=telemetry_battery(r,fresh);
    let rev=r.get("telemetry_v1").and_then(|t|t.get("battery_revision")).and_then(Value::as_u64);
    (txt,col,rev)
}
fn v2_lock_and_command_cell(r:&Value,at:i64,cmds:&BTreeMap<String,CommandView>)->(String,C){
    if pending(r){return ("—".into(),ui_muted());}
    let key=string(r,"device_key");
    if let Some(cmd)=cmds.get(key){
        let state_lbl=cmd.state.label();
        let lvl=cmd.lock_level.map(|l|format!(" • {}",l.label())).unwrap_or_default();
        let col=match (cmd.state,cmd.lock_level){
            (CommandState::Failed,_)|(_,Some(LockLevel::Failed))=>red(),
            (CommandState::Executed,Some(LockLevel::FullDo))=>red(),
            (CommandState::Executed,Some(LockLevel::LimitedOverlay))=>amber(),
            (CommandState::Executed,_)=>green(),
            (CommandState::Queued|CommandState::Sent|CommandState::Acked,_)=>amber(),
            _=>ui_muted(),
        };
        return (format!("{state_lbl}{lvl}"),col);
    }
    if let Some(level)=r.get("lock_level").and_then(Value::as_str).and_then(LockLevel::parse){
        let col=match level{LockLevel::FullDo=>red(),LockLevel::LimitedOverlay=>amber(),LockLevel::Failed=>red()};
        return (level.label().into(),col);
    }
    let lv=model::classify_timed_lock(r,at);
    let col=if lv.is_active(){
        red()
    }else{
        match lv.command_status{
            model::TimedLockCommandStatus::Rejected=>red(),
            model::TimedLockCommandStatus::PendingDelivery
            |model::TimedLockCommandStatus::Received
            |model::TimedLockCommandStatus::UnlockQueued
            |model::TimedLockCommandStatus::Expired
            |model::TimedLockCommandStatus::Unverified=>amber(),
            _=>ui_muted(),
        }
    };
    (lv.combined_summary(),col)
}
fn row_is_locked(r:&Value,at:i64,cmds:&BTreeMap<String,CommandView>)->bool{
    let key=string(r,"device_key");
    model::row_timed_lock_active(r,at)
        ||cmds.get(key).is_some_and(|c|matches!(c.lock_level,Some(LockLevel::FullDo|LockLevel::LimitedOverlay)))
        ||matches!(r.get("lock_level").and_then(Value::as_str).and_then(LockLevel::parse),Some(LockLevel::FullDo|LockLevel::LimitedOverlay))
}
fn is_reassign_target_available(r:&Value,from_key:&str,at:i64,cmds:&BTreeMap<String,CommandView>)->bool{
    let k=string(r,"device_key");
    if pending(r)||model::manual_asset_only(r)||k==from_key||k.len()!=64{return false;}
    if !string(r,"session").is_empty()
        ||number(r,"return_pending")!=0
        ||!string(r,"conflict_session").is_empty()
        ||row_is_locked(r,at,cmds)
        ||model::damaged(r)
        ||repair_blocks_availability(r)
    {
        return false;
    }
    if let Some(st)=r.get("status").and_then(Value::as_str).and_then(v2_contract::DeviceStatus::parse){
        return st==v2_contract::DeviceStatus::Available;
    }
    let life=string(r,"lifecycle");
    life.is_empty()||life=="AVAILABLE"
}
fn panel_left_width(available:f32,fraction:f32)->f32{
    let max_left=(available-300.0).max(360.0);
    (available*fraction).clamp(360.0,max_left)
}
fn card(fill:C)->egui::Frame{egui::Frame::default().fill(fill).stroke(Stroke::new(1.0_f32,border())).corner_radius(5).inner_margin(7)}
// One geometry policy for every application dialog: centered horizontally AND
// vertically inside the available viewport on open, then freely draggable
// across frames, repaints, and background sync without snapping back.
fn centered_window<'a>(ctx:&egui::Context,caption:impl Into<egui::WidgetText>,width:f32)->egui::Window<'a>{
    let bounds=ctx.screen_rect();
    let max_width=(bounds.width()-48.0).max(160.0);
    let max_height=(bounds.height()-72.0).max(120.0);
    let w=width.min(max_width);
    let default_pos=bounds.center();
    egui::Window::new(caption)
        .pivot(egui::Align2::CENTER_CENTER)
        .default_pos(default_pos)
        .movable(true).collapsible(false)
        .constrain_to(bounds)
        .default_width(w)
        .max_width(max_width).max_height(max_height)
}
fn bold_family()->egui::FontFamily{egui::FontFamily::Name("UI Bold".into())}
fn bold_text(s:impl Into<String>)->T{T::new(s.into()).family(bold_family()).strong()}
fn title(ui:&mut egui::Ui,s:&str){ui.label(bold_text(s).size(15.0).color(white()));}
fn muted(ui:&mut egui::Ui,s:impl Into<String>){ui.label(T::new(s.into()).size(13.0).color(ui_muted()));}
fn button(ui:&mut egui::Ui,s:&str,enabled:bool,primary:bool)->bool{
    let b=egui::Button::new(T::new(s).color(if primary&&enabled{C::WHITE}else if enabled{white()}else{ui_muted()})).min_size(egui::vec2(0.0,28.0))
        .fill(if primary&&enabled{purple()}else{panel()}).stroke(Stroke::new(1.0_f32,if primary&&enabled{purple()}else{border()})).corner_radius(5);
    ui.add_enabled(enabled,b).clicked()
}
fn open_local_path(path:&std::path::Path,folder:bool){
    let mut cmd=if folder{let mut c=std::process::Command::new("explorer");c.arg("/select,").arg(path);c}else{let mut c=std::process::Command::new("cmd");c.args(["/C","start",""]);c.arg(path);c};
    #[cfg(windows)]{use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
    let _=cmd.spawn();
}
fn icon_button(ui:&mut egui::Ui,kind:&str,label:&str,enabled:bool)->bool{
    let (rect,response)=ui.allocate_exact_size(egui::vec2(29.0,28.0),if enabled{Sense::click()}else{Sense::hover()});
    let p=ui.painter();let color=if enabled{white()}else{ui_muted().gamma_multiply(0.6)};
    p.rect_filled(rect,5.0,if enabled&&(response.hovered()||response.has_focus()){ui_header()}else{panel()});
    if enabled&&response.has_focus(){p.rect_stroke(rect,5.0,Stroke::new(1.0,accent()),egui::StrokeKind::Inside);}
    draw_icon(p,rect.center(),kind,color);
    response.on_hover_text(label).clicked()&&enabled
}
fn icon_text_button_resp(ui:&mut egui::Ui,kind:&str,s:&str,enabled:bool,primary:bool)->egui::Response{
    let color=if primary&&enabled{C::WHITE}else if enabled{white()}else{ui_muted()};
    let fill=if primary&&enabled{purple()}else{panel()};
    let stroke_col=if primary&&enabled{purple()}else{border()};
    let font=egui::FontId::proportional(13.0);
    let galley=ui.painter().layout_no_wrap(s.to_owned(),font,color);
    let size=egui::vec2(galley.size().x+32.0,28.0);
    let (rect,resp)=ui.allocate_exact_size(size,if enabled{Sense::click()}else{Sense::hover()});
    let p=ui.painter();
    let bg=if enabled&&resp.hovered(){if primary{purple().gamma_multiply(1.1)}else{ui_header()}}else{fill};
    p.rect_filled(rect,5.0,bg);
    p.rect_stroke(rect,5.0,Stroke::new(1.0_f32,stroke_col),egui::StrokeKind::Inside);
    draw_icon(p,egui::pos2(rect.left()+13.0,rect.center().y),kind,color);
    p.galley(egui::pos2(rect.left()+24.0,rect.center().y-galley.size().y*0.5),galley,color);
    resp
}
fn icon_text_button(ui:&mut egui::Ui,kind:&str,s:&str,enabled:bool,primary:bool)->bool{
    icon_text_button_resp(ui,kind,s,enabled,primary).clicked()&&enabled
}
fn icon_text_button_w(ui:&egui::Ui,s:&str)->f32{
    let font=egui::FontId::proportional(13.0);
    ui.painter().layout_no_wrap(s.to_owned(),font,white()).size().x+32.0
}
fn theme_icon(ui:&mut egui::Ui,mode:UiMode,selected:bool)->bool{
    let (rect,response)=ui.allocate_exact_size(egui::vec2(30.0,30.0),Sense::click());
    let p=ui.painter();let fill=if selected{purple()}else if response.hovered()||response.has_focus(){ui_header()}else{panel()};
    p.rect_filled(rect,5.0,fill);
    let stroke=if selected{Stroke::new(1.8,accent())}else{Stroke::new(1.0,border())};
    p.rect_stroke(rect,5.0,stroke,egui::StrokeKind::Inside);
    let color=if selected{C::WHITE}else{white()};
    let c=rect.center();
    match mode{
        UiMode::Light=>{
            p.circle_filled(c,4.0,color);
            for i in 0..8{
                let angle=i as f32*std::f32::consts::TAU/8.0;
                let u=egui::vec2(angle.cos(),angle.sin());
                p.line_segment([c+u*6.0,c+u*9.0],Stroke::new(1.7,color));
            }
        }
        UiMode::Dark=>{
            p.circle_filled(c+egui::vec2(-1.0,0.5),7.0,color);
            p.circle_filled(c+egui::vec2(3.5,-2.5),6.0,fill);
            p.circle_filled(c+egui::vec2(5.5,4.0),1.3,color);
        }
        UiMode::Auto=>{
            // Split sun/moon contrast circle for Auto theme
            p.circle_stroke(c,7.5,Stroke::new(1.6,color));
            let half:Vec<egui::Pos2>=(0..=12).map(|i|{
                let a=-std::f32::consts::FRAC_PI_2+i as f32*std::f32::consts::PI/12.0;
                c+egui::vec2(a.cos()*7.0,a.sin()*7.0)
            }).collect();
            p.add(egui::Shape::convex_polygon(half,color,Stroke::NONE));
        }
    }
    response.on_hover_text(mode.tooltip()).clicked()
}
fn draw_icon(p:&egui::Painter,c:egui::Pos2,kind:&str,color:C){
    let s=Stroke::new(1.8,color);
    let line=|a:(f32,f32),b:(f32,f32)|{p.line_segment([c+egui::vec2(a.0,a.1),c+egui::vec2(b.0,b.1)],s);};
    match kind{
        "bolt"=>{for tri in [[(2.0,-8.0),(-4.0,1.0),(1.0,1.0)],[(4.0,-1.0),(-2.0,8.0),(-1.0,-1.0)]]{p.add(egui::Shape::convex_polygon(tri.iter().map(|(x,y)|c+egui::vec2(*x,*y)).collect(),color,Stroke::NONE));}},
        "sun"|"auto-theme"=>{p.circle_stroke(c,4.5,s);for i in 0..8{let angle=i as f32*std::f32::consts::TAU/8.0;let u=egui::vec2(angle.cos(),angle.sin());p.line_segment([c+u*6.0,c+u*9.0],s);}if kind=="auto-theme"{p.circle_filled(c,2.0,color);}},
        "moon"=>{p.circle_stroke(c,8.0,s);p.circle_filled(c+egui::vec2(4.0,-4.0),7.0,panel());},
        "copy"=>{p.rect_stroke(egui::Rect::from_center_size(c+egui::vec2(-3.0,-3.0),egui::vec2(12.0,13.0)),2.0,s,egui::StrokeKind::Inside);p.rect_filled(egui::Rect::from_center_size(c+egui::vec2(3.0,3.0),egui::vec2(12.0,13.0)),2.0,panel());p.rect_stroke(egui::Rect::from_center_size(c+egui::vec2(3.0,3.0),egui::vec2(12.0,13.0)),2.0,s,egui::StrokeKind::Inside);},
        "sync"=>{let pts=(0..=22).map(|i|{let a=0.45+i as f32*5.0/22.0;c+egui::vec2(a.cos()*8.0,a.sin()*8.0)}).collect::<Vec<_>>();p.add(egui::Shape::line(pts,s));line((8.0,-2.0),(8.0,-8.0));line((8.0,-2.0),(2.0,-2.0));},
        "lock"|"unlock"=>{let body=egui::Rect::from_center_size(c+egui::vec2(0.0,3.0),egui::vec2(15.0,11.0));p.rect_stroke(body,2.0,s,egui::StrokeKind::Inside);line((-5.0,-2.0),(-5.0,-6.0));line((-5.0,-6.0),(-2.0,-9.0));line((-2.0,-9.0),(3.0,-9.0));line((3.0,-9.0),(6.0,-6.0));if kind=="lock"{line((6.0,-6.0),(6.0,-2.0));}p.circle_filled(c+egui::vec2(0.0,3.0),1.4,color);},
        "download"=>{line((0.0,-8.0),(0.0,4.0));line((-4.0,0.0),(0.0,4.0));line((4.0,0.0),(0.0,4.0));line((-8.0,6.0),(-8.0,9.0));line((-8.0,9.0),(8.0,9.0));line((8.0,9.0),(8.0,6.0));},
        "shield"=>{p.add(egui::Shape::closed_line(vec![c+egui::vec2(-7.0,-7.0),c+egui::vec2(0.0,-9.0),c+egui::vec2(7.0,-7.0),c+egui::vec2(6.0,3.0),c+egui::vec2(0.0,9.0),c+egui::vec2(-6.0,3.0)],s));line((-3.0,0.0),(3.0,0.0));},
        "check"=>{p.circle_stroke(c,8.0,s);line((-4.0,0.0),(-1.0,3.0));line((-1.0,3.0),(5.0,-3.0));},
        "edit"=>{line((-7.0,7.0),(7.0,-7.0));line((-7.0,7.0),(-2.0,7.0));line((7.0,-7.0),(9.0,-4.0));line((9.0,-4.0),(-2.0,7.0));},
        "trash"=>{p.rect_stroke(egui::Rect::from_center_size(c+egui::vec2(0.0,2.0),egui::vec2(12.0,13.0)),2.0,s,egui::StrokeKind::Inside);line((-8.0,-6.0),(8.0,-6.0));line((-3.0,-9.0),(3.0,-9.0));line((-2.0,-3.0),(-2.0,5.0));line((2.0,-3.0),(2.0,5.0));},
        "reapprove"=>{p.circle_stroke(c,8.0,s);line((0.0,-5.0),(0.0,0.0));line((0.0,0.0),(4.0,3.0));line((-8.0,-4.0),(-8.0,-9.0));line((-8.0,-4.0),(-3.0,-4.0));},
        "history"=>{p.circle_stroke(c,8.0,s);line((0.0,-5.0),(0.0,0.0));line((0.0,0.0),(4.0,3.0));},
        "settings"=>{p.circle_stroke(c,6.0,s);p.circle_stroke(c,2.0,s);for i in 0..8{let a=i as f32*std::f32::consts::TAU/8.0;let u=egui::vec2(a.cos(),a.sin());p.line_segment([c+u*6.0,c+u*9.0],s);}},
        "save"=>{p.rect_stroke(egui::Rect::from_center_size(c,egui::vec2(17.0,17.0)),2.0,s,egui::StrokeKind::Inside);line((-5.0,-8.0),(-5.0,-2.0));line((-5.0,-2.0),(5.0,-2.0));line((5.0,-2.0),(5.0,-8.0));line((-5.0,5.0),(5.0,5.0));},
        "undo"=>{line((-8.0,-3.0),(5.0,-3.0));line((-8.0,-3.0),(-3.0,-8.0));line((-8.0,-3.0),(-3.0,2.0));line((5.0,-3.0),(8.0,1.0));line((8.0,1.0),(5.0,6.0));line((5.0,6.0),(-4.0,6.0));},
        "return"=>{line((-7.0,-8.0),(3.0,-8.0));line((-7.0,-8.0),(-7.0,8.0));line((-7.0,8.0),(3.0,8.0));line((-2.0,0.0),(8.0,0.0));line((8.0,0.0),(3.0,-4.0));line((8.0,0.0),(3.0,4.0));},
        "message"=>{p.rect_stroke(egui::Rect::from_center_size(c+egui::vec2(0.0,-2.0),egui::vec2(16.0,12.0)),3.0,s,egui::StrokeKind::Inside);line((-4.0,4.0),(-5.0,8.0));line((-5.0,8.0),(0.0,4.0));},
        "key"=>{p.circle_stroke(c+egui::vec2(-4.0,-3.0),4.0,s);line((-1.0,0.0),(7.0,8.0));line((3.0,4.0),(6.0,1.0));line((6.0,7.0),(9.0,4.0));},
        "biometric"=>{
            for r in [3.0_f32,6.0,9.0]{
                let pts:Vec<egui::Pos2>=(0..=10).map(|i|{
                    let a=-std::f32::consts::PI+i as f32*std::f32::consts::PI/10.0;
                    c+egui::vec2(a.cos()*r,a.sin()*r+1.5)
                }).collect();
                p.add(egui::Shape::line(pts,Stroke::new(1.5,color)));
            }
            line((0.0,1.5),(0.0,7.0));
            line((-3.0,2.0),(-3.0,6.5));
            line((3.0,2.0),(3.0,6.5));
        },
        "otp"=>{p.rect_stroke(egui::Rect::from_center_size(c,egui::vec2(17.0,17.0)),3.0,s,egui::StrokeKind::Inside);for (x,y) in [(-4.0,-4.0),(0.0,-4.0),(4.0,-4.0),(-4.0,2.0),(0.0,2.0),(4.0,2.0)]{p.circle_filled(c+egui::vec2(x,y),1.2,color);}},
        "locate"|"bell"=>{
            let pts=vec![c+egui::vec2(-5.5,4.5),c+egui::vec2(-4.5,-2.5),c+egui::vec2(-2.5,-6.0),c+egui::vec2(2.5,-6.0),c+egui::vec2(4.5,-2.5),c+egui::vec2(5.5,4.5)];
            p.add(egui::Shape::closed_line(pts,Stroke::new(1.5,color)));
            line((-7.0,4.5),(7.0,4.5));
            p.circle_filled(c+egui::vec2(0.0,7.0),1.4,color);
        },
        "shift"=>{
            // Clock face + curved swap arrow (distinguishable from history/reapprove at 22px)
            p.circle_stroke(c+egui::vec2(-0.5,0.5),6.6,Stroke::new(1.5,color));
            line((-0.5,-3.2),(-0.5,0.8));
            line((-0.5,0.8),(2.8,2.2));
            line((3.5,-6.8),(8.0,-6.8));
            line((8.0,-6.8),(8.0,-2.3));
            line((4.2,-2.9),(8.0,-6.8));
        },
        "warn"=>{
            let pts=vec![c+egui::vec2(0.0,-6.0),c+egui::vec2(6.5,5.5),c+egui::vec2(-6.5,5.5)];
            p.add(egui::Shape::closed_line(pts,Stroke::new(1.5,color)));
            p.line_segment([c+egui::vec2(0.0,-2.2),c+egui::vec2(0.0,1.6)],Stroke::new(1.5,color));
            p.circle_filled(c+egui::vec2(0.0,3.8),1.0,color);
        },
        _=>{p.circle_stroke(c,8.0,s);line((-4.0,0.0),(4.0,0.0));if kind=="on"{line((0.0,-4.0),(0.0,4.0));}}
    }
}
fn state_text(s:AppState)->(&'static str,C){match s{AppState::On=>("Đang bật",green()),AppState::Off=>("Đã tắt",ui_muted()),AppState::Mixed=>("Không đồng nhất",amber()),AppState::Missing=>("Thiếu ứng dụng",amber()),AppState::Unknown=>("Chờ đồng bộ",ui_muted())}}
// Keep compact table cells readable without cutting glyphs; full row values remain in hover details.
fn fit_cell_text(p:&egui::Painter,text:&str,color:C,mut font:egui::FontId,max:f32)->(String,egui::FontId){
    let width=|s:&str,f:&egui::FontId|p.layout_no_wrap(s.to_owned(),f.clone(),color).size().x;
    if width(text,&font)<=max{return (text.to_owned(),font);}
    font.size=11.0;
    if width(text,&font)<=max{return (text.to_owned(),font);}
    if width("…",&font)>max{return (String::new(),font);}
    let mut short=text.to_owned();
    while short.pop().is_some(){
        let candidate=format!("{short}…");
        if width(&candidate,&font)<=max{return (candidate,font);}
    }
    ("…".into(),font)
}
fn td(ui:&egui::Ui,rect:egui::Rect,text:&str,color:C,strong:bool){
    let font=if strong{egui::FontId::new(13.0,bold_family())}else{egui::FontId::proportional(13.0)};
    let p=ui.painter().with_clip_rect(rect.shrink(3.0));
    let condition=!strong&&((text=="Nguyên vẹn"||text=="Không vỡ / không hư hỏng")&&color==green()||(text=="Vỡ màn hình"||text=="Vỡ")&&color==amber()||(text=="Hư hỏng"||text=="Vỡ + hư hỏng")&&color==red());
    let color=if condition{
        let (fill,ink)=match (text,is_light()){
            ("Hư hỏng"|"Vỡ + hư hỏng",true)=>(C::from_rgb(253,207,220),C::from_rgb(120,14,43)),
            ("Vỡ màn hình"|"Vỡ",true)=>(C::from_rgb(254,240,199),C::from_rgb(124,69,0)),
            (_,true)=>(C::from_rgb(197,241,209),C::from_rgb(6,82,43)),
            ("Hư hỏng"|"Vỡ + hư hỏng",false)=>(C::from_rgb(93,34,54),C::from_rgb(255,198,212)),
            ("Vỡ màn hình"|"Vỡ",false)=>(C::from_rgb(94,65,20),C::from_rgb(255,224,150)),
            _=>(C::from_rgb(23,77,50),C::from_rgb(196,255,216)),
        };
        ui.painter().rect_filled(rect,0.0,fill);ink
    }else{color};
    let (label,font)=fit_cell_text(&p,text,color,font,(rect.width()-12.0).max(0.0));
    p.text(rect.left_center()+egui::vec2(7.0,0.0),egui::Align2::LEFT_CENTER,label,font,color);

}
fn status_background(color:C)->C{
    let base=panel();let strength=if is_light(){0.09}else{0.12};
    let mix=|a:u8,b:u8|((a as f32)*(1.0-strength)+(b as f32)*strength).round() as u8;
    C::from_rgb(mix(base.r(),color.r()),mix(base.g(),color.g()),mix(base.b(),color.b()))
}
fn table_line(ui:&mut egui::Ui,cols:&[(f32,&str,C)],selected:bool,head:bool,checked:Option<bool>,row_color:Option<C>)->egui::Response{
    let w=ui.available_width().max(1.0);let (rect,res)=ui.allocate_exact_size(egui::vec2(w,30.0),Sense::click());
    let fill=if head{ui_header()}else if checked.is_none()&&row_color==Some(amber()){if is_light(){C::from_rgb(255,245,214)}else{C::from_rgb(65,48,19)}}else if selected||checked==Some(true){select()}else if res.hovered(){ui_header()}else{panel()};
    ui.painter().rect_filled(rect,0.0,fill);
    ui.painter().line_segment([rect.left_bottom(),rect.right_bottom()],Stroke::new(0.7_f32,border()));
    let mut x=rect.left();
    if let Some(check)=checked{
        let box_rect=egui::Rect::from_center_size(egui::pos2(x+18.0,rect.center().y),egui::vec2(17.0,17.0));
        ui.painter().rect_filled(box_rect,3.0,if check{purple()}else{bg()});
        ui.painter().rect_stroke(box_rect,3.0,Stroke::new(1.0_f32,if check{accent()}else{ui_muted()}),egui::StrokeKind::Inside);
        if check{ui.painter().line_segment([box_rect.left_center()+egui::vec2(3.0,0.0),box_rect.center()+egui::vec2(-1.0,4.0)],Stroke::new(2.0_f32,C::WHITE));ui.painter().line_segment([box_rect.center()+egui::vec2(-1.0,4.0),box_rect.right_center()+egui::vec2(-3.0,-4.0)],Stroke::new(2.0_f32,C::WHITE));}
        x+=36.0;
    }
    let avail=(rect.right()-x).max(1.0);
    for (frac,text,color) in cols{
        let cell=egui::Rect::from_min_size(egui::pos2(x,rect.top()),egui::vec2(avail*frac,rect.height()));
        ui.painter().line_segment([cell.left_top(),cell.left_bottom()],Stroke::new(1.0,border()));
        td(ui,cell,text,*color,head);x+=avail*frac;
    }
    ui.painter().rect_stroke(rect,0.0,Stroke::new(1.0,border()),egui::StrokeKind::Inside);
    if !head&&(selected||checked==Some(true)||res.hovered()){
        ui.painter().rect_stroke(rect,0.0,Stroke::new(if selected{2.0}else{1.0},accent()),egui::StrokeKind::Inside);
    }
    res
}
// 2A: Compact history table row without full-row amber fill or colored condition cell backgrounds.
fn history_table_line(ui:&mut egui::Ui,cols:&[(f32,&str,C)],selected:bool,head:bool)->egui::Response{
    let w=ui.available_width().max(1.0);
    let (rect,res)=ui.allocate_exact_size(egui::vec2(w,ROW_H1),Sense::click());
    let fill=if head{ui_header()}else if selected{select()}else if res.hovered(){ui_header()}else{panel()};
    ui.painter().rect_filled(rect,0.0,fill);
    let div=Stroke::new(0.75_f32,border());
    ui.painter().line_segment([rect.left_bottom(),rect.right_bottom()],div);
    if head{ui.painter().line_segment([rect.left_top(),rect.right_top()],div);}
    let mut x=rect.left();
    let avail=rect.width().max(1.0);
    let font=if head{egui::FontId::new(13.0,bold_family())}else{egui::FontId::proportional(13.0)};
    for (idx,(frac,text,color)) in cols.iter().enumerate(){
        let cw=avail*frac;
        let cell=egui::Rect::from_min_size(egui::pos2(x,rect.top()),egui::vec2(cw,rect.height()));
        if idx>0{ui.painter().line_segment([cell.left_top(),cell.left_bottom()],div);}
        let p=ui.painter().with_clip_rect(cell.shrink(3.0));
        let (label,f)=fit_cell_text(&p,text,*color,font.clone(),(cell.width()-12.0).max(0.0));
        p.text(cell.left_center()+egui::vec2(7.0,0.0),egui::Align2::LEFT_CENTER,label,f,*color);
        x+=cw;
    }
    if !head&&(selected||res.hovered()){
        ui.painter().rect_stroke(rect,0.0,Stroke::new(if selected{1.5}else{1.0},accent()),egui::StrokeKind::Inside);
    }
    res
}
fn checkbox_hit(r:&egui::Response)->bool{r.interact_pointer_pos().is_some_and(|p|p.x<r.rect.left()+36.0)}
fn manual_add_command(serial:String,condition:String,note:String,state:v2_contract::AssetState)->Cmd{
    Cmd::AddAsset(serial,condition,note,String::new(),state)
}
// Kéo mép cột tiêu đề để đổi độ rộng; nhấp đúp để về mặc định. Trả về true khi bố cục đổi.
fn resize_cols(ui:&mut egui::Ui,header:&egui::Response,cols:&mut [f32],salt:&str,default:&[f32])->bool{
    let left=header.rect.left()+36.0;let avail=(header.rect.right()-left).max(1.0);
    let mut changed=false;let mut x=left;
    for i in 0..cols.len().saturating_sub(1){
        x+=avail*cols[i];
        let grip=egui::Rect::from_center_size(egui::pos2(x,header.rect.center().y),egui::vec2(8.0,header.rect.height()));
        let r=ui.interact(grip,ui.id().with((salt,i)),Sense::click_and_drag()).on_hover_cursor(egui::CursorIcon::ResizeColumn).on_hover_text("Kéo để đổi độ rộng cột; nhấp đúp để đặt lại");
        if r.double_clicked(){cols.copy_from_slice(default);changed=true;break;}
        if r.dragged(){ui_prefs::drag_boundary(cols,i,ui.input(|s|s.pointer.delta().x)/avail);changed=true;}
        if r.hovered()||r.dragged(){ui.painter().line_segment([grip.center_top(),grip.center_bottom()],Stroke::new(2.0,accent()));}
    }
    changed
}
fn header_column(r:&egui::Response,widths:&[f32])->Option<usize>{let p=r.interact_pointer_pos()?;let left=r.rect.left()+36.0;let w=(r.rect.right()-left).max(1.0);let mut edge=left;for (i,f) in widths.iter().enumerate(){let next=edge+w*f;if p.x>=edge&&p.x<next{return Some(i);}edge=next;}None}
fn sort_label(s:&str,col:usize,sort:(usize,bool))->String{if col==sort.0{format!("{s} {}",if sort.1{"↑"}else{"↓"})}else{s.into()}}
fn header_partial(ui:&egui::Ui,r:&egui::Response,partial:bool){if partial{let c=egui::pos2(r.rect.left()+18.0,r.rect.center().y);ui.painter().line_segment([c-egui::vec2(5.0,0.0),c+egui::vec2(5.0,0.0)],Stroke::new(2.0,accent()));}}
#[derive(Clone,PartialEq,Eq,Debug)]
enum NoticeListState{Unloaded,Loading,Loaded,Error(String)}
#[derive(Clone,Debug,PartialEq,Eq)]
struct NoticeRevokeBinding{
    session_gen:u64,
    message_id:String,
    revoke_all:bool,
    device_keys:Vec<String>,
    reason:String,
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Page{Overview,Pda,Sessions,History,Settings,Administration}
enum OtaEvent{Checked(Result<Option<supra_pda_manager_core::manager_ota::Candidate>,String>),Downloaded(Result<PathBuf,String>)}
#[cfg(all(debug_assertions,feature="ui-preview"))]
fn preview_history_rows()->Vec<Value>{
    use serde_json::json;
    let at=now();
    (0..48).map(|i|{
        let borrowed=at-(i as i64)*3_600_000;
        let serial=format!("PDA-{:06}",812+i%12);
        json!({"serial":serial,"employee":if i%7==0{"".into()}else{format!("NV{:04}",1001+i%19)},"name":if i%9==0{"Nguyễn Thị Bích Ngọc — đơn vị kiểm thử tên dài".into()}else{format!("Nhân viên mẫu {:02}",i%19)},"contractor":if i%3==0{"NCC A"}else{"Nhà cung cấp kiểm thử"},"borrowed_at":borrowed,"returned_at":if i%4==0{Value::Null}else{json!(borrowed+((i%10+1) as i64)*3_600_000)},"broken":if i%11==0{Value::Null}else{json!(i%5==0)}})
    }).collect()
}
fn ui_preview_mode()->bool{
    #[cfg(all(debug_assertions,feature="ui-preview"))]
    {std::env::args_os().any(|a|a=="--ui-preview")}
    #[cfg(not(all(debug_assertions,feature="ui-preview")))]
    {false}
}
#[derive(Clone)]
struct ForceTarget{operation:&'static str,device_key:String,serial:String,model:String,revision:i64,reason:String,to_actor:String}
fn show_value(v:&Value,key:&str)->String{
    match v.get(key){Some(Value::String(s))=>s.clone(),Some(Value::Number(n))=>n.to_string(),Some(Value::Bool(b))=>if *b{"Có".into()}else{"Không".into()},_=>"—".into()}
}
fn when_text(at:i64)->String{use chrono::TimeZone;chrono::Local.timestamp_millis_opt(at).single().map(|v|v.format("%d/%m/%Y %H:%M").to_string()).unwrap_or_default()}
fn launcher_password_error(http:i64,body:&Value)->String{
    let retry=body.get("retry_after_seconds").and_then(Value::as_i64).or_else(||body.get("reset_cooldown_seconds").and_then(Value::as_i64)).unwrap_or(0).max(0);
    match body.get("error").and_then(Value::as_str){
        Some("device_not_registered")=>"PDA chưa được đăng ký trên service.".into(),
        Some("INVALID_DEVICE_KEY")=>"PDA không hợp lệ.".into(),
        Some("too_many_attempts")=>format!("Nhập sai quá nhiều lần; thử lại sau {retry} giây."),
        Some("reset_cooldown")=>format!("Chỉ gửi lại mã sau {retry} giây."),
        Some("launcher_password_missing")=>"Chưa có mã quản trị Launcher; hãy gửi mã mới.".into(),
        Some("stale_revision")=>"Mã quản trị vừa thay đổi; hãy tải lại trạng thái.".into(),
        Some("MAIL_SEND_FAILED")=>body.get("message").and_then(Value::as_str).unwrap_or("Service chưa gửi được email; thử lại.").trim().to_owned(),
        Some("REGISTRY_UNAVAILABLE")=>"Service chưa sẵn sàng; thử lại sau.".into(),
        Some("PAYLOAD_TOO_LARGE")|Some("INVALID_JSON")=>"Yêu cầu không hợp lệ.".into(),
        Some("invalid_code_format")=>"Mã quản trị phải gồm đủ 4 số.".into(),
        Some("invalid_device_key")=>"PDA không hợp lệ.".into(),
        _=>format!("Chưa xác minh được mã quản trị Launcher (HTTP {http})."),
    }
}
const COPYRIGHT_NOTICE:&str="Phát triển hệ thống bởi tamnv2 - Pick Pack 1291";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum TriStateFlag{Keep,Yes,No}
impl TriStateFlag{
    fn label(self)->&'static str{
        match self{Self::Keep=>"Giữ nguyên",Self::Yes=>"Có",Self::No=>"Không"}
    }
    fn as_option(self)->Option<bool>{
        match self{Self::Keep=>None,Self::Yes=>Some(true),Self::No=>Some(false)}
    }
}
#[derive(Clone,Debug)]
struct AssetSnapshotItem{
    device_key:Option<String>,
    serial:String,
    is_manual:bool,
    is_pending:bool,
    has_active_session:bool,
    is_dept_lent_out:bool,
    dept_loan_pending_sync:bool,
    missing_asset_revision:bool,
    expected_asset_revision:i64,
    asset_state:v2_contract::AssetState,
    exterior:v2_contract::Exterior,
    review_required:bool,
    request_id:String,
}
impl AssetSnapshotItem{
    fn canonical_id(&self)->String{
        if let Some(dk)=self.device_key.as_deref().filter(|s|!s.is_empty()){
            format!("dk:{dk}")
        }else{
            format!("sn:{}",self.serial.trim().to_ascii_uppercase())
        }
    }
    fn from_row(r:&Value)->Self{
        let canonical=v2_contract::CanonicalAsset::from_row(r);
        let is_manual=model::manual_asset_only(r)||canonical.is_manual();
        let is_pending=pending(r);
        let dk=string(r,"device_key");
        let device_key=if !is_manual&&dk.len()==64{Some(dk.to_owned())}else{None};
        let serial=string(r,"serial").to_owned();
        let has_session=!string(r,"session").is_empty()||r.get("return_pending").and_then(Value::as_bool)==Some(true);
        let dept_state=string(r,"department_loan_state");
        let dept_loan_pending_sync=dept_state=="PENDING_SYNC";
        let raw_asset_state=canonical.asset_state.unwrap_or_else(||{
            if repair_blocks_availability(r){v2_contract::AssetState::SentForRepair}
            else if model::damaged(r){v2_contract::AssetState::DamagedAtDc}
            else{v2_contract::AssetState::Available}
        });
        // 1A/2A: Active MNV session is AVAILABLE (in-use), NOT inter-department LENT_OUT.
        let asset_state=if has_session&&raw_asset_state==v2_contract::AssetState::LentOut{
            v2_contract::AssetState::Available
        }else{
            raw_asset_state
        };
        let exterior=canonical.exterior.unwrap_or_else(||{
            if model::broken(r){v2_contract::Exterior::ScreenBroken}else{v2_contract::Exterior::Good}
        });
        let missing_asset_revision=canonical.asset_revision<=0;
        let expected_asset_revision=canonical.asset_revision.max(0);
        Self{
            device_key,
            serial,
            is_manual,
            is_pending,
            has_active_session:has_session,
            is_dept_lent_out:!has_session&&(asset_state==v2_contract::AssetState::LentOut||dept_state=="PENDING_SYNC"||dept_state=="ACTIVE"),
            dept_loan_pending_sync,
            missing_asset_revision,
            expected_asset_revision,
            asset_state,
            exterior,
            review_required:canonical.review_required,
            request_id:uuid::Uuid::new_v4().to_string(),
        }
    }
}
#[derive(Clone,Debug)]
struct AssetOpContext{
    session_gen:u64,
    dialog_id:u64,
    targets:BTreeSet<String>,
}
#[derive(Clone,Debug)]
struct AssetUpdateDialogState{
    dialog_id:u64,
    session_gen:u64,
    pending_op_id:Option<u64>,
    device_key:Option<String>,
    serial:String,
    is_manual:bool,
    expected_asset_revision:i64,
    asset_state:v2_contract::AssetState,
    exterior:v2_contract::Exterior,
    review_required:bool,
    initial_asset_state:v2_contract::AssetState,
    initial_exterior:v2_contract::Exterior,
    initial_review_required:bool,
    request_id:String,
    // Batch mode fields (when items.len() > 1)
    items:Vec<AssetSnapshotItem>,
    batch_asset_state:Option<v2_contract::AssetState>,
    batch_exterior:Option<v2_contract::Exterior>,
    batch_review_required:TriStateFlag,
    batch_report:Option<AssetBatchReport>,
    conflict_message:Option<String>,
    error_message:Option<String>,
    awaiting_reload:bool,
}
impl AssetUpdateDialogState{
    fn canonical_targets(&self)->BTreeSet<String>{
        self.items.iter().map(|i|i.canonical_id()).collect()
    }
    fn is_batch(&self)->bool{self.items.len()>1}
    fn from_row(r:&Value)->Self{
        let item=AssetSnapshotItem::from_row(r);
        Self{
            dialog_id:0,
            session_gen:0,
            pending_op_id:None,
            device_key:item.device_key.clone(),
            serial:item.serial.clone(),
            is_manual:item.is_manual,
            expected_asset_revision:item.expected_asset_revision,
            asset_state:item.asset_state,
            exterior:item.exterior,
            review_required:item.review_required,
            initial_asset_state:item.asset_state,
            initial_exterior:item.exterior,
            initial_review_required:item.review_required,
            request_id:item.request_id.clone(),
            items:vec![item],
            batch_asset_state:None,
            batch_exterior:None,
            batch_review_required:TriStateFlag::Keep,
            batch_report:None,
            conflict_message:None,
            error_message:None,
            awaiting_reload:false,
        }
    }
    fn from_rows(rows:&[&Value])->Option<Self>{
        let mut seen=BTreeSet::new();
        let mut items=Vec::new();
        for r in rows{
            let snap=AssetSnapshotItem::from_row(r);
            if seen.insert(snap.canonical_id()){
                items.push(snap);
            }
        }
        if items.is_empty(){return None;}
        if items.len()==1{
            let first=items.remove(0);
            return Some(Self{
                dialog_id:0,
                session_gen:0,
                pending_op_id:None,
                device_key:first.device_key.clone(),
                serial:first.serial.clone(),
                is_manual:first.is_manual,
                expected_asset_revision:first.expected_asset_revision,
                asset_state:first.asset_state,
                exterior:first.exterior,
                review_required:first.review_required,
                initial_asset_state:first.asset_state,
                initial_exterior:first.exterior,
                initial_review_required:first.review_required,
                request_id:first.request_id.clone(),
                items:vec![first],
                batch_asset_state:None,
                batch_exterior:None,
                batch_review_required:TriStateFlag::Keep,
                batch_report:None,
                conflict_message:None,
                error_message:None,
                awaiting_reload:false,
            });
        }
        Some(Self{
            dialog_id:0,
            session_gen:0,
            pending_op_id:None,
            device_key:None,
            serial:format!("{} tài sản",items.len()),
            is_manual:items.iter().all(|i|i.is_manual),
            expected_asset_revision:0,
            asset_state:v2_contract::AssetState::Available,
            exterior:v2_contract::Exterior::Good,
            review_required:false,
            initial_asset_state:v2_contract::AssetState::Available,
            initial_exterior:v2_contract::Exterior::Good,
            initial_review_required:false,
            request_id:uuid::Uuid::new_v4().to_string(),
            items,
            batch_asset_state:None,
            batch_exterior:None,
            batch_review_required:TriStateFlag::Keep,
            batch_report:None,
            conflict_message:None,
            error_message:None,
            awaiting_reload:false,
        })
    }
    fn has_changes(&self)->bool{
        if self.is_batch(){
            self.batch_asset_state.is_some()
                ||self.batch_exterior.is_some()
                ||self.batch_review_required!=TriStateFlag::Keep
        }else{
            self.asset_state!=self.initial_asset_state
                ||self.exterior!=self.initial_exterior
                ||self.review_required!=self.initial_review_required
        }
    }
    /// Classify frozen selection into eligible batch targets vs skipped/side-effect rows.
    /// Lent-out PDAs are separated when changing `asset_state` so batch NEVER silently
    /// triggers RECALL_LOAN, wipes MNV, or revokes Picker.
    fn plan_batch(&self)->(Vec<AssetBatchTarget>,Vec<(String,&'static str)>){
        let mut eligible=Vec::new();
        let mut skipped=Vec::new();
        for item in &self.items{
            if item.is_pending{
                skipped.push((item.serial.clone(),"Đang chờ duyệt"));
                continue;
            }
            if item.missing_asset_revision{
                skipped.push((item.serial.clone(),"Thiếu asset_revision — vui lòng làm mới dữ liệu"));
                continue;
            }
            if self.batch_asset_state.is_some(){
                if item.has_active_session{
                    skipped.push((item.serial.clone(),"Đang có phiên MNV — thoát MNV trước khi đổi trạng thái tài sản"));
                    continue;
                }
            }
            let req=v2_contract::AssetUpdateRequest{
                device_key:item.device_key.clone(),
                serial:Some(item.serial.clone()),
                request_id:item.request_id.clone(),
                expected_asset_revision:item.expected_asset_revision,
                asset_state:self.batch_asset_state,
                exterior:self.batch_exterior,
                physical_state:None,
                employee_code:None,
                expected_loan_session_id:None,
                expected_revision:None,
                review_required:self.batch_review_required.as_option(),
                expected_manual_only:if item.is_manual{Some(true)}else{None},
                allow_loan_recall:Some(false),
            };
            eligible.push(AssetBatchTarget{
                device_key:item.device_key.clone(),
                serial:item.serial.clone(),
                is_manual:item.is_manual,
                request:req,
            });
        }
        (eligible,skipped)
    }
    fn to_request(&self)->v2_contract::AssetUpdateRequest{
        v2_contract::AssetUpdateRequest{
            device_key:self.device_key.clone(),
            serial:Some(self.serial.clone()),
            request_id:self.request_id.clone(),
            expected_asset_revision:self.expected_asset_revision,
            asset_state:if self.asset_state!=self.initial_asset_state{Some(self.asset_state)}else{None},
            exterior:if self.exterior!=self.initial_exterior{Some(self.exterior)}else{None},
            physical_state:None,
            employee_code:None,
            expected_loan_session_id:None,
            expected_revision:None,
            review_required:if self.review_required!=self.initial_review_required{Some(self.review_required)}else{None},
            expected_manual_only:if self.is_manual{Some(true)}else{None},
            allow_loan_recall:Some(false),
        }
    }
    fn refresh_from_row(&mut self,r:&Value){
        let fresh=Self::from_row(r);
        self.expected_asset_revision=fresh.expected_asset_revision;
        self.asset_state=fresh.asset_state;
        self.exterior=fresh.exterior;
        self.review_required=fresh.review_required;
        self.initial_asset_state=fresh.initial_asset_state;
        self.initial_exterior=fresh.initial_exterior;
        self.initial_review_required=fresh.initial_review_required;
        self.request_id=uuid::Uuid::new_v4().to_string();
        self.items=fresh.items;
        self.batch_report=None;
        self.conflict_message=None;
        self.error_message=None;
        self.awaiting_reload=false;
    }
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum BatchPolicyScope{AllPda,WithEmployee,SelectedList}
#[derive(Clone,Copy,PartialEq,Eq)]
enum LockUnlockChoice{LockLauncher,UnlockLauncher}
fn normalize_locate_status(s:&str)->&str{
    let t=s.trim();
    if t.is_empty(){"IDLE"}else{t}
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct LocateConfirmState{
    device_key:String,
    serial:String,
    session_gen:u64,
    expected_locate_status:String,
    opened_this_frame:bool,
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct ShiftPreviewContext{
    device_keys:Vec<String>,
    resolve_business_date:Option<String>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum ShiftOpKind{
    Preview,
    Change,
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct ShiftOpBinding{
    op_kind:ShiftOpKind,
    req_id:u64,
    session_gen:u64,
    idempotency_key:String,
}
#[derive(Clone,Debug)]
struct ShiftChangeDialogState{
    session_gen:u64,
    req_id:u64,
    /// Initial selection snapshot when the dialog was opened (reference only).
    selected_keys:Vec<String>,
    /// Exact normalized scope of the active preview/retry/review cycle.
    active_scope:Vec<String>,
    active_resolve_date:Option<String>,
    /// Exact parameters of the most recent preview intent (kept on error for exact retry).
    active_preview_req:ShiftPreviewContext,
    /// True only when `preview` corresponds to the current completed preview request.
    preview_matches_active:bool,
    pending_op_id:Option<u64>,
    resolve_keys_selected:BTreeSet<String>,
    resolve_date_input:String,
    resolve_cal_open:bool,
    resolve_cal_year:i32,
    resolve_cal_month:u32,
    date_changed_needs_preview:bool,
    loading:bool,
    submitting:bool,
    preview:Option<Value>,
    preview_error:String,
    target_shift:String,
    reason:String,
    last_intent_sig:String,
    idempotency_key:String,
    pending_retry_payload:Option<(String,Vec<Value>,String,String)>,
    submit_error:String,
    submit_uncertain:bool,
    /// Inline two-step close confirmation for an unresolved uncertain change.
    confirm_discard_retry:bool,
    result:Option<Value>,
}
impl ShiftChangeDialogState{
    /// Shared close path for the title-bar X and the Đóng button. When a change
    /// result is unresolved, the first request only asks for confirmation; only
    /// an explicit discard confirmation may close it, and an in-flight retry
    /// cannot be discarded.
    fn request_close(&mut self, explicit_discard: bool) -> bool {
        if !self.submit_uncertain { return true; }
        if self.submitting { return false; }
        if self.confirm_discard_retry { return explicit_discard; }
        self.confirm_discard_retry = true;
        false
    }
    fn select_resolve_date(&mut self,date:chrono::NaiveDate)->bool{
        use chrono::Datelike;
        if self.submit_uncertain{
            // Result of the last change is still unknown: keep the exact retry payload/key.
            self.resolve_cal_open=false;
            return false;
        }
        let iso=model::format_iso_date(date);
        let changed=self.resolve_date_input!=iso;
        self.resolve_date_input=iso.clone();
        self.resolve_cal_year=date.year();
        self.resolve_cal_month=date.month();
        self.resolve_cal_open=false;
        let differs_from_active=self.active_resolve_date.as_deref()!=Some(iso.as_str());
        if (changed||differs_from_active)&&(self.preview_matches_active||self.active_resolve_date.is_some()){
            self.preview_matches_active=false;
            self.date_changed_needs_preview=true;
            self.result=None;
            self.submit_error.clear();
            self.submit_uncertain=false;
            self.confirm_discard_retry=false;
            self.pending_retry_payload=None;
            self.last_intent_sig.clear();
            self.idempotency_key.clear();
        }
        changed||differs_from_active
    }
}
fn normalize_shift_device_keys(raw:&[String])->Vec<String>{
    let mut keys:Vec<String>=raw.iter().filter(|k|k.len()==64).cloned().collect();
    keys.sort();
    keys.dedup();
    keys
}
/// Collect ONLY `selected_device_keys` for groups in `skipped_groups`, matched strictly
/// by `(employee_code, business_date)` against the preview that produced `result`.
/// Excludes `updated_groups` and `noop_groups`, and never falls back to `all_device_keys`
/// or `extra_device_keys`.
fn extract_skipped_retry_keys(preview:&Value,result:&Value)->Result<Vec<String>,&'static str>{
    let skip=result.get("skipped_groups").and_then(Value::as_array).ok_or("Phản hồi thiếu danh sách nhóm bị bỏ qua.")?;
    if skip.is_empty(){return Err("Không còn nhóm bị bỏ qua để xem trước lại.");}
    let pg_arr=preview.get("groups").and_then(Value::as_array).ok_or("Thiếu dữ liệu nhóm của lần xem trước gốc.")?;
    let mut resolved_groups:BTreeSet<(String,String)>=BTreeSet::new();
    for field in ["updated_groups","noop_groups"]{
        if let Some(arr)=result.get(field).and_then(Value::as_array){
            for g in arr{
                let e=string(g,"employee_code").to_ascii_lowercase();
                let b=string(g,"business_date").to_owned();
                if !e.is_empty()&&!b.is_empty(){resolved_groups.insert((e,b));}
            }
        }
    }
    let mut out:Vec<String>=Vec::new();
    for sg in skip{
        let se=string(sg,"employee_code");
        let sb=string(sg,"business_date");
        if se.is_empty()||sb.is_empty(){continue;}
        let gkey=(se.to_ascii_lowercase(),sb.to_owned());
        if resolved_groups.contains(&gkey){continue;}
        let Some(pg)=pg_arr.iter().find(|p|string(p,"employee_code").eq_ignore_ascii_case(se)&&string(p,"business_date")==sb) else {
            return Err("Không khớp được nhóm bị bỏ qua với lần xem trước hiện hành.");
        };
        let Some(skeys)=pg.get("selected_device_keys").and_then(Value::as_array) else {
            return Err("Nhóm bị bỏ qua thiếu selected_device_keys hợp lệ.");
        };
        for k in skeys{
            if let Some(s)=k.as_str().filter(|s|s.len()==64){
                out.push(s.to_owned());
            }
        }
    }
    out.sort();
    out.dedup();
    if out.is_empty(){return Err("Không xác định được tập máy hợp lệ để xem trước lại.");}
    Ok(out)
}
const ROW_ACTION_COUNT:usize=6;
const ROW_ACTION_BTN:f32=22.0;
const ROW_ACTION_GAP:f32=12.0;
const ROW_ACTION_PAD_X:f32=6.0;
const ROW_ACTION_MIN_COL_W:f32=ROW_ACTION_BTN*(ROW_ACTION_COUNT as f32)+ROW_ACTION_GAP*((ROW_ACTION_COUNT-1) as f32)+ROW_ACTION_PAD_X*2.0;

const NOTICE_DBLCLICK_WINDOW_MS:u64=280;
#[derive(Clone)]
struct PendingNoticeClick{
    device_key:String,
    session_gen:u64,
    page:Page,
    deadline:Instant,
}
struct Dashboard{
    tx:Option<mpsc::Sender<Cmd>>,rx:Option<mpsc::Receiver<Update>>,fleet:FleetState,
    fleet_cache:Arc<FleetKeyCache<Dpapi>>,gate:Arc<SessionGate>,
    ws_live:bool,live_batteries:BTreeMap<String,Battery>,live_presence:BTreeMap<String,Presence>,live_screen:BTreeMap<String,ScreenPresence>,live_commands:BTreeMap<String,CommandView>,
    rows:Vec<Value>,stats:Option<Value>,auth_delivery:Option<Value>,auth_cooldown_until:Option<Instant>,manual_open:bool,manual_serial:String,manual_condition:String,manual_note:String,manual_assets:Option<Value>,manual_error:String,policy_preview:Option<Value>,audit_open:bool,audit:Option<Value>,force_target:Option<ForceTarget>,condition_review_target:Option<(String,String,i64)>,condition_review_state:String,condition_review_required:bool,condition_review_reason:String,history:Vec<Value>,history_offset:u32,history_query:String,history_from:String,history_to:String,history_condition:u8,history_sort:(usize,bool),condition_target:Option<(String,String,i64)>,condition_broken:bool,condition_damaged:bool,condition_proof:String,approval_broken:bool,approval_damaged:bool,selected:BTreeSet<String>,app_selected:BTreeSet<model::AppKey>,
    focused_device:Option<String>,focused_app:Option<model::AppKey>,device_sort:(usize,bool),multi_sort_enabled:bool,device_sort_chain:Vec<(usize,bool)>,device_sort_user_picked:bool,app_sort:(usize,bool),apps:Vec<AppRow>,drafts:BTreeMap<RuleKey,bool>,draft_rev:Option<i64>,revision:i64,
    online:bool,authenticated:bool,busy:bool,sync_degraded:bool,service_unreachable:bool,history_incomplete:bool,manager_log:Option<Value>,common_only:bool,active_only:bool,filter_status:u8,kpi_filter:KpiFilter,page:Page,
    user:String,proof:String,search:String,app_search:String,status:String,latency:Option<u128>,last_sync:Option<Instant>,
    challenge:String,recovery:String,confirm:Option<(String,String)>,global_scope:bool,review:bool,maintenance_proof:String,maintenance_results:BTreeMap<String,Value>,
    apk_panel:RemotePanel,
    ota_rx:Option<mpsc::Receiver<OtaEvent>>,ota_candidate:Option<supra_pda_manager_core::manager_ota::Candidate>,ota_staged:Option<PathBuf>,ota_status:String,ota_checked:Option<Instant>,
    lock_targets:Vec<String>,lock_minutes:u32,lock_unlock_dialog:Option<(Vec<String>,LockUnlockChoice,String)>,lock_dialog_session_gen:u64,locate_confirm:Option<LocateConfirmState>,shift_change_dialog:Option<ShiftChangeDialogState>,shift_req_seq:u64,reapproval_target:Option<(String,i64)>,reapproval_batch:Vec<(String,i64)>,delete_target:Option<(String,String,i64)>,delete_batch_targets:Vec<(String,String,i64)>,pending_delete_batch:Option<supra_pda_manager_core::store::DurableDeleteBatch>,delete_proof:String,delete_reason:String,delete_emergency_ack:bool,delete_idem_key:String,maintenance_target:Option<String>,row_action:Option<String>,detail_target:Option<String>,approval_target:Option<(String,String)>,return_targets:Vec<(String,String,i64)>,panel_fraction:f32,pda_cols:Vec<f32>,app_cols:Vec<f32>,auto_size_pda:bool,layout_saved:ui_prefs::Layout,diag_log_open:bool,diag_log_lines:Vec<String>,diag_log_msg:String,otp_copied:Option<Instant>,lock_dialog_kind:u8,lock_dur:u8,lock_custom:String,manual_add_open:bool,manual_model:String,manual_state:v2_contract::AssetState,adb_panel:adb_panel::Panel,notice_targets:Vec<String>,notice_session_gen:u64,notice_text:String,notice_id:String,notice_ttl:u32,notice_result:Option<Value>,notice_open:bool,notice_sent:bool,notice_attempted:bool,
    notice_tab:u8,notice_list:Vec<Value>,notice_list_state:NoticeListState,notice_list_scope:String,notice_list_req_id:u64,notice_list_has_more:bool,notice_list_loading_more:bool,notice_history_window_days:u64,notice_revoke_id:String,notice_revoke_targets:BTreeSet<String>,notice_revoke_all:bool,notice_revoke_reason:String,notice_revoke_confirm:Option<NoticeRevokeBinding>,notice_revoke_intent:Option<(NoticeRevokeBinding,String)>,
    pairing_open:bool,pairing_device:String,pairing_revoke:bool,pairing_display:Arc<PairingDisplay>,
    offline_otp_open:bool,offline_otp_tab:u8,offline_otp_device:String,offline_otp_serial:String,offline_otp_session_gen:u64,offline_otp_purpose:Option<supra_pda_manager_core::offline_otp::OtpPurpose>,offline_otp_employee:String,offline_otp_challenge:String,offline_otp_code:String,
    v21_otp_challenge_4:String,v21_otp_reason:String,v21_otp_outcome:Option<V21OtpOutcome>,
    rescue_eligible:bool,rescue_active:bool,rescue_operator:String,rescue_devices:Vec<crate::offline_rescue::RescueDeviceSummary>,rescue_selected_dk:String,rescue_challenge_4:String,rescue_purpose:supra_pda_manager_core::offline_otp::OtpPurpose,rescue_last_activity:Option<Instant>,
    policy_batch_open:bool,policy_batch_scope:BatchPolicyScope,policy_batch_skip_unavailable:bool,policy_batch_allow_action:bool,policy_batch_selected_pkgs:Vec<String>,policy_batch_session:Option<v2_contract::PolicyBatchSession>,policy_batch_deny_add:Vec<String>,policy_batch_deny_remove:Vec<String>,policy_batch_pkg_input:String,policy_batch_search:String,policy_batch_reason:String,policy_batch_error:String,policy_batch_last_refresh:Option<Instant>,
    sec_lock_targets:Vec<String>,sec_lock_reason:String,
    recall_targets:Vec<(String,String,i64,i64)>,recall_preview_targets:Vec<model::ForceReturnTarget>,recall_session_gen:u64,recall_reason:String,recall_mode_immediate:bool,recall_immediate_confirm:bool,recall_batch_id:String,
    pending_force_return_batch:Option<supra_pda_manager_core::store::DurableForceReturnBatch>,server_supports_immediate_force_return:bool,
    b2_closures:BTreeMap<String,model::B2TrackedClosure>,
    selected_only_view:bool,
    notice_blink:model::NoticeBlinkTracker,
    pending_notice_click:Option<PendingNoticeClick>,
    reassign_from:Option<(String,String,i64)>,reassign_to:String,reassign_reason:String,
    v2_cond_target:Option<(String,String,i64)>,v2_cond_state:Condition,v2_cond_code:String,
    asset_update_dialog:Option<AssetUpdateDialogState>,
    tray:Option<crate::desktop::Tray>,window_hwnd:usize,hidden:bool,initial_hide:bool,exiting:bool,startup:bool,
    ui_mode:UiMode,ota_open:bool,worker_init_error:Option<String>,
    auth_open:Option<bool>,auth_seed:Option<(bool,Zeroizing<[u8;32]>)>,auth_proof:String,auth_code:String,fleet_auth:bool,
    locked:bool,logout_pending:bool,hello_tracker:HelloAttemptTracker,verifier_session:Option<uuid::Uuid>,lock_last_totp_step:Option<u64>,lock_code:String,lock_password:String,lock_pw_code:String,lock_device_key:String,lock_pw_status:Option<Value>,lock_pw_status_for:String,lock_error:String,lock_method:UnlockMethod,lock_pending:bool,lock_pending_reason:&'static str,local_store:Option<Store>,idle_minutes:u32,idle_lock_store_path:Option<PathBuf>,idle_popup_open:bool,idle_draft_minutes:Option<u32>,idle_popup_anchor:egui::Rect,idle_custom_input:String,idle_custom_error:String,last_activity:Instant,admin_menu:Option<String>,export_result:Option<PathBuf>,
    gate_adb_task_active:bool,gate_cmd_task_active:bool,was_minimized:bool,hello_rx:Option<mpsc::Receiver<(u64,u64,Result<HelloOutcome,()>)>>,hello_message:String,
    cmd_queue:supra_pda_manager_core::command_queue::CommandQueue,
    queued_cmds:BTreeMap<u64,Cmd>,
    toasts:supra_pda_manager_core::command_queue::ToastManager,
    toast_epoch:Instant,
    #[cfg(test)] toast_now_override:Option<u64>,
    last_snapshot_seq:u64,
    next_dialog_id:u64,
    asset_op_meta:BTreeMap<u64,AssetOpContext>,
    shift_op_meta:BTreeMap<u64,ShiftOpBinding>,
    recent_asset_outcomes:std::collections::VecDeque<(u64,String)>,
    capture:Option<PathBuf>,capture_requested:bool,capture_start:Instant,lifecycle_marker:Option<PathBuf>,lifecycle_frames:u64,
    #[cfg(test)] approval_bounds:Option<(egui::Rect,egui::Rect)>,
    #[cfg(test)] test_rects:BTreeMap<String,egui::Rect>,
}
fn app_policy_summary(selected:usize,applied:usize,count:usize)->(bool,String){
    if selected==0{(false,"Chưa chọn PDA • Chưa có trạng thái áp dụng".into())}
    else if count==0{(false,format!("Đã chọn {selected} PDA • Chưa có trạng thái áp dụng"))}
    else{
        let all_applied=selected==count&&applied==count;
        let summary=if selected>count{format!("Đã chọn {selected} PDA • Đã áp dụng {applied}/{count} PDA đủ điều kiện")}else{format!("Đang chọn • Đã áp dụng {applied}/{count}")};
        (all_applied,summary)
    }
}
impl Dashboard{
    fn empty()->Self{
        let fleet:FleetState=Arc::new(Mutex::new(None));
        let fleet_cache=Arc::new(FleetKeyCache::new(Dpapi));
        let gate=Arc::new(SessionGate::new(crate::lock::idle_policy_from_minutes(crate::lock::DEFAULT_IDLE_MINUTES),now_u64()));
        let pairing_display=Arc::new(PairingDisplay::default());
        {
            let pairing=pairing_display.clone();
            let fc=fleet_cache.clone();
            let fl=fleet.clone();
            gate.set_on_lock(Box::new(move||{
                pairing.clear();
                fc.wipe_memory();
                if let Ok(mut f)=fl.lock(){*f=None;}
            }));
        }
        Self{
            fleet_cache,gate,ws_live:false,live_batteries:BTreeMap::new(),live_presence:BTreeMap::new(),live_screen:BTreeMap::new(),live_commands:BTreeMap::new(),
            auth_open:None,auth_seed:None,auth_proof:String::new(),auth_code:String::new(),fleet_auth:false,
             worker_init_error:None,locked:false,logout_pending:false,hello_tracker:HelloAttemptTracker::default(),verifier_session:None,lock_last_totp_step:None,lock_code:String::new(),lock_password:String::new(),lock_pw_code:String::new(),lock_device_key:String::new(),lock_pw_status:None,lock_pw_status_for:String::new(),lock_error:String::new(),lock_method:UnlockMethod::OfflineAuthenticator,lock_pending:false,lock_pending_reason:"idle",local_store:None,idle_minutes:crate::lock::DEFAULT_IDLE_MINUTES,idle_lock_store_path:None,idle_popup_open:false,idle_draft_minutes:None,idle_popup_anchor:egui::Rect::NOTHING,idle_custom_input:String::new(),idle_custom_error:String::new(),last_activity:Instant::now(),admin_menu:None,export_result:None,
            gate_adb_task_active:false,gate_cmd_task_active:false,was_minimized:false,hello_rx:None,hello_message:String::new(),
            cmd_queue:supra_pda_manager_core::command_queue::CommandQueue::new(),
            queued_cmds:BTreeMap::new(),
            toasts:supra_pda_manager_core::command_queue::ToastManager::new(),
            toast_epoch:Instant::now(),
            #[cfg(test)] toast_now_override:None,
            last_snapshot_seq:0,
            next_dialog_id:1,
            asset_op_meta:BTreeMap::new(),
            shift_op_meta:BTreeMap::new(),
            recent_asset_outcomes:std::collections::VecDeque::new(),
            pairing_open:false,pairing_device:String::new(),pairing_revoke:false,pairing_display,
            offline_otp_open:false,offline_otp_tab:0,offline_otp_device:String::new(),offline_otp_serial:String::new(),offline_otp_session_gen:0,offline_otp_purpose:None,offline_otp_employee:String::new(),offline_otp_challenge:String::new(),offline_otp_code:String::new(),
            v21_otp_challenge_4:String::new(),v21_otp_reason:String::new(),v21_otp_outcome:None,
            rescue_eligible:false,rescue_active:false,rescue_operator:String::new(),rescue_devices:Vec::new(),rescue_selected_dk:String::new(),rescue_challenge_4:String::new(),rescue_purpose:supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession,rescue_last_activity:None,
            policy_batch_open:false,policy_batch_scope:BatchPolicyScope::SelectedList,policy_batch_skip_unavailable:true,policy_batch_allow_action:false,policy_batch_selected_pkgs:Vec::new(),policy_batch_session:None,policy_batch_deny_add:Vec::new(),policy_batch_deny_remove:Vec::new(),policy_batch_pkg_input:String::new(),policy_batch_search:String::new(),policy_batch_reason:String::new(),policy_batch_error:String::new(),policy_batch_last_refresh:None,
            sec_lock_targets:Vec::new(),sec_lock_reason:String::new(),
            recall_targets:Vec::new(),recall_preview_targets:Vec::new(),recall_session_gen:0,recall_reason:String::new(),recall_mode_immediate:false,recall_immediate_confirm:false,recall_batch_id:String::new(),
            pending_force_return_batch:None,server_supports_immediate_force_return:false,
            b2_closures:BTreeMap::new(),
            selected_only_view:false,
            notice_blink:model::NoticeBlinkTracker::default(),
            pending_notice_click:None,
            reassign_from:None,reassign_to:String::new(),reassign_reason:String::new(),
            v2_cond_target:None,v2_cond_state:Condition::Intact,v2_cond_code:String::new(),
            asset_update_dialog:None,
            apk_panel:RemotePanel::default(),ota_rx:None,ota_candidate:None,ota_staged:None,ota_status:String::new(),ota_checked:None,tx:None,rx:None,fleet,rows:Vec::new(),stats:None,auth_delivery:None,auth_cooldown_until:None,manual_open:false,manual_serial:String::new(),manual_condition:"INTACT".into(),manual_note:String::new(),manual_assets:None,manual_error:String::new(),policy_preview:None,audit_open:false,audit:None,force_target:None,condition_review_target:None,condition_review_state:"INTACT".into(),condition_review_required:false,condition_review_reason:String::new(),history:Vec::new(),history_offset:0,history_query:String::new(),history_from:String::new(),history_to:String::new(),history_condition:0,history_sort:(4,false),condition_target:None,condition_broken:false,condition_damaged:false,condition_proof:String::new(),approval_broken:false,approval_damaged:false,selected:BTreeSet::new(),app_selected:BTreeSet::new(),focused_device:None,focused_app:None,device_sort:(0,true),multi_sort_enabled:false,device_sort_chain:Vec::new(),device_sort_user_picked:false,app_sort:(0,true),apps:Vec::new(),drafts:BTreeMap::new(),draft_rev:None,revision:-1,online:false,authenticated:false,busy:false,sync_degraded:false,service_unreachable:false,history_incomplete:false,manager_log:None,common_only:true,active_only:false,filter_status:0,kpi_filter:KpiFilter::All,page:Page::Pda,user:String::new(),proof:String::new(),search:String::new(),app_search:String::new(),status:"Chưa đăng nhập".into(),latency:None,last_sync:None,challenge:String::new(),recovery:String::new(),confirm:None,global_scope:false,review:false,maintenance_proof:String::new(),maintenance_results:BTreeMap::new(),lock_targets:Vec::new(),lock_minutes:15,lock_unlock_dialog:None,lock_dialog_session_gen:0,locate_confirm:None,shift_change_dialog:None,shift_req_seq:0,reapproval_target:None,reapproval_batch:Vec::new(),delete_target:None,delete_batch_targets:Vec::new(),pending_delete_batch:None,delete_proof:String::new(),delete_reason:String::new(),delete_emergency_ack:false,delete_idem_key:String::new(),maintenance_target:None,row_action:None,detail_target:None,approval_target:None,return_targets:Vec::new(),panel_fraction:ui_prefs::DEFAULT_FRACTION,pda_cols:ui_prefs::DEFAULT_PDA.to_vec(),app_cols:ui_prefs::DEFAULT_APP.to_vec(),auto_size_pda:false,layout_saved:ui_prefs::Layout::default(),diag_log_open:false,diag_log_lines:Vec::new(),diag_log_msg:String::new(),otp_copied:None,lock_dialog_kind:2,lock_dur:2,lock_custom:String::new(),manual_add_open:false,manual_model:String::new(),manual_state:v2_contract::AssetState::Available,adb_panel:adb_panel::Panel::default(),notice_targets:Vec::new(),notice_session_gen:0,notice_text:String::new(),notice_id:String::new(),notice_ttl:60,notice_result:None,notice_open:false,notice_sent:false,notice_attempted:false,notice_tab:0,notice_list:Vec::new(),notice_list_state:NoticeListState::Unloaded,notice_list_scope:"active".into(),notice_list_req_id:0,notice_list_has_more:false,notice_list_loading_more:false,notice_history_window_days:7,notice_revoke_id:String::new(),notice_revoke_targets:BTreeSet::new(),notice_revoke_all:true,notice_revoke_reason:String::new(),notice_revoke_confirm:None,notice_revoke_intent:None,tray:None,window_hwnd:0,hidden:false,initial_hide:false,exiting:false,startup:false,ui_mode:UiMode::Light,ota_open:false,capture:None,capture_requested:false,capture_start:Instant::now(),lifecycle_marker:None,lifecycle_frames:0,#[cfg(test)] approval_bounds:None,#[cfg(test)] test_rects:BTreeMap::new(),
        }
    }
    fn production(ctx:&egui::Context,path:PathBuf)->Self{
        let mut d=Self::empty();d.ui_mode=UiMode::load();d.idle_minutes=load_idle_lock_minutes();let lay=ui_prefs::load();d.panel_fraction=lay.panel_fraction;d.pda_cols=lay.pda_cols.clone();d.app_cols=lay.app_cols.clone();d.auto_size_pda=lay.auto_size_pda;d.layout_saved=lay;
        d.gate.set_policy(crate::lock::idle_policy_from_minutes(d.idle_minutes),now_u64());
        d.local_store=Store::open(&path).ok();
        let (tx,rx)=mpsc::channel();let (out,updates)=mpsc::channel();let fleet=d.fleet.clone();
        let fleet_cache=d.fleet_cache.clone();let gate=d.gate.clone();let ctx=ctx.clone();
        let pairing=d.pairing_display.clone();
        let wake=tx.clone();thread::spawn(move||worker(path,rx,out,ctx,fleet,fleet_cache,gate,pairing,wake));d.tx=Some(tx);d.rx=Some(updates);d
    }
    fn fixture()->Self{
        use serde_json::json;
        let mut d=Self::empty();d.review=true;d.ui_mode=UiMode::Dark;d.online=true;d.user="tamnv2".into();d.revision=7;d.latency=Some(23);d.last_sync=Some(Instant::now());d.status="Dữ liệu kiểm thử".into();
        d.stats=Some(json!({"ota_target":{"status":"verified","version":"0.4.18","release_tag":"v0.4.18","stale":false}}));
        let vers=["0.4.18","0.4.16","0.4.14","0.4.13","0.4.15","","0.4.17"];
        for i in 0..7{
            let mut apps=Vec::new();
            for (j,(label,pkg)) in [("PickPack","vn.supra.pickpack"),("ScanService","vn.supra.scan"),("PrintService","vn.supra.print"),("UpdateAgent","vn.supra.update"),("DeviceConfig","vn.supra.config"),("LogCollector","vn.supra.log")].iter().enumerate(){
                if i==3&&j==5{continue;}
                let allowed=match j{0=>i%2==0,1|3=>true,4=>i%2==1,_=>false};
                apps.push(json!({"label":label,"package_name":pkg,"cert_hash":"a".repeat(64),"effective_allowed":allowed,"version_code":1}));
            }
            let employed=i!=4&&i!=6;let key=format!("{:064x}",i+1);
            let mut row=json!({"device_key":key,"serial":format!("PDA-{:06}",812+i),"employee":if employed{format!("NV{}",1001+i)}else{String::new()},"full_name":if employed{["Trần Văn An","Lê Thị Bình","Phạm Minh Cường","Nguyễn Thị Dung","", "Đỗ Văn Em",""][i]}else{""},"contractor":if i<2{"NCC A"}else{"NCC B"},"session":if employed{"synthetic"}else{""},"apps":apps,"model":"NLS-MT90","broken":i==3,"damaged":i==2||i==3,"policy_applied_rev":7,"launcher_version":vers[i],"asset_revision":1});
            if i==3{
                row["asset_state"]=json!("DAMAGED_AT_DC");
                row["exterior"]=json!("SCREEN_BROKEN");
                row["review_required"]=json!(true);
                row["canonical_review_required"]=json!(true);
            }else if i==2{
                row["condition_state"]=json!("DAMAGED");
            }else{
                row["asset_state"]=json!(if employed{"LENT_OUT"}else{"AVAILABLE"});
                row["exterior"]=json!("GOOD");
                row["review_required"]=json!(i==1);
                row["canonical_review_required"]=json!(i==1);
            }
            d.rows.push(row);
            if (1..=3).contains(&i){d.selected.insert(asset_selection_id(d.rows.last().unwrap()));}
        }
        d.rebuild_apps();
        if let Some(a)=d.apps.iter().find(|a|a.key.0=="vn.supra.print").cloned(){d.app_selected.insert(a.key.clone());stage(&a,true,&mut d.drafts);d.draft_rev=Some(7);}
        d
    }
    #[cfg(all(debug_assertions,feature="ui-preview"))]
    fn ui_preview_fixture()->Self{
        use serde_json::json;
        let mut d=Self::fixture();let at=now();d.user="Tài khoản mẫu".into();d.ui_mode=UiMode::Light;
        let seed=d.rows[0].clone();
        for i in 7..12{
            let mut row=seed.clone();
            row["device_key"]=json!(format!("{:064x}",i+1));
            row["serial"]=json!(if i==7{"NLS-MT90-SERIAL-DÀI-CHO-TEST-TRÀN-CỘT".to_owned()}else{format!("PDA-{:06}",812+i)});
            row["employee"]=json!(if i==7{"NV-12345678901234567890"}else{""});
            row["full_name"]=json!(if i==7{"Nguyễn Thị Bích Ngọc có tên rất dài để kiểm tra tooltip và co cột"}else{""});
            row["contractor"]=json!(if i==7{"Nhà cung cấp mẫu có tên dài hơn cột hiển thị"}else{"NCC B"});
            row["session"]=json!(if i%2==0{"demo-session"}else{""});
            row["damaged"]=json!(false);row["broken"]=json!(false);
            d.rows.push(row);
        }
        for (i,row) in d.rows.iter_mut().enumerate(){
            if i<8{row["telemetry_v1"]=json!({"contact_at":at-(i as i64)*240_000,"battery_pct":if i==2{17}else{83-i as i64*5},"charging":i%2==0});}
        }
        d.rows[11]["pending"]=json!(true);
        d.rows[9]["repair_v2"]=json!({"status":"REQUESTED"});
        d.stats=Some(json!({"stats":{"damaged":2,"available":3,"pending_repair":1}}));
        d.selected.clear();d.selected.insert(identity(&d.rows[0]));d.selected.insert(identity(&d.rows[5]));d.rebuild_apps();
        d.history=preview_history_rows();d.authenticated=false;d.status="PREVIEW • dữ liệu tổng hợp • chưa đăng nhập".into();
        d.adb_panel.prepare_ui_preview();
        d
    }
    fn auth_cooldown_remaining(&self)->u64{self.auth_cooldown_until.map(|t|t.saturating_duration_since(Instant::now()).as_secs()).unwrap_or(0)}
    fn close_otp_pairing(&mut self){
        self.pairing_display.clear();
        self.pairing_open=false;
        self.pairing_revoke=false;
    }
    // Lưu bố cục sau khi thả chuột; ghi đè .exe không đụng tới %APPDATA%.
    fn persist_layout(&mut self,ctx:&egui::Context){
        if self.review||ui_preview_mode()||ctx.input(|i|i.pointer.any_down()){return;}
        let cur=ui_prefs::Layout{panel_fraction:self.panel_fraction,pda_cols:self.pda_cols.clone(),app_cols:self.app_cols.clone(),auto_size_pda:self.auto_size_pda};
        if cur==self.layout_saved{return;}
        if ui_prefs::save(&cur).is_err(){self.status="Không lưu được bố cục".into();}
        self.layout_saved=cur;
    }
    fn live_locked_keys(&self)->BTreeSet<String>{
        self.live_commands.iter()
            .filter(|(_,c)|matches!(c.lock_level,Some(LockLevel::FullDo|LockLevel::LimitedOverlay)))
            .map(|(k,_)|k.clone())
            .collect()
    }
    fn policy_batch_scope_rows(&self)->Vec<&Value>{
        let at=now();
        let locked=self.live_locked_keys();
        let base:Vec<&Value>=match self.policy_batch_scope{
            BatchPolicyScope::AllPda=>self.rows.iter().collect(),
            BatchPolicyScope::WithEmployee=>self.rows.iter().filter(|r|!string(r,"employee").is_empty()||!string(r,"session").is_empty()).collect(),
            BatchPolicyScope::SelectedList=>self.view_rows(),
        };
        base.into_iter().filter(|r|{
            if pending(r)||model::is_unenrolled_asset(r){return false;}
            if self.policy_batch_scope==BatchPolicyScope::AllPda&&self.policy_batch_skip_unavailable{
                let dk=string(r,"device_key");
                let live_lock=!dk.is_empty()&&locked.contains(dk);
                let ota_target=model::extract_ota_target(self.stats.as_ref());
                if model::classify_row(r,at,live_lock,ota_target.as_ref()).is_some_and(|c|!c.asset_available){return false;}
            }
            string(r,"device_key").len()==64
        }).collect()
    }
    fn build_policy_batch_targets(&self)->Vec<v2_contract::PolicyBatchTarget>{
        let scope_rows=self.policy_batch_scope_rows();
        let mut deny_add=self.policy_batch_deny_add.clone();
        let mut deny_remove=self.policy_batch_deny_remove.clone();
        for pkg in &self.policy_batch_selected_pkgs{
            if self.policy_batch_allow_action{
                if !deny_remove.contains(pkg){deny_remove.push(pkg.clone());}
            }else if !deny_add.contains(pkg){
                deny_add.push(pkg.clone());
            }
        }
        let mut targets=Vec::new();
        for r in scope_rows{
            let dk=string(r,"device_key");
            let expected_rev=r.get("device_policy_revision").and_then(Value::as_i64);
            let mut rules=Vec::new();
            for ((rule_dk,pkg,cert),allow) in &self.drafts{
                if rule_dk==dk{
                    rules.push(v2_contract::PolicyRuleInput{
                        package_name:pkg.clone(),
                        cert_hash:cert.clone(),
                        allowed:*allow,
                    });
                }
            }
            if !self.policy_batch_selected_pkgs.is_empty(){
                if let Some(apps)=r.get("apps").and_then(Value::as_array){
                    for a in apps{
                        let pkg=string(a,"package_name");
                        let cert=string(a,"cert_hash");
                        if self.policy_batch_selected_pkgs.iter().any(|p|p==pkg)&&cert.len()==64{
                            if !rules.iter().any(|x|x.package_name==pkg&&x.cert_hash==cert){
                                rules.push(v2_contract::PolicyRuleInput{
                                    package_name:pkg.to_owned(),
                                    cert_hash:cert.to_owned(),
                                    allowed:self.policy_batch_allow_action,
                                });
                            }
                        }
                    }
                }
            }
            targets.push(v2_contract::PolicyBatchTarget{
                device_key:dk.to_owned(),
                expected_device_policy_revision:expected_rev,
                rules,
                package_deny:deny_add.clone(),
                package_deny_remove:deny_remove.clone(),
            });
        }
        targets
    }
    fn policy_batch_dialog(&mut self,ctx:&egui::Context){
        if !self.policy_batch_open{return;}
        if self.locked||self.logout_pending||!self.online{
            self.policy_batch_open=false;
            self.policy_batch_session=None;
            return;
        }
        let mut open=true;let mut close=false;
        let mut run_preview=false;let mut run_apply=false;let mut run_retry=false;let mut run_refresh=false;
        let targets=self.build_policy_batch_targets();
        let target_count=targets.len();
        let global_deny:Vec<String>=self.stats.as_ref()
            .and_then(|st|st.get("global_package_deny"))
            .and_then(Value::as_array)
            .map(|arr|arr.iter().filter_map(Value::as_str).map(str::to_owned).collect())
            .unwrap_or_default();
        centered_window(ctx,"Bật/Tắt ứng dụng hàng loạt",840.0).id(egui::Id::new("v21-policy-batch")).open(&mut open).resizable(true).show(ctx,|ui|{
            title(ui,"BẬT / TẮT ỨNG DỤNG HÀNG LOẠT");
            muted(ui,"Thực hiện 2 pha an toàn: Tìm & chọn ứng dụng trong catalog → Xem trước theo PDA × ứng dụng → Xác nhận áp dụng.");
            ui.add_space(4.0);
            // Collect real catalog apps from enrolled PDA rows
            let mut catalog:BTreeMap<String,String>=BTreeMap::new();
            for a in &self.apps{catalog.entry(a.key.0.clone()).or_insert_with(||a.label.clone());}
            for r in &self.rows{
                if let Some(arr)=r.get("apps").and_then(Value::as_array){
                    for a in arr{
                        let pkg=string(a,"package_name");
                        let lbl=string(a,"label");
                        if !pkg.is_empty(){catalog.entry(pkg.to_owned()).or_insert_with(||if lbl.is_empty(){pkg.to_owned()}else{lbl.to_owned()});}
                    }
                }
            }
            // M6: Two equal-width panes
            ui.columns(2,|cols|{
                // Left pane: Catalog search & selection
                egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32,border())).corner_radius(5).inner_margin(8).show(&mut cols[0],|ui|{
                    ui.horizontal_wrapped(|ui|{
                        ui.label(bold_text("1. Chọn ứng dụng (Catalog)"));
                        let prev_act=self.policy_batch_allow_action;
                        ui.selectable_value(&mut self.policy_batch_allow_action,true,"BẬT");
                        ui.selectable_value(&mut self.policy_batch_allow_action,false,"TẮT / Chặn");
                        if self.policy_batch_allow_action!=prev_act{
                            if !self.policy_batch_allow_action{
                                self.policy_batch_selected_pkgs.retain(|p|!v2_contract::is_protected_package(p));
                            }
                            self.policy_batch_session=None;
                        }
                    });
                    ui.add(egui::TextEdit::singleline(&mut self.policy_batch_search).hint_text("Tìm theo tên ứng dụng hoặc package…").desired_width(f32::INFINITY));
                    let sq=self.policy_batch_search.trim().to_lowercase();
                    egui::ScrollArea::vertical().id_salt("batch-deny-apps").max_height(145.0).auto_shrink([false,false]).show(ui,|ui|{
                        let mut shown=0usize;
                        for (pkg,label) in &catalog{
                            if !sq.is_empty()&&!label.to_lowercase().contains(&sq)&&!pkg.to_lowercase().contains(&sq){continue;}
                            shown+=1;
                            let protected=v2_contract::is_protected_package(pkg);
                            let blocked=!self.policy_batch_allow_action&&protected;
                            let mut checked=self.policy_batch_selected_pkgs.contains(pkg);
                            ui.horizontal_wrapped(|ui|{
                                let resp=ui.add_enabled(!blocked&&!self.barrier_busy(),egui::Checkbox::new(&mut checked,format!("{label} ({pkg})")));
                                if protected{
                                    ui.label(T::new("Bảo vệ").size(11.0).strong().color(amber()));
                                }
                                if resp.changed()&&!blocked{
                                    if checked{
                                        if !self.policy_batch_selected_pkgs.contains(pkg){self.policy_batch_selected_pkgs.push(pkg.clone());}
                                    }else{
                                        self.policy_batch_selected_pkgs.retain(|p|p!=pkg);
                                    }
                                    self.policy_batch_session=None;
                                }
                            });
                        }
                        if shown==0{muted(ui,"Không có ứng dụng khớp tìm kiếm trong catalog PDA.");}
                    });
                    if !self.policy_batch_selected_pkgs.is_empty(){
                        let mut remove_idx=None;
                        ui.horizontal_wrapped(|ui|{
                            ui.label(T::new(if self.policy_batch_allow_action{"BẬT:"}else{"TẮT:"}).color(if self.policy_batch_allow_action{green()}else{red()}));
                            for (i,pkg) in self.policy_batch_selected_pkgs.iter().enumerate(){
                                if button(ui,&format!("{pkg} ×"),!self.barrier_busy(),false){remove_idx=Some(i);}
                            }
                        });
                        if let Some(i)=remove_idx{self.policy_batch_selected_pkgs.remove(i);self.policy_batch_session=None;}
                    }
                });
                // Right pane: Scope
                egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32,border())).corner_radius(5).inner_margin(8).show(&mut cols[1],|ui|{
                    ui.label(bold_text("2. Phạm vi PDA"));
                    let prev_scope=self.policy_batch_scope;
                    let prev_skip=self.policy_batch_skip_unavailable;
                    ui.horizontal_wrapped(|ui|{
                        ui.selectable_value(&mut self.policy_batch_scope,BatchPolicyScope::AllPda,"Toàn bộ PDA");
                        ui.selectable_value(&mut self.policy_batch_scope,BatchPolicyScope::WithEmployee,"Đang có MNV");
                        ui.selectable_value(&mut self.policy_batch_scope,BatchPolicyScope::SelectedList,"Đã tích chọn");
                    });
                    if self.policy_batch_scope==BatchPolicyScope::AllPda{
                        ui.checkbox(&mut self.policy_batch_skip_unavailable,"Bỏ qua máy Không khả dụng (Hư hỏng / Sửa chữa / Mượn khác)");
                    }
                    if self.policy_batch_scope!=prev_scope||self.policy_batch_skip_unavailable!=prev_skip{
                        self.policy_batch_session=None;
                    }
                    ui.add_space(4.0);
                    ui.label(bold_text(format!("Thiết bị đích: {target_count} PDA")).color(accent()));
                    muted(ui,format!("Ứng dụng chọn: {} • Chờ lưu lẻ: {}",self.policy_batch_selected_pkgs.len(),self.drafts.len()));
                    if target_count>200{
                        ui.label(T::new("Tối đa 200 thiết bị mỗi lượt áp dụng hàng loạt.").color(red()));
                    }
                    ui.add_space(4.0);
                    muted(ui,"Các ứng dụng cốt lõi (Launcher, 1291 Báo hàng cd.cc.supra.inventory.beta, Cài đặt Android) được khóa bảo vệ ở cả 3 lớp.");
                });
            });
            if !self.policy_batch_error.is_empty(){
                ui.add_space(4.0);
                ui.label(T::new(&self.policy_batch_error).color(red()));
            }
            // ---- Phase 1 / Phase 2 Results (PDA × App matrix) ----
            let has_preview=self.policy_batch_session.as_ref().and_then(|s|s.preview_result()).is_some();
            let preview_ready_count=self.policy_batch_session.as_ref().and_then(|s|s.preview_result()).map_or(0,|p|p.summary.ready);
            let apply_done=self.policy_batch_session.as_ref().and_then(|s|s.apply_result()).is_some();
            if let Some(session)=&self.policy_batch_session{
                if let Some(resp)=session.apply_result().or_else(||session.preview_result()){
                    ui.add_space(6.0);
                    let is_apply=session.apply_result().is_some();
                    let s=resp.summary;
                    let live=if is_apply{Some(resp.evaluate_live(&self.rows,&global_deny))}else{None};
                    if let Some(lv)=&live{
                        if lv.summary.has_pending()&&!self.barrier_busy()&&self.policy_batch_last_refresh.is_none_or(|t|t.elapsed()>=Duration::from_secs(4)){
                            run_refresh=true;
                        }
                    }
                    let (header_text,pkg_summary_text,header_col)=if let Some(lv)=&live{
                        let ls=lv.summary;
                        let waiting=ls.waiting_connection+ls.saved_pending_sync;
                        let issues=ls.conflict+ls.failed;
                        let pda_line=format!(
                            "PDA: Đã lưu {}/{} • Đã áp dụng: {} • Hạn chế: {} • Đã nhận: {} • Chờ kết nối/đồng bộ: {} • Đã đúng: {} • Bị thay thế: {} • Bản cũ: {} • Xung đột/Lỗi: {}",
                            ls.saved_on_server,ls.total_pdas,ls.applied_on_device,ls.applied_limited,ls.received_pending_apply,waiting,ls.already_matched,ls.superseded,ls.unsupported,issues
                        );
                        let pkg_line=if ls.total_packages>0{
                            format!("Ứng dụng (package): {} lượt • Đổi quyền: {} • Đã đúng: {} • Thiếu APK: {} • Xung đột: {}",ls.total_packages,ls.pkg_changed,ls.pkg_already_matched,ls.pkg_missing_apk,ls.pkg_conflict)
                        }else{String::new()};
                        let col=if ls.saved_on_server>0&&issues==0&&ls.superseded==0{green()}else if issues>0{red()}else{amber()};
                        (pda_line,pkg_line,col)
                    }else{
                        let pda_line=format!("Xem trước (PDA × ứng dụng) • Sẵn sàng: {} • Bỏ qua đổi phạm vi: {} • Bản cũ chưa hỗ trợ: {} • Xung đột: {}",s.ready,s.scope_changed,s.unsupported,s.conflict);
                        let col=if s.conflict>0||s.failed>0{red()}else{amber()};
                        (pda_line,String::new(),col)
                    };
                    egui::Frame::new().fill(status_background(header_col)).stroke(Stroke::new(1.0_f32,header_col)).corner_radius(5).inner_margin(8).show(ui,|ui|{
                        ui.label(bold_text(header_text).color(header_col));
                        if !pkg_summary_text.is_empty(){
                            muted(ui,pkg_summary_text);
                        }
                        if is_apply{
                            muted(ui,"Tách biệt: 'Đã lưu' = máy chủ đã ghi nhận; 'Đã áp dụng' / 'Hạn chế' / 'Đã nhận' / 'Bị thay thế' đọc trực tiếp từ snapshot PDA mới nhất (không áp dụng lại để lấy ACK).");
                            if resp.idempotent_replay{
                                muted(ui,"Đã khôi phục kết quả từ lần gửi trước (giữ nguyên request_id, không áp dụng trùng).");
                            }
                        }
                        let unsupported_list:Vec<String>=if let Some(lv)=&live{
                            lv.rows.iter().filter(|r|r.status==v2_contract::PolicyBatchLiveStatus::Unsupported)
                                .map(|r|format!("{} ({})",r.serial,r.launcher_version.as_deref().unwrap_or("<0.4.14")))
                                .collect()
                        }else{
                            resp.unsupported_devices().iter().map(|it|{
                                let ser=self.rows.iter().find(|r|string(r,"device_key")==it.device_key).map(|r|string(r,"serial")).or(it.serial.as_deref()).unwrap_or("PDA");
                                format!("{ser} ({})",it.launcher_version.as_deref().unwrap_or("<0.4.14"))
                            }).collect()
                        };
                        if !unsupported_list.is_empty(){
                            ui.label(T::new(format!("Bỏ qua Launcher < 0.4.14 (không ép OTA): {}",unsupported_list.join(", "))).size(11.5).color(amber()));
                        }
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().id_salt("policy-batch-results").max_height(165.0).show(ui,|ui|{
                        egui::Grid::new("policy-batch-grid").num_columns(5).striped(true).show(ui,|ui|{
                            ui.label(bold_text("PDA"));
                            ui.label(bold_text("Ứng dụng"));
                            ui.label(bold_text("Trạng thái ứng dụng"));
                            ui.label(bold_text("Trên PDA"));
                            ui.label(bold_text("Lý do"));
                            ui.end_row();
                            for (idx,item) in resp.results.iter().enumerate(){
                                let live_row=live.as_ref().and_then(|lv|lv.rows.get(idx));
                                let serial=live_row.map(|r|r.serial.as_str()).unwrap_or_else(||self.rows.iter().find(|r|string(r,"device_key")==item.device_key).map(|r|string(r,"serial")).or(item.serial.as_deref()).unwrap_or("Thiết bị"));
                                let device_delivery=if let Some(lr)=live_row{
                                    match lr.status{
                                        v2_contract::PolicyBatchLiveStatus::AppliedOnDevice=>("Đã áp dụng trên PDA",green()),
                                        v2_contract::PolicyBatchLiveStatus::AppliedLimited=>("Áp dụng hạn chế",amber()),
                                        v2_contract::PolicyBatchLiveStatus::AlreadyMatched=>("Đã đúng trạng thái",green()),
                                        v2_contract::PolicyBatchLiveStatus::ReceivedPendingApply=>("PDA đã nhận (chờ guard)",amber()),
                                        v2_contract::PolicyBatchLiveStatus::WaitingConnection=>("Chờ kết nối PDA",amber()),
                                        v2_contract::PolicyBatchLiveStatus::SavedPendingSync=>("Đã lưu (chờ PDA đồng bộ)",amber()),
                                        v2_contract::PolicyBatchLiveStatus::Superseded=>("Bị thay thế bởi policy mới",red()),
                                        v2_contract::PolicyBatchLiveStatus::Unsupported=>("Bản cũ < 0.4.14",amber()),
                                        v2_contract::PolicyBatchLiveStatus::SkippedScopeChanged=>("Bỏ qua đổi phạm vi",amber()),
                                        v2_contract::PolicyBatchLiveStatus::Conflict=>("Xung đột chính sách",red()),
                                        v2_contract::PolicyBatchLiveStatus::Failed=>("Thất bại",red()),
                                    }
                                }else{
                                    ("—",ui_muted())
                                };
                                if !item.app_results.is_empty(){
                                    for ar in &item.app_results{
                                        let app_name=catalog.get(&ar.package_name).map(String::as_str).unwrap_or(ar.package_name.as_str());
                                        let (st_lbl,st_col,why)=match ar.status.as_str(){
                                            "WILL_CHANGE"=>(if is_apply{if ar.action=="ALLOW"{"Đã lưu bật"}else{"Đã lưu tắt"}}else if ar.action=="ALLOW"{"Sẽ bật"}else{"Sẽ tắt"},green(),if ar.action=="ALLOW"{"Cho phép ứng dụng theo chữ ký"}else{"Ẩn & chặn ứng dụng theo khả năng Android"}),
                                            "ALREADY_MATCHED"=>("Đã đúng",ui_muted(),"Quyền hiệu lực đã khớp, không đổi"),
                                            "MISSING_APP"=>("Thiếu APK",amber(),"PDA chưa cài hoặc chưa báo ứng dụng này"),
                                            "PROTECTED"=>("Được bảo vệ",amber(),"Ứng dụng cốt lõi được bảo vệ"),
                                            "CONFLICT"=>("Xung đột",red(),"Đang bị chặn ở chính sách toàn cục (package_deny)"),
                                            _=>("Sẵn sàng",accent(),ar.reason.as_str()),
                                        };
                                        ui.label(serial);
                                        ui.label(format!("{app_name} ({})",ar.package_name));
                                        ui.label(T::new(st_lbl).color(st_col));
                                        ui.label(T::new(device_delivery.0).color(device_delivery.1));
                                        muted(ui,why);
                                        ui.end_row();
                                    }
                                }else{
                                    let st_label=model::policy_batch_status_label(item.status);
                                    let st_col=match item.status{
                                        v2_contract::PolicyBatchItemStatus::Ready|v2_contract::PolicyBatchItemStatus::Applied|v2_contract::PolicyBatchItemStatus::Updated|v2_contract::PolicyBatchItemStatus::Unchanged=>green(),
                                        v2_contract::PolicyBatchItemStatus::Unsupported|v2_contract::PolicyBatchItemStatus::SkippedScopeChanged=>amber(),
                                        _=>red(),
                                    };
                                    let note=match item.status{
                                        v2_contract::PolicyBatchItemStatus::Unsupported=>item.launcher_version.as_deref().map(|v|format!("Launcher {v} chưa hỗ trợ")).unwrap_or_else(||"Launcher bản cũ chưa hỗ trợ".into()),
                                        v2_contract::PolicyBatchItemStatus::SkippedScopeChanged=>"Đổi phạm vi/trạng thái sau xem trước".into(),
                                        v2_contract::PolicyBatchItemStatus::Conflict=>"Xung đột revision; đồng bộ lại".into(),
                                        v2_contract::PolicyBatchItemStatus::Applied|v2_contract::PolicyBatchItemStatus::Updated=>"Đã lưu chính sách mới".into(),
                                        v2_contract::PolicyBatchItemStatus::Unchanged=>"Đã đúng trạng thái".into(),
                                        v2_contract::PolicyBatchItemStatus::Ready=>if item.will_change==Some(false){"Đã đúng trạng thái (không đổi)".into()}else{"Sẽ đổi khi áp dụng".into()},
                                        _=>item.error_code.clone().unwrap_or_else(||"Kiểm tra lại thiết bị".into()),
                                    };
                                    ui.label(serial);
                                    muted(ui,"—");
                                    ui.label(T::new(st_label).color(st_col));
                                    ui.label(T::new(device_delivery.0).color(device_delivery.1));
                                    muted(ui,note);
                                    ui.end_row();
                                }
                            }
                        });
                    });
                }
            }
            ui.add_space(6.0);
            let has_changes=!self.drafts.is_empty()||!self.policy_batch_selected_pkgs.is_empty()||!self.policy_batch_deny_add.is_empty()||!self.policy_batch_deny_remove.is_empty();
            ui.horizontal_wrapped(|ui|{
                if button(ui,"Xem trước",self.service_ready()&&!self.barrier_busy()&&target_count>0&&target_count<=200&&has_changes&&!apply_done,!has_preview){
                    run_preview=true;
                }
                if button(ui,"Áp dụng",self.service_ready()&&!self.barrier_busy()&&has_preview&&preview_ready_count>0&&!apply_done,has_preview&&!apply_done){
                    run_apply=true;
                }
                if apply_done{
                    if button(ui,"Làm mới trạng thái",!self.barrier_busy(),true){
                        run_refresh=true;
                    }
                }else if has_preview&&!self.policy_batch_error.is_empty(){
                    if button(ui,"Thử lại an toàn",self.service_ready()&&!self.barrier_busy(),false){
                        run_retry=true;
                    }
                }
                if button(ui,"Đóng",true,false){close=true;}
            });
            if self.service_unreachable{ui.label(T::new("Không kết nối được dịch vụ — không thể xem trước hoặc áp dụng lúc này.").size(12.0).color(red()));}
        });
        if run_preview{
            match v2_contract::PolicyBatchSession::new(targets,""){
                Ok(session)=>{
                    self.policy_batch_error.clear();
                    self.policy_batch_last_refresh=None;
                    self.policy_batch_session=Some(session.clone());
                    self.send(Cmd::V21PolicyBatchPreview(session));
                }
                Err(e)=>{self.policy_batch_error=v2_err(e);}
            }
        }else if run_apply||run_retry{
            if let Some(session)=self.policy_batch_session.clone(){
                self.policy_batch_error.clear();
                self.policy_batch_last_refresh=Some(Instant::now());
                self.send(Cmd::V21PolicyBatchApply(session));
            }
        }else if run_refresh{
            self.policy_batch_last_refresh=Some(Instant::now());
            self.send(Cmd::Sync);
        }
        if !open||close{
            self.policy_batch_open=false;
            self.policy_batch_error.clear();
        }
    }
    fn otp_pairing_dialog(&mut self,ctx:&egui::Context){
        if !self.pairing_open{return;}
        if self.locked||self.logout_pending||!self.authenticated{
            self.close_otp_pairing();
            return;
        }
        let mut open=true;
        centered_window(ctx,"Ghép nối Offline OTP",560.0).open(&mut open).resizable(false).show(ctx,|ui|{
            ui.label("Đối chiếu DeviceKey trong menu quản trị của PDA.");
            let ready=self.authenticated&&!self.busy;
            let changed=ui.add_enabled(ready,egui::TextEdit::singleline(&mut self.pairing_device)
                .char_limit(64).desired_width(520.0).hint_text("DeviceKey (64 ký tự hex)")).changed();
            if changed{self.pairing_display.clear();self.pairing_revoke=false;}
            let mut shown=false;
            let display=self.pairing_display.clone();
            let _=self.gate.run_if_unlocked(||{
                let data=display.0.lock().unwrap_or_else(|e|e.into_inner());
                if data.0!=self.pairing_device{return;}
                if let Some(code)=data.1.as_ref(){
                    shown=true;
                    ui.label("Trên PDA, mở Bảo trì thiết bị → Ghép nối Offline OTP. Nhập hai phần theo đúng thứ tự, với dấu : ở giữa.");
                    if let Some((token,key))=code.split_once(':'){
                        ui.label("Phần 1 · Khóa kết nối");
                        for line in token.as_bytes().chunks(32){paint_pairing_digits(ui,line);}
                        ui.label("Phần 2 · Khóa Offline OTP");
                        for line in key.as_bytes().chunks(32){paint_pairing_digits(ui,line);}
                    }
                }
            });
            let key=self.pairing_device.trim().to_ascii_lowercase();
            let valid=valid_device_key(&key);
            if shown{
                if button(ui,"PDA đã báo Đã đăng ký Manager",ready,true){
                    self.send(Cmd::ConfirmOtpPairing(key.clone()));
                }
            }else if button(ui,"Tạo / mở lại mã ghép nối",ready&&valid,true){
                self.pairing_device=key.clone();
                *self.pairing_display.0.lock().unwrap_or_else(|e|e.into_inner())=(key.clone(),None);
                self.send(Cmd::BeginOtpPairing(key.clone()));
            }
            if self.pairing_revoke{
                ui.label("Xóa khóa và mã ghép nối đang chờ trên Manager. Nếu PDA đã đăng ký trên Service, cần thu hồi hoặc đặt lại qua quy trình quản trị trước khi ghép lại.");
                if button(ui,"Xác nhận thu hồi khóa",ready&&valid,false){
                    self.send(Cmd::RevokeOtpKey(key));
                    self.pairing_revoke=false;
                }
            }else if button(ui,"Thu hồi khóa đã lưu",ready&&valid&&!shown,false){
                self.pairing_revoke=true;
            }
            ui.label(&self.status);
        });
        if !open{self.close_otp_pairing();}
    }

    fn begin_logout_from_lock(&mut self){
        self.gate.lock(LockReason::SessionRevoked);
        self.verifier_session=None;
        self.hello_tracker.bump_generation();
        self.hello_rx=None;
        self.online=false;
        self.authenticated=false;
        self.rows.clear();
        self.history.clear();
        if let Ok(mut f)=self.fleet.lock(){*f=None;}
        self.fleet_cache.wipe_memory();
        self.stats=None;
        self.selected.clear();
        self.app_selected.clear();
        self.focused_device=None;
        self.focused_app=None;
        self.apps.clear();
        self.drafts.clear();
        self.draft_rev=None;
        self.live_batteries.clear();
        self.live_presence.clear();
        self.live_screen.clear();
        self.live_commands.clear();
        self.recovery.zeroize();
        self.close_otp_pairing();
        self.offline_otp_code.zeroize();
        self.v21_otp_challenge_4.zeroize();
        self.v21_otp_outcome=None;
        self.rescue_active=false;
        self.rescue_operator.clear();
        self.rescue_devices.clear();
        self.rescue_selected_dk.clear();
        self.rescue_challenge_4.zeroize();
        self.rescue_last_activity=None;
        self.asset_update_dialog=None;
        self.policy_batch_open=false;
        self.policy_batch_session=None;
        self.idle_popup_open=false;
        self.notice_list_req_id=self.notice_list_req_id.wrapping_add(1).max(1);
        self.notice_list_loading_more=false;
        if matches!(self.notice_list_state,NoticeListState::Loading){
            self.notice_list_state=NoticeListState::Unloaded;
        }
        self.notice_revoke_confirm=None;
        self.notice_revoke_intent=None;
        let dropped=self.cmd_queue.on_session_change();
        for d in dropped{
            self.queued_cmds.remove(&d.id);
            self.asset_op_meta.remove(&d.id);
            self.fail_shift_op(d.id,"Đã hủy yêu cầu do thay đổi phiên.");
        }
        self.recent_asset_outcomes.clear();
        self.proof.zeroize();
        self.lock_code.zeroize();
        self.lock_password.zeroize();
        self.lock_pw_code.zeroize();
        self.lock_error.clear();
        self.hello_message.clear();
        self.locked=true;
        self.logout_pending=true;
        self.send(Cmd::Logout);
    }
    fn service_ready(&self)->bool{self.online&&!self.service_unreachable}
    fn service_block_reason(&self)->&'static str{if self.service_unreachable{"Không kết nối được dịch vụ"}else{"Cần kết nối trực tuyến tới service"}}
    fn pump_queue(&mut self){
        while let Some(entry)=self.cmd_queue.start_next(){
            let Some(cmd)=self.queued_cmds.remove(&entry.id) else{
                self.cmd_queue.complete(entry.id,entry.session_gen,supra_pda_manager_core::command_queue::OpState::Failed,"Mất nội dung lệnh",false);
                self.fail_shift_op(entry.id,"Không gửi được lệnh: mất nội dung lệnh trong hàng đợi.");
                continue;
            };
            let is_auth=matches!(entry.kind,supra_pda_manager_core::command_queue::OpKind::AuthBarrier);
            let locked=self.locked||self.gate.is_locked();
            if entry.session_gen!=self.cmd_queue.session_gen()||(locked&&!is_auth&&cmd.is_mutation()){
                self.cmd_queue.complete(entry.id,entry.session_gen,supra_pda_manager_core::command_queue::OpState::Failed,"Đã hủy do thay đổi phiên hoặc khóa màn hình",false);
                self.asset_op_meta.remove(&entry.id);
                self.fail_shift_op(entry.id,"Đã hủy lệnh do thay đổi phiên hoặc khóa màn hình.");
                continue;
            }
            if self.service_unreachable&&cmd.requires_service(){
                let msg="Không kết nối được dịch vụ — đã hủy lệnh đang chờ";
                self.cmd_queue.complete(entry.id,entry.session_gen,supra_pda_manager_core::command_queue::OpState::Failed,msg,false);
                self.asset_op_meta.remove(&entry.id);
                self.fail_shift_op(entry.id,msg);
                let ts=self.toast_now_ms();
                self.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Error,"Không kết nối được dịch vụ",msg,ts);
                self.status=msg.into();
                self.busy=false;
                continue;
            }
            if self.tx.as_ref().is_some_and(|t|t.send(cmd).is_ok()){
                self.busy=true;
                if !entry.label.is_empty(){
                    self.status=format!("Đang xử lý: {}…",entry.label);
                }else{
                    self.status="Đang xử lý…".into();
                }
                break;
            }else{
                let msg=self.worker_init_error.clone().unwrap_or_else(||"Không kết nối được luồng xử lý".into());
                self.cmd_queue.complete(entry.id,entry.session_gen,supra_pda_manager_core::command_queue::OpState::Failed,msg.clone(),false);
                self.asset_op_meta.remove(&entry.id);
                self.fail_shift_op(entry.id,&msg);
                let ts=self.toast_now_ms();
                self.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Error,"Không gửi được lệnh",msg.clone(),ts);
                self.status=msg;
                self.busy=false;
            }
        }
    }
    fn barrier_busy(&self)->bool{
        self.cmd_queue.has_barrier()
    }
    fn target_busy(&self,key:&str)->bool{
        if self.cmd_queue.has_barrier(){return true;}
        let mut s=BTreeSet::new();
        if !key.is_empty(){s.insert(key.to_owned());}
        self.cmd_queue.has_target_conflict(&s)
    }
    fn toast_now_ms(&self)->u64{
        #[cfg(test)]
        if let Some(t)=self.toast_now_override{return t;}
        self.toast_epoch.elapsed().as_millis() as u64
    }
    fn open_asset_dialog(&mut self,mut dlg:AssetUpdateDialogState){
        let id=self.next_dialog_id;
        self.next_dialog_id=self.next_dialog_id.saturating_add(1);
        dlg.dialog_id=id;
        dlg.session_gen=self.cmd_queue.session_gen();
        dlg.pending_op_id=None;
        self.asset_update_dialog=Some(dlg);
    }
    fn record_asset_outcome(&mut self,session_gen:u64,msg:String){
        if session_gen!=self.cmd_queue.session_gen(){return;}
        if self.recent_asset_outcomes.len()>=20{self.recent_asset_outcomes.pop_front();}
        self.recent_asset_outcomes.push_back((session_gen,msg));
    }
    fn send(&mut self,cmd:Cmd)->Option<u64>{
        self.send_with_shift_binding(cmd,None)
    }
    fn send_with_shift_binding(&mut self,cmd:Cmd,shift_binding:Option<ShiftOpBinding>)->Option<u64>{
        if self.review{return None;}
        if self.locked&&!matches!(cmd,Cmd::RefreshState|Cmd::Logout|Cmd::SendManagerLogsNow){return None;}
        if self.service_unreachable&&cmd.requires_service(){
            let msg="Không kết nối được dịch vụ — thao tác đã bị khóa. Bấm Làm mới dữ liệu để thử kết nối lại.";
            self.status=msg.into();
            let ts=self.toast_now_ms();
            self.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Error,"Không kết nối được dịch vụ",msg,ts);
            return None;
        }
        let is_session_transition=cmd.is_session_transition();
        let (kind,label)=cmd.op_kind_and_label();
        let is_mutation=cmd.is_mutation();
        let outgoing=if is_mutation{
            match self.gate.authorize(OpClass::NewCommand){
                Ok(permit)=>Cmd::Guarded(permit,Box::new(cmd)),
                Err(_)=>{
                    let msg="Phiên đang khóa — không thể gửi lệnh mới";
                    self.status=msg.into();
                    let ts=self.toast_now_ms();
                    self.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Error,"Phiên đang khóa",msg,ts);
                    return None;
                }
            }
        }else{cmd};
        // Check enqueue eligibility BEFORE bumping session_gen so a failed enqueue never corrupts session state.
        if let Err(qerr)=self.cmd_queue.can_enqueue(&kind){
            let msg=qerr.message();
            self.status=msg.into();
            let ts=self.toast_now_ms();
            self.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Info,"Hàng đợi lệnh",msg,ts);
            return None;
        }
        // Global session change cancels stale queued non-auth operations (including stale non-auth barriers).
        if is_session_transition{
            let dropped=self.cmd_queue.on_session_change();
            for d in dropped{
                self.queued_cmds.remove(&d.id);
                self.asset_op_meta.remove(&d.id);
                self.fail_shift_op(d.id,"Đã hủy yêu cầu do thay đổi phiên.");
            }
            let cur_gen=self.cmd_queue.session_gen();
            self.asset_op_meta.retain(|_,ctx|ctx.session_gen==cur_gen);
            self.shift_op_meta.retain(|_,b|b.session_gen==cur_gen);
            self.recent_asset_outcomes.clear();
            self.last_snapshot_seq=0;
        }
        let entry=match self.cmd_queue.enqueue(kind,label.clone()){
            Ok(e)=>e,
            Err(qerr)=>{
                let msg=qerr.message();
                self.status=msg.into();
                let ts=self.toast_now_ms();
                self.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Info,"Hàng đợi lệnh",msg,ts);
                return None;
            }
        };
        if let Some(binding)=shift_binding{
            if let Some(d)=self.shift_change_dialog.as_mut(){
                if d.session_gen==binding.session_gen&&d.req_id==binding.req_id{
                    d.pending_op_id=Some(entry.id);
                }
            }
            self.shift_op_meta.insert(entry.id,binding);
        }
        let tracked=Cmd::Tracked{op_id:entry.id,session_gen:entry.session_gen,cmd:Box::new(outgoing)};
        self.queued_cmds.insert(entry.id,tracked);
        if self.cmd_queue.in_flight().is_some(){
            let pending=self.cmd_queue.pending_count();
            self.status=format!("Đã xếp hàng: {label} ({pending} đang chờ)");
        }
        self.pump_queue();
        Some(entry.id)
    }
    fn lock_actor(&self)->&str{let name=self.user.trim();if name.is_empty(){"local"}else{name}}
    fn audit_lock(&self,event:&str,detail:&str)->Result<(),String>{
        let store=self.local_store.as_ref().ok_or("Không mở được kho dữ liệu local để ghi audit khóa")?;
        crate::lock::record_lock_event(store,now(),self.lock_actor(),event,detail)
    }
    fn sync_locked_from_gate(&mut self){
        if !self.gate.is_locked()||self.locked{return;}
        self.hello_tracker.bump_generation();
        self.hello_rx=None;
        self.lock_pending=false;
        self.locked=true;
        self.close_otp_pairing();
        self.offline_otp_code.zeroize();
        self.v21_otp_challenge_4.zeroize();
        self.v21_otp_outcome=None;
        self.rescue_active=false;
        self.rescue_operator.clear();
        self.rescue_devices.clear();
        self.rescue_selected_dk.clear();
        self.rescue_challenge_4.zeroize();
        self.rescue_last_activity=None;
        self.asset_update_dialog=None;
        self.policy_batch_open=false;
        self.policy_batch_session=None;
        self.idle_popup_open=false;
        self.notice_list_req_id=self.notice_list_req_id.wrapping_add(1).max(1);
        self.notice_list_loading_more=false;
        if matches!(self.notice_list_state,NoticeListState::Loading){
            self.notice_list_state=NoticeListState::Unloaded;
        }
        self.notice_revoke_confirm=None;
        self.notice_revoke_intent=None;
        let dropped=self.cmd_queue.on_session_change();
        for d in dropped{
            self.queued_cmds.remove(&d.id);
            self.asset_op_meta.remove(&d.id);
            self.fail_shift_op(d.id,"Đã hủy yêu cầu do thay đổi phiên.");
        }
        self.recent_asset_outcomes.clear();
        self.lock_code.zeroize();self.lock_password.zeroize();self.lock_pw_code.zeroize();
        self.lock_method=UnlockMethod::OfflineAuthenticator;
        self.lock_pw_status=None;self.lock_pw_status_for.clear();
        self.lock_error.clear();self.hello_message.clear();
        self.last_activity=Instant::now();
        let reason=self.gate.reason().map(LockReason::audit_name).unwrap_or("idle");
        if let Err(e)=self.audit_lock("screen_locked",reason){self.lock_error=e;}
    }
    fn request_lock(&mut self,reason:&'static str){
        if self.locked{return;}
        let lock_reason=match reason{"manual"=>LockReason::Manual,"minimized"=>LockReason::MinimizedTooLong,"revoked"=>LockReason::SessionRevoked,_=>LockReason::Idle};
        self.gate.lock(lock_reason);
        self.sync_locked_from_gate();
    }
    fn start_windows_hello(&mut self,ctx:&egui::Context){
        if self.hello_tracker.is_busy()||self.logout_pending||!self.authenticated||!self.locked{return;}
        let Some((attempt_id,lock_gen))=self.hello_tracker.begin_attempt() else{return;};
        self.hello_message="Đang chờ xác thực Windows Hello…".into();
        self.lock_error.clear();
        let (tx,rx)=mpsc::channel();
        self.hello_rx=Some(rx);
        let hwnd=self.window_hwnd;
        let ctx=ctx.clone();
        thread::spawn(move||{
            let hello=WindowsHello::for_window(hwnd);
            let verified=verify_hello(&hello);
            let _=tx.send((attempt_id,lock_gen,verified));
            ctx.request_repaint();
        });
    }
    fn poll_windows_hello(&mut self){
        let Some(received)=self.hello_rx.as_ref().map(|rx|rx.try_recv()) else{return;};
        if matches!(received,Err(mpsc::TryRecvError::Empty)){return;}
        self.hello_rx=None;
        let (attempt_id,lock_gen,verified)=match received{
            Ok(result)=>result,
            Err(_)=>{
                self.hello_tracker.bump_generation();
                if !self.logout_pending&&self.authenticated&&self.locked{
                    self.hello_message="Không thể mở hộp thoại Windows Hello — hãy dùng mã 6 số hoặc mật khẩu.".into();
                }
                return;
            }
        };
        let still_locked=self.locked&&self.gate.is_locked();
        let still_auth=self.authenticated&&!self.logout_pending;
        if !self.hello_tracker.accept_result(attempt_id,lock_gen,still_locked,still_auth){return;}
        match verified{
            Ok(HelloOutcome::Verified)=>{
                if !unlock_with_fallback(&self.gate,now_u64(),||Ok(true)){return;}
                self.apply_unlock(AttemptResult::Unlocked);
                if let Some(store)=self.local_store.as_ref(){
                    let _=self.fleet_cache.load(store,self.lock_actor());
                    let _=store.append_lock_audit(now(),"unlock_success",self.lock_actor(),UnlockMethod::WindowsHello.audit_name(),"windows_hello");
                }
                self.status="Đã mở khóa bằng Windows Hello".into();
            }
            Err(())=>{
                self.hello_message="Windows Hello chưa bật hoặc không khả dụng trên máy này — hãy dùng mã 6 số hoặc mật khẩu.".into();
            }
            Ok(_)=>{
                self.hello_message="Đã hủy hoặc xác thực Windows Hello chưa thành công — thử lại hoặc dùng mã 6 số.".into();
            }
        }
    }
    fn note_activity(&mut self,ctx:&egui::Context){
        if self.review{return;}
        if !self.locked&&(self.online||self.authenticated){
            let ctrl_l=ctx.input(|i|i.modifiers.command&&i.key_pressed(egui::Key::L));
            if ctrl_l{self.request_lock("manual");return;}
        }
        if self.locked{return;}
        let active=ctx.input(|i|i.events.iter().any(|e|matches!(e,
            egui::Event::PointerMoved(_)|egui::Event::PointerButton{..}|egui::Event::Key{..}|egui::Event::Text(_)|egui::Event::MouseWheel{..}|egui::Event::Zoom(_)|egui::Event::Copy|egui::Event::Cut|egui::Event::Paste(_))));
        if active{self.last_activity=Instant::now();self.gate.activity(now_u64());}
    }
    fn sync_gate_tasks(&mut self){
        let adb_running=self.adb_panel.busy();
        if adb_running&&!self.gate_adb_task_active{self.gate.task_begin();self.gate_adb_task_active=true;}
        else if !adb_running&&self.gate_adb_task_active{self.gate.task_end(now_u64());self.gate_adb_task_active=false;}
        // OTA download keeps session active, but normal relay commands must NOT suppress auto-lock.
        let ota_running=self.ota_rx.is_some();
        if ota_running&&!self.gate_cmd_task_active{self.gate.task_begin();self.gate_cmd_task_active=true;}
        else if !ota_running&&self.gate_cmd_task_active{self.gate.task_end(now_u64());self.gate_cmd_task_active=false;}
    }
    fn tick_lock(&mut self,ctx:&egui::Context){
        self.poll_windows_hello();
        if self.review{return;}
        self.sync_gate_tasks();
        let is_min=self.hidden||ctx.input(|i|i.viewport().minimized.unwrap_or(false));
        let ts=now_u64();
        if is_min&&!self.was_minimized{
            self.was_minimized=true;
            self.gate.set_minimized(true,ts);
        }else if !is_min&&self.was_minimized{
            self.was_minimized=false;
            if (self.online||self.authenticated)&&self.gate.on_restore(ts){
                self.sync_locked_from_gate();
                return;
            }
        }
        if self.locked{return;}
        if !(self.online||self.authenticated){return;}
        if self.gate.tick(ts){self.sync_locked_from_gate();}
    }
    fn lock_screen(&mut self,ui:&mut egui::Ui,ctx:&egui::Context){
        let has_admin=self.local_store.as_ref().is_some_and(|s|crate::lock::admin_verifier_available(s,self.lock_actor(),self.verifier_session));
        let retry_ms=self.local_store.as_ref().map(|s|crate::lock::remaining_lockout_ms(s,now())).unwrap_or(0);
        let locked_out=retry_ms>0;
        if self.lock_method==UnlockMethod::ManagerAdminPassword&&!has_admin{
            self.lock_method=UnlockMethod::OfflineAuthenticator;
            if self.lock_error.is_empty(){self.lock_error="Chưa có xác minh mật khẩu quản trị trên máy này; hãy dùng mã OTP 6 số.".into();}
        }
        if !matches!(self.lock_method,UnlockMethod::OfflineAuthenticator|UnlockMethod::ManagerAdminPassword){
            self.lock_method=UnlockMethod::OfflineAuthenticator;
        }
        let state_text=if matches!(self.gate.reason(),Some(LockReason::SessionRevoked)){"Phiên đã bị thu hồi"}else{"Đang khóa"};
        let hello_ok=self.review||hello_available(ctx);
        egui::ScrollArea::vertical().id_salt("lock-screen-scroll").auto_shrink([false,false]).show(ui,|ui|{
            let avail=ui.available_rect_before_wrap();
            let card_w=460.0_f32.min((avail.width()-24.0).max(280.0));
            let inner_w=(card_w-40.0).max(240.0);
            let mem=egui::Id::new("lock-card-height");
            let card_h=ctx.data(|d|d.get_temp::<f32>(mem)).unwrap_or(340.0);
            ui.add_space(((avail.height()-card_h)/2.0).max(12.0));
            ui.horizontal(|ui|{
                ui.add_space(((avail.width()-card_w)/2.0).max(12.0));
                let framed=ui.allocate_ui_with_layout(egui::vec2(card_w,0.0),egui::Layout::top_down(egui::Align::Min),|ui|{
                    ui.set_max_width(card_w);
                    egui::Frame::default().fill(panel()).stroke(Stroke::new(1.0_f32,border())).corner_radius(10).inner_margin(egui::Margin::symmetric(20,18)).show(ui,|ui|{
                        ui.set_min_width(inner_w);
                        ui.set_max_width(inner_w);
                        ui.allocate_ui_with_layout(egui::vec2(inner_w,0.0),egui::Layout::top_down(egui::Align::Min),|ui|{
                        ui.set_min_width(inner_w);
                        ui.set_max_width(inner_w);
                        ui.spacing_mut().item_spacing=egui::vec2(8.0,10.0);
                        let (badge_row,_)=ui.allocate_exact_size(egui::vec2(inner_w,44.0),Sense::hover());
                        ui.painter().circle_filled(badge_row.center(),22.0,select());
                        ui.painter().circle_stroke(badge_row.center(),22.0,Stroke::new(1.2_f32,accent()));
                        draw_icon(ui.painter(),badge_row.center(),"lock",accent());
                        let title_txt=format!("Supra PDA Manager - User : {}",self.lock_actor());
                        let (trect,tresp)=ui.allocate_exact_size(egui::vec2(inner_w,22.0),Sense::hover());
                        let tp=ui.painter().with_clip_rect(trect);
                        let (tlabel,tfont)=fit_cell_text(&tp,&title_txt,white(),egui::FontId::new(16.0,bold_family()),inner_w);
                        tp.text(trect.center(),egui::Align2::CENTER_CENTER,tlabel,tfont,white());
                        tresp.on_hover_text(title_txt);
                        let (srect,_)=ui.allocate_exact_size(egui::vec2(inner_w,18.0),Sense::hover());
                        ui.painter().text(srect.center(),egui::Align2::CENTER_CENTER,state_text,egui::FontId::proportional(12.5),ui_muted());
                        ui.add_space(2.0);
                        let hello_busy=self.hello_tracker.is_busy();
                        let hello_lbl=if hello_busy{"Đang xác thực Windows Hello…"}else{"Mở khóa bằng Windows Hello"};
                        let hello_enabled=hello_ok&&!hello_busy;
                        let (hello_rect,hello_resp)=ui.allocate_exact_size(egui::vec2(inner_w,38.0),if hello_enabled{Sense::click()}else{Sense::hover()});
                        let hp=ui.painter();
                        let hfill=if hello_enabled{if hello_resp.hovered(){purple().gamma_multiply(1.08)}else{purple()}}else{ui_header()};
                        let hfg=if hello_enabled{C::WHITE}else{ui_muted()};
                        hp.rect_filled(hello_rect,6.0,hfill);
                        hp.rect_stroke(hello_rect,6.0,Stroke::new(if hello_resp.has_focus(){2.0}else{1.0},if hello_resp.has_focus(){accent()}else if hello_enabled{purple()}else{border()}),egui::StrokeKind::Inside);
                        let hgalley=hp.layout_no_wrap(hello_lbl.to_owned(),egui::FontId::new(14.0,bold_family()),hfg);
                        let content_w=24.0+hgalley.size().x;
                        let start_x=(hello_rect.center().x-content_w*0.5).max(hello_rect.left()+10.0);
                        draw_icon(hp,egui::pos2(start_x+9.0,hello_rect.center().y),"biometric",hfg);
                        hp.galley(egui::pos2(start_x+24.0,hello_rect.center().y-hgalley.size().y*0.5),hgalley,hfg);
                        if !hello_ok{hello_resp.clone().on_disabled_hover_text("Windows Hello không khả dụng trên máy này");}
                        if hello_enabled&&hello_resp.clicked(){self.start_windows_hello(ctx);}

                        if !self.hello_message.is_empty(){
                            ui.add(egui::Label::new(T::new(self.hello_message.clone()).size(12.5).color(amber())).wrap());
                        }
                        if self.lock_method==UnlockMethod::OfflineAuthenticator{
                            let (hrect,_)=ui.allocate_exact_size(egui::vec2(inner_w,18.0),Sense::hover());
                            ui.painter().text(hrect.center(),egui::Align2::CENTER_CENTER,"Hoặc nhập mã OTP 6 chữ số",egui::FontId::proportional(12.5),ui_muted());
                            let otp_id=egui::Id::new("otp-lock-code");
                            let box_gap=8.0_f32;
                            let box_w=((inner_w-box_gap*5.0)/6.0).clamp(34.0,56.0);
                            let box_h=48.0_f32;
                            let total_w=box_w*6.0+box_gap*5.0;
                            let (boxes_rect,boxes_resp)=ui.allocate_exact_size(egui::vec2(inner_w,box_h),Sense::click());
                            #[cfg(test)]
                            ctx.data_mut(|d|d.insert_temp(egui::Id::new("test-lock-otp-rect"),boxes_rect));
                            // Single logical TextEdit with auto-focus, supporting leading 0, paste, Backspace, numpad; no silent truncation.
                            let input_rect=egui::Rect::from_center_size(boxes_rect.center(),egui::vec2(1.0,1.0));
                            let response=ui.put(
                                input_rect,
                                egui::TextEdit::singleline(&mut self.lock_code)
                                    .id(otp_id)
                                    .frame(false)
                                    .text_color(C::TRANSPARENT)
                                    .interactive(!locked_out&&!hello_busy)
                                    .desired_width(1.0),
                            );
                            if boxes_resp.clicked()&&!locked_out&&!hello_busy{response.request_focus();}
                            if !locked_out&&!hello_busy&&!self.review&&ctx.memory(|m|m.focused().is_none()){
                                response.request_focus();
                            }
                            let focused=response.has_focus();
                            let start_x=boxes_rect.center().x-total_w*0.5;
                            let chars:Vec<char>=self.lock_code.chars().collect();
                            let p=ui.painter();
                            for idx in 0..6{
                                let r=egui::Rect::from_min_size(egui::pos2(start_x+idx as f32*(box_w+box_gap),boxes_rect.top()),egui::vec2(box_w,box_h));
                                let active=focused&&idx==chars.len().min(5);
                                p.rect_filled(r,7.0,if locked_out{ui_header()}else{bg()});
                                p.rect_stroke(r,7.0,Stroke::new(if active{2.0}else{1.2},if active{accent()}else{border()}),egui::StrokeKind::Inside);
                                if let Some(ch)=chars.get(idx){
                                    p.text(r.center(),egui::Align2::CENTER_CENTER,ch.to_string(),egui::FontId::new(22.0,bold_family()),white());
                                }else if active{
                                    p.line_segment([egui::pos2(r.center().x,r.top()+12.0),egui::pos2(r.center().x,r.bottom()-12.0)],Stroke::new(1.5,accent()));
                                }
                            }
                            if response.changed()&&!locked_out&&!hello_busy{
                                let raw=self.lock_code.trim().to_owned();
                                let digits:String=raw.chars().filter(|c|c.is_ascii_digit()).collect();
                                if digits.len()>6{
                                    // Never silently truncate a longer string into a valid 6-digit OTP.
                                    self.lock_code.zeroize();
                                    self.lock_error="Mã OTP phải gồm đúng 6 chữ số.".into();
                                }else{
                                    self.lock_code=digits;
                                    if !self.lock_code.is_empty(){self.lock_error.clear();}
                                    if self.lock_code.len()==6{
                                        self.try_unlock();
                                    }
                                }
                            }
                        }else if self.lock_method==UnlockMethod::ManagerAdminPassword{
                            let ready=!self.lock_password.is_empty();
                            let response=ui.add_enabled(!locked_out,egui::TextEdit::singleline(&mut self.lock_password).password(true).char_limit(1024).hint_text("Mật khẩu quản trị").margin(egui::Margin::symmetric(8,8)).desired_width(inner_w));
                            if response.lost_focus()&&ui.input(|i|i.key_pressed(egui::Key::Enter))&&ready&&!locked_out{self.try_unlock();}
                            if ui.add_enabled(ready&&!locked_out,egui::Button::new(T::new("Mở khóa").strong().color(C::WHITE)).fill(purple()).corner_radius(6).min_size(egui::vec2(inner_w,34.0))).clicked(){self.try_unlock();}
                        }
                        if locked_out{
                            ui.add(egui::Label::new(T::new(format!("Tạm khóa nhập mã. Thử lại sau {}.",lock_retry_text(retry_ms))).size(12.5).color(red())).wrap());
                        }
                        if !self.lock_error.is_empty(){
                            ui.add(egui::Label::new(T::new(self.lock_error.clone()).size(12.5).color(red())).wrap());
                        }
                        let (sep_rect,_)=ui.allocate_exact_size(egui::vec2(inner_w,1.0),Sense::hover());
                        ui.painter().line_segment([sep_rect.left_center(),sep_rect.right_center()],Stroke::new(1.0_f32,border()));
                        ui.allocate_ui_with_layout(egui::vec2(inner_w,30.0),Layout::left_to_right(Align::Center),|ui|{
                            if has_admin{
                                let alt_lbl=if self.lock_method==UnlockMethod::ManagerAdminPassword{"Dùng mã OTP 6 số"}else{"Mật khẩu dự phòng"};
                                if button(ui,alt_lbl,true,false){
                                    self.lock_method=if self.lock_method==UnlockMethod::ManagerAdminPassword{UnlockMethod::OfflineAuthenticator}else{UnlockMethod::ManagerAdminPassword};
                                    self.lock_code.zeroize();self.lock_password.zeroize();self.lock_error.clear();
                                }
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                                if button(ui,"Đăng xuất",!self.logout_pending,false){self.begin_logout_from_lock();}
                            });
                        });
                    });
                    }).response
                });
                ctx.data_mut(|d|{
                    d.insert_temp(mem,framed.inner.rect.height());
                    #[cfg(test)]
                    d.insert_temp(egui::Id::new("test-lock-card-rect"),framed.inner.rect);
                });
            });
            ui.add_space(12.0);
        });
        ctx.request_repaint_after(Duration::from_secs(1));
    }
    fn try_unlock(&mut self){
        if !self.locked{return;}
        self.lock_error.clear();
        let method=self.lock_method;
        let input=match method{
            UnlockMethod::OfflineAuthenticator=>{
                if self.lock_code.len()!=6||!self.lock_code.bytes().all(|b|b.is_ascii_digit()){self.lock_error="Nhập đủ 6 số từ Authenticator.".into();return;}
                Zeroizing::new(std::mem::take(&mut self.lock_code))
            }
            UnlockMethod::ManagerAdminPassword=>{
                if self.lock_password.is_empty(){self.lock_error="Nhập mật khẩu quản trị Manager.".into();return;}
                Zeroizing::new(std::mem::take(&mut self.lock_password))
            }
            UnlockMethod::WindowsHello|UnlockMethod::LauncherPassword=>{return;}
            UnlockMethod::BackendLoginOtp=>{self.lock_error="Chưa hỗ trợ OTP đăng nhập từ backend.".into();return;}
        };
        let Some(store)=self.local_store.as_ref() else{self.lock_error="Không mở được kho dữ liệu local để xác minh; chưa thể mở khóa.".into();return;};
        let actor=self.lock_actor().to_owned();
        if method==UnlockMethod::OfflineAuthenticator{
            // Spec §01: 100% local DPAPI unlock; strictly Authenticator seed + replay guard (last_step).
            let stored_step=store.setting("manager_lock_totp_step_v1").ok().flatten()
                .and_then(|b|b.try_into().ok().map(u64::from_le_bytes));
            let last_step=match (self.lock_last_totp_step,stored_step){
                (Some(a),Some(b))=>Some(a.max(b)),
                (a,b)=>a.or(b),
            };
            let ok=match self.fleet_cache.load(store,&actor){
                Ok(Some(key))=>{
                    let accepted=supra_pda_manager_core::offline_otp::verify_authenticator_totp(key.expose(),input.as_str(),now_u64()/1000,last_step);
                    if accepted.is_none(){self.fleet_cache.wipe_memory();}
                    Ok(accepted)
                }
                Ok(None)=>Err("Chưa có khóa OTP cục bộ; hãy dùng Windows Hello hoặc mật khẩu quản trị.".into()),
                Err(_)=>Err("Không mở được khóa OTP cục bộ (DPAPI).".into()),
            };
            self.lock_code.zeroize();
            match ok{
                Ok(Some(step))=>{
                    match store.save_setting("manager_lock_totp_step_v1",&step.to_le_bytes()){
                        Ok(())=>{
                            self.lock_last_totp_step=Some(step);
                            let _=unlock_with_fallback(&self.gate,now_u64(),||Ok(true));
                            let _=store.append_lock_audit(now(),"unlock_success",&actor,method.audit_name(),"local_totp");
                            self.apply_unlock(AttemptResult::Unlocked);
                        }
                        Err(_)=>{
                            // Fail closed: never unlock if the replay step cannot be
                            // durably advanced; the same code can otherwise be replayed.
                            self.fleet_cache.wipe_memory();
                            let _=store.append_lock_audit(now(),"unlock_failed",&actor,method.audit_name(),"totp_step_persist_failed");
                            self.lock_error="Không lưu được bước chống phát lại TOTP; chưa thể mở khóa.".into();
                        }
                    }
                }
                Ok(None)=>{
                    let _=store.append_lock_audit(now(),"unlock_failed",&actor,method.audit_name(),"invalid_totp");
                    self.lock_error="Mã 6 số chưa đúng hoặc đã sử dụng — vui lòng kiểm tra lại và nhập tiếp.".into();
                }
                Err(reason)=>{self.lock_error=reason;}
            }
            return;
        }
        let verified:Result<bool,String>=match method{
            UnlockMethod::ManagerAdminPassword=>crate::lock::verify_admin_password(store,&actor,self.verifier_session,input.as_str()),
            UnlockMethod::BackendLoginOtp=>crate::lock::verify_backend_login_otp(&actor,input.as_str()),
            _=>return,
        };
        self.lock_password.zeroize();
        let outcome=crate::lock::attempt_unlock(store,now(),method,&actor,||verified);
        if outcome==AttemptResult::Unlocked{
            let _=unlock_with_fallback(&self.gate,now_u64(),||Ok(true));
            let _=self.fleet_cache.load(store,&actor);
        }
        self.apply_unlock(outcome);
    }
    fn apply_unlock(&mut self,outcome:AttemptResult){
        match outcome{
            AttemptResult::Unlocked=>{
                if self.gate.is_locked(){let _=unlock_with_fallback(&self.gate,now_u64(),||Ok(true));}
                self.hello_tracker.bump_generation();
                self.hello_rx=None;
                self.locked=false;self.lock_pending=false;self.lock_error.clear();self.hello_message.clear();self.last_activity=Instant::now();self.status="Đã mở khóa phiên làm việc".into();
            }
            AttemptResult::Invalid{remaining}=>{self.lock_error=format!("Thông tin mở khóa không đúng. Còn {remaining} lần thử trước khi khóa tạm.");}
            AttemptResult::LockedOut{retry_in_ms}=>{self.lock_error=format!("Đã khóa tạm do sai quá {} lần. Thử lại sau {}.",crate::lock::MAX_FAILURES,lock_retry_text(retry_in_ms));}
            AttemptResult::VerificationUnavailable(reason)=>self.lock_error=reason,
            AttemptResult::StorageError(reason)=>self.lock_error=reason,
        }
    }
    fn apply_launcher_password(&mut self,value:&Value){
        let action=string(value,"action");let device=string(value,"device_key");let http=number(value,"http");let body=&value["body"];
        if device!=self.lock_device_key{return;}
        match action{
            "status"=>{
                if http==200||body.get("revision").is_some(){self.lock_pw_status=Some(body.clone());self.lock_pw_status_for=device.to_owned();}
                else{self.lock_error=launcher_password_error(http,body);}
            }
            "reset"=>{
                if http==200||body.get("revision").is_some(){self.lock_pw_status=Some(body.clone());self.lock_pw_status_for=device.to_owned();}
                if http==200{self.lock_error.clear();}
                else{self.lock_error=launcher_password_error(http,body);}
            }
            "verify" if self.locked&&self.lock_method==UnlockMethod::LauncherPassword=>{
                if http==200&&body.get("valid").is_none()&&body.get("error").is_none()&&body.get("revision").is_some(){self.lock_pw_status=Some(body.clone());self.lock_pw_status_for=device.to_owned();}
                let result:Result<bool,String>=if http==200&&body.get("valid").and_then(Value::as_bool)==Some(true){Ok(true)}
                    else if body.get("valid").and_then(Value::as_bool)==Some(false){Ok(false)}
                    else{Err(launcher_password_error(http,body))};
                let retry=body.get("retry_after_seconds").and_then(Value::as_i64).unwrap_or(0).max(0);
                let outcome={
                    let Some(store)=self.local_store.as_ref() else{self.lock_error="Không mở được kho dữ liệu local để xác minh; chưa thể mở khóa.".into();return;};
                    let actor=self.lock_actor().to_owned();
                    crate::lock::attempt_unlock(store,now(),UnlockMethod::LauncherPassword,&actor,||result)
                };
                match outcome{
                    AttemptResult::Unlocked=>self.apply_unlock(AttemptResult::Unlocked),
                    AttemptResult::Invalid{remaining}=>self.lock_error=if retry>0{format!("Mã quản trị Launcher không đúng. Thử lại sau {retry} giây.")}else{format!("Mã quản trị Launcher không đúng. Còn {remaining} lần thử trước khi khóa tạm.")},
                    other=>self.apply_unlock(other),
                }
            }
            _=>{}
        }
    }
    fn updates(&mut self){
        let mut updates=Vec::new();if let Some(rx)=&self.rx{while let Ok(u)=rx.try_recv(){updates.push(u);}}
        for u in updates{
            let cur_gen=self.cmd_queue.session_gen();
            let allow_display=if u.command_done{
                self.apk_panel.inspect_cancel.take();
                let allowed=if let Some(op_id)=u.completed_op_id{
                    if let Some(op_gen)=u.op_session_gen{
                        use supra_pda_manager_core::command_queue::{OpOutcome,OpState,ToastKind};
                        let outcome=u.op_outcome.unwrap_or_else(||{
                            if let Some(rep)=u.asset_batch_report.as_ref(){
                                let (ok,conflict,failed,unknown)=rep.counts();
                                if ok==0{OpOutcome::Failed}
                                else if conflict>0||failed>0||unknown>0{OpOutcome::Partial}
                                else if rep.refresh_failed{OpOutcome::SavedRefreshFailed}
                                else{OpOutcome::Succeeded}
                            }else if !u.op_ok{
                                OpOutcome::Failed
                            }else if u.op_refresh_failed{
                                OpOutcome::SavedRefreshFailed
                            }else{
                                OpOutcome::Succeeded
                            }
                        });
                        let (state,toast_kind)=match outcome{
                            OpOutcome::Succeeded=>(OpState::Succeeded,ToastKind::Success),
                            OpOutcome::Partial=>(OpState::ServerSaved,ToastKind::Partial),
                            OpOutcome::SavedRefreshFailed=>(OpState::ServerSaved,ToastKind::Partial),
                            OpOutcome::Failed=>(OpState::Failed,ToastKind::Error),
                        };
                        if let Some(done)=self.cmd_queue.complete(op_id,op_gen,state,&u.status,u.op_refresh_failed){
                            let is_read=matches!(done.entry.kind,supra_pda_manager_core::command_queue::OpKind::ReadOnly);
                            if done.is_current_session&&!self.locked&&!is_read&&!done.entry.label.is_empty(){
                                let ts=self.toast_now_ms();
                                self.toasts.push(toast_kind,done.entry.label,u.status.clone(),ts);
                            }
                            done.is_current_session
                        }else{
                            // Unknown, duplicate, or mismatched (op_id, op_gen): never reclaim another op or apply payload.
                            false
                        }
                    }else{
                        false
                    }
                }else{
                    match u.op_session_gen{
                        Some(g)=>g==cur_gen,
                        // Untracked update missing generation is only accepted during initial unauthenticated bootstrap.
                        None=>cur_gen==1&&!self.locked&&!self.authenticated&&!self.online,
                    }
                };
                self.pump_queue();
                self.busy=self.cmd_queue.in_flight().is_some();
                allowed
            }else{
                match u.op_session_gen{
                    Some(g)=>g==cur_gen,
                    None=>cur_gen==1&&!self.locked&&!self.authenticated&&!self.online,
                }
            };
            if !allow_display{
                continue;
            }
            if let Some(delivery)=u.auth_delivery{
                let seconds=delivery.get("cooldown_seconds").and_then(Value::as_u64).or_else(||delivery.get("retry_after_seconds").and_then(Value::as_u64)).unwrap_or(0).min(3600);
                self.auth_cooldown_until=if seconds>0{Some(Instant::now()+Duration::from_secs(seconds))}else{None};
                if string(&delivery,"status")=="code_sent"||delivery.get("error").and_then(Value::as_str)==Some("ISSUE_COOLDOWN")||string(&delivery,"delivery_status")=="failed"{self.auth_delivery=Some(delivery);}
            }
            if let Some(v)=u.policy_preview{self.policy_preview=Some(v);}
            if let Some(v)=u.manual_assets{
                if let Some(dlg)=self.asset_update_dialog.as_mut(){
                    if dlg.awaiting_reload&&dlg.is_manual&&dlg.session_gen==self.cmd_queue.session_gen(){
                        if let Some(row)=v.get("assets").and_then(Value::as_array).and_then(|arr|arr.iter().find(|r|string(r,"serial").eq_ignore_ascii_case(&dlg.serial))){
                            dlg.refresh_from_row(row);
                        }else{dlg.awaiting_reload=false;}
                    }
                }
                self.manual_assets=Some(v);
                self.manual_error.clear();
            }
            if let Some(v)=u.audit{self.audit=Some(v);}
            if let Some(v)=u.launcher_password{self.apply_launcher_password(&v);}
            if let Some(seed)=u.authenticator{if self.auth_open==Some(seed.0){self.auth_seed=Some(seed);}}if let Some(name)=u.operator{self.user=name;}let was_active=self.online||self.authenticated;self.online=u.online;self.ws_live=u.ws_live;self.authenticated=u.authenticated;if let Some(ok)=u.sync_ok{self.sync_degraded=!ok;}if let Some(unreach)=u.service_unreachable{self.service_unreachable=unreach;}if let Some(inc)=u.history_incomplete{self.history_incomplete=inc;}if let Some(v)=u.manager_log{self.manager_log=Some(v);}if !was_active&&(self.online||self.authenticated){self.last_activity=Instant::now();self.gate.activity(now_u64());}if !u.status.is_empty(){if u.status.contains("worker-startup.log"){self.worker_init_error=Some(u.status.clone());}self.status=u.status.clone();}self.revision=u.policy_rev;
            if let Some(b)=u.live_batteries{self.live_batteries=b;}
            if let Some(p)=u.live_presence{self.live_presence=p;}
            if let Some(sc)=u.live_screen{self.live_screen=sc;}
            if let Some(c)=u.live_commands{self.live_commands=c;}
            if let Some(report)=u.asset_batch_report{
                let cur_gen=self.cmd_queue.session_gen();
                let op_id=u.completed_op_id;
                let op_gen=u.op_session_gen;
                let ctx_opt=op_id.and_then(|id|self.asset_op_meta.remove(&id));
                let matched=match (op_id,op_gen,ctx_opt.as_ref(),self.asset_update_dialog.as_ref()){
                    (Some(id),Some(g),Some(ctx),Some(dlg))=>{
                        g==cur_gen
                        &&ctx.session_gen==cur_gen
                        &&dlg.session_gen==cur_gen
                        &&dlg.dialog_id==ctx.dialog_id
                        &&dlg.pending_op_id==Some(id)
                        &&dlg.canonical_targets()==ctx.targets
                    }
                    _=>false,
                };
                if matched&&!self.locked{
                    if let Some(dlg)=self.asset_update_dialog.as_mut(){
                        dlg.batch_report=Some(report);
                        dlg.awaiting_reload=false;
                        dlg.pending_op_id=None;
                    }
                }else if op_gen==Some(cur_gen){
                    let (ok,conflict,failed,unknown)=report.counts();
                    self.record_asset_outcome(cur_gen,format!("Cập nhật tài sản (cửa sổ đã đóng): {ok} xong, {conflict} xung đột, {failed} lỗi, {unknown} chưa rõ"));
                }
            }
            if let Some(res)=u.asset_update_result{
                let cur_gen=self.cmd_queue.session_gen();
                let op_id=u.completed_op_id;
                let op_gen=u.op_session_gen;
                let ctx_opt=op_id.and_then(|id|self.asset_op_meta.remove(&id));
                let matched=match (op_id,op_gen,ctx_opt.as_ref(),self.asset_update_dialog.as_ref()){
                    (Some(id),Some(g),Some(ctx),Some(dlg))=>{
                        g==cur_gen
                        &&ctx.session_gen==cur_gen
                        &&dlg.session_gen==cur_gen
                        &&dlg.dialog_id==ctx.dialog_id
                        &&dlg.pending_op_id==Some(id)
                        &&dlg.canonical_targets()==ctx.targets
                    }
                    _=>false,
                };
                if matched&&!self.locked{
                    match res{
                        Ok(_)=>{self.asset_update_dialog=None;}
                        Err((true,msg))=>{
                            if let Some(dlg)=self.asset_update_dialog.as_mut(){
                                dlg.conflict_message=Some(msg);
                                dlg.error_message=None;
                                dlg.awaiting_reload=false;
                                dlg.pending_op_id=None;
                            }
                        }
                        Err((false,msg))=>{
                            if let Some(dlg)=self.asset_update_dialog.as_mut(){
                                dlg.error_message=Some(msg);
                                dlg.awaiting_reload=false;
                                dlg.pending_op_id=None;
                            }
                        }
                    }
                }else if op_gen==Some(cur_gen){
                    let msg=match res{
                        Ok(r)=>format!("Đã cập nhật tài sản (rev {})",r.asset_revision),
                        Err((_,m))=>m,
                    };
                    self.record_asset_outcome(cur_gen,msg);
                }
            }
            if let Some(session)=u.verifier_session{
                self.verifier_session=session;
                self.hello_tracker.bump_generation();
            }
            if let Some(elig)=u.rescue_eligible{self.rescue_eligible=elig;}
            if let Some(ra)=u.rescue_active{
                match ra{
                    Some((op,devs))=>{
                        self.rescue_active=true;
                        self.rescue_operator=op;
                        self.rescue_selected_dk=devs.first().map(|d|d.device_key.clone()).unwrap_or_default();
                        self.rescue_devices=devs;
                        self.rescue_challenge_4.zeroize();
                        self.v21_otp_outcome=None;
                        self.rescue_last_activity=Some(Instant::now());
                    }
                    None=>{
                        self.rescue_active=false;
                        self.rescue_operator.clear();
                        self.rescue_devices.clear();
                        self.rescue_selected_dk.clear();
                        self.rescue_challenge_4.zeroize();
                        self.v21_otp_outcome=None;
                        self.rescue_last_activity=None;
                    }
                }
            }
            if !self.authenticated&&!self.rescue_active{self.close_otp_pairing();self.offline_otp_code.zeroize();self.v21_otp_challenge_4.zeroize();self.v21_otp_outcome=None;}
            if let Some(mut code)=u.offline_exit_code{
                if self.authenticated&&!self.logout_pending&&!self.locked&&!self.gate.is_locked(){
                    self.offline_otp_code=code;
                }else{code.zeroize();}
            }
            if let Some(outcome)=u.v21_otp_outcome{
                let session_matches=u.op_session_gen.is_none_or(|g|g==self.cmd_queue.session_gen());
                let normal_target_matches=self.authenticated&&!self.logout_pending&&self.offline_otp_open
                    &&outcome.device_key==self.offline_otp_device
                    &&(outcome.purpose.is_none()||(outcome.purpose==self.offline_otp_purpose&&outcome.challenge_4==self.v21_otp_challenge_4));
                let rescue_target_matches=self.rescue_active&&!self.authenticated&&!self.logout_pending
                    &&outcome.device_key==self.rescue_selected_dk
                    &&outcome.purpose==Some(self.rescue_purpose)
                    &&outcome.challenge_4==self.rescue_challenge_4;
                if !self.locked&&!self.gate.is_locked()&&session_matches&&(normal_target_matches||rescue_target_matches){
                    self.v21_otp_outcome=Some(outcome);
                }
            }
            if let Some(batch)=u.pending_delete_batch{self.pending_delete_batch=batch;}
            if let Some(batch)=u.pending_force_return_batch{self.pending_force_return_batch=batch;}
            for item in u.b2_closure_updates{
                self.b2_closures.insert(item.device_key.clone(),item);
            }
            if let Some(sup)=u.server_supports_immediate_force_return{self.server_supports_immediate_force_return=sup;}
            self.notice_blink.set_actor(&self.user);
            if let Some(res)=u.policy_batch_update{
                match res{
                    Ok(session)=>{
                        self.policy_batch_error.clear();
                        if session.apply_result().is_some_and(|r|r.summary.applied>0){
                            self.drafts.clear();
                            self.draft_rev=None;
                        }
                        self.policy_batch_session=Some(session);
                    }
                    Err(msg)=>{self.policy_batch_error=msg;}
                }
            }
            if let Some(n)=u.latency{self.latency=Some(n);self.last_sync=Some(Instant::now());}
            if let Some(rows)=u.rows{
                if u.snapshot_seq==0||u.snapshot_seq>=self.last_snapshot_seq{
                    if u.snapshot_seq>0{self.last_snapshot_seq=u.snapshot_seq;}
                    self.rows=rows;
                    let identities:BTreeSet<_>=self.rows.iter().map(asset_selection_id).collect();
                    self.selected.retain(|id|identities.contains(id));
                    if self.focused_device.as_ref().is_some_and(|id|!identities.contains(id)){self.focused_device=None;}
                    if let Some(dlg)=self.asset_update_dialog.as_mut(){
                        if dlg.awaiting_reload&&dlg.session_gen==self.cmd_queue.session_gen(){
                            let matched=self.rows.iter().find(|r|{
                                if let Some(dk)=dlg.device_key.as_deref(){string(r,"device_key")==dk}
                                else{string(r,"serial").eq_ignore_ascii_case(&dlg.serial)}
                            });
                            if let Some(row)=matched{dlg.refresh_from_row(row);}
                            else{dlg.awaiting_reload=false;}
                        }
                    }
                    self.reconcile_locate_confirm_with_rows();
                    let cur_ms=now();
                    let valid_dks:BTreeSet<String>=self.rows.iter().map(|r|string(r,"device_key").to_owned()).filter(|s|!s.is_empty()).collect();
                    for r in &self.rows{
                        let dk=string(r,"device_key");
                        if !dk.is_empty(){
                            let sum=model::extract_notice_summary(r);
                            self.notice_blink.observe_projection(dk,&sum,cur_ms);
                        }
                    }
                    self.notice_blink.prune_devices(&valid_dks,cur_ms);
                    if self.pending_notice_click.as_ref().is_some_and(|p|!valid_dks.contains(&p.device_key)){
                        self.pending_notice_click=None;
                    }
                }
            }
            if let Some(stats)=u.stats{self.stats=Some(stats);}
            if let Some(history)=u.history{self.history=history;}
            if let Some(output)=u.output{self.recovery=output;}
            if let Some((key,value))=u.maintenance{self.maintenance_results.insert(key,value);}
            if let Some(m)=u.apk_manifest{self.apk_panel.manifest=Some(m);}
            if let Some(v)=u.apk{if string(&v,"job_id")==self.apk_panel.id{self.apk_panel.result=Some(v);}}
            if let Some(id)=u.apk_last_id{self.apk_panel.lookup_id=id;}
            if !REMOTE_APK_UI_ENABLED||!u.online||!self.user.eq_ignore_ascii_case("tamnv2"){self.apk_panel=RemotePanel::default();}
            if let Some(value)=u.notice{
                if string(&value,"message_id")==self.notice_id{
                    self.notice_sent=true;
                    self.notice_result=Some(value.clone());
                    let exp_ms=now().saturating_add(i64::from(self.notice_ttl.max(1))*60_000);
                    self.notice_blink.record_accepted_send(&self.notice_targets,&self.notice_id,exp_ms);
                }
            }
            if let Some((_mid,idem))=u.notice_revoke_done{
                if self.notice_revoke_intent.as_ref().is_some_and(|(_,k)|k==&idem){
                    self.notice_revoke_intent=None;
                    self.notice_revoke_confirm=None;
                    self.notice_revoke_targets.clear();
                    self.notice_revoke_reason.clear();
                }
            }
            if let Some(list_upd)=u.notice_list_update{
                self.apply_notice_list_update(list_upd,u.op_session_gen);
            }
            if let Some(sp_upd)=u.shift_preview_update{
                self.apply_shift_preview_update(sp_upd,u.op_session_gen);
            }
            if let Some(sc_upd)=u.shift_change_update{
                self.apply_shift_change_update(sc_upd,u.op_session_gen);
            }
            for k in u.saved{self.drafts.remove(&k);}
            if self.drafts.is_empty(){self.draft_rev=None;}else if u.saved_rev==Some(self.revision){self.draft_rev=Some(self.revision);}
            if self.online||self.authenticated{self.auth_delivery=None;self.auth_cooldown_until=None;}
            if self.logout_pending&&u.command_done&&!self.online&&!self.authenticated{
                self.logout_pending=false;
                self.locked=false;
                self.lock_pending=false;
                self.lock_error.clear();
                self.hello_message.clear();
                let _=unlock_with_fallback(&self.gate,now_u64(),||Ok(true));
            }
            if !self.online{self.sync_degraded=false;self.service_unreachable=false;self.selected_only_view=false;self.b2_closures.clear();self.notice_blink.clear();self.pending_notice_click=None;self.locate_confirm=None;self.shift_change_dialog=None;self.history_incomplete=false;self.stats=None;self.policy_preview=None;self.manual_assets=None;self.manual_open=false;self.manual_error.clear();self.audit=None;self.audit_open=false;self.force_target=None;self.condition_review_target=None;self.asset_update_dialog=None;self.policy_batch_open=false;self.policy_batch_session=None;self.policy_batch_error.clear();if !self.authenticated{self.v21_otp_outcome=None;}self.maintenance_proof.zeroize();self.maintenance_results.clear();self.global_scope=false;self.confirm=None;self.selected.clear();self.app_selected.clear();self.focused_device=None;self.focused_app=None;self.row_action=None;self.reapproval_target=None;self.reapproval_batch.clear();self.delete_target=None;self.delete_proof.zeroize();self.maintenance_target=None;self.approval_target=None;self.return_targets.clear();self.lock_targets.clear();self.lock_unlock_dialog=None;self.recall_targets.clear();self.recall_preview_targets.clear();self.notice_targets.clear();self.notice_text.clear();self.notice_id.clear();self.notice_result=None;self.notice_open=false;self.notice_sent=false;self.notice_attempted=false;self.notice_list.clear();self.notice_list_state=NoticeListState::Unloaded;self.notice_list_req_id=self.notice_list_req_id.wrapping_add(1).max(1);self.notice_list_has_more=false;self.notice_list_loading_more=false;self.reset_notice_revoke_draft();self.idle_popup_open=false;self.drafts.clear();self.draft_rev=None;self.challenge.clear();self.recovery.clear();if !self.authenticated{self.history.clear();}self.last_sync=None;self.latency=None;}
            self.rebuild_apps();
        }
    }
    fn reset_notice_revoke_draft(&mut self){
        self.notice_revoke_id.clear();
        self.notice_revoke_targets.clear();
        self.notice_revoke_all=true;
        self.notice_revoke_reason.clear();
        self.notice_revoke_confirm=None;
        self.notice_revoke_intent=None;
    }
    fn any_row_action_dialog_open(&self)->bool{
        self.lock_unlock_dialog.is_some()
            ||self.locate_confirm.is_some()
            ||self.shift_change_dialog.is_some()
            ||self.notice_open
            ||!self.recall_preview_targets.is_empty()
            ||!self.recall_targets.is_empty()
            ||self.offline_otp_open
    }
    fn server_shift_v1(&self)->bool{
        self.stats.as_ref().and_then(|s|s.get("shift_v1")).and_then(Value::as_bool)==Some(true)
    }
    fn fail_shift_op(&mut self,op_id:u64,msg:&str){
        let Some(binding)=self.shift_op_meta.remove(&op_id) else {return;};
        let Some(dlg)=self.shift_change_dialog.as_mut() else {return;};
        if dlg.session_gen!=binding.session_gen||dlg.req_id!=binding.req_id||dlg.pending_op_id!=Some(op_id){
            return;
        }
        dlg.pending_op_id=None;
        match binding.op_kind{
            ShiftOpKind::Preview=>{
                dlg.loading=false;
                dlg.preview_matches_active=false;
                dlg.preview_error=msg.to_owned();
            }
            ShiftOpKind::Change=>{
                if !binding.idempotency_key.is_empty()&&dlg.idempotency_key!=binding.idempotency_key{
                    return;
                }
                dlg.submitting=false;
                dlg.submit_error=msg.to_owned();
                // Keep `submit_uncertain`, `idempotency_key`, and `pending_retry_payload` intact
                // when retrying an uncertain mutation; fresh local rejections never mark uncertain.
            }
        }
    }
    fn open_shift_change_for_rows(&mut self,targets:&[&Value])->bool{
        if self.any_row_action_dialog_open()||!self.service_ready()||self.barrier_busy(){return false;}
        if !self.server_shift_v1(){
            self.status="Máy chủ chưa hỗ trợ đổi Ca làm việc (shift_v1).".into();
            return false;
        }
        let raw_keys:Vec<String>=targets.iter()
            .filter(|r|!pending(r)&&!model::is_unenrolled_asset(r))
            .map(|r|string(r,"device_key").to_owned())
            .collect();
        let keys=normalize_shift_device_keys(&raw_keys);
        if keys.is_empty()||keys.len()>200{return false;}
        let session_gen=self.cmd_queue.session_gen();
        let today_vn=model::vn_today();
        let (today_y,today_m)={use chrono::Datelike;(today_vn.year(),today_vn.month())};
        self.shift_change_dialog=Some(ShiftChangeDialogState{
            session_gen,
            req_id:0,
            selected_keys:keys.clone(),
            active_scope:keys.clone(),
            active_resolve_date:None,
            active_preview_req:ShiftPreviewContext{device_keys:keys.clone(),resolve_business_date:None},
            preview_matches_active:false,
            pending_op_id:None,
            resolve_keys_selected:BTreeSet::new(),
            resolve_date_input:model::format_iso_date(today_vn),
            resolve_cal_open:false,
            resolve_cal_year:today_y,
            resolve_cal_month:today_m,
            date_changed_needs_preview:false,
            loading:false,
            submitting:false,
            preview:None,
            preview_error:String::new(),
            target_shift:String::new(),
            reason:String::new(),
            last_intent_sig:String::new(),
            idempotency_key:String::new(),
            pending_retry_payload:None,
            submit_error:String::new(),
            submit_uncertain:false,
            confirm_discard_retry:false,
            result:None,
        });
        self.dispatch_shift_preview(keys,None)
    }
    fn dispatch_shift_preview(&mut self,raw_keys:Vec<String>,resolve_date:Option<String>)->bool{
        let keys=normalize_shift_device_keys(&raw_keys);
        let norm_date=resolve_date.map(|s|s.trim().to_owned()).filter(|s|!s.is_empty());
        let Some(dlg)=self.shift_change_dialog.as_mut() else {return false;};
        if dlg.submit_uncertain{
            // A preview would replace the unresolved change request; block it until retry resolves.
            dlg.resolve_cal_open=false;
            return false;
        }
        if dlg.loading||dlg.submitting{return false;}
        if keys.is_empty()||keys.len()>200{
            dlg.preview_matches_active=false;
            dlg.preview_error="Không xác định được tập PDA hợp lệ để xem trước đổi Ca.".into();
            return false;
        }
        if let Some(d)=norm_date.as_deref(){
            if !model::is_iso_business_date(d){
                dlg.preview_matches_active=false;
                dlg.preview_error="Ngày xác nhận phải đúng định dạng YYYY-MM-DD.".into();
                return false;
            }
        }
        self.shift_req_seq=self.shift_req_seq.wrapping_add(1).max(1);
        let req_id=self.shift_req_seq;
        let session_gen=dlg.session_gen;
        dlg.req_id=req_id;
        dlg.active_scope=keys.clone();
        dlg.active_resolve_date=norm_date.clone();
        dlg.active_preview_req=ShiftPreviewContext{device_keys:keys.clone(),resolve_business_date:norm_date.clone()};
        dlg.preview_matches_active=false;
        dlg.date_changed_needs_preview=false;
        dlg.resolve_cal_open=false;
        dlg.pending_op_id=None;
        dlg.loading=true;
        dlg.preview=None;
        dlg.preview_error.clear();
        dlg.result=None;
        dlg.submit_error.clear();
        dlg.submit_uncertain=false;
        dlg.confirm_discard_retry=false;
        dlg.pending_retry_payload=None;
        dlg.last_intent_sig.clear();
        dlg.idempotency_key.clear();
        dlg.resolve_keys_selected.clear();
        let binding=ShiftOpBinding{op_kind:ShiftOpKind::Preview,req_id,session_gen,idempotency_key:String::new()};
        let cmd=Cmd::ShiftPreview{req_id,device_keys:keys,resolve_business_date:norm_date};
        match self.send_with_shift_binding(cmd,Some(binding)){
            Some(op_id)=>{
                // Only set pending_op_id if pump_queue didn't already synchronously fail and clear loading.
                if let Some(d)=self.shift_change_dialog.as_mut(){
                    if d.session_gen==session_gen&&d.req_id==req_id&&d.loading{
                        d.pending_op_id=Some(op_id);
                    }
                }
                self.shift_change_dialog.as_ref().is_some_and(|d|d.req_id==req_id&&(d.loading||d.preview_matches_active))
            }
            None=>{
                let fallback_msg=if self.service_unreachable{
                    "Không kết nối được dịch vụ — chưa gửi được yêu cầu xem trước đổi Ca."
                }else if self.locked||self.gate.is_locked(){
                    "Phiên đang khóa — chưa gửi được yêu cầu xem trước đổi Ca."
                }else{
                    "Không thể đưa yêu cầu xem trước đổi Ca vào hàng đợi (đang bận hoặc chưa sẵn sàng)."
                };
                if let Some(d)=self.shift_change_dialog.as_mut(){
                    if d.session_gen==session_gen&&d.req_id==req_id{
                        d.loading=false;
                        d.pending_op_id=None;
                        d.preview_matches_active=false;
                        d.preview_error=fallback_msg.into();
                    }
                }
                false
            }
        }
    }
    fn dispatch_shift_change(&mut self,shift_code:String,groups:Vec<Value>,reason:String,idempotency_key:String,is_retry:bool)->bool{
        let Some(dlg)=self.shift_change_dialog.as_mut() else {return false;};
        if dlg.loading||dlg.submitting{return false;}
        if is_retry{
            let exact=dlg.pending_retry_payload.as_ref().is_some_and(|(sc,gr,rs,ik)|{
                dlg.submit_uncertain&&!dlg.idempotency_key.is_empty()
                    &&sc.as_str()==shift_code.as_str()
                    &&gr.as_slice()==groups.as_slice()
                    &&rs.as_str()==reason.as_str()
                    &&ik.as_str()==idempotency_key.as_str()
            });
            if !exact{
                dlg.submit_error="Yêu cầu thử lại không khớp chính xác yêu cầu đang chờ — đã từ chối.".into();
                return false;
            }
        }else if dlg.submit_uncertain{
            dlg.submit_error="Kết quả yêu cầu trước chưa rõ — chỉ có thể thử lại cùng yêu cầu.".into();
            return false;
        }else if !dlg.preview_matches_active{
            dlg.submit_error="Cần tải xem trước hợp lệ trước khi áp dụng đổi Ca.".into();
            return false;
        }
        let req_id=dlg.req_id;
        let session_gen=dlg.session_gen;
        let prev_uncertain=dlg.submit_uncertain;
        if !is_retry{
            dlg.confirm_discard_retry=false;
            dlg.last_intent_sig=format!("{}|{}|{}",shift_code,reason,Value::Array(groups.clone()));
            dlg.idempotency_key=idempotency_key.clone();
            dlg.pending_retry_payload=Some((shift_code.clone(),groups.clone(),reason.clone(),idempotency_key.clone()));
        }
        dlg.submitting=true;
        dlg.pending_op_id=None;
        dlg.submit_error.clear();
        let binding=ShiftOpBinding{op_kind:ShiftOpKind::Change,req_id,session_gen,idempotency_key:idempotency_key.clone()};
        let cmd=Cmd::ShiftChange{req_id,shift_code,groups,reason,idempotency_key:idempotency_key.clone()};
        match self.send_with_shift_binding(cmd,Some(binding)){
            Some(op_id)=>{
                if let Some(d)=self.shift_change_dialog.as_mut(){
                    if d.session_gen==session_gen&&d.req_id==req_id&&d.idempotency_key==idempotency_key&&d.submitting{
                        d.pending_op_id=Some(op_id);
                    }
                }
                self.shift_change_dialog.as_ref().is_some_and(|d|d.req_id==req_id&&d.idempotency_key==idempotency_key&&(d.submitting||d.result.is_some()))
            }
            None=>{
                let fallback_msg=if self.service_unreachable{
                    "Không kết nối được dịch vụ — chưa gửi được yêu cầu đổi Ca."
                }else if self.locked||self.gate.is_locked(){
                    "Phiên đang khóa — chưa gửi được yêu cầu đổi Ca."
                }else{
                    "Không thể đưa yêu cầu đổi Ca vào hàng đợi (đang bận hoặc chưa sẵn sàng)."
                };
                if let Some(d)=self.shift_change_dialog.as_mut(){
                    if d.session_gen==session_gen&&d.req_id==req_id&&d.idempotency_key==idempotency_key{
                        d.submitting=false;
                        d.pending_op_id=None;
                        d.submit_error=fallback_msg.into();
                        // Fresh local rejection is definitely NOT sent; retrying an uncertain mutation keeps uncertain state & key!
                        d.submit_uncertain=if is_retry{prev_uncertain}else{false};
                    }
                }
                false
            }
        }
    }
    fn apply_shift_preview_update(&mut self,upd:ShiftPreviewUpdate,session_gen:Option<u64>)->bool{
        if !self.online||!self.authenticated||self.locked||self.logout_pending{return false;}
        if session_gen.is_some_and(|g|g!=self.cmd_queue.session_gen()){return false;}
        let Some(dlg)=self.shift_change_dialog.as_mut() else {return false;};
        if dlg.session_gen!=self.cmd_queue.session_gen()||dlg.req_id!=upd.req_id{return false;}
        if dlg.submit_uncertain{
            // Never let a (late/duplicate) preview update clear the pending uncertain change retry.
            return false;
        }
        if let Some(op_id)=dlg.pending_op_id.take(){self.shift_op_meta.remove(&op_id);}
        dlg.loading=false;
        match upd.result{
            Ok(val)=>{
                if upd.resolve_business_date!=dlg.active_preview_req.resolve_business_date{
                    dlg.preview_matches_active=false;
                    dlg.preview_error="Phản hồi xem trước không khớp ngày nghiệp vụ đang yêu cầu.".into();
                    return false;
                }
                dlg.preview_error.clear();
                dlg.result=None;
                dlg.submit_error.clear();
                dlg.submit_uncertain=false;
                dlg.confirm_discard_retry=false;
                dlg.pending_retry_payload=None;
                dlg.last_intent_sig.clear();
                dlg.idempotency_key.clear();
                dlg.resolve_keys_selected.clear();
                dlg.preview_matches_active=true;
                dlg.preview=Some(val);
            }
            Err(msg)=>{
                dlg.preview_matches_active=false;
                dlg.preview_error=msg;
            }
        }
        true
    }
    fn apply_shift_change_update(&mut self,upd:ShiftChangeUpdate,session_gen:Option<u64>)->bool{
        if !self.online||!self.authenticated||self.locked||self.logout_pending{return false;}
        if session_gen.is_some_and(|g|g!=self.cmd_queue.session_gen()){return false;}
        let Some(dlg)=self.shift_change_dialog.as_mut() else {return false;};
        if dlg.session_gen!=self.cmd_queue.session_gen()||dlg.req_id!=upd.req_id||dlg.idempotency_key!=upd.idempotency_key{return false;}
        if let Some(op_id)=dlg.pending_op_id.take(){self.shift_op_meta.remove(&op_id);}
        dlg.submitting=false;
        match upd.result{
            Ok(val)=>{
                dlg.submit_error.clear();
                dlg.submit_uncertain=false;
                dlg.confirm_discard_retry=false;
                dlg.pending_retry_payload=None;
                dlg.result=Some(val);
            }
            Err(msg)=>{
                dlg.submit_error=msg;
                dlg.submit_uncertain=upd.uncertain;
                if upd.uncertain{
                    dlg.resolve_cal_open=false;
                }else{
                    // Definite server rejection -> mint new key on next attempt
                    dlg.last_intent_sig.clear();
                    dlg.idempotency_key.clear();
                    dlg.pending_retry_payload=None;
                    dlg.confirm_discard_retry=false;
                }
            }
        }
        true
    }
    fn open_lock_unlock_for_rows(&mut self,targets:&[&Value],at:i64)->bool{
        if self.any_row_action_dialog_open()||!self.service_ready()||self.barrier_busy(){return false;}
        let lk=self.live_locked_keys();
        let ota_t=model::extract_ota_target(self.stats.as_ref());
        let mut keys=Vec::new();
        let mut locked_count=0usize;
        for r in targets{
            if pending(r)||model::is_unenrolled_asset(r){return false;}
            let dk=string(r,"device_key");
            if dk.len()!=64{return false;}
            keys.push(dk.to_owned());
            if model::classify_row(r,at,lk.contains(dk),ota_t.as_ref()).is_some_and(|c|c.launcher_locked)
                ||model::classify_timed_lock(r,at).can_unlock_or_cancel()
            {
                locked_count+=1;
            }
        }
        if keys.is_empty()||keys.len()>100{return false;}
        let lock_label=ui_prefs::lock_button_label(keys.len(),locked_count);
        let (choice,kind)=match lock_label{"Khóa"=>(LockUnlockChoice::LockLauncher,0u8),"Mở khóa"=>(LockUnlockChoice::UnlockLauncher,1),_=>(LockUnlockChoice::LockLauncher,2)};
        self.lock_dialog_kind=kind;
        self.lock_dur=2;
        self.lock_custom.clear();
        self.lock_dialog_session_gen=self.cmd_queue.session_gen();
        self.lock_unlock_dialog=Some((keys,choice,String::new()));
        true
    }
    fn open_notice_for_rows(&mut self,targets:&[&Value])->bool{
        if self.any_row_action_dialog_open()||!self.service_ready()||self.barrier_busy(){return false;}
        let mut keys=Vec::new();
        for r in targets{
            if pending(r)||model::is_unenrolled_asset(r){return false;}
            let dk=string(r,"device_key");
            if dk.len()!=64{return false;}
            keys.push(dk.to_owned());
        }
        if keys.is_empty()||keys.len()>100{return false;}
        self.open_notice(keys);
        true
    }
    fn open_exit_mnv_for_rows(&mut self,targets:&[&Value],at:i64)->bool{
        if self.any_row_action_dialog_open()||!self.service_ready()||self.barrier_busy(){return false;}
        let mut recalls=Vec::new();
        let mut fr_targets=Vec::new();
        for r in targets{
            if pending(r)||model::is_unenrolled_asset(r){return false;}
            if let Some(it)=Self::return_item(r){recalls.push(it);}
            if let Some(ft)=model::collect_force_return_target(r,at){fr_targets.push(ft);}
        }
        if fr_targets.is_empty()&&recalls.is_empty(){return false;}
        if fr_targets.len()>100||recalls.len()>100{return false;}
        self.recall_targets=recalls;
        self.recall_preview_targets=fr_targets;
        self.recall_session_gen=self.cmd_queue.session_gen();
        self.recall_mode_immediate=self.server_supports_immediate_force_return;
        self.recall_immediate_confirm=false;
        self.recall_batch_id=format!("frb-{}",uuid::Uuid::new_v4().simple());
        self.recall_reason.clear();
        true
    }
    fn open_offline_otp_for_row(&mut self,r:&Value)->bool{
        if self.any_row_action_dialog_open()||!(self.online||self.authenticated)||self.barrier_busy(){return false;}
        if pending(r)||model::is_unenrolled_asset(r){return false;}
        let dk=string(r,"device_key");
        if dk.len()!=64{return false;}
        self.offline_otp_open=true;
        self.offline_otp_device=dk.to_owned();
        self.offline_otp_serial=string(r,"serial").to_owned();
        self.offline_otp_session_gen=self.cmd_queue.session_gen();
        self.offline_otp_purpose=None;
        self.offline_otp_employee=string(r,"employee").to_owned();
        self.offline_otp_challenge.clear();
        self.offline_otp_code.zeroize();
        self.v21_otp_challenge_4.zeroize();
        self.v21_otp_outcome=None;
        true
    }
    fn open_notice(&mut self,targets:Vec<String>){
        if targets.is_empty()||self.notice_open{return}
        self.notice_targets=targets;self.notice_session_gen=self.cmd_queue.session_gen();self.notice_text.clear();self.notice_id=uuid::Uuid::new_v4().to_string();
        self.notice_ttl=60;self.notice_result=None;self.notice_open=true;self.notice_sent=false;self.notice_attempted=false;
        self.notice_tab=0;
        self.notice_list_scope="active".into();
        self.notice_list.clear();
        self.notice_list_state=NoticeListState::Unloaded;
        self.notice_list_has_more=false;
        self.notice_list_loading_more=false;
        self.notice_list_req_id=self.notice_list_req_id.wrapping_add(1).max(1);
        self.reset_notice_revoke_draft();
    }
    fn reconcile_locate_confirm_with_rows(&mut self){
        let Some(st)=self.locate_confirm.clone() else{return;};
        if st.session_gen!=self.cmd_queue.session_gen(){
            self.locate_confirm=None;
            return;
        }
        let invalid_reason:Option<&'static str>=match self.rows.iter().find(|r|string(r,"device_key")==st.device_key){
            None=>Some("PDA đích không còn trong danh sách — đã hủy xác nhận Định vị."),
            Some(r)=>{
                if pending(r){
                    Some("PDA đích đã chuyển sang chờ duyệt — đã hủy xác nhận Định vị.")
                }else if model::is_unenrolled_asset(r){
                    Some("PDA đích đã chuyển sang tài sản chưa đăng ký — đã hủy xác nhận Định vị.")
                }else if r.get("locate_supported").and_then(Value::as_bool)!=Some(true){
                    Some("PDA đích không còn hỗ trợ Định vị — đã hủy xác nhận Định vị.")
                }else if string(r,"serial")!=st.serial&&!(string(r,"serial").is_empty()&&st.serial==st.device_key){
                    Some("Danh tính (serial) PDA đích đã thay đổi — đã hủy xác nhận Định vị.")
                }else if normalize_locate_status(string(r,"locate_status"))!=st.expected_locate_status.as_str(){
                    Some("Trạng thái Định vị của PDA đã thay đổi — đã hủy xác nhận Định vị.")
                }else{
                    None
                }
            }
        };
        if let Some(reason)=invalid_reason{
            self.locate_confirm=None;
            self.status=reason.into();
        }
    }
    fn request_notice_list(&mut self,scope:&str,offset:u32)->bool{
        if !self.service_ready()||!self.authenticated||self.locked||self.logout_pending{return false;}
        let next_req_id=self.notice_list_req_id.wrapping_add(1).max(1);
        if self.send(Cmd::NoticeList(scope.to_owned(),50,offset,next_req_id)).is_none(){
            return false;
        }
        let scope_changed=self.notice_list_scope!=scope;
        self.notice_list_scope=scope.to_owned();
        self.notice_list_req_id=next_req_id;
        if offset==0{
            self.notice_list_state=NoticeListState::Loading;
            self.notice_list_loading_more=false;
            self.notice_list_has_more=false;
            self.notice_revoke_confirm=None;
            if scope_changed{self.reset_notice_revoke_draft();}
        }else{
            self.notice_list_loading_more=true;
        }
        true
    }
    fn apply_notice_list_update(&mut self,upd:NoticeListUpdate,session_gen:Option<u64>)->bool{
        if !self.online||!self.authenticated||self.locked||self.logout_pending{return false;}
        if session_gen.is_some_and(|g|g!=self.cmd_queue.session_gen()){return false;}
        if upd.req_id!=0&&upd.req_id!=self.notice_list_req_id{return false;}
        if upd.req_id==0{
            if !self.notice_open||self.notice_tab!=1||upd.scope!=self.notice_list_scope||upd.min_req_id<self.notice_list_req_id{
                return false;
            }
        }
        self.notice_list_loading_more=false;
        match upd.result{
            Ok(list_val)=>{
                let Some(arr)=list_val.get("notices").and_then(Value::as_array) else {
                    self.notice_list_state=NoticeListState::Error("Phản hồi danh sách thông báo không hợp lệ (thiếu trường notices).".into());
                    return true;
                };
                if arr.iter().any(|it|!it.is_object()||string(it,"message_id").is_empty()){
                    self.notice_list_state=NoticeListState::Error("Phản hồi danh sách thông báo không đúng định dạng.".into());
                    return true;
                }
                let incoming=arr.clone();
                let has_more=list_val.get("has_more").and_then(Value::as_bool).unwrap_or(false);
                if let Some(days)=list_val.get("history_window_days").and_then(Value::as_u64){self.notice_history_window_days=days;}
                if upd.offset==0{
                    self.notice_list=incoming;
                }else{
                    let mut seen:BTreeSet<String>=self.notice_list.iter().map(|it|string(it,"message_id").to_owned()).collect();
                    for it in incoming{
                        let mid=string(&it,"message_id").to_owned();
                        if !mid.is_empty()&&seen.insert(mid){self.notice_list.push(it);}
                    }
                }
                self.notice_list_has_more=has_more;
                self.notice_list_state=NoticeListState::Loaded;
                let prev_id=self.notice_revoke_id.clone();
                if self.notice_revoke_id.is_empty()||!self.notice_list.iter().any(|it|string(it,"message_id")==self.notice_revoke_id){
                    let next_id=self.notice_list.first().map(|f|string(f,"message_id").to_owned()).unwrap_or_default();
                    if next_id!=prev_id{
                        self.reset_notice_revoke_draft();
                        self.notice_revoke_id=next_id;
                    }
                }else{
                    // Prune any selected target that is no longer actionable after refresh
                    if let Some(sel)=self.notice_list.iter().find(|it|string(it,"message_id")==self.notice_revoke_id){
                        let actionable:BTreeSet<String>=sel.get("targets").and_then(Value::as_array).into_iter().flatten()
                            .filter(|t|!matches!(string(t,"status"),"dismissed"|"revoked_confirmed"|"revoked_pending"))
                            .map(|t|string(t,"device_key").to_owned()).collect();
                        let before_len=self.notice_revoke_targets.len();
                        self.notice_revoke_targets.retain(|k|actionable.contains(k));
                        if self.notice_revoke_targets.len()!=before_len{
                            self.notice_revoke_confirm=None;
                        }
                    }
                }
            }
            Err(err_msg)=>{
                self.notice_list_state=NoticeListState::Error(err_msg);
            }
        }
        true
    }
    fn view_ids(&self)->BTreeSet<String>{
        if !self.selected.is_empty(){self.selected.clone()}
        else if let Some(id)=&self.focused_device{[id.clone()].into_iter().collect()}
        else{BTreeSet::new()}
    }
    fn view_rows(&self)->Vec<&Value>{let ids=self.view_ids();self.rows.iter().filter(|r|ids.contains(&asset_selection_id(r))).collect()}
    fn rebuild_apps(&mut self){self.apps=apps_for(&self.rows,&self.view_ids(),self.common_only);self.app_selected.retain(|k|self.apps.iter().any(|a|&a.key==k));if self.focused_app.as_ref().is_some_and(|k|!self.apps.iter().any(|a|&a.key==k)){self.focused_app=None;}}
    fn selected_rows(&self)->Vec<&Value>{let ids=self.view_ids();self.rows.iter().filter(|r|ids.contains(&asset_selection_id(r))).collect()}
    fn one(&self)->Option<Value>{let ids=self.view_ids();let mut it=self.rows.iter().filter(|r|ids.contains(&asset_selection_id(r)));let row=it.next()?;if it.next().is_none(){Some(row.clone())}else{None}}
    fn return_item(r:&Value)->Option<(String,String,i64,i64)>{let key=string(r,"device_key");let session=string(r,"session");let rev=r.get("loan_rev")?.as_i64()?;let state_rev=r.get("state_rev")?.as_i64()?;if pending(r)||key.len()!=64||session.is_empty()||rev<0||state_rev<0||number(r,"return_pending")!=0{return None;}Some((key.into(),session.into(),rev,state_rev))}
    fn selected_enrolled(&self)->usize{self.selected_rows().iter().filter(|r|!pending(r)).count()}
    fn can_stage(&self)->bool{self.service_ready()&&!self.barrier_busy()&&self.revision>=0&&self.draft_rev.map_or(true,|r|r==self.revision)}
    fn global_preview_ready(&self)->bool{
        let Some(key)=&self.focused_app else{return false;};
        let Some(app)=self.apps.iter().find(|a|&a.key==key) else{return false;};
        self.policy_preview.as_ref().is_some_and(|p|string(p,"package_name")==app.key.0&&string(p,"cert_hash")==app.key.1&&p.get("affected_count").and_then(Value::as_u64).is_some()&&p.get("total_devices").and_then(Value::as_u64).is_some())
    }
    fn stage_app(&mut self,a:&AppRow,allow:bool){
        if !self.can_stage()||!a.editable(){return;}
        if !allow&&v2_contract::is_protected_package(&a.key.0){
            self.status=format!("Ứng dụng hệ thống được bảo vệ ({}) — không thể tắt hoặc chặn.",a.label);
            return;
        }
        if self.global_scope{
            if !self.global_preview_ready(){return;}
            self.drafts.insert((String::new(),a.key.0.clone(),a.key.1.clone()),allow);
        }else{stage(a,allow,&mut self.drafts);}
        self.draft_rev=if self.drafts.is_empty(){None}else{Some(self.revision)};
    }
    fn draft_state(&self,a:&AppRow)->(String,C){
        if let Some(v)=self.drafts.get(&(String::new(),a.key.0.clone(),a.key.1.clone())){return (format!("Chung: {} *",if *v{"Bật"}else{"Tắt"}),accent());}
        let (label,c)=state_text(a.state(&self.drafts));
        let modified=a.devices.keys().any(|d|self.drafts.contains_key(&(d.clone(),a.key.0.clone(),a.key.1.clone())));
        (format!("{label}{}",if modified{" *"}else{""}),if modified{accent()}else{c})
    }
    fn save(&mut self){
        if !self.can_stage()||self.drafts.is_empty(){return;}
        if self.drafts.len()>1000{self.status="Tối đa 1000 thay đổi/lượt lưu; hoàn tác và chia nhóm nhỏ hơn.".into();return;}
        let rev=self.draft_rev.unwrap_or(-1);
        let edits=self.drafts.iter().map(|(key,allow)|Edit{key:key.clone(),allow:*allow}).collect();
        self.send(Cmd::Save(edits,rev));
    }
    fn sidebar(&mut self,ctx:&egui::Context){
        egui::SidePanel::left("navigation").exact_width(178.0).resizable(false).frame(egui::Frame::default().fill(side()).inner_margin(12)).show(ctx,|ui|{
            ui.add_space(8.0);ui.horizontal(|ui|{
                let (r,_)=ui.allocate_exact_size(egui::vec2(34.0,37.0),Sense::hover());
                let c=r.center();let p=ui.painter();let pts=[c+egui::vec2(0.0,-16.0),c+egui::vec2(14.0,-8.0),c+egui::vec2(14.0,9.0),c+egui::vec2(0.0,17.0),c+egui::vec2(-14.0,9.0),c+egui::vec2(-14.0,-8.0)];
                p.add(egui::Shape::convex_polygon(pts.to_vec(),purple(),Stroke::new(1.5_f32,white())));
                p.line_segment([pts[0],c],Stroke::new(1.0_f32,white()));p.line_segment([pts[1],c],Stroke::new(1.0_f32,white()));p.line_segment([pts[4],c],Stroke::new(1.0_f32,white()));p.line_segment([pts[3],c],Stroke::new(1.0_f32,white()));
                ui.vertical(|ui|{ui.label(T::new("SUPRA").size(19.0).strong().color(white()));ui.label(T::new("PDA Manager").size(13.0).color(ui_muted()));});
            });
            ui.add_space(25.0);
            for (page,label) in [(Page::Overview,"Tổng quan"),(Page::Pda,"PDA"),(Page::Sessions,"Phiên nhân viên"),(Page::History,"Nhật ký")]{
                let b=egui::Button::new(T::new(label).size(15.0).color(white())).fill(if self.page==page{purple()}else{side()}).stroke(Stroke::NONE).corner_radius(6);
                if ui.add_sized([ui.available_width(),43.0],b).clicked(){
                    self.page=page;
                    if page==Page::Sessions{self.active_only=true;}
                    if page==Page::Pda||page==Page::Overview{self.active_only=false;}
                    if page==Page::History&&self.online{self.history_offset=0;self.send(Cmd::History(0));}
                }
                ui.add_space(5.0);
            }
            ui.with_layout(Layout::bottom_up(Align::LEFT),|ui|{muted(ui,format!("Manager {}",env!("CARGO_PKG_VERSION")));muted(ui,"Pick Pack 1291");});
        });
    }
    fn kpi_cluster_colors(cluster:u8)->(C,C){
        let light=is_light();
        match (cluster,light){
            // 1B: Low-saturation pastel fills (Light) / soft dark-tinted fills (Dark), >=4.5:1 contrast.
            // Cụm 1: Tổng quan tài sản (Indigo/Slate)
            (1,true)=>(C::from_rgb(241,244,254),C::from_rgb(55,48,163)),
            (1,false)=>(C::from_rgb(27,34,54),C::from_rgb(165,180,252)),
            // Cụm 2: Không khả dụng chi tiết (Rose/Coral)
            (2,true)=>(C::from_rgb(254,242,244),C::from_rgb(159,18,57)),
            (2,false)=>(C::from_rgb(48,28,36),C::from_rgb(253,164,175)),
            // Cụm 3: Ngoại quan (Teal/Cyan)
            (3,true)=>(C::from_rgb(240,250,249),C::from_rgb(15,118,110)),
            (3,false)=>(C::from_rgb(22,44,48),C::from_rgb(110,231,218)),
            // Cụm 4: Vận hành khả dụng (Emerald/Blue)
            (4,true)=>(C::from_rgb(239,250,245),C::from_rgb(6,95,70)),
            (4,false)=>(C::from_rgb(21,46,39),C::from_rgb(110,231,183)),
            // Cụm 5: Khóa Launcher (Amber/Orange)
            (5,true)=>(C::from_rgb(254,247,237),C::from_rgb(154,52,18)),
            (5,false)=>(C::from_rgb(51,36,24),C::from_rgb(253,186,116)),
            // Cụm 6: Chưa cập nhật OTA (Violet)
            (_,true)=>(C::from_rgb(247,243,254),C::from_rgb(107,33,168)),
            (_,false)=>(C::from_rgb(39,30,54),C::from_rgb(216,180,254)),
        }
    }
    fn render_login_card(&mut self,ui:&mut egui::Ui,ctx:&egui::Context,min_h:f32){
        let w=ui.available_width();
        let resp=card(panel()).show(ui,|ui|{
            ui.set_min_size(egui::vec2((w-16.0).max(10.0),min_h));
            ui.spacing_mut().item_spacing.y=2.0;
            ui.horizontal(|ui|{
                ui.spacing_mut().item_spacing.x=4.0;
                // Reserve icon buttons first (2x26 + 4 = 56pt) so the login title never collides with them.
                let icons_reserve=58.0_f32;
                let title_w=(ui.available_width()-icons_reserve).max(60.0);
                let title_text="ĐĂNG NHẬP QUẢN TRỊ";
                let mut chosen_font=egui::FontId::new(14.0,bold_family());
                let single_w=ui.painter().layout_no_wrap(title_text.to_owned(),chosen_font.clone(),white()).size().x;
                let (trect,tresp)=if single_w<=title_w{
                    let (r,resp)=ui.allocate_exact_size(egui::vec2(title_w,28.0),Sense::hover());
                    ui.painter().with_clip_rect(r).text(r.left_center(),egui::Align2::LEFT_CENTER,title_text,chosen_font.clone(),white());
                    (r,resp)
                }else{
                    // Try slightly tighter readable size first, then clean 2-line wrap without ellipsis.
                    let smaller=egui::FontId::new(12.5,bold_family());
                    let smaller_w=ui.painter().layout_no_wrap(title_text.to_owned(),smaller.clone(),white()).size().x;
                    if smaller_w<=title_w{
                        chosen_font=smaller;
                        let (r,resp)=ui.allocate_exact_size(egui::vec2(title_w,28.0),Sense::hover());
                        ui.painter().with_clip_rect(r).text(r.left_center(),egui::Align2::LEFT_CENTER,title_text,chosen_font.clone(),white());
                        (r,resp)
                    }else{
                        chosen_font=egui::FontId::new(11.5,bold_family());
                        let galley=ui.painter().layout(title_text.to_owned(),chosen_font.clone(),white(),title_w);
                        let h=galley.size().y.max(28.0);
                        let (r,resp)=ui.allocate_exact_size(egui::vec2(title_w,h),Sense::hover());
                        ui.painter().with_clip_rect(r).galley(egui::pos2(r.left(),r.center().y-galley.size().y*0.5),galley,white());
                        (r,resp)
                    }
                };
                #[cfg(test)]
                {
                    ctx.data_mut(|d|{
                        d.insert_temp(egui::Id::new("test-login-title-rect"),trect);
                        d.insert_temp(egui::Id::new("test-login-title-text"),title_text.to_owned());
                    });
                }
                tresp.on_hover_text(title_text);
                ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                    if icon_button(ui,"download","Kiểm tra cập nhật Manager",!self.review){self.ota_open=true;if self.ota_candidate.is_none()&&self.ota_rx.is_none(){self.ota_check(ctx);}}
                    if icon_button(ui,"history","Xem / Xuất log Manager",!self.review){
                        self.diag_log_open=true;
                        self.diag_log_lines=supra_pda_manager_core::diagnostics::recent_lines(200);
                        self.diag_log_msg.clear();
                    }
                });
            });
            // Bounded-height version row directly below history & update icons (prevents right_to_left expanding card height).
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(),14.0),Layout::right_to_left(Align::Center),|ui|{
                let ver=ui.label(T::new(format!("v{}",env!("CARGO_PKG_VERSION"))).size(11.0).color(ui_muted()));
                #[cfg(test)]
                ctx.data_mut(|d|d.insert_temp(egui::Id::new("test-login-version-rect"),ver.rect));
            });
            if self.online||self.authenticated{
                let max_w=ui.available_width().max(40.0);
                let (urect,uresp)=ui.allocate_exact_size(egui::vec2(max_w,22.0),Sense::hover());
                let p=ui.painter().with_clip_rect(urect);
                let (uname,ufont)=fit_cell_text(&p,&self.user,white(),egui::FontId::new(16.0,bold_family()),max_w);
                p.text(urect.left_center(),egui::Align2::LEFT_CENTER,uname,ufont,white());
                if self.user.len()>12{uresp.on_hover_text(&self.user);}
                ui.scope(|ui|{
                    ui.spacing_mut().interact_size.y=20.0;
                    if ui.add_enabled(!self.review,egui::Checkbox::new(&mut self.startup,"Khởi động cùng Windows")).changed(){
                        if let Err(e)=crate::desktop::set_startup(self.startup){self.startup=!self.startup;self.status=e;}
                    }
                });
            }else{
                ui.horizontal(|ui|{
                    ui.spacing_mut().item_spacing.x=4.0;
                    ui.add_enabled_ui(!self.online&&!self.busy,|ui|{
                        let field_width=((ui.available_width()-70.0)/2.0).clamp(48.0,120.0);
                        ui.add_sized([field_width,25.0],egui::TextEdit::singleline(&mut self.user).vertical_align(Align::Center).hint_text("Tài khoản"));
                        ui.add_sized([field_width,25.0],egui::TextEdit::singleline(&mut self.proof).id(egui::Id::new("secret-login-proof")).vertical_align(Align::Center).password(true).hint_text("Mật khẩu / OTP"));
                    });
                    if button(ui,"Gửi OTP",!self.online&&!self.busy&&!self.user.trim().is_empty()&&self.auth_cooldown_remaining()==0,false){self.send(Cmd::RequestCode(self.user.trim().into()));}
                });
                if !self.online&&!self.authenticated{
                    let remaining=self.auth_cooldown_remaining();
                    let mut resend=false;
                    if let Some(d)=self.auth_delivery.clone(){
                        if string(&d,"status")=="code_sent"{
                            ui.horizontal_wrapped(|ui|{
                                muted(ui,"Đã gửi mã OTP");
                                if button(ui,"Gửi lại",!self.busy&&!self.user.trim().is_empty()&&remaining==0,false){resend=true;}
                                if remaining>0{muted(ui,format!("{remaining}s"));}
                            });
                        }else if d.get("error").and_then(Value::as_str)==Some("ISSUE_COOLDOWN"){
                            let retry=d.get("retry_after_seconds").and_then(Value::as_i64).unwrap_or(0).max(remaining as i64);
                            muted(ui,format!("Thử lại sau {retry}s."));
                        }else if string(&d,"delivery_status")=="failed"||d.get("error").and_then(Value::as_str)==Some("PRIVILEGED_CODE_EMAIL_FAILED"){
                            muted(ui,"Gửi email OTP thất bại.");
                        }
                    }
                    if resend{self.send(Cmd::ResendCode(self.user.trim().into()));}
                }
            }
            ui.horizontal_wrapped(|ui|{
                if !self.online&&!self.authenticated&&button(ui,"Đăng nhập",!self.busy&&!self.user.trim().is_empty()&&!self.proof.is_empty(),true){self.login();}
                if !self.online&&!self.authenticated&&button(ui,"OTP Auth",!self.busy&&!self.user.trim().is_empty()&&self.proof.len()==6,false){let proof=Zeroizing::new(std::mem::take(&mut self.proof));self.send(Cmd::ResumeOtp(self.user.trim().into(),proof));}
                if !self.online&&!self.authenticated&&self.rescue_eligible&&!self.rescue_active&&button(ui,"Cứu hộ Offline OTP",!self.busy,false){
                    self.send(Cmd::RescueEnter{hwnd:self.window_hwnd,idle_minutes:self.idle_minutes});
                }
                if (self.online||self.authenticated)&&button(ui,"Đăng xuất",!self.logout_pending&&!self.adb_panel.busy()&&self.drafts.is_empty(),false){self.send(Cmd::Logout);}
            });
        });
        #[cfg(test)]
        ctx.data_mut(|d|d.insert_temp(egui::Id::new("test-top-card-0"),resp.response.rect));
    }
    fn render_kpi_card(&mut self,ui:&mut egui::Ui,kpi:model::Kpi12,min_h:f32){
        let w=ui.available_width();
        card(panel()).show(ui,|ui|{
            ui.set_min_size(egui::vec2((w-16.0).max(10.0),min_h));
            ui.horizontal_wrapped(|ui|{
                title(ui,"THỐNG KÊ PDA");
                if self.kpi_filter!=KpiFilter::All{
                    let pill_col=accent();
                    egui::Frame::new().fill(status_background(pill_col)).stroke(Stroke::new(1.0,pill_col)).corner_radius(10).inner_margin(egui::Margin::symmetric(7,1)).show(ui,|ui|{
                        ui.horizontal(|ui|{
                            ui.spacing_mut().item_spacing.x=4.0;
                            ui.label(T::new(format!("Lọc: {}",self.kpi_filter.label())).size(11.5).strong().color(pill_col));
                            if ui.add(egui::Button::new(T::new("×").size(12.0).strong().color(pill_col)).frame(false)).clicked(){
                                self.kpi_filter=KpiFilter::All;
                            }
                        });
                    });
                }
                if self.online&&kpi.pending_approval>0{
                    ui.label(T::new(format!("Chờ duyệt: {}",kpi.pending_approval)).size(11.0).strong().color(amber()));
                }
                ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                    ui.spacing_mut().item_spacing.x=5.0;
                    for (cluster,legend) in [(6,"OTA"),(5,"Khóa"),(4,"Vận hành"),(3,"Ngoại quan"),(2,"K.khả dụng"),(1,"Tài sản")]{
                        let (_,fg)=Self::kpi_cluster_colors(cluster);
                        ui.label(T::new(legend).size(10.5).color(ui_muted()));
                        let (dot,_)=ui.allocate_exact_size(egui::vec2(7.0,7.0),Sense::hover());
                        ui.painter().circle_filled(dot.center(),3.5,fg);
                    }
                });
            });
            ui.add_space(2.0);
            let tiles:[KpiFilter;12]=[
                // Hàng 1: Cụm 1 (Tổng PDA, Khả dụng, Không khả dụng) | Cụm 2 (Bộ phận khác mượn, Hư hỏng tại DC, Hư hỏng gửi đi sửa chữa)
                KpiFilter::All,KpiFilter::Available,KpiFilter::Unavailable,
                KpiFilter::LentOut,KpiFilter::DamagedAtDc,KpiFilter::SentForRepair,
                // Hàng 2: Cụm 3 (Nguyên vẹn, Vỡ màn hình) | Cụm 4 (Đang rảnh, Đang sử dụng) | Cụm 5 (Khóa Launcher) | Cụm 6 (Chưa cập nhật OTA)
                KpiFilter::ExteriorIntact,KpiFilter::ExteriorBroken,
                KpiFilter::Idle,KpiFilter::InUse,
                KpiFilter::LauncherLocked,KpiFilter::OtaOutdated,
            ];
            let gap=4.0;
            let avail_w=ui.available_width().max(360.0);
            let tile_w=((avail_w-gap*5.0)/6.0).max(56.0);
            let tile_h=40.0;
            for row_idx in 0..2{
                ui.horizontal(|ui|{
                    ui.spacing_mut().item_spacing.x=gap;
                    for col_idx in 0..6{
                        let filter=tiles[row_idx*6+col_idx];
                        let (fill,fg)=Self::kpi_cluster_colors(filter.cluster());
                        let active=self.kpi_filter==filter&&filter!=KpiFilter::All;
                        let ota_target=model::extract_ota_target(self.stats.as_ref());
                        let count_str=if !self.online{
                            "—".into()
                        }else if filter==KpiFilter::OtaOutdated&&!kpi.ota_target_verified{
                            "—".into()
                        }else{
                            kpi.count_for(filter).to_string()
                        };
                        let (rect,resp)=ui.allocate_exact_size(egui::vec2(tile_w,tile_h),Sense::click());
                        let p=ui.painter();
                        p.rect_filled(rect,5.0,fill);
                        let stroke=if active{Stroke::new(2.0,fg)}else if resp.hovered(){Stroke::new(1.3,fg)}else{Stroke::new(1.0,border())};
                        p.rect_stroke(rect,5.0,stroke,egui::StrokeKind::Inside);
                        let label_clip=p.with_clip_rect(rect.shrink(2.0));
                        let max_lbl_w=(tile_w-6.0).max(10.0);
                        let raw_lbl=filter.label();
                        let base_font=egui::FontId::proportional(10.5);
                        let chosen_lbl=if label_clip.layout_no_wrap(raw_lbl.to_owned(),base_font.clone(),ui_muted()).size().x<=max_lbl_w{
                            raw_lbl
                        }else{
                            match filter{
                                KpiFilter::SentForRepair=>"Gửi đi sửa chữa",
                                KpiFilter::LentOut=>"BP khác mượn",
                                KpiFilter::OtaOutdated=>"Chưa lên OTA",
                                KpiFilter::DamagedAtDc=>"Hư hỏng tại DC",
                                KpiFilter::Unavailable=>"K. khả dụng",
                                KpiFilter::LauncherLocked=>"Khóa Launcher",
                                _=>raw_lbl,
                            }
                        };
                        let (lbl,lbl_font)=fit_cell_text(&label_clip,chosen_lbl,ui_muted(),base_font,max_lbl_w);
                        #[cfg(test)]
                        {
                            let idx=row_idx*6+col_idx;
                            ui.ctx().data_mut(|d|{
                                d.insert_temp(egui::Id::new(format!("test-kpi-label-{idx}")),lbl.clone());
                                d.insert_temp(egui::Id::new(format!("test-kpi-rect-{idx}")),rect);
                            });
                        }
                        label_clip.text(egui::pos2(rect.center().x,rect.top()+10.0),egui::Align2::CENTER_CENTER,lbl,lbl_font,if active{fg}else{ui_muted()});
                        label_clip.text(egui::pos2(rect.center().x,rect.bottom()-12.0),egui::Align2::CENTER_CENTER,&count_str,egui::FontId::new(17.0,bold_family()),fg);
                        let tip=match filter{
                            KpiFilter::OtaOutdated=>{
                                if let Some(t)=ota_target.as_ref(){
                                    let stale_note=if t.stale{" (dữ liệu mốc cũ)"}else{""};
                                    format!("{}: {} (mốc APK chính thức v{}{stale_note}) — Bấm để lọc bảng PDA",filter.label(),count_str,t.version)
                                }else{
                                    "Chưa xác minh được mốc APK chính thức — không khẳng định đã cập nhật".into()
                                }
                            }
                            KpiFilter::ExteriorIntact|KpiFilter::ExteriorBroken if kpi.exterior_unknown>0=>{
                                format!("{}: {} (Chưa xác định ngoại quan: {}) — Bấm để lọc bảng PDA",filter.label(),count_str,kpi.exterior_unknown)
                            }
                            _=>format!("{}: {} — Bấm để lọc bảng PDA",filter.label(),count_str),
                        };
                        if resp.on_hover_text(tip).clicked(){
                            if self.kpi_filter==filter{self.kpi_filter=KpiFilter::All;}
                            else{self.kpi_filter=filter;}
                        }
                    }
                });
                if row_idx==0{ui.add_space(4.0);}
            }
        });
    }
    fn render_otp_card(&mut self,ui:&mut egui::Ui,ctx:&egui::Context,min_h:f32){
        let w=ui.available_width();
        let card_resp=card(panel()).show(ui,|ui|{
            ui.set_min_size(egui::vec2((w-16.0).max(10.0),min_h));
            ui.spacing_mut().item_spacing.y=4.0;
            ui.horizontal(|ui|{
                title(ui,"OTP NGHIỆP VỤ PDA");
                if self.otp_copied.is_some_and(|t|t.elapsed()<Duration::from_secs(3)){
                    ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                        ui.label(T::new("Đã chép").size(11.0).strong().color(green()));
                    });
                    ctx.request_repaint_after(Duration::from_millis(500));
                }
            });
            let display=if self.review{Some(("847192".to_owned(),23.0))}else if self.online{self.fleet.lock().ok().and_then(|f|f.as_ref().and_then(|f|f.display(self.fleet_auth)))}else{None};
            let digits=display.as_ref().map_or("------",|(code,_)|code.as_str());
            let seconds=display.as_ref().map(|(_,seconds)|*seconds);

            // 3A: Single row — 6-digit OTP (+ countdown bar directly underneath) on the left,
            // flexible whitespace in the middle, [Tạo OTP] [Sao chép] anchored to the right edge
            // inside the card, vertically aligned on the same axis.
            let avail_w=ui.available_width().max(120.0);
            let measure_w=|s:&str,font:egui::FontId|->f32{
                ui.painter().layout_no_wrap(s.to_owned(),font,white()).size().x
            };
            let (code_size,btn_size,btn_pad_x,btn_gap,icon_only)={
                let c1=measure_w("888888",egui::FontId::new(21.0,bold_family()));
                let g1=measure_w("Tạo OTP",egui::FontId::proportional(11.5))+14.0;
                let cp1=measure_w("Sao chép",egui::FontId::proportional(11.5))+14.0;
                if c1+6.0+g1+6.0+cp1<=avail_w{
                    (21.0_f32,11.5_f32,7.0_f32,6.0_f32,false)
                }else{
                    let c2=measure_w("888888",egui::FontId::new(18.0,bold_family()));
                    let g2=measure_w("Tạo OTP",egui::FontId::proportional(10.5))+8.0;
                    let cp2=measure_w("Sao chép",egui::FontId::proportional(10.5))+8.0;
                    if c2+4.0+g2+4.0+cp2<=avail_w{
                        (18.0_f32,10.5_f32,4.0_f32,4.0_f32,false)
                    }else{
                        let c3=measure_w("888888",egui::FontId::new(18.0,bold_family()));
                        let cs=if c3+4.0+26.0+4.0+26.0<=avail_w{18.0_f32}else{16.0_f32};
                        (cs,10.5_f32,4.0_f32,4.0_f32,true)
                    }
                }
            };

            let warning=seconds.is_some_and(|n|n<=5.0);
            let blink=warning&&ctx.input(|i|((i.time*2.0) as u64)%2==0);
            let color=if blink{red()}else{white()};
            let code_font=egui::FontId::new(code_size,bold_family());
            let galley=ui.painter().layout_no_wrap(digits.to_owned(),code_font,color);
            let code_w=galley.size().x.max(1.0);
            let code_h=galley.size().y;
            let row_h=(code_h+6.0).max(30.0);
            let btn_h=24.0;
            let (gen_w,copy_w)=if !icon_only{
                (
                    measure_w("Tạo OTP",egui::FontId::proportional(btn_size))+btn_pad_x*2.0,
                    measure_w("Sao chép",egui::FontId::proportional(btn_size))+btn_pad_x*2.0,
                )
            }else{
                (26.0_f32,26.0_f32)
            };

            ui.allocate_ui_with_layout(egui::vec2(avail_w,row_h),Layout::left_to_right(Align::Center),|ui|{
                ui.spacing_mut().item_spacing.x=0.0;
                let (digits_box,_)=ui.allocate_exact_size(egui::vec2(code_w,code_h+6.0),Sense::hover());
                let text_pos=egui::pos2(digits_box.left(),digits_box.top());
                ui.painter().galley(text_pos,galley,color);
                let bar=egui::Rect::from_min_size(egui::pos2(digits_box.left(),digits_box.top()+code_h+2.0),egui::vec2(code_w,4.0));
                ui.painter().rect_filled(bar,2.0,border());
                if let Some(n)=seconds{
                    let progress=egui::Rect::from_min_size(bar.min,egui::vec2((code_w*n/30.0).clamp(0.0,code_w),bar.height()));
                    ui.painter().rect_filled(progress,2.0,if warning{red()}else if n<=10.0{amber()}else{green()});
                    if !self.review{ctx.request_repaint_after(Duration::from_millis(100));}
                }
                #[cfg(test)]
                ctx.data_mut(|d|{
                    d.insert_temp(egui::Id::new("test-otp-digits-rect"),digits_box);
                    d.insert_temp(egui::Id::new("test-otp-bar-rect"),bar);
                });

                let spacer=(avail_w-code_w-gen_w-copy_w-btn_gap).max(2.0);
                ui.add_space(spacer);

                let gen_enabled=self.online&&!self.busy;
                let copy_enabled=display.is_some();
                let (gen_rect,gen_clicked,copy_rect,copy_clicked)=if !icon_only{
                    let mk_btn=|ui:&mut egui::Ui,s:&str,w_px:f32,enabled:bool,primary:bool|->egui::Response{
                        let fg=if primary&&enabled{C::WHITE}else if enabled{white()}else{ui_muted()};
                        let b=egui::Button::new(T::new(s).size(btn_size).color(fg))
                            .min_size(egui::vec2(w_px,btn_h))
                            .fill(if primary&&enabled{purple()}else{panel()})
                            .stroke(Stroke::new(1.0_f32,if primary&&enabled{purple()}else{border()}))
                            .corner_radius(5);
                        ui.add_enabled(enabled,b)
                    };
                    let r_gen=mk_btn(ui,"Tạo OTP",gen_w,gen_enabled,true);
                    ui.add_space(btn_gap);
                    let r_copy=mk_btn(ui,"Sao chép",copy_w,copy_enabled,false);
                    (r_gen.rect,r_gen.clicked(),r_copy.rect,r_copy.clicked())
                }else{
                    let mk_icon=|ui:&mut egui::Ui,kind:&str,tip:&str,enabled:bool,primary:bool|->egui::Response{
                        let (rect,resp)=ui.allocate_exact_size(egui::vec2(26.0,btn_h),if enabled{Sense::click()}else{Sense::hover()});
                        let fill=if primary&&enabled{purple()}else if resp.hovered()&&enabled{ui_header()}else{panel()};
                        let stroke=if primary&&enabled{purple()}else if resp.has_focus(){accent()}else{border()};
                        let fg=if primary&&enabled{C::WHITE}else if enabled{white()}else{ui_muted()};
                        ui.painter().rect_filled(rect,5.0,fill);
                        ui.painter().rect_stroke(rect,5.0,Stroke::new(1.0_f32,stroke),egui::StrokeKind::Inside);
                        draw_icon(ui.painter(),rect.center(),kind,fg);
                        resp.widget_info(||egui::WidgetInfo::labeled(egui::WidgetType::Button,enabled,tip));
                        resp.on_hover_text(tip)
                    };
                    let r_gen=mk_icon(ui,"otp","Tạo OTP",gen_enabled,true);
                    ui.add_space(btn_gap);
                    let r_copy=mk_icon(ui,"copy","Sao chép",copy_enabled,false);
                    (r_gen.rect,r_gen.clicked(),r_copy.rect,r_copy.clicked())
                };
                #[cfg(test)]
                ctx.data_mut(|d|{
                    d.insert_temp(egui::Id::new("test-otp-gen-rect"),gen_rect);
                    d.insert_temp(egui::Id::new("test-otp-copy-rect"),copy_rect);
                });
                if gen_clicked{if display.is_none(){self.send(Cmd::Sync);}else{ctx.request_repaint();}}
                if copy_clicked{
                    if let Some((code,_))=display.as_ref(){ctx.copy_text(code.clone());self.otp_copied=Some(Instant::now());}
                }
            });
            ui.checkbox(&mut self.fleet_auth,"Mã Authenticator").on_hover_text("Chỉ dùng sau khi cập nhật Launcher; bỏ chọn để dùng OTP cũ.");
        });
        #[cfg(test)]
        ctx.data_mut(|d|d.insert_temp(egui::Id::new("test-otp-card-rect"),card_resp.response.rect));
    }
    fn render_auth_card(&mut self,ui:&mut egui::Ui,min_h:f32){
        let w=ui.available_width();
        card(panel()).show(ui,|ui|{
            ui.set_min_size(egui::vec2((w-16.0).max(10.0),min_h));
            title(ui,"GOOGLE AUTHENTICATOR");
            for (label,description,action,fleet) in [
                ("Supra Manager PDA","Đăng nhập riêng","Liên kết ĐN",false),
                ("Supra OTP PDA","Mã nghiệp vụ PDA","Liên kết OTP",true)]{
                ui.horizontal(|ui|{
                    let button_width=94.0;
                    let text_width=(ui.available_width()-button_width-ui.spacing().item_spacing.x).max(40.0);
                    ui.allocate_ui_with_layout(egui::vec2(text_width,34.0),Layout::top_down(Align::Min),|ui|{
                        ui.set_width(text_width);
                        ui.label(bold_text(label).size(12.5));ui.label(T::new(description).size(10.5).color(ui_muted()));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                        let en=self.service_ready()&&!self.busy;
                        let resp=ui.add_enabled(en,egui::Button::new(T::new(action).size(11.5)).min_size(egui::vec2(button_width,26.0)))
                            .on_disabled_hover_text(if !self.service_ready(){self.service_block_reason()}else{"Đang xử lý lệnh khác"});
                        #[cfg(test)] {self.test_rects.insert(if fleet{"auth:link_otp".into()}else{"auth:link_login".into()},resp.rect);}
                        if resp.clicked()&&en{
                            self.auth_open=Some(fleet);self.auth_seed=None;self.auth_proof.zeroize();self.auth_code.zeroize();
                        }
                    });
                });
                if !fleet{ui.separator();}
            }
        });
    }
    fn top(&mut self,ui:&mut egui::Ui,ctx:&egui::Context){
        let at=now();
        let locked_keys=self.live_locked_keys();
        let kpi=model::compute_kpi_12(&self.rows,self.stats.as_ref(),&locked_keys,at);
        // Compact Top Header (~38px): Title + Copyright immediately next to it (no duplicate Pick Pack 1291, no V2.1, no bottom footer)
        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(),36.0),Layout::left_to_right(Align::Center),|ui|{
            ui.spacing_mut().item_spacing.x=6.0;
            ui.label(bold_text("SUPRA PDA Manager").size(19.0).color(white()));
            ui.label(T::new(COPYRIGHT_NOTICE).size(11.5).color(ui_muted()));
            #[cfg(feature="test-endpoint")]
            if supra_pda_manager_core::relay::selected_base_url()!="https://inventory.supra.cc.cd"{
                egui::Frame::new().fill(red()).corner_radius(4).inner_margin(egui::Margin::symmetric(7,3)).show(ui,|ui|{ui.label(T::new("MÔI TRƯỜNG KIỂM THỬ").size(11.0).strong().color(C::WHITE));});
            }
            ui.separator();
            if button(ui,"Vận hành PDA",true,!self.adb_panel.open&&self.page==Page::Pda){self.adb_panel.open=false;self.page=Page::Pda;}
            if button(ui,"Setup CMD",self.online||self.review,self.adb_panel.open){self.adb_panel.open=true;}
            if button(ui,"Nhật ký",self.authenticated||self.online||self.review,!self.adb_panel.open&&self.page==Page::History){self.adb_panel.open=false;self.page=Page::History;self.history_offset=0;self.send(Cmd::History(0));}
            ui.horizontal(|ui|{
                ui.spacing_mut().item_spacing.x=3.0;
                // Toolbar order: Sáng → Tối → Tự động → Khóa cửa sổ → Tự khóa
                for mode in [UiMode::Light,UiMode::Dark,UiMode::Auto]{
                    if theme_icon(ui,mode,self.ui_mode==mode)&&self.ui_mode!=mode{self.ui_mode=mode;if !self.review{if let Err(e)=self.ui_mode.save(){self.status=format!("Không lưu được giao diện: {e}");}}ctx.request_repaint();}
                }
                if icon_button(ui,"lock","Khóa phiên nhanh (Ctrl+L)",self.online||self.authenticated){self.request_lock("manual");}
                ui.add_space(2.0);
                let idle_text=if self.idle_minutes==0{"Tự khóa: Tắt".to_owned()}else{format!("Tự khóa: {} phút",self.idle_minutes)};
                let idle_fg=if self.idle_popup_open{C::WHITE}else{white()};
                let idle_galley=ui.painter().layout_no_wrap(idle_text,egui::FontId::proportional(12.5),idle_fg);
                let idle_w=(idle_galley.size().x+28.0).max(122.0);
                let (idle_rect,idle_btn)=ui.allocate_exact_size(egui::vec2(idle_w,28.0),Sense::click());
                let ip=ui.painter();
                let idle_fill=if self.idle_popup_open{purple()}else if idle_btn.hovered(){ui_header()}else{panel()};
                ip.rect_filled(idle_rect,5.0,idle_fill);
                ip.rect_stroke(idle_rect,5.0,Stroke::new(1.0_f32,if self.idle_popup_open||idle_btn.has_focus(){accent()}else{border()}),egui::StrokeKind::Inside);
                ip.galley(egui::pos2(idle_rect.left()+8.0,idle_rect.center().y-idle_galley.size().y*0.5),idle_galley,idle_fg);
                let cx=idle_rect.right()-11.0;let cy=idle_rect.center().y;
                ip.add(egui::Shape::convex_polygon(vec![egui::pos2(cx-3.5,cy-1.5),egui::pos2(cx+3.5,cy-1.5),egui::pos2(cx,cy+2.5)],idle_fg,Stroke::NONE));
                self.idle_popup_anchor=idle_rect;
                if idle_btn.clicked(){
                    self.idle_popup_open=!self.idle_popup_open;
                    if self.idle_popup_open{
                        self.idle_draft_minutes=Some(self.idle_minutes);
                        self.idle_custom_input=if self.idle_minutes>0{self.idle_minutes.to_string()}else{String::new()};
                        self.idle_custom_error.clear();
                    }
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                let lat_text=if ui_preview_mode(){"MẪU".into()}else{self.latency.map_or("—".into(),|n|format!("{n} ms"))};
                let lat_col=if ui_preview_mode(){amber()}else if self.service_unreachable{red()}else if self.sync_degraded{amber()}else if self.online{green()}else{ui_muted()};
                let lat_resp=ui.label(T::new(lat_text).size(11.5).color(lat_col));
                if (self.service_unreachable||self.sync_degraded)&&self.latency.is_some(){
                    lat_resp.on_hover_text("Độ trễ của lần đồng bộ HTTP thành công gần nhất (lần kết nối gần nhất bị lỗi).");
                }
                if self.online{
                    let (ws_lbl,ws_col)=if self.service_unreachable&&self.ws_live{
                        ("Không kết nối được dịch vụ (WS còn live)",red())
                    }else if self.service_unreachable{
                        ("Không kết nối được dịch vụ",red())
                    }else if self.ws_live&&self.sync_degraded{
                        ("Trực tiếp (HTTP lỗi)",amber())
                    }else if self.ws_live{
                        ("Trực tiếp",green())
                    }else{
                        ("Đồng bộ định kỳ",amber())
                    };
                    egui::Frame::new().fill(status_background(ws_col)).stroke(Stroke::new(1.0_f32,ws_col)).corner_radius(4).inner_margin(egui::Margin::symmetric(6,2)).show(ui,|ui|{
                        ui.label(T::new(ws_lbl).size(11.0).strong().color(ws_col));
                    });
                }
                if icon_button(ui,"sync","Làm mới dữ liệu",(self.online||self.authenticated)&&!self.barrier_busy()&&!self.locked){self.send(Cmd::RefreshState);}
                let hist_suffix=if self.online&&self.history_incomplete&&!self.sync_degraded&&!self.service_unreachable&&!self.status.contains("Lịch sử"){" | Lịch sử mượn/trả chưa đầy đủ"}else{""};
                let svc_prefix=if self.online&&self.service_unreachable&&!self.status.contains("Không kết nối được dịch vụ"){"Không kết nối được dịch vụ | "}else{""};
                let status=if ui_preview_mode(){
                    format!("MẪU • {}{}",self.status,if self.drafts.is_empty(){String::new()}else{format!(" | {} chờ lưu",self.drafts.len())})
                }else{
                    format!("{} | {svc_prefix}{}{}{}",if self.online{"Đã đăng nhập"}else{"Chưa đăng nhập"},self.status,hist_suffix,if self.drafts.is_empty(){String::new()}else{format!(" | {} chưa lưu",self.drafts.len())})
                };
                let mut status_tip=format!("Tác vụ / Đồng bộ: {}",self.status);
                if self.online{
                    status_tip.push_str(&format!("\nKênh realtime: {}",if self.ws_live{"Trực tiếp (WebSocket)"}else{"Đồng bộ định kỳ (HTTP)"}));
                    if self.service_unreachable{status_tip.push_str("\nDịch vụ quản trị: Không kết nối được dịch vụ — đã khóa nghiệp vụ từ xa (vẫn giữ phiên, dữ liệu và Offline OTP).");}
                    if self.sync_degraded{status_tip.push_str(" • Đồng bộ HTTP gần nhất thất bại");}
                    status_tip.push_str(&format!("\nLịch sử mượn/trả local: {}",if self.history_incomplete{"Chưa đầy đủ"}else{"Đầy đủ"}));
                }
                let width=ui.available_width().max(1.0);
                let (rect,response)=ui.allocate_exact_size(egui::vec2(width,26.0),Sense::hover());
                let p=ui.painter().with_clip_rect(rect);
                let color=if ui_preview_mode(){amber()}else if self.service_unreachable{red()}else if self.sync_degraded{if self.ws_live{amber()}else{red()}}else if self.online{green()}else{ui_muted()};
                let (label,font)=fit_cell_text(&p,&status,white(),egui::FontId::proportional(11.5),(width-14.0).max(0.0));
                let tw=p.layout_no_wrap(label.clone(),font.clone(),white()).size().x;
                p.text(rect.right_center()-egui::vec2(4.0,0.0),egui::Align2::RIGHT_CENTER,label,font,white());
                if width>tw+14.0{p.circle_filled(rect.right_center()-egui::vec2(tw+10.0,0.0),3.5,color);}
                response.on_hover_text(status_tip);
            });
        });
        if self.idle_popup_open{
            self.render_idle_lock_popup(ctx);
        }
        if self.adb_panel.open||self.page==Page::History{return;}
        // 4-card top strip: weighted 15.5% | 52.5% | 15.0% | 17.0% on wide screens, responsive 2-row wrap when narrow
        let total_w=ui.available_width();
        let gap=6.0;
        let card_h=124.0;
        if total_w>=1180.0{
            let usable=(total_w-gap*3.0).max(1100.0);
            let w0=(usable*0.155).floor();
            let w1=(usable*0.525).floor();
            let w2=(usable*0.150).floor();
            let w3=(usable-w0-w1-w2).max(160.0);
            ui.horizontal_top(|ui|{
                ui.spacing_mut().item_spacing.x=gap;
                let r0=ui.allocate_ui_with_layout(egui::vec2(w0,card_h+16.0),Layout::top_down(Align::Min),|ui|{self.render_login_card(ui,ctx,card_h);});
                let r1=ui.allocate_ui_with_layout(egui::vec2(w1,card_h+16.0),Layout::top_down(Align::Min),|ui|{self.render_kpi_card(ui,kpi,card_h);});
                let r2=ui.allocate_ui_with_layout(egui::vec2(w2,card_h+16.0),Layout::top_down(Align::Min),|ui|{self.render_otp_card(ui,ctx,card_h);});
                let r3=ui.allocate_ui_with_layout(egui::vec2(w3,card_h+16.0),Layout::top_down(Align::Min),|ui|{self.render_auth_card(ui,card_h);});
                #[cfg(test)]
                ctx.data_mut(|d|{
                    d.insert_temp(egui::Id::new("test-card-slot-0"),r0.response.rect);
                    d.insert_temp(egui::Id::new("test-card-slot-1"),r1.response.rect);
                    d.insert_temp(egui::Id::new("test-card-slot-2"),r2.response.rect);
                    d.insert_temp(egui::Id::new("test-card-slot-3"),r3.response.rect);
                });
                let _=(r0,r1,r2,r3);
            });
        }else{
            self.render_kpi_card(ui,kpi,116.0);
            ui.add_space(4.0);
            let usable=(total_w-gap*2.0).max(600.0);
            let w0=(usable*0.34).floor();
            let w1=(usable*0.32).floor();
            let w2=(usable-w0-w1).max(180.0);
            ui.horizontal_top(|ui|{
                ui.spacing_mut().item_spacing.x=gap;
                ui.allocate_ui_with_layout(egui::vec2(w0,120.0),Layout::top_down(Align::Min),|ui|{self.render_login_card(ui,ctx,108.0);});
                ui.allocate_ui_with_layout(egui::vec2(w1,120.0),Layout::top_down(Align::Min),|ui|{self.render_otp_card(ui,ctx,108.0);});
                ui.allocate_ui_with_layout(egui::vec2(w2,120.0),Layout::top_down(Align::Min),|ui|{self.render_auth_card(ui,108.0);});
            });
        }
    }
    // 4A: Dedicated anchored idle-lock popup with draft state, Enter/Áp dụng save, Hủy/Esc discard.
    fn render_idle_lock_popup(&mut self,ctx:&egui::Context){
        let screen=ctx.screen_rect();
        let pop_w=268.0_f32.min((screen.width()-24.0).max(220.0));
        let anchor=if self.idle_popup_anchor.is_positive(){self.idle_popup_anchor}else{egui::Rect::from_min_size(egui::pos2(screen.left()+16.0,screen.top()+42.0),egui::vec2(138.0,28.0))};
        let pos_x=anchor.left().clamp(screen.left()+8.0,(screen.right()-pop_w-8.0).max(screen.left()+8.0));
        let pos_y=(anchor.bottom()+4.0).clamp(screen.top()+8.0,(screen.bottom()-220.0).max(screen.top()+8.0));
        let mut do_apply=false;
        let mut do_cancel=ctx.input(|i|i.key_pressed(egui::Key::Escape));
        let area_resp=egui::Area::new(egui::Id::new("idle-lock-popup"))
            .order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(pos_x,pos_y))
            .constrain_to(screen)
            .show(ctx,|ui|{
                egui::Frame::popup(ui.style())
                    .fill(panel())
                    .stroke(Stroke::new(1.2,accent()))
                    .corner_radius(8)
                    .inner_margin(egui::Margin::symmetric(12,10))
                    .show(ui,|ui|{
                        ui.set_min_width(pop_w-24.0);
                        ui.set_max_width(pop_w-24.0);
                        ui.spacing_mut().item_spacing=egui::vec2(6.0,6.0);
                        ui.label(bold_text("Tự khóa khi không thao tác").size(13.0).color(white()));
                        ui.horizontal_wrapped(|ui|{
                            for m in crate::lock::IDLE_MINUTE_OPTIONS{
                                let selected=self.idle_draft_minutes==Some(m);
                                let lbl=crate::lock::idle_minutes_label(m);
                                let b=egui::Button::new(T::new(&lbl).size(12.5).color(if selected{C::WHITE}else{white()}))
                                    .fill(if selected{purple()}else{ui_header()})
                                    .stroke(Stroke::new(1.0,if selected{purple()}else{border()}))
                                    .corner_radius(6)
                                    .min_size(egui::vec2(0.0,26.0));
                                let r=ui.add(b);
                                #[cfg(test)]
                                self.test_rects.insert(format!("idle:preset:{m}"),r.rect);
                                if r.clicked(){
                                    self.idle_draft_minutes=Some(m);
                                    self.idle_custom_input=if m>0{m.to_string()}else{String::new()};
                                    self.idle_custom_error.clear();
                                }
                            }
                        });
                        ui.separator();
                        ui.label(T::new("Tùy chỉnh (số nguyên 1–1440 phút)").size(11.5).color(ui_muted()));
                        ui.horizontal(|ui|{
                            let edit=ui.add_sized(
                                [110.0,26.0],
                                egui::TextEdit::singleline(&mut self.idle_custom_input)
                                    .id(egui::Id::new("idle-lock-custom-input"))
                                    .hint_text("vd: 7")
                                    .vertical_align(Align::Center),
                            );
                            #[cfg(test)]
                            self.test_rects.insert("idle:custom_input".into(),edit.rect);
                            if edit.changed(){
                                self.idle_draft_minutes=None;
                                self.idle_custom_error.clear();
                            }
                            if (edit.has_focus()||edit.lost_focus())&&ui.input(|i|i.key_pressed(egui::Key::Enter)){
                                do_apply=true;
                            }
                            ui.label(T::new("phút").size(12.5).color(ui_muted()));
                        });
                        if !self.idle_custom_error.is_empty(){
                            ui.add(egui::Label::new(T::new(&self.idle_custom_error).size(11.5).color(red())).wrap());
                        }
                        ui.separator();
                        ui.horizontal(|ui|{
                            let apply_b=egui::Button::new(T::new("Áp dụng").size(12.5).color(C::WHITE)).fill(purple()).stroke(Stroke::new(1.0,purple())).corner_radius(6).min_size(egui::vec2(0.0,26.0));
                            let apply_r=ui.add(apply_b);
                            #[cfg(test)]
                            self.test_rects.insert("idle:apply".into(),apply_r.rect);
                            if apply_r.clicked(){do_apply=true;}
                            let cancel_b=egui::Button::new(T::new("Hủy").size(12.5).color(white())).fill(ui_header()).stroke(Stroke::new(1.0,border())).corner_radius(6).min_size(egui::vec2(0.0,26.0));
                            let cancel_r=ui.add(cancel_b);
                            #[cfg(test)]
                            self.test_rects.insert("idle:cancel".into(),cancel_r.rect);
                            if cancel_r.clicked(){do_cancel=true;}
                        });
                    });
            });
        #[cfg(test)]
        ctx.data_mut(|d|d.insert_temp(egui::Id::new("test-idle-popup-rect"),area_resp.response.rect));
        if !do_apply&&!do_cancel&&ctx.input(|i|i.pointer.any_pressed()){
            if let Some(pos)=ctx.input(|i|i.pointer.interact_pos()){
                if !area_resp.response.rect.contains(pos)&&!anchor.contains(pos){
                    do_cancel=true;
                }
            }
        }
        if do_cancel{
            self.idle_popup_open=false;
            self.idle_custom_error.clear();
        }else if do_apply{
            let resolved=if self.idle_draft_minutes==Some(0)&&self.idle_custom_input.trim().is_empty(){
                Ok(0u32)
            }else{
                crate::lock::parse_custom_idle_minutes(&self.idle_custom_input)
            };
            match resolved{
                Ok(valid)=>{
                    let normalized=crate::lock::normalize_idle_minutes(valid);
                    if self.idle_minutes!=normalized{
                        self.idle_minutes=normalized;
                        self.gate.set_policy(crate::lock::idle_policy_from_minutes(self.idle_minutes),now_u64());
                        if !self.review{
                            let save_res=if let Some(p)=&self.idle_lock_store_path{
                                save_idle_lock_minutes_to(p,self.idle_minutes)
                            }else{
                                save_idle_lock_minutes(self.idle_minutes)
                            };
                            if let Err(e)=save_res{
                                self.status=format!("Không lưu được thời gian tự khóa: {e}");
                            }
                        }
                    }
                    self.idle_custom_error.clear();
                    self.idle_popup_open=false;
                    ctx.request_repaint();
                }
                Err(msg)=>{
                    self.idle_custom_error=msg.into();
                }
            }
        }
    }
    fn authenticator_dialog(&mut self,ctx:&egui::Context){
        let Some(fleet)=self.auth_open else{return;};
        if !self.online{self.auth_open=None;self.auth_seed=None;self.auth_proof.zeroize();self.auth_code.zeroize();return;}
        let mut open=true;let mut cancel=false;
        let svc_ok=self.service_ready();
        let svc_reason=self.service_block_reason();
        centered_window(ctx,if fleet{"Supra OTP PDA"}else{"Supra Manager PDA"},340.0).open(&mut open).resizable(false).show(ctx,|ui|{
            if self.service_unreachable{
                ui.label(T::new("Không kết nối được dịch vụ — thao tác tạm khóa.").size(12.0).color(red()));
            }
            if let Some((_,seed))=&self.auth_seed{
                ui.label("Quét mã QR bằng Google Authenticator, sau đó nhập mã 6 số.");
                let label=if fleet{"Supra OTP PDA"}else{"Supra Manager PDA"};
                let uri=Zeroizing::new(supra_pda_manager_core::authenticator_uri(label,seed.as_ref()));
                if let Ok(qr)=qrcode::QrCode::new(uri.as_bytes()){
                    let width=qr.width();let side=224.0;let scale=side/(width+8) as f32;
                    let (r,_)=ui.allocate_exact_size(egui::vec2(side,side),Sense::hover());
                    ui.painter().rect_filled(r,0.0,C::WHITE);
                    for y in 0..width{for x in 0..width{if qr[(x,y)]==qrcode::Color::Dark{
                        let a=r.min+egui::vec2((x+4) as f32*scale,(y+4) as f32*scale);
                        ui.painter().rect_filled(egui::Rect::from_min_size(a,egui::vec2(scale,scale)),0.0,C::BLACK);
                    }}}
                }
                ui.add(egui::TextEdit::singleline(&mut self.auth_code).id(egui::Id::new("otp-auth-code")).vertical_align(Align::Center).hint_text("Mã xác nhận 6 số"));
                let r_ok=ui.scope(|ui|button(ui,"Xác nhận",svc_ok&&!self.busy&&self.auth_code.len()==6,true));
                #[cfg(test)] {self.test_rects.insert("auth_dlg:confirm".into(),r_ok.response.rect);}
                if r_ok.inner{
                    let code=Zeroizing::new(self.auth_code.clone());
                    if self.send(Cmd::ConfirmAuthenticator(code)).is_some(){
                        self.auth_code.zeroize();self.auth_seed=None;self.auth_open=None;
                    }
                }
            }else{
                ui.label("Xác thực lại tài khoản trước khi cấp mã QR.");
                let r_req=ui.scope(|ui|button(ui,"Gửi OTP Email",svc_ok&&!self.busy,false));
                #[cfg(test)] {self.test_rects.insert("auth_dlg:request_code".into(),r_req.response.rect);}
                if r_req.inner{let _=self.send(Cmd::RequestCode(self.user.clone()));}
                ui.add(egui::TextEdit::singleline(&mut self.auth_proof).id(egui::Id::new("secret-auth-proof")).vertical_align(Align::Center).password(true).hint_text("Mật khẩu / OTP Email"));
                let r_qr=ui.scope(|ui|button(ui,"Tạo QR",svc_ok&&!self.busy&&!self.auth_proof.is_empty(),true));
                #[cfg(test)] {self.test_rects.insert("auth_dlg:begin_qr".into(),r_qr.response.rect);}
                if r_qr.inner{
                    let proof=Zeroizing::new(self.auth_proof.clone());
                    if self.send(Cmd::BeginAuthenticator(fleet,proof)).is_some(){
                        self.auth_proof.zeroize();
                    }
                }
            }
            if !svc_ok{muted(ui,svc_reason);}
            if button(ui,"Hủy",true,false){cancel=true;}
        });
        if !open||cancel{self.auth_open=None;self.auth_seed=None;self.auth_proof.zeroize();self.auth_code.zeroize();if !self.busy{self.send(Cmd::CancelAuthenticator);}}
    }
    fn login(&mut self){if self.online||self.authenticated||self.busy{return;}let proof=Zeroizing::new(std::mem::take(&mut self.proof));self.send(Cmd::Login(self.user.trim().into(),proof));}
    fn filter(&mut self,ui:&mut egui::Ui){
        ui.horizontal(|ui|{
            title(ui,"DANH SÁCH PDA");
            let width=(ui.available_width()-156.0-ui.spacing().item_spacing.x).max(36.0);
            ui.add_sized([width,28.0],egui::TextEdit::singleline(&mut self.search).vertical_align(Align::Center).hint_text("Serial, Mã nhân viên, tên nhân viên…"));
            let labels=["Tất cả","Đang mượn","Khả dụng","Chờ duyệt","Xung đột","Chờ trả","Chờ khôi phục","Chờ PDA nhận","Chờ áp dụng","Đã khóa ứng dụng","Hư hỏng / chờ hoặc đang sửa","Đã ngừng sử dụng"];
            egui::ComboBox::from_id_salt("pda-status").selected_text(labels[self.filter_status as usize]).width(130.0).show_ui(ui,|ui|{
                for (i,label) in labels.iter().enumerate(){ui.selectable_value(&mut self.filter_status,i as u8,*label);}
            });
        });
    }
    fn set_multi_sort_enabled(&mut self,enabled:bool){
        if enabled==self.multi_sort_enabled{return;}
        self.multi_sort_enabled=enabled;
        if enabled{
            self.device_sort_chain.clear();
            if self.device_sort_user_picked||self.device_sort!=(0,true){
                self.device_sort_chain.push(self.device_sort);
            }
        }else{
            self.device_sort_chain.clear();
            self.device_sort=(0,true);
            self.device_sort_user_picked=false;
        }
    }
    fn click_device_sort_column(&mut self,col:usize){
        if col>=11{return;}
        self.device_sort_user_picked=true;
        if !self.multi_sort_enabled{
            self.device_sort=(col,if self.device_sort.0==col{!self.device_sort.1}else{true});
            return;
        }
        if let Some(pos)=self.device_sort_chain.iter().position(|(c,_)|*c==col){
            let (_,asc)=self.device_sort_chain.remove(pos);
            self.device_sort_chain.insert(0,(col,!asc));
        }else{
            self.device_sort_chain.insert(0,(col,true));
        }
        self.device_sort=self.device_sort_chain[0];
    }
    fn device_sort_header_label(&self,name:&str,col:usize)->String{
        if col==11{return name.to_owned();}
        if !self.multi_sort_enabled{return sort_label(name,col,self.device_sort);}
        if let Some((idx,&(_,asc)))=self.device_sort_chain.iter().enumerate().find(|(_,(c,_))|*c==col){
            format!("{name} {}{}",idx+1,if asc{"↑"}else{"↓"})
        }else{
            name.to_owned()
        }
    }
    fn visible(&self)->Vec<usize>{
        let q=self.search.trim().to_lowercase();
        let at=now();
        let locked_keys=self.live_locked_keys();
        let ota_target=model::extract_ota_target(self.stats.as_ref());
        let srv_shift=self.server_shift_v1();
        let mut result:Vec<usize>=self.rows.iter().enumerate().filter(|(_,r)|{
            if self.selected_only_view{
                return self.selected.contains(&asset_selection_id(r));
            }
            let status=device_status(r,at).0;
            let dk=string(r,"device_key");
            let live_locked=!dk.is_empty()&&locked_keys.contains(dk);
            model::row_matches_kpi_filter(r,self.kpi_filter,at,live_locked,ota_target.as_ref())
                &&(self.filter_status==0||self.filter_status==status)
                &&(!self.active_only||pending(r)||!string(r,"session").is_empty())
                &&(q.is_empty()||["serial","employee","full_name","contractor","model"].iter().any(|k|string(r,k).to_lowercase().contains(&q)))
        }).map(|(i,_)|i).collect();
        let cmp_opt_str=|a:&str,b:&str,asc:bool|->std::cmp::Ordering{
            let at=a.trim();let bt=b.trim();
            match (at.is_empty(),bt.is_empty()){
                (true,true)=>std::cmp::Ordering::Equal,
                (true,false)=>std::cmp::Ordering::Greater,
                (false,true)=>std::cmp::Ordering::Less,
                (false,false)=>{
                    let ord=at.to_lowercase().cmp(&bt.to_lowercase());
                    if asc{ord}else{ord.reverse()}
                }
            }
        };
        let cmp_col=|col:usize,ra:&Value,rb:&Value,asc:bool|->std::cmp::Ordering{
            match col{
                0=>cmp_opt_str(string(ra,"serial"),string(rb,"serial"),asc),
                1=>{
                    let ka=model::classify_row(ra,at,false,ota_target.as_ref()).map_or("z",|c|if c.asset_available{"a"}else{"b"});
                    let kb=model::classify_row(rb,at,false,ota_target.as_ref()).map_or("z",|c|if c.asset_available{"a"}else{"b"});
                    let ord=ka.cmp(kb);if asc{ord}else{ord.reverse()}
                }
                2=>{
                    let ka=format!("{}:{}",model::exterior_column_display(ra).0.to_lowercase(),if model::review_flag(ra){"1"}else{"0"});
                    let kb=format!("{}:{}",model::exterior_column_display(rb).0.to_lowercase(),if model::review_flag(rb){"1"}else{"0"});
                    let ord=ka.cmp(&kb);if asc{ord}else{ord.reverse()}
                }
                3=>{
                    let ka=model::classify_row(ra,at,false,ota_target.as_ref()).map_or_else(||device_status(ra,at).1.to_lowercase(),|c|c.status.table_label().to_lowercase());
                    let kb=model::classify_row(rb,at,false,ota_target.as_ref()).map_or_else(||device_status(rb,at).1.to_lowercase(),|c|c.status.table_label().to_lowercase());
                    let ord=ka.cmp(&kb);if asc{ord}else{ord.reverse()}
                }
                4=>{
                    let ka=model::version_sort_key(ra);
                    let kb=model::version_sort_key(rb);
                    match (ka=="~",kb=="~"){
                        (true,true)=>std::cmp::Ordering::Equal,
                        (true,false)=>std::cmp::Ordering::Greater,
                        (false,true)=>std::cmp::Ordering::Less,
                        (false,false)=>{let ord=ka.cmp(&kb);if asc{ord}else{ord.reverse()}}
                    }
                }
                5=>{
                    let ka=v2_presence_cell(ra,at,self.online,&self.live_presence,&self.live_screen).0.to_lowercase();
                    let kb=v2_presence_cell(rb,at,self.online,&self.live_presence,&self.live_screen).0.to_lowercase();
                    let ord=ka.cmp(&kb);if asc{ord}else{ord.reverse()}
                }
                6=>{
                    let pa=v2_battery_cell(ra,true,&self.live_batteries).0.trim_start_matches("Sạc ").trim_end_matches('%').parse::<u32>().ok();
                    let pb=v2_battery_cell(rb,true,&self.live_batteries).0.trim_start_matches("Sạc ").trim_end_matches('%').parse::<u32>().ok();
                    match (pa,pb){
                        (None,None)=>std::cmp::Ordering::Equal,
                        (None,Some(_))=>std::cmp::Ordering::Greater,
                        (Some(_),None)=>std::cmp::Ordering::Less,
                        (Some(va),Some(vb))=>{let ord=va.cmp(&vb);if asc{ord}else{ord.reverse()}}
                    }
                }
                7=>{
                    let ka=model::shift_column_display(ra,srv_shift).sort_key;
                    let kb=model::shift_column_display(rb,srv_shift).sort_key;
                    let ord=ka.cmp(&kb);if asc{ord}else{ord.reverse()}
                }
                8=>cmp_opt_str(string(ra,"employee"),string(rb,"employee"),asc),
                9=>cmp_opt_str(string(ra,"contractor"),string(rb,"contractor"),asc),
                10=>cmp_opt_str(string(ra,"full_name"),string(rb,"full_name"),asc),
                _=>{
                    let ord=device_status(ra,at).1.to_lowercase().cmp(&device_status(rb,at).1.to_lowercase());
                    if asc{ord}else{ord.reverse()}
                }
            }
        };
        let tie_break=|ra:&Value,rb:&Value|->std::cmp::Ordering{
            let dka=string(ra,"device_key");
            let dkb=string(rb,"device_key");
            if !dka.is_empty()||!dkb.is_empty(){
                dka.cmp(dkb).then_with(||asset_selection_id(ra).cmp(&asset_selection_id(rb)))
            }else{
                asset_selection_id(ra).cmp(&asset_selection_id(rb))
            }
        };
        // M11: Always pin pending-approval devices on top of the filtered result set,
        // preserving the user's chosen column sort (single or multi-column) inside each group.
        result.sort_by(|a,b|{
            let ra=&self.rows[*a];
            let rb=&self.rows[*b];
            let pa=pending(ra);
            let pb=pending(rb);
            pb.cmp(&pa).then_with(||{
                if self.multi_sort_enabled{
                    let criteria:&[(usize,bool)]=if self.device_sort_chain.is_empty(){&[(0,true)]}else{&self.device_sort_chain[..]};
                    for &(col,asc) in criteria{
                        let ord=cmp_col(col,ra,rb,asc);
                        if ord!=std::cmp::Ordering::Equal{return ord;}
                    }
                    tie_break(ra,rb)
                }else{
                    let (col,asc)=self.device_sort;
                    let ord=cmp_col(col,ra,rb,asc);
                    if ord!=std::cmp::Ordering::Equal{
                        ord
                    }else{
                        let tb=tie_break(ra,rb);
                        if asc{tb}else{tb.reverse()}
                    }
                }
            })
        });result
    }
    fn devices_panel(&mut self,ui:&mut egui::Ui,h:f32){
        card(panel()).show(ui,|ui|{
            ui.spacing_mut().item_spacing.x=6.0;
            ui.set_min_height(h+76.0);
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(),ROW_H1),Layout::left_to_right(Align::Center),|ui|self.filter(ui));
            let is_owner=self.user.trim().eq_ignore_ascii_case("tamnv2");
            if let Some(pending_batch)=self.pending_delete_batch.clone(){
                let remaining=pending_batch.items.iter().filter(|i|!matches!(i.state.as_str(),"deleted"|"pending_ack")).count();
                ui.horizontal_wrapped(|ui|{
                    ui.label(bold_text(format!(
                        "Đợt xóa hàng loạt chưa hoàn tất ({remaining}/{} mục còn lại — cần xác thực OWNER mới để tiếp tục):",
                        pending_batch.items.len()
                    )).color(amber()));
                    if button(ui,"Tiếp tục batch",self.service_ready()&&!self.busy&&is_owner,true){
                        self.delete_proof.zeroize();
                        self.delete_idem_key=pending_batch.batch_id.clone();
                        self.delete_reason=pending_batch.items.iter().find(|i|i.mode=="emergency"&&!i.reason.is_empty()).map(|i|i.reason.clone()).unwrap_or_default();
                        self.delete_emergency_ack=false;
                        self.delete_batch_targets=pending_batch.items.iter().filter(|i|!matches!(i.state.as_str(),"deleted"|"pending_ack")).map(|i|(i.device.clone(),i.serial.clone(),i.revision)).collect();
                    }
                    if button(ui,"Hủy batch tồn",!self.busy&&is_owner,false){
                        self.send(Cmd::ClearPendingDeleteBatch);
                    }
                });
            }
            if let Some(pending_fr)=self.pending_force_return_batch.clone(){
                let remaining=pending_fr.items.iter().filter(|i|i.state!="returned").count();
                let stale=pending_fr.items.iter().filter(|i|i.state=="stale").count();
                ui.horizontal_wrapped(|ui|{
                    ui.label(bold_text(format!(
                        "Đợt thoát MNV trên server chưa hoàn tất ({remaining}/{} PDA còn lại, {stale} thay đổi trạng thái — không tự chạy lại sau khởi động):",
                        pending_fr.items.len()
                    )).color(amber()));
                    if button(ui,"Tiếp tục đối soát / thử lại",self.service_ready()&&!self.busy&&self.server_supports_immediate_force_return,true){
                        self.send(Cmd::ForceReturnImmediateBatch{
                            batch_id:pending_fr.batch_id.clone(),
                            reason:pending_fr.reason.clone(),
                            items:Vec::new(),
                        });
                    }
                    if button(ui,"Hủy danh sách tồn",!self.busy,false){
                        self.send(Cmd::ClearPendingForceReturnBatch);
                    }
                });
            }
            if !self.b2_closures.is_empty(){
                let mut clear_b2=false;
                let items:Vec<model::B2TrackedClosure>=self.b2_closures.values().cloned().collect();
                egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32,border())).corner_radius(5).inner_margin(egui::Margin::symmetric(8,5)).show(ui,|ui|{
                    ui.horizontal_wrapped(|ui|{
                        ui.label(bold_text(format!("Trạng thái đóng phiên B2 ({} PDA):",items.len())).size(12.0).color(accent()));
                        for item in items.iter().take(3){
                            let row_opt=self.rows.iter().find(|r|string(r,"device_key")==item.device_key);
                            let view=model::reconcile_b2_closure(item,row_opt);
                            let note=if view.superseded_by_new_loan{" (phiên cũ; đã có lượt mượn mới)"}else{""};
                            let col=if view.picker_is_error{red()}else if view.launcher_synced{green()}else{amber()};
                            ui.label(T::new(format!("{}: {} • {} • {}{note}",item.serial,view.service_label,view.launcher_label,view.picker_label)).size(11.5).color(col));
                        }
                        if items.len()>3{
                            muted(ui,format!("(+{} PDA khác)",items.len()-3));
                        }
                        if ui.small_button("×").on_hover_text("Ẩn tóm tắt B2").clicked(){clear_b2=true;}
                    });
                });
                if clear_b2{self.b2_closures.clear();}
            }
            let at=now();
            let visible=self.visible();
            let visible_ids:BTreeSet<String>=visible.iter().map(|i|asset_selection_id(&self.rows[*i])).collect();
            let hidden_selected=self.selected.iter().filter(|id|!visible_ids.contains(*id)).count();
            let active_rows=self.selected_rows();
            let asset_update_rows:Vec<Value>=active_rows.iter().map(|r|(*r).clone()).collect();
            let svc_ok=self.service_ready();
            let svc_reason=self.service_block_reason();
            let caps=model::compute_selection_capabilities(&active_rows,svc_ok,self.authenticated,self.barrier_busy(),is_owner,at);
            let lk0=self.live_locked_keys();
            let ota_t0=model::extract_ota_target(self.stats.as_ref());
            let lock_flags:Vec<bool>=active_rows.iter().filter(|r|!pending(r)&&!model::is_unenrolled_asset(r)).map(|r|{let dk=string(r,"device_key");model::classify_row(r,at,!dk.is_empty()&&lk0.contains(dk),ota_t0.as_ref()).is_some_and(|c|c.launcher_locked)||model::classify_timed_lock(r,at).can_unlock_or_cancel()}).collect();
            let lock_label=ui_prefs::lock_button_label(lock_flags.len(),lock_flags.iter().filter(|b|**b).count());
            let single_row=if active_rows.len()==1{Some(active_rows[0].clone())}else{None};
            let reapprove_batch:Vec<_>=active_rows.iter().filter(|r|!pending(r)&&!model::is_unenrolled_asset(r)&&string(r,"session").is_empty()&&number(r,"return_pending")==0&&string(r,"conflict_session").is_empty()&&number(r,"lock_until_ms")<=at&&r.get("reapproval_supported").and_then(Value::as_bool)==Some(true)).map(|r|(string(r,"device_key").to_owned(),number(r,"state_rev"))).collect();
            let delete_candidates:Vec<(String,String,i64)>=active_rows.iter().filter(|r|!pending(r)).map(|r|(string(r,"device_key").to_owned(),string(r,"serial").to_owned(),number(r,"state_rev"))).collect();
            drop(active_rows);
            // Pack 6 G1 Toolbar:
            // Left: [Có MNV] [Đang chọn X PDA (+ hidden filter warning)] [Auto size]
            // Right (flush right, visual L->R): [Bỏ chọn] [Khóa/Mở khóa] [Gửi thông báo] [Thoát MNV] [Cấp Offline OTP] [Duyệt/Khôi phục*] [Nghiệp vụ]
            let sel_label=if !self.selected.is_empty(){
                format!("Đã chọn: {} PDA",self.selected.len())
            }else if self.focused_device.is_some(){
                "Đang chọn: 1 PDA".into()
            }else{
                "Chưa chọn PDA".into()
            };
            let hidden_label=if hidden_selected>0{Some(format!("({hidden_selected} máy đang chọn nằm ngoài bộ lọc)"))}else{None};
            let lock_icon=if lock_label=="Mở khóa"{"unlock"}else{"lock"};
            let pending_single_lbl=single_row.as_ref().filter(|r|pending(r)&&number(r,"delete_pending")!=1).map(|r|if number(r,"recovery")==1{"Khôi phục PDA"}else{"Duyệt PDA"});
            let item_gap=ui.spacing().item_spacing.x;
            let sel_text_w=ui.painter().layout_no_wrap(sel_label.clone(),egui::FontId::proportional(12.5),white()).size().x;
            let hidden_text_w=hidden_label.as_ref().map_or(0.0,|s|ui.painter().layout_no_wrap(s.clone(),egui::FontId::proportional(11.5),amber()).size().x+item_gap);
            let sel_only_lbl=if self.selected_only_view{"Tắt hiển thị chỉ PDA đang chọn"}else{"Bật hiển thị chỉ PDA đang chọn"};
            let sel_only_w=ui.painter().layout_no_wrap(sel_only_lbl.into(),egui::FontId::proportional(11.0),white()).size().x+10.0;
            let left_w=60.0+sel_text_w+sel_only_w+hidden_text_w+72.0+114.0+item_gap*4.0;
            let menu_w=ui.painter().layout_no_wrap("Nghiệp vụ    ".into(),egui::FontId::proportional(13.0),white()).size().x+16.0;
            let mut right_w=icon_text_button_w(ui,"Bỏ chọn")
                +icon_text_button_w(ui,lock_label)
                +icon_text_button_w(ui,"Gửi thông báo")
                +icon_text_button_w(ui,"Thoát MNV")
                +icon_text_button_w(ui,"Cấp Offline OTP")
                +icon_text_button_w(ui,"Đổi ca")
                +menu_w
                +item_gap*6.0;
            if let Some(plbl)=pending_single_lbl{right_w+=icon_text_button_w(ui,plbl)+item_gap;}
            let avail_tb_w=ui.available_width();
            let wrap_toolbar=left_w+right_w+10.0>avail_tb_w;
            let mut multi_sort_next=self.multi_sort_enabled;
            let mut sel_only_next=self.selected_only_view;
            let render_left=|ui:&mut egui::Ui,active_only:&mut bool,sel_only:&mut bool,auto_size:&mut bool,multi_sort:&mut bool,test_rects:&mut BTreeMap<String,egui::Rect>|{
                let _r_mnv=ui.checkbox(active_only,"Có MNV").on_hover_text("Hiện PDA đang có nhân viên sử dụng và PDA chờ duyệt");
                #[cfg(test)] {test_rects.insert("tb:co_mnv".into(),_r_mnv.rect);}
                let _r_sel=ui.label(bold_text(&sel_label).size(12.5).color(if caps.total_selected>0{accent()}else{ui_muted()}));
                #[cfg(test)] {test_rects.insert("tb:selected".into(),_r_sel.rect);}
                let toggle_lbl=if *sel_only{"Tắt hiển thị chỉ PDA đang chọn"}else{"Bật hiển thị chỉ PDA đang chọn"};
                let toggle_btn=egui::Button::new(T::new(toggle_lbl).size(11.0).color(if *sel_only{C::WHITE}else{white()}))
                    .fill(if *sel_only{accent()}else{panel()})
                    .stroke(Stroke::new(1.0_f32,if *sel_only{accent()}else{border()}))
                    .corner_radius(4)
                    .min_size(Vec2::new(0.0,22.0));
                let _r_sel_only=ui.add(toggle_btn);
                #[cfg(test)] {test_rects.insert("tb:selected_only".into(),_r_sel_only.rect);}
                if _r_sel_only.clicked(){*sel_only=!*sel_only;}
                if let Some(hl)=&hidden_label{
                    ui.label(T::new(hl).size(11.5).strong().color(amber()));
                }
                let _r_auto=ui.checkbox(auto_size,"Auto size").on_hover_text("Tự cân đối độ rộng cột theo nội dung (cuộn ngang nếu hẹp)");
                #[cfg(test)] {test_rects.insert("tb:auto_size".into(),_r_auto.rect);}
                let _r_ms=ui.checkbox(multi_sort,"Sắp xếp nhiều cột").on_hover_text("Bấm nhiều tiêu đề cột để sắp xếp theo thứ tự ưu tiên (cột vừa bấm ưu tiên 1); tắt để đặt lại về mặc định");
                #[cfg(test)] {test_rects.insert("tb:multi_sort".into(),_r_ms.rect);}
                #[cfg(not(test))] let _=test_rects;
            };
            let clear_en=!self.selected.is_empty()||self.focused_device.is_some();
            let tb_barrier_busy=self.barrier_busy();
            let tb_busy=self.busy;
            let tb_auth=self.authenticated;
            let mut do_clear=false;
            let mut do_lock=false;
            let mut do_notice=false;
            let mut do_exit=false;
            let mut do_otp=false;
            let mut do_shift=false;
            let mut do_approve:Option<String>=None;
            let mut do_menu_add=false;
            let mut do_menu_upd=false;
            let mut do_menu_sync=false;
            let mut do_menu_rescue=false;
            let mut do_menu_reapprove=false;
            let mut do_menu_detail=false;
            let mut do_menu_delete=false;
            let mut do_menu_manual=false;
            let mut do_menu_audit=false;
            let dlg_open=self.any_row_action_dialog_open();
            let srv_shift=self.server_shift_v1();
            let tip_for=|en:bool,base:&str,need_svc:bool|->String{
                if en{base.into()}else if need_svc&&!svc_ok{format!("{base} — {svc_reason}")}else if dlg_open{format!("{base} — Đang mở hộp thoại khác")}else{format!("{base} — Không đủ điều kiện")}
            };
            let mut render_right=|ui:&mut egui::Ui,test_rects:&mut BTreeMap<String,egui::Rect>|{
                let r_clr=icon_text_button_resp(ui,"undo","Bỏ chọn",clear_en,false).on_hover_text("Bỏ chọn PDA hiện tại");
                #[cfg(test)] {test_rects.insert("tb:clear".into(),r_clr.rect);}
                if r_clr.clicked()&&clear_en{do_clear=true;}

                let lock_en=caps.can_lock_unlock&&!dlg_open;
                let r_lk=icon_text_button_resp(ui,lock_icon,lock_label,lock_en,false).on_hover_text(tip_for(lock_en,lock_label,true));
                #[cfg(test)] {test_rects.insert("tb:lock".into(),r_lk.rect);}
                if r_lk.clicked()&&lock_en{do_lock=true;}

                let not_en=caps.can_notice&&!dlg_open;
                let r_not=icon_text_button_resp(ui,"message","Gửi thông báo",not_en,false).on_hover_text(tip_for(not_en,"Gửi thông báo",true));
                #[cfg(test)] {test_rects.insert("tb:notice".into(),r_not.rect);}
                if r_not.clicked()&&not_en{do_notice=true;}

                let ex_en=caps.can_exit_mnv&&!dlg_open;
                let r_ex=icon_text_button_resp(ui,"return","Thoát MNV",ex_en,false).on_hover_text(tip_for(ex_en,"Thoát MNV",true));
                #[cfg(test)] {test_rects.insert("tb:exit_mnv".into(),r_ex.rect);}
                if r_ex.clicked()&&ex_en{do_exit=true;}

                let otp_en=caps.can_offline_otp&&!dlg_open;
                let r_otp=icon_text_button_resp(ui,"otp","Cấp Offline OTP",otp_en,false).on_hover_text(tip_for(otp_en,"Cấp Offline OTP",false));
                #[cfg(test)] {test_rects.insert("tb:otp".into(),r_otp.rect);}
                if r_otp.clicked()&&otp_en{do_otp=true;}

                let shift_en=caps.can_shift_change&&srv_shift&&!dlg_open;
                let shift_tip=if shift_en{"Đổi Ca làm việc (xem trước trước khi ghi)".into()}
                    else if !srv_shift{"Đổi ca — Máy chủ chưa hỗ trợ Ca làm việc (shift_v1)".into()}
                    else if !svc_ok{format!("Đổi ca — {svc_reason}")}
                    else if dlg_open{"Đổi ca — Đang mở hộp thoại khác".into()}
                    else{"Đổi ca — Chọn PDA đã đăng ký đang có phiên mượn".into()};
                let r_shift=icon_text_button_resp(ui,"shift","Đổi ca",shift_en,false).on_hover_text(shift_tip);
                #[cfg(test)] {test_rects.insert("tb:shift".into(),r_shift.rect);}
                if r_shift.clicked()&&shift_en{do_shift=true;}

                if let (Some(r),Some(plbl))=(single_row.as_ref().filter(|r|pending(r)&&number(r,"delete_pending")!=1),pending_single_lbl){
                    let pid=asset_selection_id(r);
                    let app_en=svc_ok&&!tb_barrier_busy;
                    let r_app=icon_text_button_resp(ui,"check",plbl,app_en,true).on_hover_text(tip_for(app_en,plbl,true));
                    if r_app.clicked()&&app_en{do_approve=Some(pid);}
                }
                let menu=ui.menu_button(T::new("Nghiệp vụ    ").color(white()),|ui|{
                    ui.set_min_width(240.0);
                    let add_en=svc_ok&&!tb_barrier_busy;
                    if ui.add_enabled(add_en,egui::Button::new("Thêm PDA thủ công")).on_disabled_hover_text(svc_reason).clicked(){
                        do_menu_add=true;
                        ui.close_menu();
                    }
                    ui.separator();
                    let btn_upd=ui.add_enabled(caps.can_update_asset,egui::Button::new("Cập nhật tài sản")).on_disabled_hover_text(if !svc_ok{svc_reason}else{"Chọn PDA để cập nhật tài sản"});
                    #[cfg(test)] {test_rects.insert("menu:update_asset".into(),btn_upd.rect);}
                    if btn_upd.clicked(){
                        do_menu_upd=true;
                        ui.close_menu();
                    }
                    if ui.add_enabled(caps.can_sync_now,egui::Button::new("Đồng bộ ngay")).on_disabled_hover_text(if !svc_ok{svc_reason}else{"Chọn PDA đã đăng ký"}).clicked(){
                        do_menu_sync=true;
                        ui.close_menu();
                    }
                    ui.separator();
                    let rescue_en=svc_ok&&tb_auth&&!tb_busy;
                    if ui.add_enabled(rescue_en,egui::Button::new("Bật Cứu hộ Offline OTP (24h)")).on_disabled_hover_text(if !svc_ok{svc_reason}else{"Cần đăng nhập và đồng bộ"}).clicked(){
                        do_menu_rescue=true;
                        ui.close_menu();
                    }
                    if ui.add_enabled(caps.can_reset_approval,egui::Button::new("Đặt lại phê duyệt")).on_disabled_hover_text(if !svc_ok{svc_reason}else{"PDA chưa đủ điều kiện"}).clicked(){
                        do_menu_reapprove=true;
                        ui.close_menu();
                    }
                    if ui.add_enabled(caps.can_view_detail_log,egui::Button::new("Xem chi tiết & Nhật ký")).clicked(){
                        do_menu_detail=true;
                        ui.close_menu();
                    }
                    if ui.add_enabled(caps.can_delete_device,egui::Button::new(T::new("Xóa thiết bị").color(if caps.can_delete_device{red()}else{ui_muted()}))).on_disabled_hover_text(if !svc_ok{svc_reason}else{"Chỉ OWNER hoặc chưa chọn PDA"}).clicked(){
                        do_menu_delete=true;
                        ui.close_menu();
                    }
                    ui.separator();
                    if ui.add_enabled(svc_ok&&!tb_barrier_busy,egui::Button::new("Tài sản nhập tay")).on_disabled_hover_text(svc_reason).clicked(){
                        do_menu_manual=true;
                        ui.close_menu();
                    }
                    let btn_aud=ui.add_enabled(svc_ok&&!tb_barrier_busy,egui::Button::new("Nhật ký quản trị")).on_disabled_hover_text(svc_reason);
                    #[cfg(test)] {test_rects.insert("menu:audit".into(),btn_aud.rect);}
                    if btn_aud.clicked(){
                        do_menu_audit=true;
                        ui.close_menu();
                    }
                });
                let rc=menu.response.rect;let cy=rc.center().y;
                #[cfg(test)] {test_rects.insert("menu:ops".into(),rc);test_rects.insert("tb:ops".into(),rc);}
                #[cfg(not(test))] let _=test_rects;
                ui.painter().add(egui::Shape::convex_polygon(vec![egui::pos2(rc.right()-17.0,cy-2.5),egui::pos2(rc.right()-8.0,cy-2.5),egui::pos2(rc.right()-12.5,cy+3.0)],white(),Stroke::NONE));
            };
            #[cfg(test)] let mut tb_rects=BTreeMap::new();
            #[cfg(not(test))] let mut tb_rects:BTreeMap<String,egui::Rect>=BTreeMap::new();
            if wrap_toolbar{
                ui.allocate_ui_with_layout(Vec2::new(avail_tb_w,ROW_H2),Layout::left_to_right(Align::Center),|ui|{
                    render_left(ui,&mut self.active_only,&mut sel_only_next,&mut self.auto_size_pda,&mut multi_sort_next,&mut tb_rects);
                });
                ui.allocate_ui_with_layout(Vec2::new(avail_tb_w,ROW_H2),Layout::left_to_right(Align::Center),|ui|{
                    let pad=(ui.available_width()-right_w).max(0.0);
                    if pad>0.0{ui.add_space(pad);}
                    render_right(ui,&mut tb_rects);
                });
            }else{
                ui.allocate_ui_with_layout(Vec2::new(avail_tb_w,ROW_H2),Layout::left_to_right(Align::Center),|ui|{
                    render_left(ui,&mut self.active_only,&mut sel_only_next,&mut self.auto_size_pda,&mut multi_sort_next,&mut tb_rects);
                    let rem=(ui.available_width()-right_w).max(0.0);
                    if rem>0.0{ui.add_space(rem);}
                    render_right(ui,&mut tb_rects);
                });
            }
            self.selected_only_view=sel_only_next;
            if multi_sort_next!=self.multi_sort_enabled{
                self.set_multi_sort_enabled(multi_sort_next);
            }
            #[cfg(test)] {self.test_rects.extend(tb_rects);}
            if do_clear{
                self.selected.clear();self.focused_device=None;self.app_selected.clear();self.focused_app=None;self.maintenance_proof.zeroize();self.confirm=None;self.rebuild_apps();
            }
            if do_lock{
                let refs:Vec<&Value>=asset_update_rows.iter().collect();
                self.open_lock_unlock_for_rows(&refs,at);
            }
            if do_notice{
                let refs:Vec<&Value>=asset_update_rows.iter().collect();
                self.open_notice_for_rows(&refs);
            }
            if do_exit{
                let refs:Vec<&Value>=asset_update_rows.iter().collect();
                self.open_exit_mnv_for_rows(&refs,at);
            }
            if do_otp{
                if let Some(r)=&single_row{self.open_offline_otp_for_row(r);}
            }
            if do_shift{
                let refs:Vec<&Value>=asset_update_rows.iter().collect();
                self.open_shift_change_for_rows(&refs);
            }
            if let Some(pid)=do_approve{self.open_approval(&pid);}
            if do_menu_add{
                if self.manual_condition=="DAMAGED"{self.manual_condition="INTACT".into();}
                self.manual_add_open=true;
            }
            if do_menu_upd{
                let refs:Vec<&Value>=asset_update_rows.iter().collect();
                if let Some(dlg)=AssetUpdateDialogState::from_rows(&refs){self.open_asset_dialog(dlg);}
            }
            if do_menu_sync{self.send(Cmd::RefreshState);}
            if do_menu_rescue{self.send(Cmd::RescueEnable);}
            if do_menu_reapprove{self.reapproval_batch=reapprove_batch.clone();}
            if do_menu_detail{if let Some(r)=&single_row{self.detail_target=Some(asset_selection_id(r));}}
            if do_menu_delete{
                if delete_candidates.len()==1&&!delete_candidates[0].0.is_empty(){
                    self.delete_proof.zeroize();
                    self.delete_reason.clear();
                    self.delete_emergency_ack=false;
                    self.delete_idem_key=format!("del-{}",uuid::Uuid::new_v4());
                    self.delete_target=Some(delete_candidates[0].clone());
                }else{
                    self.delete_batch_targets=delete_candidates.clone();
                    self.delete_proof.zeroize();
                    self.delete_reason.clear();
                    self.delete_emergency_ack=false;
                    self.delete_idem_key=format!("batch-{}",uuid::Uuid::new_v4());
                }
            }
            if do_menu_manual{self.manual_open=true;self.manual_error.clear();self.send(Cmd::ManualAssets);}
            if do_menu_audit{self.audit_open=true;self.send(Cmd::AuditList);}
            ui.add_space(2.0);
            // Pack 6 G4: 12 columns (Checkbox + 11 data columns incl. Ca + non-sortable 6-icon "Nghiệp vụ" column)
            let names=["Serial / ID","Tài sản","Ngoại quan","Tình trạng","Version","Kết nối","Pin","Ca","Mã nhân viên","NCC","Họ và tên","Nghiệp vụ"];
            let labels:Vec<_>=names.iter().enumerate().map(|(i,v)|self.device_sort_header_label(v,i)).collect();
            let mut auto_need_w=0.0_f32;
            let mut widths=if self.auto_size_pda{
                // Content-balanced column fractions when Auto size is active (compact Version/Pin/Ca/NCC + 6-icon Nghiệp vụ).
                let mut mins:[f32;ui_prefs::PDA_COLS]=[98.0,88.0,86.0,86.0,64.0,56.0,38.0,76.0,80.0,46.0,92.0,ROW_ACTION_MIN_COL_W];
                for &idx in visible.iter().take(80){
                    let r=&self.rows[idx];
                    mins[0]=mins[0].max((string(r,"serial").len() as f32*7.2+22.0).min(190.0));
                    mins[8]=mins[8].max((string(r,"employee").len() as f32*7.2+16.0).min(120.0));
                    mins[9]=mins[9].max((string(r,"contractor").len() as f32*7.2+16.0).min(112.0));
                    mins[10]=mins[10].max((string(r,"full_name").len() as f32*6.8+16.0).min(190.0));
                }
                let sum:f32=mins.iter().sum();
                auto_need_w=if sum+36.0>ui.available_width(){(sum+36.0).min(1340.0)}else{0.0};
                mins.iter().map(|m|m/sum).collect::<Vec<_>>()
            }else{
                self.pda_cols.clone()
            };
            let panel_w=ui.available_width();
            // Ensure column 11 ("Nghiệp vụ") fits 6 full-size 22px icons + 12px gaps + padding (204px)
            // while preserving saved user widths on disk (no layout reset, no icon shrinking).
            let avail_for_cols=(panel_w-36.0).max(1.0);
            let min_col11_frac=(ROW_ACTION_MIN_COL_W/avail_for_cols).min(0.36);
            if !self.auto_size_pda&&widths.len()==ui_prefs::PDA_COLS&&widths[11]<min_col11_frac{
                let rest_old:f32=widths[..11].iter().sum();
                let rest_new=(1.0-min_col11_frac).max(0.1);
                if rest_old>0.0{
                    for w in &mut widths[..11]{*w=*w/rest_old*rest_new;}
                }
                widths[11]=min_col11_frac;
            }
            let narrow_fallback=!self.auto_size_pda&&(panel_w<960.0||widths.get(11).copied().unwrap_or(0.0)*avail_for_cols<ROW_ACTION_MIN_COL_W);
            let min_table_w=if self.auto_size_pda{
                auto_need_w
            }else if narrow_fallback{
                let need_for_col11=(ROW_ACTION_MIN_COL_W/widths.get(11).copied().unwrap_or(0.160).max(0.05))+36.0;
                960.0_f32.max(need_for_col11.min(1340.0))
            }else{0.0_f32};
            let cols:Vec<_>=widths.iter().zip(&labels).map(|(w,l)|(*w,l.as_str(),ui_muted())).collect();
            ui.spacing_mut().item_spacing.y=0.0;
            let count=visible.iter().filter(|i|self.selected.contains(&asset_selection_id(&self.rows[**i]))).count();
            let all=!visible.is_empty()&&count==visible.len();
            let scroll_h=(ui.available_height()-2.0).max(72.0).min(h+64.0);
            #[derive(Clone,Copy,Debug,PartialEq,Eq)]
            enum RowActionId{LockUnlock,Notice,Locate,OfflineOtp,ExitMnv,ShiftChange}
            let mut deferred_row_action:Option<(RowActionId,String,u64,Value)>=None;
            let mut any_notice_blinking=false;
            let mut notice_click_event:Option<(String,u64,model::NoticeSummary,bool,Value)>=None;
            egui::ScrollArea::horizontal().id_salt("devices-hscroll").enable_scrolling(self.auto_size_pda||narrow_fallback).show(ui,|ui|{
            if min_table_w>ui.available_width(){ui.set_min_width(min_table_w);}
            let header=table_line(ui,&cols,false,true,Some(all),None);header_partial(ui,&header,count>0&&!all);
            #[cfg(test)] {
                self.test_rects.insert("pda:header".into(),header.rect);
                let avail_h=(header.rect.width()-36.0).max(1.0);
                let act_l=header.rect.left()+36.0+avail_h*widths[..11].iter().sum::<f32>();
                self.test_rects.insert("pda:col11".into(),egui::Rect::from_min_max(egui::pos2(act_l,header.rect.top()),egui::pos2(header.rect.right(),header.rect.bottom())));
                self.test_rects.insert("pda:col10".into(),egui::Rect::from_min_max(egui::pos2(act_l,header.rect.top()),egui::pos2(header.rect.right(),header.rect.bottom())));
            }
            if !self.auto_size_pda&&resize_cols(ui,&header,&mut widths,"pda-col",&ui_prefs::DEFAULT_PDA){self.pda_cols=widths.clone();}
            if header.clicked()&&checkbox_hit(&header){
                for i in &visible{let id=asset_selection_id(&self.rows[*i]);if all{self.selected.remove(&id);}else{self.selected.insert(id);}}
                self.focused_device=None;self.app_selected.clear();self.rebuild_apps();
            }else if header.clicked(){
                if let Some(col)=header_column(&header,&widths){
                    self.click_device_sort_column(col);
                }
            }
            let locked_keys=self.live_locked_keys();
            let ota_target=model::extract_ota_target(self.stats.as_ref());
            let dialog_open=self.any_row_action_dialog_open();
            let busy_now=self.barrier_busy();
            let visible=self.visible();
            let blink_phase_on=((ui.ctx().input(|i|i.time)*2.0) as u64)%2==0;
            if self.selected_only_view&&visible.is_empty(){
                ui.add_space(16.0);
                ui.vertical_centered(|ui|{
                    ui.label(bold_text("Chưa có PDA nào đang được chọn.").size(13.5).color(ui_muted()));
                    ui.add_space(6.0);
                    if button(ui,"Tắt hiển thị chỉ PDA đang chọn",true,false){
                        self.selected_only_view=false;
                    }
                });
                ui.add_space(16.0);
            }else{
            egui::ScrollArea::vertical().id_salt("devices-scroll").max_height((scroll_h-32.0).max(60.0)).auto_shrink([false,false]).show_rows(ui,30.0,visible.len(),|ui,range|{
                for ix in range{
                    let r=&self.rows[visible[ix]];
                    let id=asset_selection_id(r);
                    let checked=self.selected.contains(&id);
                    let dk=string(r,"device_key");
                    let live_locked=!dk.is_empty()&&locked_keys.contains(dk);
                    let row_pending=pending(r);
                    let row_manual=model::is_unenrolled_asset(r);
                    let serial_display=string(r,"serial").to_owned();

                    // Col 3: Tài sản (Khả dụng / Không khả dụng)
                    // Col 5: Tình trạng (Đang dùng / Đang rảnh / Bộ phận khác mượn / Hư hỏng tại DC / Hư hỏng gửi sửa)
                    let (asset_lbl,asset_col,status_lbl,status_col)=if row_pending{
                        ("Chờ duyệt",amber(),if number(r,"delete_pending")==1{"Chờ xóa"}else{"Chờ duyệt"},amber())
                    }else if let Some(cls)=model::classify_row(r,at,live_locked,ota_target.as_ref()){
                        let a_lbl=if cls.asset_available{"Khả dụng"}else{"Không khả dụng"};
                        let a_col=if cls.asset_available{green()}else{red()};
                        let s_col=match cls.status{
                            model::OperationalStatus::Idle=>green(),
                            model::OperationalStatus::InUse=>C::from_rgb(if is_light(){35}else{125},if is_light(){84}else{174},if is_light(){168}else{255}),
                            model::OperationalStatus::LentOut=>accent(),
                            model::OperationalStatus::DamagedAtDc=>red(),
                            model::OperationalStatus::SentForRepair=>amber(),
                        };
                        (a_lbl,a_col,cls.status.table_label(),s_col)
                    }else{
                        ("Khả dụng",green(),"Đang rảnh",green())
                    };

                    // Col 4: Ngoại quan (Nguyên vẹn / Vỡ màn hình / Chưa xác định — NEVER replaced by Cần đối soát!)
                    let (ext_lbl,ext_tone)=model::exterior_column_display(r);
                    let ext_review=model::review_flag(r);
                    let ext_text=if ext_review{format!("     {ext_lbl}")}else{ext_lbl.to_owned()};
                    let ext_col=match ext_tone{
                        model::ExteriorTone::Intact=>green(),
                        model::ExteriorTone::Broken=>amber(),
                        model::ExteriorTone::Unknown=>ui_muted(),
                    };

                    // Col 5 (PACK8 G4 §5): Minimal Version cell — actual version text ONLY (no bullet/!/lock icon).
                    // Current verified fresh target => green; older => orange; unknown/uninstalled/stale/ahead => neutral.
                    let launcher=model::launcher_column_display(r,at,live_locked,ota_target.as_ref());
                    let ver_disp=model::version_cell_display(r,ota_target.as_ref());
                    let launcher_text=ver_disp.text.clone();
                    let launcher_col=if row_manual{
                        ui_muted()
                    }else{
                        match ver_disp.tone{
                            model::VersionTone::CurrentFresh=>green(),
                            model::VersionTone::Outdated=>amber(),
                            model::VersionTone::Neutral=>white(),
                        }
                    };

                    // Col 6 & 7: Kết nối & Pin (no aggregated whole-row hover tooltip per PACK8 G4 §5)
                    let (connection,cc,_age)=v2_presence_cell(r,at,self.online,&self.live_presence,&self.live_screen);
                    let lock_view=model::classify_timed_lock(r,at);
                    let (battery,bc,_)=v2_battery_cell(r,connection=="Trực tuyến"||connection=="Online"||connection=="Đang ngắt",&self.live_batteries);
                    let charging=battery.starts_with("Sạc ");
                    let pin_txt=battery.trim_start_matches("Sạc ").to_owned();
                    let conn_txt=if row_manual{"Chưa kết nối"}else{connection};

                    // Col 8, 9, 10: Mã nhân viên | NCC | Họ và tên | Col 11: Nghiệp vụ
                    let emp=string(r,"employee");
                    let ncc=string(r,"contractor");
                    let full_name=string(r,"full_name");
                    let emp_disp=if emp.is_empty(){"—"}else{emp};
                    let ncc_disp=if ncc.is_empty(){"—"}else{ncc};
                    let name_disp=if full_name.is_empty(){"—"}else{full_name};

                    let shift_info=model::shift_column_display(r,self.server_shift_v1());
                    let shift_col=match shift_info.tone{
                        model::ShiftTone::Assigned=>accent(),
                        model::ShiftTone::PendingVerification|model::ShiftTone::PendingSelection=>amber(),
                        _=>ui_muted(),
                    };
                    let cols=[
                        (widths[0],serial_display.as_str(),white()),
                        (widths[1],asset_lbl,asset_col),
                        (widths[2],ext_text.as_str(),ext_col),
                        (widths[3],status_lbl,status_col),
                        (widths[4],launcher_text.as_str(),launcher_col),
                        (widths[5],conn_txt,cc),
                        (widths[6],pin_txt.as_str(),bc),
                        (widths[7],shift_info.label.as_str(),shift_col),
                        (widths[8],emp_disp,white()),
                        (widths[9],ncc_disp,ui_muted()),
                        (widths[10],name_disp,white()),
                        (widths[11],"",ui_muted()),
                    ];
                    let is_focused=self.selected.is_empty()&&self.focused_device.as_ref()==Some(&id);
                    let response=table_line(ui,&cols,is_focused,false,Some(checked),Some(status_col));
                    #[cfg(test)] {self.test_rects.insert(format!("row:{serial_display}"),response.rect);}
                    let avail=(response.rect.width()-36.0).max(1.0);
                    let left=|n:usize|response.rect.left()+36.0+avail*widths[..n].iter().sum::<f32>();
                    let cy=response.rect.center().y;
                    let action_col_left=left(11);
                    let action_col_w=(response.rect.right()-action_col_left).max(1.0);
                    // Version cell ONLY hover tooltip ("Launcher Owner" / "Launcher thường" / "Chưa xác minh")
                    if let Some(owner_tip)=ver_disp.owner_tooltip{
                        let ver_rect=egui::Rect::from_min_max(
                            egui::pos2(left(4),response.rect.top()),
                            egui::pos2(left(5),response.rect.bottom()),
                        );
                        #[cfg(test)] {self.test_rects.insert(format!("ver:{serial_display}"),ver_rect);}
                        let _=ui.interact(ver_rect,ui.id().with(("pda-ver-tip",id.as_str())),Sense::hover()).on_hover_text(owner_tip);
                    }
                    // Biểu tượng vẽ bằng Painter: cảnh báo đối soát ngoại quan, tia sét khi sạc (KHÔNG vẽ chấm/khóa lên cột Version).
                    {
                        if ext_review{
                            let warn_pos=egui::pos2(left(2)+11.0,cy);
                            draw_icon(&ui.painter().with_clip_rect(response.rect),warn_pos,"warn",amber());
                        }
                        if charging{
                            let w=ui.painter().layout_no_wrap(pin_txt.clone(),egui::FontId::proportional(13.0),bc).size().x;
                            draw_icon(ui.painter(),egui::pos2(left(6)+7.0+w+9.0,cy),"bolt",amber());
                        }
                    }

                    // S5 + PACK8 G4 §2: per-row action icons + PDA-specific notice blink
                    let notice_summary=model::extract_notice_summary(r);
                    let notice_blinking=!row_pending&&!row_manual&&!dk.is_empty()&&self.notice_blink.is_blinking(dk,&notice_summary,at);
                    if notice_blinking{any_notice_blinking=true;}
                    let row_svc_ok=self.service_ready();
                    let row_svc_reason=self.service_block_reason();
                    let single_caps=model::compute_selection_capabilities(&[r],row_svc_ok,self.authenticated,busy_now,is_owner,at);
                    let row_dk=string(r,"device_key").to_owned();
                    let row_sess_gen=self.cmd_queue.session_gen();
                    let srv_locate=self.stats.as_ref().and_then(|s|s.get("locate_v1")).and_then(Value::as_bool)==Some(true);
                    let dev_locate_cap=r.get("locate_supported").and_then(Value::as_bool)==Some(true);
                    let locate_st=string(r,"locate_status");
                    let locate_active=locate_st=="RINGING"||locate_st=="PENDING_DELIVERY";
                    let can_locate=row_svc_ok&&!busy_now&&!dialog_open&&!row_pending&&!row_manual&&row_dk.len()==64&&srv_locate&&dev_locate_cap;
                    let base_reason=|need_online:bool|->&'static str{
                        if dialog_open{"Đang mở hộp thoại nghiệp vụ khác"}
                        else if busy_now{"Đang xử lý lệnh khác"}
                        else if row_pending{"PDA đang chờ duyệt"}
                        else if row_manual{"Tài sản chưa đăng ký Launcher"}
                        else if need_online&&!row_svc_ok{row_svc_reason}
                        else if !need_online&&!(self.online||self.authenticated){"Cần đăng nhập quản trị"}
                        else{"Không đủ điều kiện"}
                    };
                    let row_can_unlock=launcher.locked||lock_view.can_unlock_or_cancel();
                    let srv_shift_row=self.server_shift_v1();
                    let can_row_shift=single_caps.can_shift_change&&srv_shift_row&&!dialog_open;
                    let act_defs:[(RowActionId,&str,&str,bool,String,C);6]=[
                        (
                            RowActionId::LockUnlock,
                            "lock",
                            if row_can_unlock{"unlock"}else{"lock"},
                            single_caps.can_lock_unlock&&!dialog_open,
                            if single_caps.can_lock_unlock&&!dialog_open{
                                if launcher.locked{
                                    format!("Mở khóa PDA ({serial_display}) • {}",lock_view.combined_summary())
                                }else if lock_view.is_pending_lock(){
                                    format!("Hủy lệnh khóa đang chờ ({serial_display})")
                                }else if let Some(cs)=lock_view.command_summary(){
                                    format!("Khóa PDA ({serial_display}) • {cs}")
                                }else{
                                    format!("Khóa PDA ({serial_display})")
                                }
                            }else{
                                format!("Khóa / Mở khóa — {}",base_reason(true))
                            },
                            if launcher.locked{red()}else if lock_view.is_pending_lock(){amber()}else{white()},
                        ),
                        (
                            RowActionId::Notice,
                            "notice",
                            "message",
                            single_caps.can_notice&&!dialog_open,
                            if single_caps.can_notice&&!dialog_open{
                                if notice_blinking{
                                    format!("Có thông báo chưa đọc ({serial_display}) • Nhấp để gửi, nhấp đúp để tắt nháy cục bộ")
                                }else{
                                    format!("Gửi thông báo ({serial_display})")
                                }
                            }else{
                                format!("Gửi thông báo — {}",base_reason(true))
                            },
                            if notice_blinking&&blink_phase_on{amber()}else{white()},
                        ),
                        (
                            RowActionId::Locate,
                            "locate",
                            "locate",
                            can_locate,
                            if can_locate{
                                if locate_st=="RINGING"{format!("Tắt cảnh báo Định vị ({serial_display})")}
                                else if locate_st=="PENDING_DELIVERY"{format!("Hủy Định vị đang chờ ({serial_display})")}
                                else{format!("Định vị PDA ({serial_display})")}
                            }else if !row_pending&&!row_manual&&row_svc_ok&&!busy_now&&!dialog_open&&!srv_locate{
                                "Định vị — Máy chủ chưa hỗ trợ (cần cập nhật)".into()
                            }else if !row_pending&&!row_manual&&row_svc_ok&&!busy_now&&!dialog_open&&!dev_locate_cap{
                                "Định vị — Launcher trên PDA chưa hỗ trợ (cần cập nhật)".into()
                            }else{
                                format!("Định vị — {}",base_reason(true))
                            },
                            if locate_active{red()}else{white()},
                        ),
                        (
                            RowActionId::OfflineOtp,
                            "otp",
                            "otp",
                            single_caps.can_offline_otp&&!dialog_open,
                            if single_caps.can_offline_otp&&!dialog_open{
                                format!("Cấp Offline OTP ({serial_display})")
                            }else{
                                format!("Cấp Offline OTP — {}",base_reason(false))
                            },
                            accent(),
                        ),
                        (
                            RowActionId::ExitMnv,
                            "exit",
                            "return",
                            single_caps.can_exit_mnv&&!dialog_open,
                            if single_caps.can_exit_mnv&&!dialog_open{
                                format!("Thoát MNV ({serial_display})")
                            }else if !row_pending&&!row_manual&&row_svc_ok&&!busy_now&&!dialog_open&&single_caps.server_loan_count==0{
                                "Thoát MNV — PDA không có phiên mượn".into()
                            }else{
                                format!("Thoát MNV — {}",base_reason(true))
                            },
                            white(),
                        ),
                        (
                            RowActionId::ShiftChange,
                            "shift",
                            "shift",
                            can_row_shift,
                            if can_row_shift{
                                format!("Đổi ca ({serial_display})")
                            }else if !row_pending&&!row_manual&&row_svc_ok&&!busy_now&&!dialog_open&&!srv_shift_row{
                                "Đổi ca — Máy chủ chưa hỗ trợ (shift_v1)".into()
                            }else if !row_pending&&!row_manual&&row_svc_ok&&!busy_now&&!dialog_open&&single_caps.server_loan_count==0{
                                "Đổi ca — PDA không có phiên mượn".into()
                            }else{
                                format!("Đổi ca — {}",base_reason(true))
                            },
                            if shift_info.tone==model::ShiftTone::PendingVerification{amber()}else{white()},
                        ),
                    ];
                    let btn_gap=ROW_ACTION_GAP;
                    let btn_s=ROW_ACTION_BTN;
                    let group_w=btn_s*(ROW_ACTION_COUNT as f32)+btn_gap*((ROW_ACTION_COUNT-1) as f32);
                    let start_x=action_col_left+((action_col_w-group_w)*0.5).max(ROW_ACTION_PAD_X);
                    let mut icon_interacted=false;
                    for (slot,(act_id,tag,icon_kind,enabled,tip,active_fg)) in act_defs.iter().enumerate(){
                        let bx=start_x+(slot as f32)*(btn_s+btn_gap);
                        let brect=egui::Rect::from_center_size(egui::pos2(bx+btn_s*0.5,cy),egui::vec2(btn_s,btn_s));
                        #[cfg(test)] {self.test_rects.insert(format!("row_act:{serial_display}:{tag}"),brect);}
                        let bresp=ui.interact(brect,ui.id().with(("pda-row-act",id.as_str(),*tag)),Sense::click());
                        let is_blink_btn=*act_id==RowActionId::Notice&&notice_blinking;
                        let bfill=if is_blink_btn&&blink_phase_on{status_background(amber())}else if *enabled&&bresp.hovered(){ui_header()}else if *enabled{bg()}else{panel()};
                        let bstroke=if is_blink_btn&&blink_phase_on{amber()}else if *enabled&&bresp.hovered(){accent()}else{border()};
                        let fg=if *enabled{*active_fg}else{ui_muted()};
                        let bp=ui.painter().with_clip_rect(response.rect);
                        bp.rect_filled(brect,4.0,bfill);
                        bp.rect_stroke(brect,4.0,Stroke::new(if is_blink_btn&&blink_phase_on{1.3_f32}else{0.8_f32},bstroke),egui::StrokeKind::Inside);
                        draw_icon(&bp,brect.center(),icon_kind,fg);
                        let bresp=bresp.on_hover_text(tip);
                        if bresp.clicked(){
                            icon_interacted=true;
                            if *act_id==RowActionId::Notice&&*enabled{
                                notice_click_event=Some((row_dk.clone(),row_sess_gen,notice_summary.clone(),notice_blinking,r.clone()));
                            }else if *enabled&&deferred_row_action.is_none(){
                                deferred_row_action=Some((*act_id,row_dk.clone(),row_sess_gen,r.clone()));
                            }
                        }
                    }

                    let in_action_col=icon_interacted||response.interact_pointer_pos().is_some_and(|p|p.x>=action_col_left);
                    if !in_action_col&&response.double_clicked()&&!checkbox_hit(&response){
                        if row_pending&&number(r,"delete_pending")!=1{
                            self.open_approval(&id);
                        }else{
                            self.detail_target=Some(id.clone());
                        }
                    }else if !in_action_col&&response.clicked(){
                        if checkbox_hit(&response){
                            if checked{self.selected.remove(&id);}else{self.selected.insert(id.clone());}
                            self.focused_device=None;
                        }else if self.selected.is_empty(){
                            // Single selection when no checkboxes are ticked
                            self.focused_device=Some(id.clone());
                        }
                        // When checkboxes ARE ticked, clicking another row does NOT silently wipe `self.selected`!
                        self.app_selected.clear();self.focused_app=None;self.maintenance_proof.zeroize();self.confirm=None;self.rebuild_apps();
                    }
                }
            });
            }
            });
            // PACK8 G4 §2: Process notice icon single/double-click discrimination & shared repaint
            if let Some((ndk,nsg,nsum,nblink,nrow))=notice_click_event{
                let now_inst=Instant::now();
                let is_second_click=self.pending_notice_click.as_ref().is_some_and(|p|{
                    p.device_key==ndk&&p.session_gen==nsg&&now_inst<p.deadline
                });
                if is_second_click{
                    self.pending_notice_click=None;
                    if nblink{
                        let _=self.notice_blink.mute_current_unread(&ndk,&nsum,at);
                    }
                }else if nblink{
                    self.pending_notice_click=Some(PendingNoticeClick{
                        device_key:ndk,
                        session_gen:nsg,
                        page:self.page,
                        deadline:now_inst+Duration::from_millis(NOTICE_DBLCLICK_WINDOW_MS),
                    });
                    ui.ctx().request_repaint_after(Duration::from_millis(NOTICE_DBLCLICK_WINDOW_MS+5));
                }else if deferred_row_action.is_none(){
                    deferred_row_action=Some((RowActionId::Notice,ndk,nsg,nrow));
                }
            }
            if let Some(pending_nc)=self.pending_notice_click.clone(){
                let valid_ctx=!self.locked&&self.online&&self.page==pending_nc.page
                    &&pending_nc.session_gen==self.cmd_queue.session_gen()
                    &&!self.any_row_action_dialog_open();
                let target_row=self.rows.iter().find(|row|string(row,"device_key")==pending_nc.device_key).cloned();
                if !valid_ctx||target_row.is_none(){
                    self.pending_notice_click=None;
                }else if Instant::now()>=pending_nc.deadline{
                    self.pending_notice_click=None;
                    if let Some(row)=target_row{
                        self.open_notice_for_rows(&[&row]);
                    }
                }else{
                    let rem=pending_nc.deadline.saturating_duration_since(Instant::now());
                    ui.ctx().request_repaint_after(rem.max(Duration::from_millis(16)));
                }
            }
            if any_notice_blinking&&!self.hidden&&!self.locked{
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
            if let Some((act_id,target_dk,act_sess_gen,target_row))=deferred_row_action{
                // Re-verify target device_key and session generation before executing action
                let fresh_row=self.rows.iter().find(|row|string(row,"device_key")==target_dk).cloned();
                if act_sess_gen==self.cmd_queue.session_gen(){
                    match act_id{
                        RowActionId::Locate=>{
                            let Some(row)=fresh_row else{
                                self.status="PDA đích không còn trong danh sách — đã hủy thao tác Định vị.".into();
                                return;
                            };
                            let lst=string(&row,"locate_status");
                            let srv_loc=self.stats.as_ref().and_then(|s|s.get("locate_v1")).and_then(Value::as_bool)==Some(true);
                            let dev_loc=row.get("locate_supported").and_then(Value::as_bool)==Some(true);
                            if !self.service_ready()||self.barrier_busy()||self.target_busy(&target_dk)||!srv_loc||!dev_loc{
                                self.status=self.service_block_reason().into();
                            }else if lst=="RINGING"||lst=="PENDING_DELIVERY"{
                                self.send(Cmd::LocateStop(vec![target_dk]));
                            }else if !self.any_row_action_dialog_open(){
                                let ser=string(&row,"serial").to_owned();
                                let serial_disp=if ser.is_empty(){target_dk.clone()}else{ser};
                                self.locate_confirm=Some(LocateConfirmState{
                                    device_key:target_dk,
                                    serial:serial_disp,
                                    session_gen:act_sess_gen,
                                    expected_locate_status:normalize_locate_status(lst).to_owned(),
                                    opened_this_frame:true,
                                });
                            }
                        }
                        other=>{
                            if let Some(row)=fresh_row.or(Some(target_row)){
                                match other{
                                    RowActionId::LockUnlock=>{self.open_lock_unlock_for_rows(&[&row],at);}
                                    RowActionId::Notice=>{self.open_notice_for_rows(&[&row]);}
                                    RowActionId::OfflineOtp=>{self.open_offline_otp_for_row(&row);}
                                    RowActionId::ExitMnv=>{self.open_exit_mnv_for_rows(&[&row],at);}
                                    RowActionId::ShiftChange=>{self.open_shift_change_for_rows(&[&row]);}
                                    RowActionId::Locate=>unreachable!(),
                                }
                            }
                        }
                    }
                }
            }
        });
    }
    fn apps_panel(&mut self,ui:&mut egui::Ui,h:f32){
        card(panel()).show(ui,|ui|{
            ui.spacing_mut().item_spacing.x=6.0;
            ui.set_min_height(h+76.0);
            // Panel Header: Reserve `Bật/Tắt hàng loạt` button first on row 1 so it NEVER overlaps title or summary.
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(),ROW_H1),Layout::right_to_left(Align::Center),|ui|{
                let batch_ready=self.service_ready()&&!self.barrier_busy()&&!self.rows.is_empty();
                let batch_btn=egui::Button::new(T::new("Bật/Tắt hàng loạt").size(12.5).color(if batch_ready{C::WHITE}else{ui_muted()}))
                    .fill(if batch_ready{purple()}else{ui_header()})
                    .stroke(Stroke::new(1.0,if batch_ready{purple()}else{border()}))
                    .corner_radius(6)
                    .min_size(egui::vec2(0.0,26.0));
                let batch_resp=ui.add_enabled(batch_ready,batch_btn);
                #[cfg(test)]
                self.test_rects.insert("apps:batch_btn".into(),batch_resp.rect);
                if batch_resp.clicked(){
                    self.policy_batch_open=true;
                    self.policy_batch_scope=if self.selected.is_empty()&&self.focused_device.is_none(){BatchPolicyScope::AllPda}else{BatchPolicyScope::SelectedList};
                    self.policy_batch_session=None;
                    self.policy_batch_error.clear();
                }
                ui.with_layout(Layout::left_to_right(Align::Center),|ui|{
                    let tr=ui.label(T::new("ỨNG DỤNG TRÊN PDA").size(14.0).strong().color(white()));
                    #[cfg(test)]
                    self.test_rects.insert("apps:title".into(),tr.rect);
                });
            });
            // Dedicated compact policy summary row below header (never obscured by batch button at any resolution)
            let rows=self.view_rows();
            let count=rows.iter().filter(|r|!pending(r)&&!model::is_unenrolled_asset(r)).count();
            let applied=rows.iter().filter(|r|!pending(r)&&!model::is_unenrolled_asset(r)&&self.revision>=0&&r.get("policy_applied_rev").and_then(Value::as_i64).unwrap_or(-1)>=self.revision).count();
            let (all_applied,summary)=app_policy_summary(rows.len(),applied,count);
            let sum_resp=ui.add(egui::Label::new(T::new(summary).size(11.5).strong().color(if all_applied{green()}else{ui_muted()})).wrap());
            #[cfg(test)]
            self.test_rects.insert("apps:summary".into(),sum_resp.rect);
            // App search bar
            ui.allocate_ui_with_layout(Vec2::new(ui.available_width(),ROW_H2),Layout::left_to_right(Align::Center),|ui|{
                let width=(ui.available_width()-104.0).max(60.0);
                ui.add_sized([width,26.0],egui::TextEdit::singleline(&mut self.app_search).vertical_align(Align::Center).hint_text("Tìm ứng dụng / package…"));
                if ui.checkbox(&mut self.common_only,"App chung").changed(){self.rebuild_apps();}
            });
            ui.add_space(2.0);ui.spacing_mut().item_spacing.y=0.0;
            // Exact 4 columns: Checkbox | Tên ứng dụng | Package | Quyền
            let names=["Tên ứng dụng","Package","Quyền"];
            let labels:Vec<_>=names.iter().enumerate().map(|(i,v)|sort_label(v,i,self.app_sort)).collect();
            let mut widths=self.app_cols.clone();
            let cols:Vec<_>=widths.iter().zip(&labels).map(|(w,l)|(*w,l.as_str(),ui_muted())).collect();
            let query=self.app_search.trim().to_lowercase();
            let visible:Vec<usize>=(0..self.apps.len()).filter(|i|query.is_empty()||self.apps[*i].label.to_lowercase().contains(&query)||self.apps[*i].key.0.to_lowercase().contains(&query)).collect();
            let sel_count=visible.iter().filter(|i|self.app_selected.contains(&self.apps[**i].key)).count();
            let all=!visible.is_empty()&&sel_count==visible.len();
            let header=table_line(ui,&cols,false,true,Some(all),None);header_partial(ui,&header,sel_count>0&&!all);
            if resize_cols(ui,&header,&mut widths,"app-col",&ui_prefs::DEFAULT_APP){self.app_cols=widths.clone();}
            if header.clicked()&&checkbox_hit(&header){
                if all{for i in &visible{self.app_selected.remove(&self.apps[*i].key);}}
                else{self.app_selected.extend(visible.iter().map(|i|self.apps[*i].key.clone()));}
            }else if header.clicked(){
                if let Some(col)=header_column(&header,&widths){
                    self.app_sort=(col,if self.app_sort.0==col{!self.app_sort.1}else{true});
                }
            }
            let mut indices=visible;
            let key=|a:&AppRow|match self.app_sort.0{0=>a.label.to_lowercase(),1=>a.key.0.to_lowercase(),_=>self.draft_state(a).0};
            indices.sort_by(|i,j|{let ord=key(&self.apps[*i]).cmp(&key(&self.apps[*j])).then_with(||self.apps[*i].key.cmp(&self.apps[*j].key));if self.app_sort.1{ord}else{ord.reverse()}});
            let len=indices.len();
            // M8: Reserve dedicated footer region at bottom of panel so the app table never obscures the last row.
            let footer_h=44.0_f32;
            let table_h=(ui.available_height()-footer_h-8.0).max(60.0).min((h+24.0).max(60.0));
            egui::ScrollArea::vertical().id_salt("apps-scroll").max_height(table_h).auto_shrink([false,false]).show_rows(ui,30.0,len,|ui,range|{
                for i in range{
                    let a=self.apps[indices[i]].clone();let selected=self.app_selected.contains(&a.key);
                    let protected=v2_contract::is_protected_package(&a.key.0);
                    let (s_raw,c)=self.draft_state(&a);
                    let s=if protected{format!("{s_raw} • Bảo vệ")}else{s_raw};
                    let cols=[(widths[0],a.label.as_str(),white()),(widths[1],a.key.0.as_str(),ui_muted()),(widths[2],s.as_str(),c)];
                    let tip_tail=if protected{"Ứng dụng hệ thống được bảo vệ — khóa cứng, không thể tắt hoặc chặn"}else if a.editable(){"Nhấp đúp để đổi trạng thái (chưa lưu)"}else{"Không đủ ứng dụng hoặc chưa có quyền xác nhận; chỉ xem"};
                    let response=table_line(ui,&cols,self.focused_app.as_ref()==Some(&a.key),false,Some(selected),Some(c)).on_hover_text(format!("{}\n{}\n{}\n{}",a.label,a.key.0,s,tip_tail));
                    if response.double_clicked()&&!checkbox_hit(&response)&&a.editable()&&self.can_stage(){
                        let allow=a.state(&self.drafts)!=AppState::On;
                        self.stage_app(&a,allow);self.focused_app=Some(a.key.clone());
                    }else if response.clicked(){
                        if checkbox_hit(&response){if selected{self.app_selected.remove(&a.key);}else{self.app_selected.insert(a.key.clone());}}
                        else{if self.focused_app.as_ref()!=Some(&a.key){self.global_scope=false;self.policy_preview=None;}self.focused_app=Some(a.key.clone());}
                    }
                }
            });
            ui.add_space(4.0);
            ui.separator();
            egui::Frame::new().fill(panel()).inner_margin(egui::Margin::symmetric(2,4)).show(ui,|ui|{
                ui.horizontal_wrapped(|ui|{
                    ui.label(bold_text(format!("Chờ lưu: {}",self.drafts.len())).size(12.5).color(if self.drafts.is_empty(){ui_muted()}else{accent()}));
                    if self.draft_rev.is_some_and(|r|r!=self.revision){
                        ui.label(T::new("Chính sách đã đổi; Hủy rồi chọn lại để tránh ghi đè.").size(11.5).color(amber()));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                        if button(ui,"Lưu thay đổi",self.can_stage()&&!self.drafts.is_empty(),true){self.save();}
                        if button(ui,"Hủy",!self.barrier_busy()&&!self.drafts.is_empty(),false){self.drafts.clear();self.draft_rev=None;}
                    });
                });
            });
        });
    }
    fn administration_panel(&mut self,ui:&mut egui::Ui){
        let at=now();
        let owner=self.service_ready()&&!self.busy&&!self.review&&self.user.trim().eq_ignore_ascii_case("tamnv2");
        card(panel()).show(ui,|ui|{
            title(ui,"QUẢN TRỊ PDA");
            self.filter(ui);
            muted(ui,"Chọn thiết bị để xem dữ liệu kỹ thuật hoặc gửi tác vụ quản trị.");
            ui.horizontal_wrapped(|ui|{
                let targets=self.selected_rows().iter().filter(|r|!pending(r)).count();
                muted(ui,format!("Đã chọn {targets} PDA"));
                if REMOTE_APK_UI_ENABLED&&button(ui,"Cài / cập nhật APK",owner&&targets>0&&targets==self.selected.len()&&self.drafts.is_empty(),false){
                    if !self.apk_panel.attempted{
                        let chosen:Vec<(String,String)>=self.selected_rows().iter().filter(|r|!pending(r)).map(|r|(string(r,"device_key").to_owned(),string(r,"serial").to_owned())).collect();
                        self.apk_panel.targets=chosen.iter().map(|(key,_)|key.clone()).collect();
                        self.apk_panel.target_labels=chosen.into_iter().map(|(_,serial)|serial).collect();
                        self.apk_panel.remove=None;
                    }
                    self.apk_panel.open=true;
                }
                if button(ui,"Bỏ chọn",!self.selected.is_empty(),false){self.selected.clear();self.focused_device=None;self.rebuild_apps();}
                if button(ui,"Tài sản nhập tay",self.service_ready()&&!self.barrier_busy(),false){self.manual_open=true;self.manual_error.clear();self.send(Cmd::ManualAssets);}
                if button(ui,"Nhật ký quản trị",self.service_ready()&&!self.barrier_busy(),false){self.audit_open=true;self.send(Cmd::AuditList);}
            });
            let rows:Vec<Value>=self.visible().iter().map(|i|self.rows[*i].clone()).collect();
            let mut focus=None;
            egui::ScrollArea::vertical().id_salt("admin-devices").max_height(230.0).show(ui,|ui|{
                for r in &rows{
                    if pending(r){continue;}
                    let id=identity(r);
                    let mut checked=self.selected.contains(&id);
                    let (connection,color,_)=telemetry_contact(r,at,self.online);
                    let (battery,bc)=telemetry_battery(r,connection=="Online");
                    ui.horizontal(|ui|{
                        if ui.checkbox(&mut checked,"").changed(){if checked{self.selected.insert(id.clone());}else{self.selected.remove(&id);}}
                        if ui.selectable_label(self.focused_device.as_ref()==Some(&id),string(r,"serial")).clicked(){focus=Some(id.clone());}
                        ui.label(string(r,"model"));
                        ui.label(T::new(device_status(r,at).1).color(device_status(r,at).2));
                        ui.label(T::new(connection).color(color));ui.label(T::new(battery).color(bc));
                    });
                }
            });
            if let Some(id)=focus{self.focused_device=Some(id);}
            ui.separator();
            if let Some(r)=self.one().filter(|r|!pending(r)){
                let key=string(&r,"device_key").to_owned();
                title(ui,string(&r,"serial"));
                let (connection,c,age)=telemetry_contact(&r,at,self.online);
                let (battery,bc)=telemetry_battery(&r,connection=="Online");
                ui.label(format!("Model: {}  |  MNV: {}",string(&r,"model"),string(&r,"employee")));
                ui.horizontal(|ui|{ui.label(T::new(connection).color(c));ui.label(T::new(battery).color(bc));});
                if age>=0{muted(ui,format!("Liên lạc xác nhận gần nhất: {} phút trước",age/60_000));}
                ui.label(format!("Số APP ghi nhận: {}",r.get("apps").and_then(Value::as_array).map_or(0,Vec::len)));
                if REMOTE_APK_UI_ENABLED{
                if let Some(apps)=r.get("apps").and_then(Value::as_array){
                    egui::CollapsingHeader::new("Gỡ APP từ xa • OWNER").id_salt("remove-apps").show(ui,|ui|{
                        muted(ui,"Chỉ gỡ đúng package, version và chữ ký trên PDA này; dữ liệu của APP có thể mất. PDA phải rảnh khi thực thi.");
                        egui::ScrollArea::vertical().id_salt("remove-app-list").max_height(180.0).show(ui,|ui|{
                            for app in apps{
                                let pkg=string(app,"package_name");
                                let cert=string(app,"cert_hash");
                                let version=app["version_code"].as_u64().unwrap_or(0);
                                let allowed=owner&&!self.apk_panel.attempted&&self.drafts.is_empty()&&!repair_blocks_availability(&r)&&version>0&&cert.len()==64&&pkg!="vn.supra.pdalauncher"&&!pkg.starts_with("com.android.")&&!pkg.starts_with("com.google.android.");
                                ui.horizontal(|ui|{
                                    ui.label(format!("{} • v{}",pkg,version));
                                    if button(ui,"Gỡ",allowed,false){
                                        self.apk_panel.targets=vec![key.clone()];
                                        self.apk_panel.target_labels=vec![string(&r,"serial").to_owned()];
                                        self.apk_panel.remove=Some((pkg.to_owned(),version,cert.to_owned()));
                                        self.apk_panel.manifest=None;self.apk_panel.result=None;self.apk_panel.proof.zeroize();self.apk_panel.open=true;
                                    }
                                });
                            }
                        });
                    });
                }
                }
                if let Some(repair)=r.get("repair_v2"){
                    let phase=string(repair,"phase");let status=string(repair,"status");
                    let label=match (phase,status){("REQUESTED",_)=>"Chờ PDA nhận lệnh",(_,"REVOKE_PASS")=>"Đã thu hồi Owner / xác minh HOME",(_,"REVOKE_PARTIAL")=>"Bàn giao chưa hoàn tất",("CLAIMED",_)=>"Đang bàn giao",("CANCELLED",_)=>"Đã hủy yêu cầu",("REENROLLED",_)=>"Đã setup lại",_=>"Chưa xác nhận"};
                    ui.label(format!("Lệnh bàn giao: {label}"));muted(ui,"Đây là trạng thái thực thi lệnh, không phải xác nhận kỹ thuật viên đã sửa máy.");
                }
                muted(ui,"Thông tin chưa được thiết bị báo cáo sẽ không được suy đoán.");
                if button(ui,"Quyền Launcher / Thu hồi",owner,false){self.maintenance_target=Some(key);self.confirm=None;self.maintenance_proof.zeroize();}
            }else{muted(ui,"Chọn một PDA để xem chi tiết.");}
        });
    }
    fn main_panels(&mut self,ui:&mut egui::Ui){
        if self.page==Page::Administration{self.administration_panel(ui);return;}
        if self.page==Page::History{self.history_page(ui);return;}
        let width=ui.available_width();
        // A zero-height child leaves ScrollArea with only its minimum viewport.
        // Reserve the remaining dashboard height before constructing the tables.
        let panel_h=ui.available_height().min(ui.ctx().screen_rect().height()).max(100.0);
        let height=(panel_h-92.0).max(72.0);
        if width<950.0{
            self.devices_panel(ui,220.0);ui.add_space(8.0);self.apps_panel(ui,250.0);
        }else{
            let available=(width-6.0).max(660.0);
            let min_right=if width>=1200.0{340.0}else{300.0};
            let left=panel_left_width(available,self.panel_fraction).min(available-min_right);
            let (outer,_)=ui.allocate_exact_size(Vec2::new(width,panel_h),Sense::hover());
            let lrect=egui::Rect::from_min_size(outer.min,Vec2::new(left,panel_h));
            let split_rect=egui::Rect::from_min_size(lrect.right_top(),Vec2::new(6.0,panel_h));
            let rrect=egui::Rect::from_min_max(split_rect.right_top(),outer.max);
            let mut l=ui.new_child(egui::UiBuilder::new().id_salt("fixed-device-panel").max_rect(lrect).layout(Layout::top_down(Align::Min)));
            l.set_clip_rect(lrect.intersect(ui.clip_rect()));l.set_width(lrect.width());self.devices_panel(&mut l,height);
            let split=ui.interact(split_rect,ui.id().with("fixed-split"),Sense::click_and_drag()).on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
            if split.double_clicked(){self.panel_fraction=ui_prefs::DEFAULT_FRACTION;}
            else if split.dragged(){let dx=ui.input(|i|i.pointer.delta().x);self.panel_fraction=panel_left_width(available,(left+dx)/available)/available;}
            ui.painter().line_segment([split_rect.center_top(),split_rect.center_bottom()],Stroke::new(2.0,if split.hovered()||split.dragged(){accent()}else{border()}));
            let mut r=ui.new_child(egui::UiBuilder::new().id_salt("fixed-app-panel").max_rect(rrect).layout(Layout::top_down(Align::Min)));
            r.set_clip_rect(rrect.intersect(ui.clip_rect()));r.set_width(rrect.width());self.apps_panel(&mut r,height);
        }
    }
    fn history_page(&mut self,ui:&mut egui::Ui){
        use chrono::{TimeZone,FixedOffset};
        let tz=FixedOffset::east_opt(7*3600).unwrap();
        let date=|at:i64|tz.timestamp_millis_opt(at).single().map(|v|v.format("%Y-%m-%d").to_string()).unwrap_or_default();
        let timestamp=|at:i64|tz.timestamp_millis_opt(at).single().map(|v|v.format("%d/%m/%Y %H:%M").to_string()).unwrap_or_default();
        let today=date(now());
        let preview=ui_preview_mode();
        card(panel()).show(ui,|ui|{
            let mut export=false;
            ui.horizontal(|ui|{
                ui.add_sized([175.0,28.0],egui::TextEdit::singleline(&mut self.history_query).vertical_align(Align::Center).hint_text("Serial / Mã NV / Họ tên"));
                if button(ui,"Hôm nay",true,false){self.history_from=today.clone();self.history_to=today.clone();}
                if button(ui,"Tất cả ngày",true,false){self.history_from.clear();self.history_to.clear();}
                ui.label("Từ");ui.add_sized([100.0,28.0],egui::TextEdit::singleline(&mut self.history_from).vertical_align(Align::Center).hint_text("YYYY-MM-DD"));
                ui.label("Đến");ui.add_sized([100.0,28.0],egui::TextEdit::singleline(&mut self.history_to).vertical_align(Align::Center).hint_text("YYYY-MM-DD"));
                egui::ComboBox::from_id_salt("history-condition").width(95.0).selected_text(["Tất cả","Không vỡ","Vỡ"][self.history_condition as usize]).show_ui(ui,|ui|{
                    for (i,label) in ["Tất cả","Không vỡ","Vỡ"].iter().enumerate(){ui.selectable_value(&mut self.history_condition,i as u8,*label);}
                });
                if icon_button(ui,"sync","Đồng bộ nhật ký",self.online&&!self.barrier_busy()){self.send(Cmd::RefreshState);}
                let single=!self.history_from.is_empty()&&self.history_from==self.history_to;
                export=button(ui,"Xuất Excel (1 ngày)",!preview&&single&&!self.history.is_empty(),false)|button(ui,"Xuất Excel (Nhiều ngày)",!preview&&!single&&!self.history.is_empty(),false);
            });
            #[cfg(all(debug_assertions,feature="ui-preview"))]
            if preview{
                ui.collapsing("Mô phỏng trạng thái nhật ký",|ui|ui.horizontal_wrapped(|ui|{
                    if button(ui,"Dữ liệu mẫu",true,false){self.history=preview_history_rows();self.status="PREVIEW • nhật ký tổng hợp".into();}
                    if button(ui,"Rỗng",true,false){self.history.clear();self.status="PREVIEW_EMPTY".into();}
                    if button(ui,"Đang tải",true,false){self.history.clear();self.status="PREVIEW_LOADING".into();}
                    if button(ui,"Lỗi mẫu",true,false){self.history.clear();self.status="PREVIEW_ERROR".into();}
                }));
            }
            let q=self.history_query.trim().to_lowercase();let at=now();
            let mut rows=self.history.iter().filter(|r|{
                let d=date(number(r,"borrowed_at"));
                let condition=match r["broken"].as_bool(){Some(false)=>1,Some(true)=>2,None=>0};
                (q.is_empty()||["serial","employee","name"].iter().any(|k|string(r,k).to_lowercase().contains(&q)))&&
                (self.history_from.is_empty()||d>=self.history_from)&&(self.history_to.is_empty()||d<=self.history_to)&&
                (self.history_condition==0||self.history_condition==condition)
            }).cloned().collect::<Vec<_>>();
            let fields=["serial","employee","name","contractor","borrowed_at","returned_at","returned_by","","broken"];
            let sort=self.history_sort;
            let elapsed=|r:&Value|r["returned_at"].as_i64().unwrap_or(at).saturating_sub(number(r,"borrowed_at")).max(0);
            rows.sort_by(|a,b|{
                let key=fields[sort.0];let ord=match sort.0{4|5=>number(a,key).cmp(&number(b,key)),7=>elapsed(a).cmp(&elapsed(b)),8=>a["broken"].as_bool().cmp(&b["broken"].as_bool()),_=>string(a,key).to_lowercase().cmp(&string(b,key).to_lowercase())};
                let ord=if sort.1{ord}else{ord.reverse()};
                date(number(b,"borrowed_at")).cmp(&date(number(a,"borrowed_at"))).then(ord)
            });
            let names=["Serial PDA","Mã NV","Họ và tên","NCC","Thời điểm nhập MNV","Thời điểm trả PDA","PDA trả bởi","Thời gian giữ","Tình trạng máy"];
            let cells=|r:&Value|{
                let ret_by=if r["returned_at"].as_i64().is_some(){string(r,"returned_by").to_owned()}else{String::new()};
                [string(r,"serial").to_owned(),string(r,"employee").to_owned(),string(r,"name").to_owned(),string(r,"contractor").to_owned(),timestamp(number(r,"borrowed_at")),r["returned_at"].as_i64().map(timestamp).unwrap_or_else(||"Chưa trả".into()),ret_by,format!("{}g {}p",elapsed(r)/3_600_000,(elapsed(r)/60_000)%60),model::condition_text(r).into()]
            };
            if export&&!rows.is_empty(){
                    let values=rows.iter().map(|r|cells(r)).collect::<Vec<_>>();
                    let path=std::env::var_os("USERPROFILE").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir).join("Documents").join(format!("SUPRA-PDA-Nhat-ky-{at}.xlsx"));
                    let result=(||->Result<(),String>{
                        let mut book=rust_xlsxwriter::Workbook::new();let sheet=book.add_worksheet();
                        for (j,name) in names.iter().enumerate(){sheet.write_string(0,j as u16,*name).map_err(|e|e.to_string())?;}
                        for (i,row) in values.iter().enumerate(){for (j,value) in row.iter().enumerate(){sheet.write_string((i+1) as u32,j as u16,value.as_str()).map_err(|e|e.to_string())?;}}
                        book.save(&path).map_err(|e|e.to_string())
                    })();
                    match result{Ok(())=>{self.status=format!("Đã xuất {}",path.display());self.export_result=Some(path);},Err(e)=>{self.status=format!("Xuất Excel lỗi: {e}");self.export_result=None;}}
                }
            ui.separator();
            let labels=names.iter().enumerate().map(|(i,n)|sort_label(n,i,self.history_sort)).collect::<Vec<_>>();
            let widths=[0.13,0.08,0.14,0.08,0.13,0.13,0.13,0.09,0.09];
            let header=widths.iter().zip(&labels).map(|(w,l)|(*w,l.as_str(),ui_muted())).collect::<Vec<_>>();
            // 2A: Local item_spacing.y = 0 for seamless 30pt history table rows with crisp thin dividers.
            ui.scope(|ui|{
                ui.spacing_mut().item_spacing.y=0.0;
                let response=history_table_line(ui,&header,false,true);
                if response.clicked(){if let Some(pos)=response.interact_pointer_pos(){let x=(pos.x-response.rect.left())/response.rect.width();let mut edge=0.;for (i,w) in widths.iter().enumerate(){edge+=w;if x<=edge{self.history_sort=(i,if sort.0==i{!sort.1}else{true});break;}}}}
                #[cfg(all(debug_assertions,feature="ui-preview"))]
                if preview&&rows.is_empty(){
                    ui.add_space(6.0);
                    ui.horizontal(|ui|match self.status.as_str(){
                        "PREVIEW_LOADING"=>{ui.spinner();ui.label("Đang tải nhật ký mẫu… (không có yêu cầu mạng)");},
                        "PREVIEW_ERROR"=>{ui.colored_label(red(),"Lỗi mô phỏng: chưa tải được nhật ký mẫu.");ui.label("Chọn “Dữ liệu mẫu” để khôi phục.");},
                        _=>{muted(ui,"Không có dòng nhật ký trong trạng thái mẫu hiện tại.");}
                    });
                }
                egui::ScrollArea::vertical().auto_shrink([false,false]).show(ui,|ui|{
                    ui.spacing_mut().item_spacing.y=0.0;
                    let mut prior=String::new();
                    #[cfg(test)]
                    let mut row_rects:Vec<egui::Rect>=Vec::new();
                    for r in &rows{
                        let day=date(number(r,"borrowed_at"));if day!=prior{
                            let (rect,_)=ui.allocate_exact_size(egui::vec2(ui.available_width(),26.0),Sense::hover());
                            ui.painter().rect_filled(rect,0.0,ui_header());
                            ui.painter().line_segment([rect.left_bottom(),rect.right_bottom()],Stroke::new(0.75,border()));
                            ui.painter().text(rect.left_center()+egui::vec2(8.0,0.0),egui::Align2::LEFT_CENTER,&day,egui::FontId::new(13.5,bold_family()),white());
                            prior=day;
                        }
                        let values=cells(r);
                        let unreturned=r["returned_at"].as_i64().is_none();
                        let cols=widths.iter().zip(values.iter()).enumerate().map(|(i,(w,v))|{
                            let col=if i==5&&unreturned{
                                amber()
                            }else if i==8{
                                match r["broken"].as_bool(){
                                    Some(true)=>red(),
                                    Some(false)=>ui_muted(),
                                    None=>ui_muted(),
                                }
                            }else{white()};
                            (*w,v.as_str(),col)
                        }).collect::<Vec<_>>();
                        let rr=history_table_line(ui,&cols,false,false)
                            .on_hover_text(values.join("  |  "));
                        #[cfg(test)]
                        row_rects.push(rr.rect);
                        let _=rr;
                    }
                    #[cfg(test)]
                    ui.ctx().data_mut(|d|d.insert_temp(egui::Id::new("test-history-row-rects"),row_rects));
                });
            });
        });
    }
    fn ota_check(&mut self,ctx:&egui::Context){
        if self.review||self.ota_rx.is_some()||self.ota_staged.is_some(){return}
        self.ota_checked=Some(Instant::now());self.ota_status="Đang kiểm tra bản phát hành chính thức…".into();
        let (tx,rx)=mpsc::channel();self.ota_rx=Some(rx);let ctx=ctx.clone();
        thread::spawn(move||{let _=tx.send(OtaEvent::Checked(supra_pda_manager_core::manager_ota::check()));ctx.request_repaint();});
    }
    fn ota_poll(&mut self){
        let event=self.ota_rx.as_ref().map(|rx|rx.try_recv());
        match event{
            Some(Ok(OtaEvent::Checked(Ok(v))))=>{self.ota_candidate=v;self.ota_status=if self.ota_candidate.is_some(){"Có bản cập nhật chính thức".into()}else{"Đang dùng phiên bản mới nhất".into()};self.ota_rx=None;}
            Some(Ok(OtaEvent::Downloaded(Ok(p))))=>{self.ota_staged=Some(p);self.ota_status="Đã xác minh SHA-256 và self-test; sẵn sàng cập nhật".into();self.ota_rx=None;}
            Some(Ok(OtaEvent::Checked(Err(e))|OtaEvent::Downloaded(Err(e))))=>{self.ota_status=format!("OTA chưa hoàn tất: {e}");self.ota_rx=None;}
            Some(Err(mpsc::TryRecvError::Disconnected))=>{self.ota_status="Luồng OTA kết thúc bất thường".into();self.ota_rx=None;}
            _=>{}
        }
    }
    fn ota_ui(&mut self,ui:&mut egui::Ui,ctx:&egui::Context){
        if self.review{return}
        ui.label(&self.ota_status);
        let ready=self.ota_rx.is_none()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&!self.apk_panel.open;
        ui.horizontal_wrapped(|ui|{
            if ui.add_enabled(self.ota_rx.is_none()&&self.ota_staged.is_none(),egui::Button::new("Kiểm tra cập nhật")).clicked(){self.ota_check(ctx);}
            if let Some(v)=self.ota_candidate.clone(){
                if self.ota_staged.is_none(){
                    if ui.add_enabled(ready,egui::Button::new(format!("Tải v{}",v.version))).clicked(){
                        let (tx,rx)=mpsc::channel();self.ota_rx=Some(rx);self.ota_status=format!("Đang tải và xác minh v{}…",v.version);
                        let ctx=ctx.clone();thread::spawn(move||{let _=tx.send(OtaEvent::Downloaded(supra_pda_manager_core::manager_ota::download(&v)));ctx.request_repaint();});
                    }
                }else if ui.add_enabled(ready,egui::Button::new("Cập nhật và khởi động lại")).clicked(){
                    if let Some(p)=&self.ota_staged{match supra_pda_manager_core::manager_ota::start_apply(p,&v){
                        Ok(())=>{self.exiting=true;if let Some(tx)=&self.tx{let _=tx.send(Cmd::Exit);}ctx.send_viewport_cmd(egui::ViewportCommand::Close);}
                        Err(e)=>self.ota_status=e,
                    }}
                }
            }
        });
        if self.ota_rx.is_some(){ui.spinner();}
    }
    fn maintenance_page(&mut self,ui:&mut egui::Ui,ctx:&egui::Context,target:&str){
        card(panel()).show(ui,|ui|{
            if let Some(r)=self.rows.iter().find(|r|!pending(r)&&string(r,"device_key")==target).cloned(){
                title(ui,"QUẢN LÝ PDA");
                let device=string(&r,"device_key").to_owned();
                let serial=string(&r,"serial").to_owned();
                let model=string(&r,"model").to_owned();
                let idle=string(&r,"session").is_empty()&&number(&r,"return_pending")==0&&string(&r,"conflict_session").is_empty();
                ui.label(format!("Serial: {serial}  •  Model: {model}"));
                ui.label(T::new(if idle{"Đã trả theo dữ liệu Manager; service sẽ kiểm tra lại"}else{"Còn phiên mượn / trả / xung đột: không được thu hồi"}).color(if idle{green()}else{amber()}));
                muted(ui,"Chỉ OWNER tamnv2. Không gỡ APK, không reset và không xóa registry. Lệnh chờ vô thời hạn. PDA sẽ xử lý khi kết nối lại, còn Device Owner và có HOME hệ thống khả dụng.");
                let can=self.service_ready()&&!self.busy&&self.user.trim().eq_ignore_ascii_case("tamnv2")&&idle&&self.drafts.is_empty();
                title(ui,"BÀN GIAO SỬA CHỮA");
                if let Some(repair)=r.get("repair_v2").filter(|m|string(m,"phase")=="REQUESTED"){
                    let id=string(repair,"request_id").to_owned();
                    muted(ui,"Đang chờ nhận lệnh. Có thể thu hồi trước khi PDA bắt đầu thực thi.");
                    ui.horizontal_wrapped(|ui|{
                        if button(ui,"Gửi OTP Email",can,false){self.send(Cmd::RequestCode("tamnv2".into()));}
                        ui.add_sized([180.0,32.0],egui::TextEdit::singleline(&mut self.maintenance_proof).id(egui::Id::new("otp-maintenance-proof")).vertical_align(Align::Center).hint_text("OTP PDA / OTP EXE (6 số)"));
                        if button(ui,"Hủy lệnh bàn giao",can&&!self.maintenance_proof.is_empty(),false){
                            let proof=Zeroizing::new(std::mem::take(&mut self.maintenance_proof));self.send(Cmd::MaintenanceCancel(device.clone(),id,proof));
                        }
                    });
                }
                if self.confirm.as_ref()==Some(&("owner-maintenance".into(),identity(&r))){
                    ui.label(T::new("Xác nhận chỉ thu hồi quyền của Launcher trên đúng PDA này.").color(amber()));
                    ui.horizontal_wrapped(|ui|{
                        if button(ui,"Gửi OTP Email",can,false){self.send(Cmd::RequestCode("tamnv2".into()));}
                        ui.add_sized([180.0,32.0],egui::TextEdit::singleline(&mut self.maintenance_proof).id(egui::Id::new("otp-maintenance-proof")).vertical_align(Align::Center).hint_text("OTP xác thực lại"));
                        if button(ui,"Xác nhận thu hồi",can&&!self.maintenance_proof.is_empty(),true){
                            let proof=Zeroizing::new(std::mem::take(&mut self.maintenance_proof));
                            self.confirm=None;self.send(Cmd::MaintenanceRequest(device.clone(),serial.clone(),model.clone(),proof));
                        }
                        if button(ui,"Hủy",!self.busy,false){self.confirm=None;self.maintenance_proof.zeroize();}
                    });
                }else if button(ui,"Gửi lệnh bàn giao",can&&!repair_blocks_availability(&r),false){
                    self.confirm=Some(("owner-maintenance".into(),identity(&r)));
                }
                if button(ui,"Kiểm tra kết quả thu hồi",self.service_ready()&&!self.busy&&self.user.trim().eq_ignore_ascii_case("tamnv2"),false){self.send(Cmd::MaintenanceStatus(device.clone()));}
                if let Some(value)=self.maintenance_results.get(&device){
                    let status=string(value,"status");
                    ui.label(T::new(format!("{}  |  {}",status,string(value,"requestId"))).color(if status=="REVOKE_PASS"{green()}else{amber()}));
                    if status=="REVOKE_PASS"{muted(ui,"Đã nhận kết quả thu hồi; giữ nguyên APK. Khi nhận lại PDA cần setup lại.");}
                    if button(ui,"Sao chép kết quả JSON",true,false){
                        ctx.copy_text(serde_json::json!({"requestId":value["requestId"],"status":value["status"],"errorCode":value["errorCode"]}).to_string());
                    }
                    if button(ui,"Sao chép ánh xạ thiết bị",status=="REVOKE_PASS",false){ctx.copy_text(value["target"].to_string());}
                }
                if !string(&r,"conflict_session").is_empty(){
                    let id=identity(&r);
                    if self.confirm.as_ref()==Some(&("conflict".into(),id.clone())){
                        ui.label(T::new("Hủy đúng phiên xung đột trên PDA này?").color(amber()));
                        if button(ui,"Xác nhận xử lý",self.service_ready()&&!self.busy,true){self.confirm=None;self.send(Cmd::ResolveConflict(string(&r,"device_key").into(),string(&r,"conflict_session").into(),number(&r,"state_rev")));}
                        if button(ui,"Hủy",true,false){self.confirm=None;}
                    }else if button(ui,"Xử lý phiên xung đột",self.service_ready()&&!self.busy,false){self.confirm=Some(("conflict".into(),id));}
                }
            }else{muted(ui,"PDA không còn trong danh sách hoặc đang chờ duyệt.");}
        });
    }
    // Approval is bound to the row action and the credential shown on screen,
    // never to the current table focus or checkbox selection.
    fn open_approval(&mut self,id:&str){
        if !self.service_ready()||self.busy{return;}
        if let Some(r)=self.rows.iter().find(|r|(asset_selection_id(r)==id||identity(r)==id)&&pending(r)&&number(r,"delete_pending")!=1){
            let credential=string(r,"credential_hash");
            if !credential.is_empty(){self.approval_broken=model::broken(r);self.approval_damaged=model::damaged(r);self.approval_target=Some((id.to_owned(),credential.to_owned()));}
        }
    }
    fn approval_dialog(&mut self,ctx:&egui::Context){
        let Some((id,credential))=self.approval_target.clone()else{return;};
        let Some(r)=self.rows.iter().find(|r|(asset_selection_id(r)==id||identity(r)==id)&&pending(r)&&number(r,"delete_pending")!=1&&string(r,"credential_hash")==credential).cloned()else{self.approval_target=None;return;};
        let recover=number(&r,"recovery")==1;
        let reapproval=number(&r,"reapproval")==1;
        let approval_ready=!reapproval||number(&r,"reapproval_ack")==1;
        let mut open=true;let mut close=false;
        centered_window(ctx,if recover{"Khôi phục PDA"}else{"Duyệt PDA"},420.0).id(egui::Id::new("device-approval")).open(&mut open).resizable(false).show(ctx,|ui|{
            let clip=ui.clip_rect();
            let actions=ui.vertical(|ui|{
                title(ui,string(&r,"serial"));
                muted(ui,string(&r,"model"));
                ui.label(if reapproval&&!approval_ready{"Chờ PDA nhận yêu cầu xóa đăng ký. Kết nối PDA với mạng."}else if recover{"Đối chiếu mã trên thiết bị trước khi thay khóa kết nối."}else{"Đối chiếu mã trên PDA trước khi xác nhận đăng ký."});
                ui.label(T::new(credential.chars().take(12).collect::<String>().to_uppercase()).monospace().size(22.0).color(amber()));
                ui.horizontal(|ui|{ui.checkbox(&mut self.approval_broken,"Vỡ");ui.checkbox(&mut self.approval_damaged,"Hư hỏng");});
                ui.horizontal(|ui|{
                    if button(ui,if recover{"Xác nhận khôi phục"}else{"Xác nhận duyệt"},self.service_ready()&&!self.busy&&approval_ready,true){
                        self.send(Cmd::Approve(string(&r,"device_key").into(),credential.clone(),recover,number(&r,"reapproval_revision"),self.approval_broken,self.approval_damaged));close=true;
                    }
                    if button(ui,"Hủy",true,false){close=true;}
                });
            }).response;
            #[cfg(test)] {self.approval_bounds=Some((actions.rect,clip));}
            #[cfg(not(test))] let _=(actions,clip);
        });
        if !open||close{self.approval_target=None;}
    }
    fn render(&mut self,ctx:&egui::Context){
        block_otp_copy_cut(ctx);
        #[cfg(test)] {self.approval_bounds=None;}
        self.persist_layout(ctx);
        // Spec §01: locking never stops an already-running ADB Setup job (`OpClass::AdbContinuation`).
        let adb_allowed=(self.online||self.lock_pending)&&!self.review&&(!self.locked||self.adb_panel.busy());
        self.adb_panel.poll_and_authorize(adb_allowed);
        if self.locked{
            if self.offline_otp_open||self.v21_otp_outcome.is_some()||!self.v21_otp_challenge_4.is_empty(){
                self.offline_otp_open=false;
                self.offline_otp_purpose=None;
                self.offline_otp_challenge.clear();
                self.offline_otp_code.zeroize();
                self.v21_otp_challenge_4.zeroize();
                self.v21_otp_outcome=None;
            }
            egui::CentralPanel::default().frame(egui::Frame::default().fill(bg()).inner_margin(8)).show(ctx,|ui|{self.lock_screen(ui,ctx);});
            return;
        }
        if self.online&&!self.review&&!self.locked{
            let cur=now();
            if let Some(nearest)=self.live_screen.values().filter_map(|sp|sp.local_expiry_ms()).filter(|&dl|dl>cur).min(){
                let wait_ms=(nearest.saturating_sub(cur) as u64).saturating_add(50).min(300_050);
                ctx.request_repaint_after(Duration::from_millis(wait_ms));
            }
        }
        egui::CentralPanel::default().frame(egui::Frame::default().fill(bg()).inner_margin(8)).show(ctx,|ui|{
            if self.adb_panel.open{
                if self.locked{self.lock_screen(ui,ctx);return;}
                self.top(ui,ctx);ui.separator();
                if self.locked{self.lock_screen(ui,ctx);return;}
                if self.adb_panel.open{
                    self.adb_panel.handed_over=if self.online&&self.user.eq_ignore_ascii_case("tamnv2"){
                        self.rows.iter().filter(|r|!pending(r)&&string(r,"session").is_empty()&&number(r,"return_pending")==0&&string(r,"conflict_session").is_empty()&&r.get("repair_v2").is_some_and(|m|string(m,"status")=="REVOKE_PASS")).map(|r|string(r,"serial").trim().to_ascii_uppercase()).filter(|s|!s.is_empty()).collect()
                    }else{BTreeSet::new()};
                    self.adb_panel.show_embedded(ui,ctx,self.online&&!self.review&&!self.lock_pending,&self.fleet);
                }
            }else if ui.available_width()<950.0{
                egui::ScrollArea::vertical().id_salt("compact-dashboard").auto_shrink([false,false]).show(ui,|ui|{
                    if self.locked{self.lock_screen(ui,ctx);return;}
                    self.top(ui,ctx);
                    if self.locked{self.lock_screen(ui,ctx);return;}
                    ui.add_space(3.0);
                    self.main_panels(ui);
                });
            }else{
                if self.locked{self.lock_screen(ui,ctx);return;}
                self.top(ui,ctx);
                if self.locked{self.lock_screen(ui,ctx);return;}
                ui.add_space(3.0);
                self.main_panels(ui);
            }
        });
        // Locking also hides Setup CMD and every administrative dialog. The render
        // above returns before this point while locked.
        if self.locked{return;}
        if let Some((key,serial,revision))=self.condition_target.clone(){
            let mut open=true;let mut close=false;
            centered_window(ctx,"Sửa tình trạng máy",360.0).open(&mut open).show(ctx,|ui|{
                ui.label(&serial);
                ui.horizontal(|ui|{ui.checkbox(&mut self.condition_broken,"Vỡ");ui.checkbox(&mut self.condition_damaged,"Hư hỏng");});
                ui.add(egui::TextEdit::singleline(&mut self.condition_proof).id(egui::Id::new("otp-condition-proof")).vertical_align(Align::Center).hint_text("OTP đăng nhập (6 số)"));
                ui.horizontal(|ui|{
                    if button(ui,"Lưu",self.service_ready()&&!self.busy&&self.condition_proof.len()==6,true){
                        let proof=Zeroizing::new(std::mem::take(&mut self.condition_proof));
                        self.send(Cmd::Condition(key.clone(),serial.clone(),revision,self.condition_broken,self.condition_damaged,proof));close=true;
                    }
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if !open||close||!self.online{self.condition_proof.zeroize();self.condition_target=None;}
        }
        if let Some(menu_id)=self.admin_menu.clone(){
            let mut open=true;let mut close=false;
            centered_window(ctx,"Quản trị PDA",360.0).open(&mut open).show(ctx,|ui|{
                let row=self.rows.iter().find(|r|identity(r)==menu_id).cloned();
                let Some(r)=row else{close=true;return;};
                let key=string(&r,"device_key").to_owned();let serial=string(&r,"serial").to_owned();let revision=number(&r,"state_rev");
                let is_manual=model::manual_asset_only(&r);
                let locked=model::row_timed_lock_active(&r,now());
                let can_reapprove=!is_manual&&self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&!locked&&string(&r,"session").is_empty()&&number(&r,"return_pending")==0&&string(&r,"conflict_session").is_empty()&&r.get("reapproval_supported").and_then(Value::as_bool)==Some(true);
                let can_delete=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&self.user.trim().eq_ignore_ascii_case("tamnv2");
                ui.label(bold_text(&serial).color(white()));
                let has_loan=!is_manual&&!string(&r,"session").is_empty();
                if button(ui,"Cập nhật tài sản",self.service_ready()&&!self.barrier_busy(),true){
                    self.open_asset_dialog(AssetUpdateDialogState::from_row(&r));
                    close=true;
                }
                // L10: Permanent security lock removed from operational admin menu.
                if !is_manual&&button(ui,"Mở khóa thiết bị",self.service_ready()&&!self.busy,false){self.send(Cmd::V2Unlock(vec![key.clone()]));close=true;}
                if !is_manual&&button(ui,"Thu hồi phiên mượn",self.service_ready()&&!self.busy&&has_loan,false){
                    self.recall_targets=Self::return_item(&r).into_iter().collect();
                    self.recall_preview_targets=model::collect_force_return_target(&r,now()).into_iter().collect();
                    self.recall_session_gen=self.cmd_queue.session_gen();
                    self.recall_mode_immediate=self.server_supports_immediate_force_return;
                    self.recall_immediate_confirm=false;
                    self.recall_batch_id=format!("frb-{}",uuid::Uuid::new_v4().simple());
                    self.recall_reason.clear();
                    close=true;
                }
                if !is_manual&&button(ui,"Chuyển máy cưỡng chế",self.service_ready()&&!self.busy&&has_loan,false){self.reassign_from=Some((key.clone(),serial.clone(),revision));self.reassign_to.clear();self.reassign_reason.clear();close=true;}
                if !is_manual&&button(ui,"Cập nhật tình trạng máy (xác nhận OTP)",self.service_ready()&&!self.busy,false){
                    self.v2_cond_target=Some((key.clone(),serial.clone(),revision));
                    self.v2_cond_state=model::condition_state(&r).and_then(Condition::parse).unwrap_or(Condition::Intact);
                    self.v2_cond_code.zeroize();close=true;
                }
                if !is_manual&&button(ui,"Cấp mã mở khóa ngoại tuyến",self.online||self.authenticated,false){
                    self.offline_otp_open=true;
                    self.offline_otp_device=key.clone();
                    self.offline_otp_serial=serial.clone();
                    self.offline_otp_session_gen=self.cmd_queue.session_gen();
                    self.offline_otp_purpose=None;
                    self.offline_otp_employee=string(&r,"employee").to_owned();
                    self.offline_otp_challenge.clear();
                    self.offline_otp_code.zeroize();
                    self.v21_otp_challenge_4.zeroize();
                    self.v21_otp_outcome=None;
                    close=true;
                }
                ui.separator();
                if button(ui,"Chuyển về chờ duyệt",can_reapprove,false){self.reapproval_target=Some((key.clone(),revision));close=true;}
                if button(ui,"Xóa thông tin PDA (OWNER)",can_delete,false){self.delete_proof.zeroize();self.delete_reason.clear();self.delete_emergency_ack=false;self.delete_idem_key=format!("del-{}",uuid::Uuid::new_v4());self.delete_target=Some((key.clone(),serial.clone(),revision));close=true;}
                if button(ui,"Sửa tình trạng máy",self.service_ready()&&!self.busy,false){self.condition_target=Some((key.clone(),serial.clone(),revision));self.condition_broken=model::broken(&r);self.condition_damaged=model::damaged(&r);self.condition_proof.zeroize();close=true;}
                if button(ui,"Bàn giao / thu hồi Launcher",self.service_ready()&&!self.busy&&self.user.eq_ignore_ascii_case("tamnv2"),false){self.maintenance_target=Some(key.clone());self.maintenance_proof.zeroize();self.confirm=Some(("owner-maintenance".into(),menu_id.clone()));close=true;}
                let manager=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty();
                let owner=manager&&self.user.trim().eq_ignore_ascii_case("tamnv2");
                let model=string(&r,"model").to_owned();
                if button(ui,"Sửa tình trạng (không OTP)",manager,false){
                    self.condition_review_target=Some((key.clone(),serial.clone(),revision));
                    self.condition_review_state=model::condition_state(&r).unwrap_or_else(||if model::damaged(&r){"DAMAGED"}else if model::broken(&r){"SCREEN_BROKEN"}else{"INTACT"}).to_owned();
                    self.condition_review_required=r.get("review_required").and_then(Value::as_bool).unwrap_or(false);
                    self.condition_review_reason.clear();close=true;
                }
                if button(ui,"Buộc trả PDA",manager,false){self.force_target=Some(ForceTarget{operation:"force-return",device_key:key.clone(),serial:serial.clone(),model:model.clone(),revision,reason:String::new(),to_actor:String::new()});close=true;}
                if button(ui,"Gọi PDA về chờ duyệt",manager,false){self.force_target=Some(ForceTarget{operation:"force-recall",device_key:key.clone(),serial:serial.clone(),model:model.clone(),revision,reason:String::new(),to_actor:String::new()});close=true;}
                if button(ui,"Bàn giao Launcher (hợp đồng)",owner,false){self.force_target=Some(ForceTarget{operation:"launcher-handover",device_key:key.clone(),serial:serial.clone(),model:model.clone(),revision,reason:String::new(),to_actor:String::new()});close=true;}
                if button(ui,"Thu hồi Launcher (hợp đồng)",owner,false){self.force_target=Some(ForceTarget{operation:"launcher-revoke",device_key:key.clone(),serial:serial.clone(),model:model.clone(),revision,reason:String::new(),to_actor:String::new()});close=true;}
                if button(ui,"Xóa thành tombstone (OWNER)",owner,false){
                    self.delete_proof.zeroize();self.delete_reason.clear();self.delete_emergency_ack=false;
                    self.delete_idem_key=format!("del-{}",uuid::Uuid::new_v4());
                    self.delete_target=Some((key.clone(),serial.clone(),revision));
                    close=true;
                }
            });
            if !open||close{self.admin_menu=None;}
        }
        if let Some(t)=self.force_target.clone(){
            let mut open=true;let mut close=false;let mut confirm=false;
            let mut to_actor=t.to_actor.clone();
            let owner=self.user.trim().eq_ignore_ascii_case("tamnv2");
            let needs_owner=matches!(t.operation,"soft-delete"|"launcher-handover"|"launcher-revoke");
            let needs_identity=matches!(t.operation,"launcher-handover"|"launcher-revoke");
            let handover=matches!(t.operation,"launcher-handover");
            let row_ok=self.rows.iter().any(|r|string(r,"device_key")==t.device_key&&!pending(r)&&number(r,"state_rev")==t.revision&&(!needs_identity||(string(r,"serial")==t.serial&&string(r,"model")==t.model)));
            let valid=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&(!needs_owner||owner)&&row_ok;
            let (title_text,lead,tail)=match t.operation{
                "force-return"=>("Buộc trả PDA","Buộc trả PDA đang cho mượn; dùng khi không thể trả qua quy trình thường.","Ghi nhận trả theo quyền quản trị và không thể hoàn tác từ Manager; đối chiếu biên bản với người đang giữ máy."),
                "force-recall"=>("Gọi PDA về chờ duyệt lại","Đưa PDA về trạng thái chờ duyệt để xác minh lại thiết bị.","PDA phải được duyệt lại trước khi sử dụng; serial và lịch sử được giữ nguyên."),
                "soft-delete"=>("Xóa PDA thành tombstone","Xóa mềm thiết bị, thu hồi credential và giữ serial/lịch sử để đối soát.","Không reset Android, không gỡ APK. Không thể hoàn tác từ Manager; PDA muốn dùng lại phải đăng ký như máy mới."),
                "launcher-handover"=>("Bàn giao Launcher (hợp đồng)","Ghi nhận bàn giao Launcher cho người nhận; PDA nhận yêu cầu thu hồi quyền quản trị Launcher hiện tại.","Cần khớp đúng serial/model hiện tại. Người bàn giao, người nhận và thời điểm được lưu vào audit; PDA nhận yêu cầu thu hồi ở lần đồng bộ kế tiếp."),
                _=>("Thu hồi Launcher (hợp đồng)","Thu hồi quyền quản trị Launcher trên PDA và tăng session revision.","PDA sẽ nhận yêu cầu thu hồi ở lần đồng bộ kế tiếp."),
            };
            centered_window(ctx,title_text,460.0).id(egui::Id::new("v21-force-op")).open(&mut open).resizable(false).show(ctx,|ui|{
                title(ui,&format!("{} • {}",t.serial,t.model));
                ui.label(T::new(lead).color(amber()));
                muted(ui,tail);
                if handover{
                    ui.label("Người nhận (tùy chọn, tối đa 120 ký tự)");
                    ui.add(egui::TextEdit::singleline(&mut to_actor).char_limit(120).hint_text("Tên / mã người nhận").desired_width(f32::INFINITY));
                }
                if needs_owner&&!owner{muted(ui,"Chỉ OWNER (tamnv2) được thực hiện thao tác này.");}
                if !row_ok{muted(ui,"PDA đã thay đổi hoặc không còn trong danh sách; hủy và chọn lại.");}
                ui.horizontal(|ui|{
                    let r_ok=ui.scope(|ui|button(ui,"Xác nhận",valid,true));
                    #[cfg(test)] {self.test_rects.insert("force:confirm".into(),r_ok.response.rect);}
                    if r_ok.inner{confirm=true;}
                    let r_no=ui.scope(|ui|button(ui,"Hủy",true,false));
                    #[cfg(test)] {self.test_rects.insert("force:cancel".into(),r_no.response.rect);}
                    if r_no.inner{close=true;}
                });
            });
            if confirm{
                let reason_text=auto_reason_for_force_op(t.operation).to_owned();
                match t.operation{
                    "force-return"=>{self.send(Cmd::ForceReturn(t.device_key.clone(),t.revision,reason_text));}
                    "force-recall"=>{self.send(Cmd::ForceRecall(t.device_key.clone(),t.revision,reason_text));}
                    "soft-delete"=>{self.send(Cmd::SoftDelete(t.device_key.clone(),t.revision,reason_text));}
                    "launcher-handover"=>{self.send(Cmd::LauncherHandover(t.device_key.clone(),t.serial.clone(),t.model.clone(),to_actor.trim().to_owned(),t.revision,reason_text));}
                    _=>{self.send(Cmd::LauncherRevoke(t.device_key.clone(),t.serial.clone(),t.model.clone(),t.revision,reason_text));}
                }
                self.force_target=None;
            }else if !open||close{self.force_target=None;}
            else{self.force_target=Some(ForceTarget{reason:String::new(),to_actor,..t});}
        }
        if let Some((key,serial,revision))=self.condition_review_target.clone(){
            let mut open=true;let mut close=false;let mut confirm=false;
            let mut state=self.condition_review_state.clone();let mut review_required=self.condition_review_required;
            let row=self.rows.iter().find(|r|string(r,"device_key")==key&&!pending(r)).cloned();
            let row_ok=row.as_ref().is_some_and(|r|number(r,"state_rev")==revision);
            let current=row.as_ref().map(model::condition_text).unwrap_or_else(||"—".into());
            let valid=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&row_ok;
            centered_window(ctx,"Sửa tình trạng (không OTP)",440.0).open(&mut open).resizable(false).show(ctx,|ui|{
                title(ui,&serial);
                muted(ui,format!("Tình trạng hiện tại: {}",current));
                ui.label("Tình trạng thực tế");
                for (code,label) in [("INTACT","Không vỡ / không hư hỏng"),("SCREEN_BROKEN","Vỡ màn hình"),("DAMAGED","Hư hỏng (kèm vỡ nếu có)")]{
                    ui.selectable_value(&mut state,code.to_owned(),label);
                }
                ui.checkbox(&mut review_required,"Cần xem lại tình trạng");
                ui.label(T::new("Đánh dấu hư hỏng khi PDA đang cho mượn sẽ bị hệ thống từ chối; cần thu hồi phiên mượn trước.").color(amber()));
                if !row_ok{muted(ui,"PDA đã thay đổi hoặc không còn trong danh sách; hủy và chọn lại.");}
                ui.horizontal(|ui|{
                    if button(ui,"Lưu tình trạng",valid,true){confirm=true;}
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if confirm{self.send(Cmd::ConditionReview(key,revision,state,review_required,String::new()));self.condition_review_target=None;}
            else if !open||close{self.condition_review_target=None;}
            else{self.condition_review_state=state;self.condition_review_required=review_required;self.condition_review_reason.clear();}
        }
        if self.manual_open{
            let mut open=true;let mut close=false;let mut add=false;
            centered_window(ctx,"Tài sản nhập tay",640.0).id(egui::Id::new("v21-manual-assets")).open(&mut open).resizable(false).show(ctx,|ui|{
                muted(ui,"Serial chưa ghép chưa có thiết bị thật; chỉ dùng để đối chiếu tài sản.");
                if button(ui,"Tải lại danh sách",self.service_ready()&&!self.barrier_busy(),false){self.send(Cmd::ManualAssets);}
                if let Some(v)=&self.manual_assets{
                    let assets=v.get("assets").and_then(Value::as_array);
                    muted(ui,format!("Chưa ghép: {} • Tổng hiển thị: {} • {}",v.get("unmerged").and_then(Value::as_u64).unwrap_or(0),assets.map(|a|a.len()).unwrap_or(0),if v.get("truncated").and_then(Value::as_bool)==Some(true){"Danh sách bị cắt"}else{"Đầy đủ"}));
                    let mut open_asset_update:Option<Value>=None;
                    egui::ScrollArea::vertical().id_salt("manual-assets").max_height(190.0).show(ui,|ui|{
                        egui::Grid::new("manual-assets-grid").num_columns(5).striped(true).max_col_width(170.0).show(ui,|ui|{
                            for h in ["Serial","Model","Trạng thái / Ngoại hình","Ghi chú / ghép thiết bị","Thao tác"]{ui.label(bold_text(h));}
                            ui.end_row();
                            if let Some(list)=assets{for item in list{
                                ui.label(string(item,"serial"));
                                ui.label(if string(item,"model").is_empty(){"—".into()}else{string(item,"model").to_owned()});
                                let st_lbl=model::asset_state_v21(item).map(|(_,l)|l).unwrap_or("Khả dụng");
                                let ext_lbl=model::exterior_v21_label(item);
                                ui.label(format!("{st_lbl} • {ext_lbl}"));
                                let merged=item.get("merged").and_then(Value::as_bool)==Some(true);
                                let note=string(item,"note");
                                let state=if merged{"Đã ghép thiết bị"}else{"Chưa ghép"};
                                let text=if note.is_empty(){state.to_owned()}else{format!("{state} • {note}")};
                                ui.label(T::new(text).color(if merged{green()}else{amber()}));
                                if button(ui,"Cập nhật",self.service_ready()&&!self.barrier_busy(),false){open_asset_update=Some(item.clone());}
                                ui.end_row();
                            }}
                        });
                    });
                    if let Some(item)=open_asset_update{
                        self.open_asset_dialog(AssetUpdateDialogState::from_row(&item));
                    }
                }else{muted(ui,"Chưa tải danh sách tài sản nhập tay.");}
                ui.separator();
                ui.label("Thêm / cập nhật tài sản nhập tay");
                ui.horizontal_wrapped(|ui|{
                    ui.add(egui::TextEdit::singleline(&mut self.manual_serial).char_limit(96).hint_text("Serial (bắt buộc)").desired_width(220.0));
                    for (code,label) in [("INTACT","Không vỡ / không hư hỏng"),("SCREEN_BROKEN","Vỡ màn hình"),("DAMAGED","Hư hỏng")]{
                        ui.selectable_value(&mut self.manual_condition,code.to_owned(),label);
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut self.manual_note).char_limit(500).hint_text("Ghi chú (tối đa 500 ký tự)").desired_width(f32::INFINITY));
                if !self.manual_error.is_empty(){muted(ui,self.manual_error.clone());}
                ui.horizontal(|ui|{
                    let can=self.service_ready()&&!self.busy&&!self.manual_serial.trim().is_empty();
                    if button(ui,"Thêm / cập nhật tài sản",can,true){add=true;}
                    if button(ui,"Đóng",true,false){close=true;}
                });
            });
            if add{
                self.manual_error.clear();
                let state=if self.manual_condition=="DAMAGED"{v2_contract::AssetState::DamagedAtDc}else{v2_contract::AssetState::Available};
                self.send(manual_add_command(self.manual_serial.trim().to_owned(),self.manual_condition.clone(),self.manual_note.trim().to_owned(),state));
            }
            if !open||close{self.manual_open=false;}
        }
        if self.manual_add_open{
            let mut open=true;let mut close=false;let mut add=false;
            centered_window(ctx,"Thêm PDA thủ công",460.0).id(egui::Id::new("v21-manual-add")).open(&mut open).resizable(false).show(ctx,|ui|{
                let available=self.manual_state==v2_contract::AssetState::Available;
                ui.label(T::new(if available{"Trạng thái: Khả dụng"}else{"Trạng thái: Không khả dụng"}).strong().color(if available{green()}else{amber()}));
                ui.label(bold_text("Serial / ID (bắt buộc)").size(12.5));
                ui.add(egui::TextEdit::singleline(&mut self.manual_serial).char_limit(96).desired_width(f32::INFINITY));
                ui.label(bold_text("Tình trạng máy").size(12.5));
                egui::Grid::new("manual-asset-state").num_columns(2).spacing([8.0,4.0]).show(ui,|ui|{
                    for (idx,(st,label)) in [(v2_contract::AssetState::DamagedAtDc,"Hư hỏng tại DC"),(v2_contract::AssetState::SentForRepair,"Hư hỏng gửi đi sửa chữa"),(v2_contract::AssetState::LentOut,"Bộ phận khác mượn"),(v2_contract::AssetState::Available,"Khả dụng")].into_iter().enumerate(){
                        let selected=self.manual_state==st;let response=ui.add(egui::Button::new(T::new(label).color(if selected{C::WHITE}else{ui.visuals().text_color()})).fill(if selected{accent()}else{panel()}));if response.clicked(){self.manual_state=st;}if idx%2==1{ui.end_row();}
                    }
                });
                ui.label(bold_text("Ngoại quan").size(12.5));
                ui.horizontal(|ui|{
                    for (code,label) in [("INTACT","Nguyên vẹn"),("SCREEN_BROKEN","Vỡ màn hình")]{ui.selectable_value(&mut self.manual_condition,code.to_owned(),label);}
                });
                ui.label(bold_text("Ghi chú").size(12.5));
                ui.add(egui::TextEdit::singleline(&mut self.manual_note).char_limit(500).desired_width(f32::INFINITY));
                ui.add_space(4.0);
                ui.horizontal(|ui|{
                    if button(ui,"Thêm PDA",self.service_ready()&&!self.busy&&!self.manual_serial.trim().is_empty(),true){add=true;}
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if add{
                self.send(manual_add_command(self.manual_serial.trim().to_owned(),self.manual_condition.clone(),self.manual_note.trim().to_owned(),self.manual_state));
                self.manual_serial.clear();self.manual_model.clear();self.manual_note.clear();self.manual_state=v2_contract::AssetState::Available;
                self.manual_add_open=false;
            }else if !open||close{self.manual_add_open=false;}
        }
        if self.audit_open{
            let mut open=true;let close=false;
            centered_window(ctx,"Nhật ký quản trị",760.0).id(egui::Id::new("v21-audit-log")).open(&mut open).resizable(false).show(ctx,|ui|{
                muted(ui,"200 bản ghi gần nhất về các thao tác quản trị thiết bị.");
                if button(ui,"Tải lại nhật ký",self.service_ready()&&!self.barrier_busy(),false){self.send(Cmd::AuditList);}
                if let Some(v)=&self.audit{
                    let items=v.get("audit").and_then(Value::as_array);
                    if v.get("truncated").and_then(Value::as_bool)==Some(true){muted(ui,"Danh sách chỉ hiển thị các bản ghi mới nhất.");}
                    egui::ScrollArea::vertical().id_salt("admin-audit").max_height(300.0).show(ui,|ui|{
                        let Some(list)=items else{muted(ui,"Chưa có nhật ký.");return;};
                        for item in list{
                            let reason=string(item,"reason");
                            ui.horizontal_wrapped(|ui|{
                                ui.label(T::new(when_text(number(item,"at"))).color(ui_muted()));
                                ui.label(bold_text(string(item,"action")));
                                ui.label(string(item,"actor"));
                                let serial=string(item,"serial");if !serial.is_empty(){ui.label(serial);}
                            });
                            if !reason.is_empty(){muted(ui,format!("Lý do: {reason}"));}
                            ui.separator();
                        }
                    });
                }else{muted(ui,"Chưa tải nhật ký quản trị.");}
            });
            if !open||close{self.audit_open=false;}
        }
        if let Some(path)=self.export_result.clone(){
            let mut open=true;let mut close=false;
            centered_window(ctx,"Xuất nhật ký",440.0).open(&mut open).show(ctx,|ui|{
                ui.label(T::new("Đã xuất nhật ký Excel thành công.").color(green()));
                ui.add(egui::Label::new(T::new(path.display().to_string())).wrap());
                ui.horizontal(|ui|{
                    if button(ui,"Mở file",true,true){open_local_path(&path,false);}
                    if button(ui,"Mở thư mục",true,false){open_local_path(&path,true);}
                    if button(ui,"Đóng",true,false){close=true;}
                });
            });
            if !open||close{self.export_result=None;}
        }
        self.authenticator_dialog(ctx);
        if self.ota_open{
            let mut open=self.ota_open;
            centered_window(ctx,"Cập nhật Manager",440.0).open(&mut open).show(ctx,|ui|{self.ota_ui(ui,ctx);});
            self.ota_open=open;
        }
        // Existing signed-package pipeline remains OWNER-only; no new auth path.
        if REMOTE_APK_UI_ENABLED&&self.apk_panel.open{
            let ready=self.service_ready()&&!self.busy&&!self.review&&self.user.trim().eq_ignore_ascii_case("tamnv2")&&self.drafts.is_empty();
            if let Some(cmd)=self.apk_panel.show(ctx,ready){self.send(cmd);}
        }
        self.approval_dialog(ctx);
        if let Some((key,serial,revision))=self.delete_target.clone(){
            let is_owner=self.user.trim().eq_ignore_ascii_case("tamnv2");
            let row=self.rows.iter().find(|r|string(r,"device_key")==key&&string(r,"serial")==serial&&number(r,"state_rev")==revision&&!pending(r)).cloned();
            let base_ready=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&is_owner;
            let eligibility=row.as_ref().map(|r|model::classify_delete_eligibility(r,is_owner,now())).unwrap_or(model::DeleteEligibility::Denied("PDA đã thay đổi trạng thái hoặc không còn trong danh sách; hủy và chọn lại."));
            let is_manual=row.as_ref().is_some_and(model::manual_asset_only);
            let is_emergency=matches!(eligibility,model::DeleteEligibility::RequiresEmergency(_));
            let can_submit=base_ready&&!self.delete_proof.trim().is_empty()&&match &eligibility{
                model::DeleteEligibility::EligibleNormal=>true,
                model::DeleteEligibility::RequiresEmergency(_)=>self.delete_emergency_ack,
                model::DeleteEligibility::Denied(_)=>false,
            };
            let mut open=true;
            let mut close=false;
            let title_str=if is_emergency{"Thu hồi khẩn cấp PDA (OWNER)"}else{"Xóa thông tin PDA (OWNER)"};
            centered_window(ctx,title_str,480.0).id(egui::Id::new("v21-delete-single")).open(&mut open).resizable(false).show(ctx,|ui|{
                let model_name=row.as_ref().map(|r|string(r,"model")).unwrap_or("");
                title(ui,&if model_name.is_empty(){serial.clone()}else{format!("{serial} • {model_name}")});
                if let Some(r)=&row{
                    if is_manual{
                        ui.label(T::new("Tài sản nhập tay: sẽ loại khỏi danh sách hoạt động, giữ lịch sử và có thể thêm lại cùng serial.").color(amber()));
                    }else if let model::DeleteEligibility::RequiresEmergency(why)=eligibility{
                        ui.label(T::new(why).color(red()));
                        let emp=string(r,"employee");let fname=string(r,"full_name");let sess=string(r,"session");
                        if !sess.is_empty(){
                            ui.label(bold_text(format!("Đang cho mượn: {} ({})",if fname.is_empty(){emp}else{fname},emp)).color(amber()));
                        }
                        muted(ui,"Hậu quả: đóng phiên mượn trên máy chủ, thu hồi credential cũ, giữ tài sản vật lý và lịch sử. Không reset Android, không gỡ APK. Máy chủ thu hồi ngay; PDA sẽ nhận khi trực tuyến và phải đăng ký mới.");
                        ui.add_space(4.0);
                        ui.checkbox(&mut self.delete_emergency_ack,"Tôi xác nhận thực hiện Thu hồi khẩn cấp cho thiết bị này");
                    }else if let model::DeleteEligibility::Denied(why)=eligibility{
                        ui.label(T::new(why).color(red()));
                    }else{
                        ui.label(T::new("Xóa đăng ký, chính sách riêng và khóa xác thực cũ. Giữ tài sản vật lý và lịch sử; không reset Android, không gỡ APK.").color(amber()));
                    }
                }else{
                    ui.label(T::new("PDA đã thay đổi trạng thái hoặc không còn trong danh sách; hủy và chọn lại.").color(red()));
                }
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui|{
                    if button(ui,"Gửi OTP Email",base_ready,false){self.send(Cmd::RequestCode("tamnv2".into()));}
                    ui.add_sized([190.0,32.0],egui::TextEdit::singleline(&mut self.delete_proof).id(egui::Id::new("otp-delete-proof")).vertical_align(Align::Center).hint_text("OTP PDA / OTP EXE (6 số)"));
                });
                ui.horizontal(|ui|{
                    let confirm_label=if is_emergency{"Xác nhận thu hồi khẩn cấp"}else{"Xác nhận xóa"};
                    let r_del=ui.scope(|ui|button(ui,confirm_label,can_submit,true));
                    #[cfg(test)] {self.test_rects.insert("delete:confirm".into(),r_del.response.rect);}
                    if r_del.inner{
                        let proof=Zeroizing::new(std::mem::take(&mut self.delete_proof));
                        let mode=if is_emergency{"emergency"}else{"normal"}.to_owned();
                        let reason=if is_emergency{AUTO_REASON_EMERGENCY_DELETE.to_owned()}else{String::new()};
                        let idem=if self.delete_idem_key.is_empty(){format!("del-{}",uuid::Uuid::new_v4())}else{self.delete_idem_key.clone()};
                        self.send(Cmd::DeleteDevice{device:key.clone(),serial:serial.clone(),revision,mode,reason,idempotency_key:idem,proof});
                        close=true;
                    }
                    let r_can=ui.scope(|ui|button(ui,"Hủy",true,false));
                    #[cfg(test)] {self.test_rects.insert("delete:cancel".into(),r_can.response.rect);}
                    if r_can.inner{close=true;}
                });
            });
            if !open||close{self.delete_target=None;self.delete_proof.zeroize();self.delete_reason.clear();self.delete_emergency_ack=false;self.delete_idem_key.clear();}
        }
        if !self.reapproval_batch.is_empty(){
            let targets=self.reapproval_batch.clone();let mut open=true;let mut close=false;
            centered_window(ctx,"Chuyển nhiều PDA về chờ duyệt",460.0).id(egui::Id::new("v21-reapproval-batch")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(format!("{} PDA đủ điều kiện tại thời điểm chọn",targets.len()));
                muted(ui,"Giữ serial, cấu hình và lịch sử; PDA phải xác nhận không có phiên mượn offline. Các máy không đủ điều kiện không được gửi lệnh.");
                let eligible=|key:&str,rev:i64|self.rows.iter().any(|r|string(r,"device_key")==key&&!pending(r)&&number(r,"state_rev")==rev&&string(r,"session").is_empty()&&number(r,"return_pending")==0&&string(r,"conflict_session").is_empty()&&number(r,"lock_until_ms")<=now()&&r.get("reapproval_supported").and_then(Value::as_bool)==Some(true));
                let valid=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&targets.iter().all(|(k,r)|eligible(k,*r));
                egui::ScrollArea::vertical().max_height(150.0).show(ui,|ui|{
                    for (key,_) in &targets{ui.label(self.rows.iter().find(|r|string(r,"device_key")==key).map(|r|string(r,"serial")).unwrap_or("PDA không còn trong danh sách"));}
                });
                ui.horizontal(|ui|{
                    if button(ui,"Xác nhận",valid,true){self.send(Cmd::ResetDeviceApprovalBatch(targets.clone()));close=true;}
                    if button(ui,"Hủy",true,false){close=true;}
                });
                if !valid{muted(ui,"Danh sách đã thay đổi hoặc chưa đủ điều kiện; hủy và chọn lại.");}
            });
            if !open||close{self.reapproval_batch.clear();}
        }
        if let Some((key,revision))=self.reapproval_target.clone(){
            let row=self.rows.iter().find(|r|string(r,"device_key")==key).cloned();
            let mut open=true;let mut close=false;
            if let Some(r)=row{
                centered_window(ctx,"Chuyển PDA về chờ duyệt",420.0).id(egui::Id::new("v21-reapproval-single")).open(&mut open).resizable(false).show(ctx,|ui|{
                    ui.label(format!("PDA: {}",string(&r,"serial")));
                    muted(ui,"Giữ serial, lịch sử và cấu hình. PDA phải xác nhận không có phiên mượn offline.");
                    let valid=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&!pending(&r)&&number(&r,"state_rev")==revision&&string(&r,"session").is_empty()&&number(&r,"return_pending")==0&&string(&r,"conflict_session").is_empty()&&number(&r,"lock_until_ms")<=now()&&r.get("reapproval_supported").and_then(Value::as_bool)==Some(true);
                    ui.horizontal(|ui|{
                        if button(ui,"Xác nhận",valid,true){self.send(Cmd::ResetDeviceApproval(key.clone(),revision));close=true;}
                        if button(ui,"Hủy",true,false){close=true;}
                    });
                    if !valid{muted(ui,"PDA không còn đáp ứng điều kiện hoặc dữ liệu đã thay đổi.");}
                });
            }else{close=true;}
            if !open||close{self.reapproval_target=None;}
        }
        if let Some(id)=self.row_action.clone(){
            let row=self.rows.iter().find(|r|identity(r)==id).cloned();
            if let Some(r)=row{
                let mut open=true;
                let key=string(&r,"device_key").to_owned();
                centered_window(ctx,format!("Khôi phục OTP • {}",string(&r,"serial")),420.0).id(egui::Id::new("device-otp")).open(&mut open).resizable(false).show(ctx,|ui|{
                    ui.horizontal(|ui|{
                        ui.add_sized([180.0,32.0],egui::TextEdit::singleline(&mut self.challenge).id(egui::Id::new("otp-challenge")).vertical_align(Align::Center).hint_text("Mã yêu cầu trên PDA"));
                        if button(ui,"Tạo mã",self.online&&!self.busy&&!pending(&r)&&matches!(self.challenge.trim().len(),4|16),true){self.send(Cmd::Otp(key.clone(),self.challenge.trim().into()));}
                    });
                    if !self.recovery.is_empty(){ui.label(T::new(&self.recovery).monospace().size(26.0));}
                });
                if !open{self.row_action=None;self.challenge.clear();self.recovery.clear();}
            }else{self.row_action=None;}
        }
        if self.notice_open{
            if self.locked||!self.online||self.notice_session_gen!=self.cmd_queue.session_gen(){
                self.notice_open=false;
                self.notice_targets.clear();
            }
        }
        if self.notice_open{
            let mut open=true;
            let mut close=false;
            let revoke_supported_backend=self.stats.as_ref().and_then(|s|s.get("notice_revoke_v1")).and_then(Value::as_bool).unwrap_or(false);
            if self.notice_tab==1&&matches!(self.notice_list_state,NoticeListState::Unloaded)&&self.service_ready()&&!self.busy&&!self.review{
                let scope=self.notice_list_scope.clone();
                self.request_notice_list(&scope,0);
            }
            centered_window(ctx,"Thông báo PDA",640.0).id(egui::Id::new("notice-dialog")).open(&mut open).resizable(true).show(ctx,|ui|{
                ui.horizontal(|ui|{
                    if ui.selectable_label(self.notice_tab==0,"Gửi thông báo mới").clicked()&&self.notice_tab!=0{
                        self.notice_tab=0;
                        self.notice_revoke_confirm=None;
                        self.notice_list_req_id=self.notice_list_req_id.wrapping_add(1).max(1);
                    }
                    if ui.selectable_label(self.notice_tab==1,"Thu hồi thông báo đã gửi").clicked()&&self.notice_tab!=1{
                        self.notice_tab=1;
                        self.notice_revoke_confirm=None;
                        if self.service_ready()&&!self.busy&&!self.review{
                            let scope=self.notice_list_scope.clone();
                            self.request_notice_list(&scope,0);
                        }
                    }
                });
                ui.separator();
                if self.notice_tab==0{
                    let target_serials:Vec<String>=self.notice_targets.iter().map(|dk|{
                        self.rows.iter().find(|r|string(r,"device_key")==dk).map(|r|string(r,"serial").to_owned()).filter(|s|!s.is_empty()).unwrap_or_else(||dk.clone())
                    }).collect();
                    if target_serials.len()==1{
                        ui.label(bold_text(format!("PDA đích: {}",target_serials[0])).color(accent()));
                    }else{
                        let preview=target_serials.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
                        let suffix=if target_serials.len()>4{format!(" (+{})",target_serials.len()-4)}else{String::new()};
                        ui.label(bold_text(format!("{} PDA đích: {preview}{suffix}",target_serials.len())).color(accent()));
                    }
                    let ready=self.service_ready()&&!self.busy&&!self.notice_sent;
                    if self.service_unreachable{ui.label(T::new("Không kết nối được dịch vụ — không thể gửi thông báo lúc này.").size(12.0).color(red()));}
                    ui.add_enabled(ready&&!self.notice_attempted,egui::TextEdit::multiline(&mut self.notice_text).desired_width(f32::INFINITY).desired_rows(4).hint_text("Nội dung thông báo, tối đa 500 ký tự"));
                    ui.label(format!("{}/500 ký tự",self.notice_text.encode_utf16().count()));
                    ui.label("Thời gian hiệu lực");
                    ui.add_enabled_ui(ready&&!self.notice_attempted,|ui|{ui.horizontal_wrapped(|ui|{for n in [15,30,60,120]{if ui.selectable_label(self.notice_ttl==n,format!("{n} phút")).clicked(){self.notice_ttl=n;}}ui.label("Tùy chỉnh:");ui.add(egui::DragValue::new(&mut self.notice_ttl).range(1..=1440).suffix(" phút"));});});
                    let valid=!self.notice_text.trim().is_empty()&&self.notice_text.encode_utf16().count()<=500;
                    ui.horizontal_wrapped(|ui|{
                        let send_resp=ui.scope(|ui|button(ui,"Gửi",ready&&valid,true));
                        #[cfg(test)] {self.test_rects.insert("notice:send".into(),send_resp.response.rect);}
                        if send_resp.inner{
                            let all_valid=!self.notice_targets.is_empty()&&self.notice_targets.iter().all(|dk|{
                                self.rows.iter().any(|r|string(r,"device_key")==dk&&!pending(r)&&!model::is_unenrolled_asset(r))
                            });
                            if self.notice_session_gen!=self.cmd_queue.session_gen()||!all_valid{
                                self.status="PDA đích không còn hợp lệ để gửi thông báo — thao tác đã dừng.".into();
                                close=true;
                            }else{
                                self.notice_attempted=true;
                                self.send(Cmd::NoticeSend(self.notice_id.clone(),self.notice_targets.clone(),self.notice_text.trim().into(),self.notice_ttl,self.notice_list_req_id));
                            }
                        }
                        if button(ui,"Kiểm tra trạng thái",self.service_ready()&&!self.busy,false){self.send(Cmd::NoticeStatus(self.notice_id.clone()));}
                        if self.notice_sent&&revoke_supported_backend&&button(ui,"Chuyển sang thu hồi",!self.busy,false){
                            self.reset_notice_revoke_draft();
                            self.notice_revoke_id=self.notice_id.clone();
                            self.notice_tab=1;
                            if self.service_ready(){let _=self.request_notice_list("active",0);}
                        }
                        if button(ui,"Đóng",!self.busy,false){close=true;}
                    });
                    if let Some(value)=&self.notice_result{
                        if let Some(rows)=value.get("targets").and_then(Value::as_array){
                            egui::ScrollArea::vertical().max_height(220.0).show(ui,|ui|{for r in rows{
                                let key=string(r,"device_key");
                                let serial=self.rows.iter().find(|row|string(row,"device_key")==key).map(|row|string(row,"serial")).unwrap_or(key);
                                let label=match string(r,"status"){"pending"=>"Chờ gửi","sent"=>"Đã gửi","fallback_notified"=>"Đã gửi thông báo dự phòng (chưa hiện hộp)","displayed"=>"Đã hiển thị hộp","acked"|"read"|"dismissed"=>"Đã đọc (ACK)","revoked_confirmed"=>"Đã thu hồi (PDA xác nhận đóng)","revoked_pending"=>"Đã thu hồi trên server — chờ PDA kết nối","expired"=>"Hết hạn",_=>"Chưa xác nhận"};
                                ui.label(format!("{serial}: {label}"));
                            }});
                        }else{muted(ui,"Service đã nhận. Bấm kiểm tra trạng thái để xem xác nhận từng PDA.");}
                    }
                }else{
                    let is_active_scope=self.notice_list_scope!="history";
                    let loading=matches!(self.notice_list_state,NoticeListState::Loading);
                    let svc_ok=self.service_ready();
                    if self.service_unreachable{
                        ui.label(T::new("Không kết nối được dịch vụ — chỉ xem được danh sách đã tải.").size(12.0).color(red()));
                    }
                    ui.horizontal_wrapped(|ui|{
                        let r_act=ui.scope(|ui|button(ui,"Còn hiệu lực / chờ ACK",svc_ok&&!loading&&!self.busy,is_active_scope));
                        #[cfg(test)] {self.test_rects.insert("notice:scope_active".into(),r_act.response.rect);}
                        if r_act.inner{
                            let _=self.request_notice_list("active",0);
                        }
                        let r_hist=ui.scope(|ui|button(ui,&format!("Lịch sử ({} ngày)",self.notice_history_window_days),svc_ok&&!loading&&!self.busy,!is_active_scope));
                        #[cfg(test)] {self.test_rects.insert("notice:scope_history".into(),r_hist.response.rect);}
                        if r_hist.inner{
                            let _=self.request_notice_list("history",0);
                        }
                        let r_ref=ui.scope(|ui|button(ui,"Làm mới danh sách",svc_ok&&!self.busy&&!loading,false));
                        #[cfg(test)] {self.test_rects.insert("notice:refresh_list".into(),r_ref.response.rect);}
                        if r_ref.inner{
                            let scope=self.notice_list_scope.clone();
                            let _=self.request_notice_list(&scope,0);
                        }
                        if button(ui,"Đóng",!self.busy,false){close=true;}
                    });
                    if !revoke_supported_backend{
                        ui.label(T::new("Backend hiện tại chưa hỗ trợ thu hồi thông báo từ xa (notice_revoke_v1).").color(amber()));
                    }
                    match self.notice_list_state.clone(){
                        NoticeListState::Unloaded=>{
                            ui.horizontal(|ui|{
                                muted(ui,"Chưa tải danh sách thông báo.");
                                let r_load=ui.scope(|ui|button(ui,"Tải danh sách",svc_ok&&!self.busy,true));
                                #[cfg(test)] {self.test_rects.insert("notice:load_list".into(),r_load.response.rect);}
                                if r_load.inner{
                                    let scope=self.notice_list_scope.clone();
                                    let _=self.request_notice_list(&scope,0);
                                }
                            });
                        }
                        NoticeListState::Loading=>{
                            ui.horizontal(|ui|{
                                ui.spinner();
                                ui.label(T::new("Đang tải danh sách thông báo…").color(ui_muted()));
                            });
                        }
                        NoticeListState::Error(err_msg)=>{
                            egui::Frame::new().fill(status_background(red())).stroke(Stroke::new(1.0,red())).corner_radius(6).inner_margin(egui::Margin::symmetric(10,8)).show(ui,|ui|{
                                ui.label(bold_text("Không tải được danh sách thông báo").color(red()));
                                ui.add(egui::Label::new(T::new(err_msg).size(12.5).color(white())).wrap());
                                ui.add_space(4.0);
                                let r_retry=ui.scope(|ui|button(ui,"Thử lại",svc_ok&&!self.busy,true));
                                #[cfg(test)] {self.test_rects.insert("notice:retry_list".into(),r_retry.response.rect);}
                                if r_retry.inner{
                                    let scope=self.notice_list_scope.clone();
                                    let _=self.request_notice_list(&scope,0);
                                }
                            });
                        }
                        NoticeListState::Loaded=>{
                            if self.notice_list.is_empty(){
                                let empty_msg=if is_active_scope{
                                    "Không có thông báo nào còn hiệu lực hoặc đang chờ PDA xác nhận thu hồi."
                                }else{
                                    "Không có thông báo lịch sử (đã đọc, hết hạn hoặc đã thu hồi) trong 7 ngày gần nhất."
                                };
                                muted(ui,empty_msg);
                            }else{
                                let mut picked_notice:Option<String>=None;
                                egui::ScrollArea::vertical().id_salt("notice-revoke-list").max_height(145.0).show(ui,|ui|{
                                    for item in &self.notice_list{
                                        let mid=string(item,"message_id");
                                        let actor=string(item,"actor");
                                        let text=string(item,"text");
                                        let preview:String=text.chars().take(60).collect();
                                        let ttl=number(item,"ttl_minutes");
                                        let sum=item.get("display_summary").or_else(||item.get("summary"));
                                        let has_disp=item.get("display_summary").is_some();
                                        let tot=sum.and_then(|s|s.get("total")).and_then(Value::as_u64).unwrap_or(0);
                                        let rd=sum.and_then(|s|s.get("read")).and_then(Value::as_u64).unwrap_or(0);
                                        let rp=sum.and_then(|s|s.get("revoke_pending")).and_then(Value::as_u64).unwrap_or(0);
                                        let rc=sum.and_then(|s|s.get("revoke_confirmed")).and_then(Value::as_u64).unwrap_or(0);
                                        let summary_str=if has_disp{
                                            let d_disp=sum.and_then(|s|s.get("displayed")).and_then(Value::as_u64).unwrap_or(0);
                                            let d_def=sum.and_then(|s|s.get("deferred_blocked")).and_then(Value::as_u64).unwrap_or(0);
                                            let d_unrep=sum.and_then(|s|s.get("delivered_unreported")).and_then(Value::as_u64).unwrap_or(0);
                                            let d_q=sum.and_then(|s|s.get("queued_unsent")).and_then(Value::as_u64).unwrap_or(0);
                                            let d_exp=sum.and_then(|s|s.get("expired")).and_then(Value::as_u64).unwrap_or(0);
                                            format!("{tot} PDA (Hiện:{d_disp} Chặn:{d_def} Chờ báo:{d_unrep} Chờ gửi:{d_q} Đọc:{rd} Chờ thu hồi:{rp} Đóng:{rc} Hết hạn:{d_exp})")
                                        }else{
                                            let unrd=sum.and_then(|s|s.get("unread")).and_then(Value::as_u64).unwrap_or(0);
                                            format!("{tot} PDA (Đọc:{rd} Chưa:{unrd} Chờ thu hồi:{rp} Đã đóng:{rc})")
                                        };
                                        let selected=self.notice_revoke_id==mid;
                                        if ui.selectable_label(selected,format!("[{actor} • {ttl}p] {preview} — {summary_str}")).clicked()&&!selected{
                                            picked_notice=Some(mid.to_owned());
                                        }
                                    }
                                    if self.notice_list_has_more{
                                        ui.add_space(4.0);
                                        let r_more=ui.scope(|ui|button(ui,if self.notice_list_loading_more{"Đang tải thêm…"}else{"Tải thêm thông báo"},svc_ok&&!self.busy&&!self.notice_list_loading_more,false));
                                        #[cfg(test)] {self.test_rects.insert("notice:load_more".into(),r_more.response.rect);}
                                        if r_more.inner{
                                            let scope=self.notice_list_scope.clone();
                                            let next_offset=self.notice_list.len() as u32;
                                            let _=self.request_notice_list(&scope,next_offset);
                                        }
                                    }
                                });
                                if let Some(mid)=picked_notice{
                                    self.reset_notice_revoke_draft();
                                    self.notice_revoke_id=mid;
                                }
                                if let Some(selected_item)=self.notice_list.iter().find(|it|string(it,"message_id")==self.notice_revoke_id).cloned(){
                                    ui.separator();
                                    let mid=string(&selected_item,"message_id").to_owned();
                                    ui.label(bold_text(format!("Nội dung: {}",string(&selected_item,"text"))));
                                    muted(ui,format!("Người gửi: {} • Hiệu lực: {} phút",string(&selected_item,"actor"),number(&selected_item,"ttl_minutes")));
                                    ui.horizontal(|ui|{
                                        if ui.selectable_value(&mut self.notice_revoke_all,true,"Thu hồi toàn bộ người nhận").changed(){
                                            self.notice_revoke_confirm=None;
                                        }
                                        if ui.selectable_value(&mut self.notice_revoke_all,false,"Chọn từng PDA").changed(){
                                            self.notice_revoke_confirm=None;
                                        }
                                    });
                                    let targets=selected_item.get("targets").and_then(Value::as_array).cloned().unwrap_or_default();
                                    let mut actionable_keys:Vec<String>=Vec::new();
                                    egui::ScrollArea::vertical().id_salt("notice-revoke-targets").max_height(145.0).show(ui,|ui|{
                                        for t in &targets{
                                            let dk=string(t,"device_key").to_owned();
                                            let serial=string(t,"serial");
                                            let ver=string(t,"launcher_version");
                                            let conn=string(t,"connectivity");
                                            let st=string(t,"status");
                                            let disp_st=string(t,"display_status");
                                            let disp_rsn=string(t,"display_reason");
                                            let disp_surf=string(t,"display_surface");
                                            let supported=t.get("revoke_supported").and_then(Value::as_bool).unwrap_or(true);
                                            let actionable=!matches!(st,"dismissed"|"revoked_confirmed"|"revoked_pending");
                                            if actionable&&!dk.is_empty(){actionable_keys.push(dk.clone());}
                                            let st_txt=if !disp_st.is_empty(){
                                                model::notice_display_status_label(disp_st)
                                            }else{
                                                match st{
                                                    "dismissed"=>"Đã đọc (ACK)",
                                                    "revoked_confirmed"=>"PDA đã xác nhận đóng",
                                                    "revoked_pending"=>"Đã thu hồi trên server — chờ PDA kết nối",
                                                    "displayed"=>"Đang hiển thị trên PDA",
                                                    "fallback_notified"=>"Thông báo dự phòng",
                                                    "sent"=>"Đã chuyển tới PDA — chưa báo hiển thị",
                                                    "expired"=>"Hết hạn",
                                                    _=>"Chờ gửi",
                                                }
                                            };
                                            let meta_txt=if !disp_rsn.is_empty()||!disp_surf.is_empty(){
                                                format!(" [{}]",[disp_surf,disp_rsn].into_iter().filter(|x|!x.is_empty()).collect::<Vec<_>>().join(" • "))
                                            }else{String::new()};
                                            let suffix=if !supported{format!(" [Launcher {ver} bản cũ — giới hạn hỗ trợ]")}else if conn!="ONLINE"{" [Ngoại tuyến]".into()}else{String::new()};
                                            if self.notice_revoke_all{
                                                ui.label(format!("{serial}: {st_txt}{meta_txt}{suffix}"));
                                            }else{
                                                let mut checked=actionable&&self.notice_revoke_targets.contains(&dk);
                                                if ui.add_enabled(actionable,egui::Checkbox::new(&mut checked,format!("{serial}: {st_txt}{meta_txt}{suffix}"))).changed(){
                                                    if checked{self.notice_revoke_targets.insert(dk);}else{self.notice_revoke_targets.remove(&dk);}
                                                    self.notice_revoke_confirm=None;
                                                }
                                            }
                                        }
                                    });
                                    actionable_keys.sort();
                                    actionable_keys.dedup();
                                    let chosen_keys:Vec<String>=if self.notice_revoke_all{
                                        actionable_keys.clone()
                                    }else{
                                        let mut v:Vec<String>=self.notice_revoke_targets.iter().filter(|k|actionable_keys.contains(k)).cloned().collect();
                                        v.sort();v.dedup();v
                                    };
                                    let chosen_count=chosen_keys.len();
                                    let normalized_reason=AUTO_REASON_NOTICE_REVOKE.to_owned();
                                    let binding=NoticeRevokeBinding{
                                        session_gen:self.cmd_queue.session_gen(),
                                        message_id:mid.clone(),
                                        revoke_all:self.notice_revoke_all,
                                        device_keys:chosen_keys.clone(),
                                        reason:normalized_reason.clone(),
                                    };
                                    let mut confirmed=self.notice_revoke_confirm.as_ref()==Some(&binding);
                                    if ui.add_enabled(chosen_count>0,egui::Checkbox::new(&mut confirmed,format!("Xác nhận thu hồi thông báo này trên {chosen_count} PDA (không ảnh hưởng phiên MNV hay nhận tin mới)"))).changed(){
                                        self.notice_revoke_confirm=if confirmed{Some(binding.clone())}else{None};
                                    }
                                    let can_revoke=self.service_ready()&&!self.busy&&revoke_supported_backend&&chosen_count>0&&self.notice_revoke_confirm.as_ref()==Some(&binding);
                                    if button(ui,"Thu hồi thông báo",can_revoke,true){
                                        let idem=match &self.notice_revoke_intent{
                                            Some((prev_b,k)) if prev_b==&binding=>k.clone(),
                                            _=>{
                                                let k=uuid::Uuid::new_v4().to_string();
                                                self.notice_revoke_intent=Some((binding.clone(),k.clone()));
                                                k
                                            }
                                        };
                                        let keys_opt=if self.notice_revoke_all{None}else{Some(chosen_keys)};
                                        let scope=self.notice_list_scope.clone();
                                        self.send(Cmd::NoticeRevoke(mid,keys_opt,normalized_reason,idem,scope,self.notice_list_req_id));
                                        self.notice_revoke_confirm=None;
                                    }
                                }
                            }
                        }
                    }
                }
            });
            if !open||close{
                self.notice_open=false;
                self.notice_list_req_id=self.notice_list_req_id.wrapping_add(1).max(1);
                self.reset_notice_revoke_draft();
            }
        }
        if !self.return_targets.is_empty(){
            let mut open=true;let mut close=false;
            centered_window(ctx,"Xác nhận trả PDA",420.0).id(egui::Id::new("v21-return-confirm")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(format!("Yêu cầu kết thúc phiên mượn của {} PDA?",self.return_targets.len()));
                muted(ui,"Chỉ kết thúc phiên đã chọn. PDA ngoại tuyến sẽ chờ xác nhận.");
                ui.horizontal(|ui|{
                    if button(ui,"Xác nhận trả",self.service_ready()&&!self.barrier_busy(),true){let targets=std::mem::take(&mut self.return_targets);self.send(Cmd::Return(targets));close=true;}
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if !open||close{self.return_targets.clear();}
        }
        if self.rescue_active{
            // Enforce 5-minute idle timeout (or tighter Manager idle setting) in UI as well as Worker
            let limit_secs=if self.idle_minutes>0{(u64::from(self.idle_minutes)*60).min(300)}else{300};
            if self.locked||self.rescue_last_activity.is_some_and(|t|t.elapsed().as_secs()>=limit_secs){
                self.rescue_active=false;
                self.rescue_challenge_4.zeroize();
                self.v21_otp_outcome=None;
                self.send(Cmd::RescueClose);
            }else{
                let mut open_rescue=true;
                let mut close_rescue=false;
                centered_window(ctx,"Cứu hộ Offline OTP (Chế độ hạn chế)",460.0).id(egui::Id::new("v21-rescue-otp")).open(&mut open_rescue).resizable(false).show(ctx,|ui|{
                    ui.label(bold_text(format!("Tài khoản cứu hộ: {}",self.rescue_operator)).color(amber()));
                    muted(ui,"Chế độ hạn chế chỉ cấp mã EXIT_SESSION / ADMIN từ khóa REC4P đã lưu cục bộ. Mọi thao tác quản trị đội máy bị khóa.");
                    ui.add_space(6.0);
                    egui::ComboBox::from_id_salt("rescue-pda-select")
                        .selected_text(self.rescue_devices.iter().find(|d|d.device_key==self.rescue_selected_dk).map(|d|d.serial.as_str()).unwrap_or("Chọn PDA"))
                        .show_ui(ui,|ui|{
                            for dev in &self.rescue_devices{
                                if ui.selectable_value(&mut self.rescue_selected_dk,dev.device_key.clone(),format!("{} (v{})",dev.serial,dev.otp_key_version)).clicked(){
                                    self.rescue_last_activity=Some(Instant::now());
                                    self.v21_otp_outcome=None;
                                }
                            }
                        });
                    ui.add_space(4.0);
                    ui.horizontal(|ui|{
                        if ui.selectable_value(&mut self.rescue_purpose,supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession,"Thoát MNV (EXIT_SESSION)").clicked(){
                            self.rescue_last_activity=Some(Instant::now());self.v21_otp_outcome=None;
                        }
                        if ui.selectable_value(&mut self.rescue_purpose,supra_pda_manager_core::offline_otp::OtpPurpose::Admin,"Quản trị / Mở khóa (ADMIN)").clicked(){
                            self.rescue_last_activity=Some(Instant::now());self.v21_otp_outcome=None;
                        }
                    });
                    ui.add_space(4.0);
                    let r_ch=ui.add(egui::TextEdit::singleline(&mut self.rescue_challenge_4).char_limit(4).hint_text("Mã thử thách 4 số trên PDA"));
                    if r_ch.changed(){self.rescue_last_activity=Some(Instant::now());self.v21_otp_outcome=None;}
                    let ch_ok=self.rescue_challenge_4.len()==4&&self.rescue_challenge_4.bytes().all(|b|b.is_ascii_digit())&&!self.rescue_selected_dk.is_empty();
                    ui.add_space(6.0);
                    ui.horizontal(|ui|{
                        if button(ui,"Cấp mã OTP cứu hộ",ch_ok&&!self.busy,true){
                            self.rescue_last_activity=Some(Instant::now());
                            self.send(Cmd::RescueIssueOtp{
                                device_key:self.rescue_selected_dk.clone(),
                                challenge_4:self.rescue_challenge_4.clone(),
                                purpose:self.rescue_purpose,
                            });
                        }
                        if button(ui,"Đóng cứu hộ",true,false){close_rescue=true;}
                    });
                    if let Some(ref out)=self.v21_otp_outcome{
                        if let Some(ref code)=out.code{
                            ui.add_space(6.0);
                            ui.label(bold_text(format!("Mã OTP ({}) : {}",out.serial,code.as_str())).size(18.0).color(green()));
                        }
                    }
                });
                if !open_rescue||close_rescue{
                    self.rescue_active=false;
                    self.rescue_challenge_4.zeroize();
                    self.v21_otp_outcome=None;
                    self.send(Cmd::RescueClose);
                }
            }
        }
        if !self.lock_targets.is_empty(){
            let mut open=true;let mut close=false;
            let srv_v2=self.stats.as_ref().and_then(|s|s.get("timed_lock_v2")).and_then(Value::as_bool)==Some(true);
            centered_window(ctx,"Khóa toàn bộ APP",420.0).id(egui::Id::new("v21-lock-targets")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(format!("{} PDA đã chọn",self.lock_targets.len()));
                ui.label("Thời gian khóa");
                ui.horizontal_wrapped(|ui|{
                    for n in ui_prefs::LOCK_PRESETS{if ui.selectable_label(self.lock_minutes==n,format!("{n} phút")).clicked(){self.lock_minutes=n;}}
                    if ui.selectable_label(self.lock_minutes==0,"Vô thời hạn").clicked(){self.lock_minutes=0;}
                });
                if self.lock_minutes==0&&!srv_v2{
                    ui.label(T::new("Máy chủ chưa hỗ trợ khóa vô thời hạn (cần cập nhật backend).").size(12.0).color(red()));
                }
                ui.horizontal(|ui|{
                    let can_send=self.service_ready()&&!self.barrier_busy()&&(self.lock_minutes!=0||srv_v2);
                    if button(ui,"Xác nhận khóa",can_send,true){
                        let keys=std::mem::take(&mut self.lock_targets);
                        if self.lock_minutes==0{self.send(Cmd::TimedLockIndefinite(keys));}else{self.send(Cmd::TimedLock(keys,self.lock_minutes));}
                        close=true;
                    }
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if !open||close{self.lock_targets.clear();}
        }
        if let Some(target)=self.maintenance_target.clone(){
            let mut open=true;
            centered_window(ctx,"Quyền Launcher • PDA đã chọn",540.0).open(&mut open).vscroll(true).show(ctx,|ui|{self.maintenance_page(ui,ctx,&target);});
            if !open{self.maintenance_target=None;self.confirm=None;self.maintenance_proof.zeroize();}
        }
        // ---- Dialog: Unified Offline OTP (Purpose-bound EXIT_SESSION vs ADMIN, locked to 1 selected PDA) ----
        if self.offline_otp_open{
            // Invalidate immediately if operator session changed, locked, or selection diverged.
            if self.locked||!self.authenticated||self.offline_otp_session_gen!=self.cmd_queue.session_gen(){
                self.offline_otp_open=false;
                self.offline_otp_purpose=None;
                self.offline_otp_challenge.clear();
                self.offline_otp_code.zeroize();
                self.v21_otp_challenge_4.zeroize();
                self.v21_otp_outcome=None;
            }
        }
        if self.offline_otp_open{
            let mut open=true;let mut close=false;
            centered_window(ctx,"Cấp Offline OTP",520.0).id(egui::Id::new("v2-offline-otp")).open(&mut open).resizable(false).show(ctx,|ui|{
                muted(ui,"Khi PDA có giờ tin cậy, dùng OTP 6 số (Manager / Business GA). Khi giờ chưa xác minh, cấp mã khôi phục 6 số theo thử thách 4 số hoặc dùng mã thoát EXE 8 số.");
                let selected_row=self.rows.iter().find(|r|string(r,"device_key")==self.offline_otp_device).cloned();
                let dev_serial=selected_row.as_ref().map(|r|string(r,"serial").to_owned()).filter(|s|!s.is_empty()).unwrap_or_else(||self.offline_otp_serial.clone());
                let dev_model=selected_row.as_ref().map(|r|string(r,"model").to_owned()).unwrap_or_default();
                let dev_emp=selected_row.as_ref().map(|r|string(r,"employee").to_owned()).unwrap_or_default();
                let dev_key_ver=selected_row.as_ref().map(|r|number(r,"otp_key_version")).unwrap_or(0);
                let dev_valid=self.offline_otp_device.len()==64&&selected_row.as_ref().is_none_or(|r|!pending(r)&&!model::manual_asset_only(r));

                // Locked target summary (NO device dropdown selector)
                egui::Frame::new().fill(status_background(accent())).stroke(Stroke::new(1.0_f32,accent())).corner_radius(5).inner_margin(8).show(ui,|ui|{
                    ui.horizontal_wrapped(|ui|{
                        ui.label(bold_text(format!("PDA: {}",if dev_serial.is_empty(){"—"}else{&dev_serial})));
                        if !dev_model.is_empty(){muted(ui,format!("• {dev_model}"));}
                        muted(ui,format!("• {}",if dev_emp.is_empty(){"Đang rảnh"}else{&dev_emp}));
                        if dev_key_ver>0{muted(ui,format!("• Khóa #{dev_key_ver}"));}
                    });
                });
                ui.add_space(6.0);

                // Invalidate stale outcome if it doesn't match captured device/purpose/challenge/key_version
                if let Some(o)=&self.v21_otp_outcome{
                    if o.device_key!=self.offline_otp_device
                        || (o.purpose.is_some()&&(o.purpose!=self.offline_otp_purpose||o.challenge_4!=self.v21_otp_challenge_4))
                        || (dev_key_ver>0&&o.key_version.is_some_and(|v|v!=dev_key_ver as u64))
                    {
                        self.v21_otp_outcome=None;
                    }
                }

                ui.label(bold_text("1. Chọn mục đích cấp OTP (bắt buộc)"));
                ui.horizontal(|ui|{
                    let exit_sel=self.offline_otp_purpose==Some(supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession);
                    let admin_sel=self.offline_otp_purpose==Some(supra_pda_manager_core::offline_otp::OtpPurpose::Admin);
                    let r_exit=ui.scope(|ui|button(ui,"Thoát phiên nhân viên",dev_valid,exit_sel));
                    #[cfg(test)] {self.test_rects.insert("otp:purpose_exit".into(),r_exit.response.rect);}
                    if r_exit.inner{
                        if !exit_sel{self.v21_otp_outcome=None;}
                        self.offline_otp_purpose=Some(supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession);
                    }
                    let r_admin=ui.scope(|ui|button(ui,"Quản trị thiết bị",dev_valid,admin_sel));
                    #[cfg(test)] {self.test_rects.insert("otp:purpose_admin".into(),r_admin.response.rect);}
                    if r_admin.inner{
                        if !admin_sel{self.v21_otp_outcome=None;}
                        self.offline_otp_purpose=Some(supra_pda_manager_core::offline_otp::OtpPurpose::Admin);
                    }
                });
                if self.offline_otp_purpose.is_none(){
                    muted(ui,"Chọn rõ Thoát phiên nhân viên hoặc Quản trị thiết bị trước khi cấp mã. Hai mục đích dùng mã tách biệt.");
                }
                ui.add_space(4.0);

                ui.label(bold_text("2. Nhập mã thử thách 4 chữ số trên PDA"));
                ui.horizontal(|ui|{
                    let resp=ui.add_sized([200.0,28.0],egui::TextEdit::singleline(&mut self.v21_otp_challenge_4).id(egui::Id::new("otp-v21-challenge4")).char_limit(4).hint_text("Nhập đủ 4 số (kể cả số 0 đầu)").vertical_align(Align::Center));
                    if resp.changed(){
                        self.v21_otp_challenge_4.retain(|c|c.is_ascii_digit());
                        self.v21_otp_outcome=None;
                    }
                });
                let ch_ok=self.v21_otp_challenge_4.len()==4;
                let can_issue=dev_valid&&self.offline_otp_purpose.is_some()&&ch_ok&&self.authenticated&&!self.locked&&!self.logout_pending&&!self.busy;
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui|{
                    let r_issue=ui.scope(|ui|button(ui,"Cấp mã OTP 6 số",can_issue,true));
                    #[cfg(test)] {self.test_rects.insert("otp:issue".into(),r_issue.response.rect);}
                    if r_issue.inner{
                        if let Some(purpose)=self.offline_otp_purpose{
                            let still_present=selected_row.as_ref().is_some_and(|r|!pending(r)&&!model::manual_asset_only(r))
                                ||(self.rows.is_empty()&&!self.online);
                            if !still_present||self.offline_otp_session_gen!=self.cmd_queue.session_gen(){
                                self.status="PDA đích không còn hợp lệ để cấp Offline OTP — thao tác đã dừng.".into();
                                close=true;
                            }else{
                                self.v21_otp_outcome=None;
                                self.send(Cmd::V21OtpIssue{
                                    device_key:self.offline_otp_device.clone(),
                                    serial:dev_serial.clone(),
                                    challenge_4:self.v21_otp_challenge_4.clone(),
                                    purpose,
                                });
                            }
                        }
                    }
                    if button(ui,"Đóng",true,false){close=true;}
                });
                if let Some(outcome)=&self.v21_otp_outcome{
                    ui.separator();
                    let col=if outcome.used_legacy_fallback{amber()}else{green()};
                    egui::Frame::new().fill(status_background(col)).stroke(Stroke::new(1.0_f32,col)).corner_radius(6).inner_margin(10).show(ui,|ui|{
                        ui.horizontal_wrapped(|ui|{
                            ui.label(bold_text(outcome.mode_label).color(col));
                            muted(ui,format!("• {}",outcome.state_label));
                            if let Some(ver)=outcome.key_version{muted(ui,format!("• Khóa #{ver}"));}
                        });
                        if let Some(code)=&outcome.code{
                            ui.add_space(4.0);
                            paint_pairing_digits(ui,code.as_bytes());
                        }
                        muted(ui,&outcome.message);
                    });
                }
                ui.add_space(4.0);
                ui.collapsing("Quản lý khóa tự động trên thiết bị",|ui|{
                    muted(ui,"Chuẩn bị khóa mới cho thiết bị, xoay khóa định kỳ hoặc thu hồi khi cần. Thiết bị sẽ tự nhận khóa ở lần đồng bộ kế tiếp.");
                    let can_prov=dev_valid&&self.service_ready()&&self.authenticated&&!self.locked&&!self.logout_pending&&!self.busy;
                    ui.horizontal_wrapped(|ui|{
                        if button(ui,"Chuẩn bị khóa mới",can_prov,false){
                            self.v21_otp_outcome=None;
                            self.send(Cmd::V21OtpProvision{device_key:self.offline_otp_device.clone(),serial:dev_serial.clone(),action:v2_contract::OtpProvisionAction::Prepare,reason:String::new()});
                        }
                        if button(ui,"Xoay khóa mới",can_prov,false){
                            self.v21_otp_outcome=None;
                            self.send(Cmd::V21OtpProvision{device_key:self.offline_otp_device.clone(),serial:dev_serial.clone(),action:v2_contract::OtpProvisionAction::Rotate,reason:String::new()});
                        }
                        if button(ui,"Thu hồi khóa",can_prov,false){
                            self.v21_otp_outcome=None;
                            self.send(Cmd::V21OtpProvision{device_key:self.offline_otp_device.clone(),serial:dev_serial.clone(),action:v2_contract::OtpProvisionAction::Revoke,reason:String::new()});
                        }
                    });
                });
            });
            if !open||close{
                self.offline_otp_open=false;
                self.offline_otp_purpose=None;
                self.offline_otp_challenge.clear();
                self.offline_otp_code.zeroize();
                self.v21_otp_challenge_4.zeroize();
                self.v21_otp_outcome=None;
            }
        }
        self.policy_batch_dialog(ctx);
        self.otp_pairing_dialog(ctx);
        // ---- Dialog: Security Lock (single & batch) ----
        if !self.sec_lock_targets.is_empty(){
            let mut open=true;let mut close=false;
            let count=self.sec_lock_targets.len();
            centered_window(ctx,"Khóa bảo mật thiết bị",440.0).id(egui::Id::new("v2-sec-lock")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(bold_text(format!("Áp dụng cho {count} PDA đã chọn")).color(red()));
                muted(ui,"Khóa vô điều kiện (không phụ thuộc phiên mượn). Thiết bị sẽ áp dụng khóa toàn phần hoặc khóa hạn chế và báo trạng thái thực thi.");
                if count>100{muted(ui,"Thao tác hàng loạt hỗ trợ tối đa 100 PDA mỗi lượt.");}
                ui.horizontal(|ui|{
                    let r_ok=ui.scope(|ui|button(ui,"Xác nhận khóa bảo mật",self.service_ready()&&!self.barrier_busy()&&count<=100,true));
                    #[cfg(test)] {self.test_rects.insert("sec_lock:confirm".into(),r_ok.response.rect);}
                    if r_ok.inner{
                        let targets=std::mem::take(&mut self.sec_lock_targets);
                        let reason=String::new();
                        if targets.len()==1{
                            self.send(Cmd::V2SecurityLock(targets[0].clone(),reason));
                        }else{
                            self.send(Cmd::V2Batch{op:"lock".into(),keys:targets,extra:serde_json::json!({"lock_mode":"SECURITY_LOCK","reason":reason})});
                        }
                        close=true;
                    }
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if !open||close{self.sec_lock_targets.clear();self.sec_lock_reason.clear();}
        }
        // ---- M12: Manager Diagnostic Log Viewer / Exporter ----
        if self.diag_log_open{
            let mut open=true;let mut close=false;
            centered_window(ctx,"Nhật ký chẩn đoán Manager",660.0).id(egui::Id::new("manager-diag-log")).open(&mut open).resizable(true).show(ctx,|ui|{
                let dir=supra_pda_manager_core::diagnostics::log_dir();
                muted(ui,format!("Thư mục log: {} (xoay ở 2 MB hoặc sau 4 giờ có dữ liệu; đã lọc bí mật & nhân sự)",dir.display()));
                if !self.diag_log_msg.is_empty(){
                    ui.label(T::new(&self.diag_log_msg).color(accent()));
                }
                ui.add_space(4.0);
                egui::ScrollArea::vertical().id_salt("manager-diag-scroll").max_height(260.0).auto_shrink([false,false]).show(ui,|ui|{
                    if self.diag_log_lines.is_empty(){
                        muted(ui,"Chưa có bản ghi log cục bộ nào.");
                    }else{
                        for line in &self.diag_log_lines{
                            ui.label(egui::RichText::new(line).monospace().size(11.5));
                        }
                    }
                });
                ui.add_space(4.0);
                let ml_sending=self.manager_log.as_ref().and_then(|v|v.get("sending")).and_then(Value::as_bool).unwrap_or(false);
                let ml_state=match self.manager_log.as_ref().and_then(|v|v.get("state")).and_then(Value::as_str).unwrap_or("waiting"){"acknowledged"=>"đã xác nhận","error"=>"lỗi",_=>"đang chờ"};
                let ml_state=if ml_sending{"đang gửi"}else{ml_state};
                let ml_pending=self.manager_log.as_ref().and_then(|v|v.get("pending")).and_then(Value::as_u64).unwrap_or(0);
                let ml_at=|k:&str|self.manager_log.as_ref().and_then(|v|v.get(k)).and_then(Value::as_u64).map(|n|format_local_hms(n as i64).unwrap_or_else(||"—".to_owned())).unwrap_or_else(||"—".to_owned());
                muted(ui,format!("Gửi log: {ml_state} • Gói chờ: {ml_pending} • Thành công cuối: {} • Thử tiếp: {} • Slot định kỳ: {} (giờ yên tĩnh 00:00-05:00 VN)",ml_at("last_success_ms"),ml_at("next_attempt_ms"),ml_at("next_due_ms")));
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui|{
                    if button(ui,"Làm mới",true,false){
                        self.diag_log_lines=supra_pda_manager_core::diagnostics::recent_lines(200);
                        self.diag_log_msg.clear();
                    }
                    if button(ui,"Gửi log ngay",!self.review,true){self.send(Cmd::SendManagerLogsNow);}
                    if button(ui,"Xuất tệp log (đã lọc)",true,true){
                        match supra_pda_manager_core::diagnostics::export_sanitized_log(){
                            Ok(path)=>{self.diag_log_msg=format!("Đã xuất: {}",path.display());}
                            Err(e)=>{self.diag_log_msg=e;}
                        }
                    }
                    if button(ui,"Mở thư mục log",true,false){
                        let _=std::fs::create_dir_all(&dir);
                        open_local_path(&dir,false);
                    }
                    if button(ui,"Đóng",true,false){close=true;}
                });
            });
            if !open||close{self.diag_log_open=false;}
        }
        // ---- Dialog: Explicit Khóa / Mở khóa Launcher (L10: 1-60m timed lock only) ----
        if self.lock_unlock_dialog.is_some()&&(self.locked||!self.online||self.lock_dialog_session_gen!=self.cmd_queue.session_gen()){
            self.lock_unlock_dialog=None;
        }
        if let Some((targets,mut choice,reason))=self.lock_unlock_dialog.clone(){
            let mut open=true;let mut close=false;let mut confirm=false;
            let count=targets.len();
            let kind=self.lock_dialog_kind;let mut dur=if self.lock_dur==0{2}else{self.lock_dur};
            let srv_v2=self.stats.as_ref().and_then(|s|s.get("timed_lock_v2")).and_then(Value::as_bool)==Some(true);
            centered_window(ctx,match kind{0=>"Khóa PDA",1=>"Mở khóa PDA",_=>"Khóa / Mở khóa PDA"},460.0).id(egui::Id::new("v21-lock-unlock")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(bold_text(format!("Áp dụng cho {count} PDA đích")).color(accent()));
                if kind==2{muted(ui,"Chọn rõ hành động cần gửi tới các thiết bị (không tự đoán theo trạng thái máy đầu tiên).");}
                ui.add_space(4.0);
                if kind==2{ui.horizontal(|ui|{
                    ui.selectable_value(&mut choice,LockUnlockChoice::LockLauncher,"Khóa");
                    ui.selectable_value(&mut choice,LockUnlockChoice::UnlockLauncher,"Mở khóa");
                });}
                if choice==LockUnlockChoice::LockLauncher{
                    ui.label(bold_text("Thời gian khóa").size(12.5));
                    muted(ui,"Mở khóa qua Manager, OTP quản trị (khi giờ tin cậy) hoặc thử thách khôi phục ADMIN trên PDA.");
                    ui.horizontal_wrapped(|ui|{
                        for (i,m) in ui_prefs::LOCK_PRESETS.iter().enumerate(){ui.selectable_value(&mut dur,i as u8+1,format!("{m} phút"));}
                        ui.selectable_value(&mut dur,5u8,"Vô thời hạn");
                    });
                    if dur==5&&!srv_v2{
                        ui.label(T::new("Máy chủ chưa hỗ trợ khóa vô thời hạn (cần cập nhật backend).").size(12.0).color(red()));
                    }
                }
                ui.add_space(4.0);
                egui::ScrollArea::vertical().id_salt("lock-unlock-list").max_height(110.0).show(ui,|ui|{
                    for dk in &targets{
                        let serial=self.rows.iter().find(|r|string(r,"device_key")==dk).map(|r|string(r,"serial")).unwrap_or(dk.as_str());
                        ui.label(format!("• {serial}"));
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui|{
                    let btn_lbl=if choice==LockUnlockChoice::LockLauncher{"Xác nhận Khóa"}else{"Xác nhận Mở khóa"};
                    let valid=choice!=LockUnlockChoice::LockLauncher||dur!=5||srv_v2;
                    let r_confirm=ui.scope(|ui|button(ui,btn_lbl,self.service_ready()&&!self.busy&&count>0&&count<=100&&valid,true));
                    #[cfg(test)] {self.test_rects.insert("lock:confirm".into(),r_confirm.response.rect);}
                    if r_confirm.inner{confirm=true;}
                    if button(ui,"Hủy",true,false){close=true;}
                });
                if self.service_unreachable{ui.label(T::new("Không kết nối được dịch vụ — thao tác đã bị khóa.").size(12.0).color(red()));}
            });
            if confirm{
                let all_valid=!targets.is_empty()&&targets.iter().all(|dk|{
                    self.rows.iter().any(|r|string(r,"device_key")==dk&&!pending(r)&&!model::is_unenrolled_asset(r))
                });
                if !self.service_ready()||self.lock_dialog_session_gen!=self.cmd_queue.session_gen()||!all_valid{
                    self.status=if !self.service_ready(){"Không kết nối được dịch vụ — thao tác đã bị khóa.".into()}else{"PDA đích không còn hợp lệ để khóa/mở khóa — thao tác đã dừng.".into()};
                }else{
                    match choice{
                        LockUnlockChoice::LockLauncher=>{
                            if dur==5{
                                self.send(Cmd::TimedLockIndefinite(targets));
                            }else{
                                let mins=ui_prefs::LOCK_PRESETS[(dur as usize).saturating_sub(1).min(ui_prefs::LOCK_PRESETS.len()-1)];
                                self.send(Cmd::TimedLock(targets,mins));
                            }
                        }
                        LockUnlockChoice::UnlockLauncher=>{
                            self.send(Cmd::V2Unlock(targets));
                        }
                    }
                }
                self.lock_unlock_dialog=None;
            }else if !open||close{
                self.lock_unlock_dialog=None;
            }else{
                self.lock_dur=dur;
                self.lock_unlock_dialog=Some((targets,choice,reason));
            }
        }
        // ---- Dialog: Xác nhận bật Định vị PDA (không OTP; tắt/hủy không hỏi) ----
        if self.locate_confirm.as_ref().is_some_and(|st|self.locked||!self.online||st.session_gen!=self.cmd_queue.session_gen()){
            self.locate_confirm=None;
        }
        // Cancel immediately before rendering or handling clicks if target became invalid/changed
        self.reconcile_locate_confirm_with_rows();
        if let Some(mut st)=self.locate_confirm.clone(){
            let mut open=true;let mut close=false;let mut confirm=false;
            let esc=ctx.input(|i|i.key_pressed(egui::Key::Escape));
            let srv_loc=self.stats.as_ref().and_then(|s|s.get("locate_v1")).and_then(Value::as_bool)==Some(true);
            let target_row=self.rows.iter().find(|r|string(r,"device_key")==st.device_key).cloned();
            let loc_status=target_row.as_ref().map(|r|normalize_locate_status(string(r,"locate_status"))).unwrap_or("");
            let row_ok=target_row.as_ref().is_some_and(|r|!pending(r)&&!model::is_unenrolled_asset(r)&&r.get("locate_supported").and_then(Value::as_bool)==Some(true)&&loc_status==st.expected_locate_status.as_str()&&loc_status!="RINGING"&&loc_status!="PENDING_DELIVERY");
            let can_confirm=self.service_ready()&&!self.locked&&!self.logout_pending&&!self.barrier_busy()&&!self.target_busy(&st.device_key)&&srv_loc&&row_ok;
            let win=centered_window(ctx,"Xác nhận Định vị PDA",430.0).id(egui::Id::new("locate-confirm-dialog")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(bold_text(format!("PDA: {}",st.serial)).size(15.0).color(accent()));
                ui.add_space(4.0);
                ui.label(T::new("PDA sẽ phát chuông cảnh báo để hỗ trợ tìm thiết bị.").color(amber()));
                if self.service_unreachable{
                    ui.add_space(4.0);
                    ui.label(T::new("Không kết nối được dịch vụ — không thể gửi lệnh Định vị.").size(12.0).color(red()));
                }else if !srv_loc{
                    ui.add_space(4.0);
                    ui.label(T::new("Máy chủ chưa hỗ trợ Định vị.").size(12.0).color(red()));
                }else if !row_ok{
                    ui.add_space(4.0);
                    let why=if loc_status=="RINGING"||loc_status=="PENDING_DELIVERY"{"Thiết bị đã chuyển trạng thái Định vị — yêu cầu bị hủy."}else{"Thiết bị đích không còn hợp lệ để bật Định vị."};
                    ui.label(T::new(why).size(12.0).color(red()));
                }
                ui.add_space(6.0);
                ui.horizontal(|ui|{
                    let r_ok=ui.scope(|ui|button(ui,"Bật Định vị",can_confirm,true));
                    #[cfg(test)] {self.test_rects.insert("locate:confirm".into(),r_ok.response.rect);}
                    if r_ok.inner{confirm=true;}
                    let r_cancel=ui.scope(|ui|button(ui,"Hủy",true,false));
                    #[cfg(test)] {self.test_rects.insert("locate:cancel".into(),r_cancel.response.rect);}
                    if r_cancel.inner{close=true;}
                });
            });
            let clicked_outside=!st.opened_this_frame&&win.as_ref().is_some_and(|w|w.response.clicked_elsewhere());
            st.opened_this_frame=false;
            if confirm{
                let fresh_row=self.rows.iter().find(|r|string(r,"device_key")==st.device_key).cloned();
                let fresh_st=fresh_row.as_ref().map(|r|normalize_locate_status(string(r,"locate_status"))).unwrap_or("");
                let fresh_srv=self.stats.as_ref().and_then(|s|s.get("locate_v1")).and_then(Value::as_bool)==Some(true);
                let fresh_ok=self.service_ready()
                    &&!self.locked
                    &&!self.logout_pending
                    &&st.session_gen==self.cmd_queue.session_gen()
                    &&!self.barrier_busy()
                    &&!self.target_busy(&st.device_key)
                    &&fresh_srv
                    &&fresh_row.as_ref().is_some_and(|r|!pending(r)&&!model::is_unenrolled_asset(r)&&r.get("locate_supported").and_then(Value::as_bool)==Some(true)&&fresh_st==st.expected_locate_status.as_str()&&fresh_st!="RINGING"&&fresh_st!="PENDING_DELIVERY"&&(string(r,"serial")==st.serial||(string(r,"serial").is_empty()&&st.serial==st.device_key)));
                if fresh_ok{
                    self.send(Cmd::LocateStart(vec![st.device_key]));
                }else{
                    self.status=if !self.service_ready(){
                        "Không kết nối được dịch vụ — đã hủy bật Định vị.".into()
                    }else if fresh_st!=st.expected_locate_status.as_str(){
                        "PDA đã chuyển trạng thái Định vị — đã hủy bật (không tự chuyển sang tắt).".into()
                    }else{
                        "PDA đích không còn hợp lệ để bật Định vị — đã hủy yêu cầu.".into()
                    };
                }
                self.locate_confirm=None;
            }else if !open||close||esc||clicked_outside{
                self.locate_confirm=None;
            }else{
                self.locate_confirm=Some(st);
            }
        }
        // ---- Dialog: Đổi Ca làm việc (2 bước shift-preview -> shift-change, đơn & hàng loạt) ----
        if self.shift_change_dialog.as_ref().is_some_and(|st|self.locked||!self.online||st.session_gen!=self.cmd_queue.session_gen()){
            self.shift_change_dialog=None;
        }
        if let Some(mut dlg)=self.shift_change_dialog.clone(){
            let svc_ok=self.service_ready();
            if dlg.submit_uncertain{ dlg.resolve_cal_open=false; }
            let svc_reason=self.service_block_reason();
            let srv_shift=self.server_shift_v1();
            let mut open=true;
            let mut close=false;
            let mut explicit_discard=false;
            let mut send_preview:Option<(Vec<String>,Option<String>)>=None;
            let mut send_change:Option<(String,Vec<Value>,String,String,bool)>=None;
            let key_to_serial=|dk:&str|->String{
                self.rows.iter().find(|r|string(r,"device_key")==dk).map(|r|string(r,"serial").to_owned()).filter(|s|!s.is_empty()).unwrap_or_else(||dk.chars().take(10).collect())
            };
            let scope_keys:Vec<String>=if dlg.active_scope.is_empty(){dlg.selected_keys.clone()}else{dlg.active_scope.clone()};
            let title_text=if scope_keys.len()==1{
                format!("Đổi Ca làm việc • {}",key_to_serial(&scope_keys[0]))
            }else{
                format!("Đổi Ca làm việc ({} PDA)",scope_keys.len())
            };
            centered_window(ctx,&title_text,640.0).id(egui::Id::new("pack6-shift-change-modal")).open(&mut open).resizable(false).show(ctx,|ui|{
                if dlg.confirm_discard_retry{
                    ui.label(bold_text("Chưa rõ kết quả đổi ca. Đóng sẽ mất khả năng thử lại yêu cầu này.").color(amber()));
                    ui.add_space(6.0);
                    ui.horizontal(|ui|{
                        let r_back=ui.scope(|ui|button(ui,"Quay lại",true,true));
                        #[cfg(test)] {self.test_rects.insert("shift:discard_back".into(),r_back.response.rect);}
                        if r_back.inner{dlg.confirm_discard_retry=false;}
                        let r_discard=ui.scope(|ui|button(ui,"Vẫn đóng",true,false));
                        #[cfg(test)] {self.test_rects.insert("shift:discard_confirm".into(),r_discard.response.rect);}
                        if r_discard.inner{explicit_discard=true;close=true;}
                    });
                    return;
                }
                if !svc_ok{
                    egui::Frame::new().fill(status_background(red())).stroke(Stroke::new(1.0,red())).corner_radius(6).inner_margin(egui::Margin::symmetric(8,6)).show(ui,|ui|{
                        ui.label(bold_text(format!("Mất dịch vụ: {svc_reason} — tạm khóa thao tác mạng.")).color(red()));
                    });
                    ui.add_space(4.0);
                }else if !srv_shift{
                    ui.label(bold_text("Máy chủ chưa hỗ trợ Ca làm việc (shift_v1).").color(amber()));
                    ui.add_space(4.0);
                }
                let offline_selected=scope_keys.iter().filter(|k|{
                    self.rows.iter().find(|r|string(r,"device_key")==k.as_str()).is_some_and(|r|v2_presence_cell(r,now(),self.online,&self.live_presence,&self.live_screen).0=="Ngoại tuyến")
                }).count();
                if offline_selected>0{
                    muted(ui,format!("Lưu ý: {offline_selected} PDA đang ngoại tuyến — vẫn đổi được Ca khi Backend đủ điều kiện, máy sẽ nhận Ca mới khi kết nối lại."));
                }
                if dlg.loading{
                    ui.horizontal(|ui|{ui.spinner();ui.label("Đang tải xem trước phạm vi đổi Ca…");});
                }
                if !dlg.preview_error.is_empty(){
                    ui.label(bold_text(format!("Lỗi xem trước: {}",dlg.preview_error)).color(red()));
                    let retry_ctx=&dlg.active_preview_req;
                    let retry_serials:Vec<_>=retry_ctx.device_keys.iter().map(|k|key_to_serial(k)).collect();
                    let date_note=retry_ctx.resolve_business_date.as_deref().map_or(String::new(),|d|format!(" • Ngày xác nhận: {}",model::format_iso_as_vn_date(d)));
                    muted(ui,format!("Phạm vi sẽ thử lại ({} PDA): {}{date_note}",retry_ctx.device_keys.len(),retry_serials.join(", ")));
                    let can_retry_prev=svc_ok&&srv_shift&&!dlg.loading&&!dlg.submitting&&!dlg.submit_uncertain&&!retry_ctx.device_keys.is_empty();
                    let r_retry=ui.scope(|ui|button(ui,"Xem trước lại",can_retry_prev,false));
                    #[cfg(test)] {self.test_rects.insert("shift:retry_preview".into(),r_retry.response.rect);}
                    if r_retry.inner{
                        send_preview=Some((retry_ctx.device_keys.clone(),retry_ctx.resolve_business_date.clone()));
                    }
                }
                if let Some(res)=dlg.result.clone(){
                    let upd=res.get("updated_groups").and_then(Value::as_array).cloned().unwrap_or_default();
                    let noop=res.get("noop_groups").and_then(Value::as_array).cloned().unwrap_or_default();
                    let skip=res.get("skipped_groups").and_then(Value::as_array).cloned().unwrap_or_default();
                    let replay=res.get("idempotent_replay").and_then(Value::as_bool).unwrap_or(false);
                    ui.label(bold_text(format!("Kết quả đổi Ca{}: {} cập nhật • {} không đổi • {} bỏ qua",if replay{" (đối soát lại)"}else{""},upd.len(),noop.len(),skip.len())).color(if skip.is_empty(){green()}else{amber()}));
                    egui::ScrollArea::vertical().id_salt("shift-res-scroll").max_height(220.0).show(ui,|ui|{
                        for g in &upd{
                            let rev_unch=g.get("shift_revision_unchanged").and_then(Value::as_bool)==Some(true);
                            let note=if rev_unch{" (gắn ngày, Ca trùng — revision giữ nguyên)"}else{""};
                            ui.label(T::new(format!("✓ {} • {}: {} → {}{note}",string(g,"employee_code"),string(g,"business_date"),string(g,"previous_shift_code"),string(g,"new_shift_label"))).color(green()));
                        }
                        for g in &noop{
                            ui.label(T::new(format!("• {} • {}: giữ nguyên {}",string(g,"employee_code"),string(g,"business_date"),string(g,"shift_label"))).color(ui_muted()));
                        }
                        for g in &skip{
                            ui.label(T::new(format!("⚠ {} • {}: bỏ qua ({})",string(g,"employee_code"),string(g,"business_date"),string(g,"reason"))).color(amber()));
                        }
                    });
                    if !skip.is_empty(){
                        match dlg.preview.as_ref().ok_or("Thiếu dữ liệu lần xem trước gốc.").and_then(|p|extract_skipped_retry_keys(p,&res)){
                            Ok(retry_keys)=>{
                                let r_skip=ui.scope(|ui|button(ui,"Xem trước lại nhóm bị bỏ qua",svc_ok&&srv_shift&&!dlg.loading&&!dlg.submitting&&!dlg.submit_uncertain,false));
                                #[cfg(test)] {self.test_rects.insert("shift:retry_skipped".into(),r_skip.response.rect);}
                                if r_skip.inner{
                                    send_preview=Some((retry_keys,dlg.active_resolve_date.clone()));
                                }
                            }
                            Err(err_txt)=>{
                                muted(ui,format!("Không thể xem trước lại tự động: {err_txt}"));
                            }
                        }
                    }
                }else if dlg.preview_matches_active||dlg.date_changed_needs_preview||dlg.submit_uncertain{
                  if let Some(prev)=dlg.preview.clone(){
                    let sum=prev.get("summary");
                    let emp_n=sum.and_then(|s|s.get("affected_employee_count")).and_then(Value::as_u64).unwrap_or(0);
                    let tot_n=sum.and_then(|s|s.get("total_affected_device_count")).and_then(Value::as_u64).unwrap_or(0);
                    let extra_n=sum.and_then(|s|s.get("extra_affected_device_count")).and_then(Value::as_u64).unwrap_or(0);
                    let unres_n=sum.and_then(|s|s.get("unresolved_time_count")).and_then(Value::as_u64).unwrap_or(0);
                    let skip_n=sum.and_then(|s|s.get("skipped_count")).and_then(Value::as_u64).unwrap_or(0);
                    if dlg.date_changed_needs_preview{
                        ui.label(bold_text(format!("Đã đổi ngày xác nhận sang {} — bản xem trước cũ đã vô hiệu, hãy bấm \"Xem trước với ngày này\" trước khi áp dụng.",model::format_iso_as_vn_date(&dlg.resolve_date_input))).color(amber()));
                    }else{
                        ui.label(bold_text(format!("Phạm vi: {emp_n} người • {tot_n} máy bị ảnh hưởng ({extra_n} ngoài lựa chọn) • {unres_n} chờ xác minh ngày • {skip_n} bỏ qua")));
                    }
                    if let Some(rd)=dlg.active_resolve_date.as_deref(){
                        muted(ui,format!("Ngày xác nhận đang dùng: {}",model::format_iso_as_vn_date(rd)));
                    }
                    let groups=prev.get("groups").and_then(Value::as_array).cloned().unwrap_or_default();
                    let unres=prev.get("unresolved_time_devices").and_then(Value::as_array).cloned().unwrap_or_default();
                    let skipped=prev.get("skipped").and_then(Value::as_array).cloned().unwrap_or_default();
                    let mut cal_anchor:Option<egui::Rect>=None;
                    egui::ScrollArea::vertical().id_salt("shift-prev-scroll").max_height(210.0).show(ui,|ui|{
                        if dlg.preview_matches_active{
                            for g in &groups{
                                let emp=string(g,"employee_code");
                                let name=string(g,"full_name");
                                let bd=string(g,"business_date");
                                let cur=if string(g,"current_shift_label").is_empty(){"Chưa có Ca"}else{string(g,"current_shift_label")};
                                let rev=number(g,"current_shift_revision");
                                let all_n=g.get("all_device_keys").and_then(Value::as_array).map_or(0,Vec::len);
                                let extra_keys=g.get("extra_device_keys").and_then(Value::as_array).cloned().unwrap_or_default();
                                let unres_keys=g.get("unresolved_device_keys").and_then(Value::as_array).cloned().unwrap_or_default();
                                let extra_txt=if extra_keys.is_empty(){String::new()}else{
                                    let ss:Vec<_>=extra_keys.iter().filter_map(Value::as_str).map(key_to_serial).collect();
                                    format!(" • Ngoài lựa chọn: {}",ss.join(", "))
                                };
                                let unres_txt=if unres_keys.is_empty(){String::new()}else{
                                    format!(" • Gắn ngày cho {} máy chờ xác minh",unres_keys.len())
                                };
                                ui.label(format!("{emp} ({name}) • Ngày {} • Hiện tại: {cur} (r{rev}) • {all_n} máy{extra_txt}{unres_txt}",model::format_iso_as_vn_date(bd)));
                            }
                        }
                        if !unres.is_empty()||dlg.active_resolve_date.is_some()||dlg.date_changed_needs_preview{
                            if dlg.preview_matches_active&&!groups.is_empty(){ui.separator();}
                            if !unres.is_empty(){
                                ui.label(bold_text("Máy chờ xác minh ngày nghiệp vụ (chọn ngày rõ ràng, không tự xác nhận):").color(amber()));
                                for u in &unres{
                                    let dk=string(u,"device_key").to_owned();
                                    let ser=string(u,"serial");
                                    let emp=string(u,"employee_code");
                                    let mut chk=dlg.resolve_keys_selected.contains(&dk);
                                    let chk_enabled=!dlg.submit_uncertain;
                                    let chk_resp=ui.add_enabled(chk_enabled,egui::Checkbox::new(&mut chk,format!("{ser} • {emp} ({})",string(u,"shift_status_label"))));
                                    if chk_resp.changed()&&chk_enabled{
                                        if chk{dlg.resolve_keys_selected.insert(dk);}else{dlg.resolve_keys_selected.remove(&dk);}
                                    }
                                }
                            }
                            ui.horizontal(|ui|{
                                ui.label("Ngày xác nhận:");
                                let display_date=model::format_iso_as_vn_date(&dlg.resolve_date_input);
                                let btn_r=ui.add_enabled(!dlg.loading&&!dlg.submitting&&!dlg.submit_uncertain,egui::Button::new(format!("{display_date} ▾")).min_size(Vec2::new(118.0,26.0))).on_disabled_hover_text(if dlg.submit_uncertain{"Kết quả chưa rõ — không thể đổi ngày cho đến khi thử lại xong"}else{""});
                                cal_anchor=Some(btn_r.rect);
                                #[cfg(test)] {self.test_rects.insert("shift:resolve_date_btn".into(),btn_r.rect);}
                                if btn_r.clicked(){
                                    dlg.resolve_cal_open=!dlg.resolve_cal_open;
                                    if dlg.resolve_cal_open{
                                        use chrono::Datelike;
                                        let cur_d=model::parse_iso_date(&dlg.resolve_date_input).unwrap_or_else(model::vn_today);
                                        dlg.resolve_cal_year=cur_d.year();
                                        dlg.resolve_cal_month=cur_d.month();
                                    }
                                }
                                let date_ok=model::is_iso_business_date(&dlg.resolve_date_input);
                                let chosen_unres:Vec<String>=if dlg.resolve_keys_selected.is_empty(){
                                    scope_keys.clone()
                                }else{
                                    dlg.resolve_keys_selected.iter().cloned().collect()
                                };
                                let btn_lbl=if dlg.resolve_keys_selected.is_empty(){"Xem trước với ngày này"}else{"Xem trước nhóm đã chọn"};
                                let r_date=ui.scope(|ui|button(ui,btn_lbl,svc_ok&&srv_shift&&date_ok&&!dlg.loading&&!dlg.submitting&&!dlg.resolve_cal_open&&!dlg.submit_uncertain,false));
                                #[cfg(test)] {self.test_rects.insert("shift:resolve_date_preview".into(),r_date.response.rect);}
                                if r_date.inner{
                                    send_preview=Some((chosen_unres,Some(dlg.resolve_date_input.trim().to_owned())));
                                }
                            });
                        }
                        if dlg.preview_matches_active&&!skipped.is_empty(){
                            ui.separator();
                            ui.label(bold_text("Bỏ qua:").color(ui_muted()));
                            for sk in &skipped{
                                let ser=if string(sk,"serial").is_empty(){key_to_serial(string(sk,"device_key"))}else{string(sk,"serial").to_owned()};
                                muted(ui,format!("• {ser}: {}",string(sk,"reason")));
                            }
                        }
                    });
                    if dlg.resolve_cal_open&&!dlg.submit_uncertain{
                        if let Some(anchor)=cal_anchor{
                            let screen=ctx.screen_rect();
                            let pop_w=272.0_f32;
                            let pop_h=274.0_f32;
                            let px=anchor.left().min((screen.right()-pop_w-8.0).max(screen.left()+8.0)).max(screen.left()+8.0);
                            let py=if anchor.bottom()+pop_h+8.0<=screen.bottom(){
                                anchor.bottom()+4.0
                            }else{
                                (anchor.top()-pop_h-4.0).max(screen.top()+8.0)
                            };
                            let today_vn=model::vn_today();
                            let selected_d=model::parse_iso_date(&dlg.resolve_date_input).unwrap_or(today_vn);
                            if ctx.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::Escape)){
                                dlg.resolve_cal_open=false;
                            }else{
                                let area_resp=egui::Area::new(egui::Id::new("shift-resolve-date-cal"))
                                    .order(egui::Order::Foreground)
                                    .fixed_pos(egui::pos2(px,py))
                                    .interactable(true)
                                    .show(ctx,|ui|{
                                        egui::Frame::popup(ui.style())
                                            .fill(panel())
                                            .stroke(Stroke::new(1.2_f32,accent()))
                                            .corner_radius(8)
                                            .inner_margin(egui::Margin::same(8))
                                            .show(ui,|ui|{
                                                ui.set_min_width(pop_w-16.0);
                                                ui.set_max_width(pop_w-16.0);
                                                ui.horizontal(|ui|{
                                                    if ui.small_button("«").on_hover_text("Năm trước").clicked(){
                                                        let (y,m)=model::shift_calendar_year(dlg.resolve_cal_year,dlg.resolve_cal_month,-1);
                                                        dlg.resolve_cal_year=y;dlg.resolve_cal_month=m;
                                                    }
                                                    if ui.small_button("‹").on_hover_text("Tháng trước").clicked(){
                                                        let (y,m)=model::shift_calendar_month(dlg.resolve_cal_year,dlg.resolve_cal_month,-1);
                                                        dlg.resolve_cal_year=y;dlg.resolve_cal_month=m;
                                                    }
                                                    ui.with_layout(Layout::centered_and_justified(egui::Direction::LeftToRight),|ui|{
                                                        ui.label(bold_text(format!("Tháng {:02} / {}",dlg.resolve_cal_month,dlg.resolve_cal_year)));
                                                    });
                                                    if ui.small_button("›").on_hover_text("Tháng sau").clicked(){
                                                        let (y,m)=model::shift_calendar_month(dlg.resolve_cal_year,dlg.resolve_cal_month,1);
                                                        dlg.resolve_cal_year=y;dlg.resolve_cal_month=m;
                                                    }
                                                    if ui.small_button("»").on_hover_text("Năm sau").clicked(){
                                                        let (y,m)=model::shift_calendar_year(dlg.resolve_cal_year,dlg.resolve_cal_month,1);
                                                        dlg.resolve_cal_year=y;dlg.resolve_cal_month=m;
                                                    }
                                                });
                                                ui.add_space(4.0);
                                                egui::Grid::new("shift-cal-grid").spacing(Vec2::new(3.0,3.0)).show(ui,|ui|{
                                                    for wd in ["T2","T3","T4","T5","T6","T7","CN"]{
                                                        ui.allocate_ui_with_layout(Vec2::new(32.0,20.0),Layout::centered_and_justified(egui::Direction::LeftToRight),|ui|{
                                                            ui.label(T::new(wd).size(11.5).strong().color(if wd=="CN"{amber()}else{ui_muted()}));
                                                        });
                                                    }
                                                    ui.end_row();
                                                    let grid=model::calendar_month_grid(dlg.resolve_cal_year,dlg.resolve_cal_month);
                                                    for week in grid.chunks(7){
                                                        for cell in week{
                                                            if let Some(day)=*cell{
                                                                use chrono::Datelike;
                                                                let is_sel=day==selected_d;
                                                                let is_today=day==today_vn;
                                                                let fill=if is_sel{accent()}else if is_today{status_background(accent())}else{C::TRANSPARENT};
                                                                let stroke=if is_today&&is_sel{Stroke::new(1.5_f32,white())}else if is_today{Stroke::new(1.4_f32,accent())}else{Stroke::NONE};
                                                                let txt_col=if is_sel{C::WHITE}else if is_today{accent()}else{white()};
                                                                let btn=egui::Button::new(T::new(format!("{}",day.day())).size(12.0).color(txt_col).strong())
                                                                    .fill(fill).stroke(stroke).corner_radius(4).min_size(Vec2::new(32.0,24.0));
                                                                if ui.add(btn).clicked(){
                                                                    dlg.select_resolve_date(day);
                                                                }
                                                            }else{
                                                                ui.allocate_space(Vec2::new(32.0,24.0));
                                                            }
                                                        }
                                                        ui.end_row();
                                                    }
                                                });
                                                ui.add_space(6.0);
                                                ui.horizontal(|ui|{
                                                    if ui.small_button(format!("Hôm nay ({})",model::format_vn_date(today_vn))).clicked(){
                                                        dlg.select_resolve_date(today_vn);
                                                    }
                                                    ui.with_layout(Layout::right_to_left(Align::Center),|ui|{
                                                        if ui.small_button("Đóng").clicked(){
                                                            dlg.resolve_cal_open=false;
                                                        }
                                                    });
                                                });
                                            });
                                    });
                                let clicked_outside=ctx.input(|i|i.pointer.any_pressed())
                                    &&ctx.input(|i|i.pointer.interact_pos().is_some_and(|p|!area_resp.response.rect.contains(p)&&!anchor.contains(p)));
                                if clicked_outside{
                                    dlg.resolve_cal_open=false;
                                }
                            }
                        }
                    }
                    if dlg.preview_matches_active||dlg.submit_uncertain{
                    ui.separator();
                    ui.horizontal(|ui|{
                        ui.label(bold_text("Ca đích:"));
                        for (code,lbl) in [("CA_1","Ca 1"),("CA_2","Ca 2"),("CA_HC","Ca HC")]{
                            let sel=dlg.target_shift==code;
                            if ui.add_enabled(!dlg.submitting&&!dlg.submit_uncertain,egui::SelectableLabel::new(sel,lbl)).clicked(){
                                dlg.target_shift=code.to_owned();
                            }
                        }
                    });
                    if !dlg.submit_error.is_empty(){
                        ui.label(bold_text(&dlg.submit_error).color(red()));
                    }
                    if dlg.submit_uncertain{
                        if let Some((sc,gr,rs,ik))=dlg.pending_retry_payload.clone(){
                            ui.label(T::new("Kết quả mạng chưa rõ — giữ nguyên khóa chống lặp để thử lại an toàn.").color(amber()));
                            ui.label(T::new("Không thể đổi ngày, phạm vi, Ca hoặc tạo xem trước mới cho đến khi kết quả được xử lý. Đóng cửa sổ sẽ mất khả năng thử lại; hệ thống không tự gửi lại.").size(11.5).color(ui_muted()));
                            let r_ret=ui.scope(|ui|button(ui,"Thử lại cùng yêu cầu",svc_ok&&srv_shift&&!dlg.loading&&!dlg.submitting&&!dlg.resolve_cal_open,true));
                            #[cfg(test)] {self.test_rects.insert("shift:retry_change".into(),r_ret.response.rect);}
                            if r_ret.inner{
                                send_change=Some((sc,gr,rs,ik,true));
                            }
                        }
                    }else{
                        let built_groups=model::build_shift_change_groups(&groups);
                        let can_apply=svc_ok&&srv_shift&&!dlg.loading&&!dlg.submitting&&!dlg.resolve_cal_open&&!dlg.target_shift.is_empty()&&built_groups.is_ok();
                        let r_app=ui.scope(|ui|button(ui,if dlg.submitting{"Đang áp dụng…"}else{"Áp dụng đổi Ca"},can_apply,true));
                        #[cfg(test)] {self.test_rects.insert("shift:apply_change".into(),r_app.response.rect);}
                        if r_app.inner{
                            if let Ok(gr)=built_groups{
                                let reason_trim=String::new();
                                let sig=format!("{}|{}|{}",dlg.target_shift,reason_trim,Value::Array(gr.clone()));
                                let idem=if dlg.last_intent_sig==sig&&!dlg.idempotency_key.is_empty(){
                                    dlg.idempotency_key.clone()
                                }else{
                                    format!("shift-{}",uuid::Uuid::new_v4())
                                };
                                send_change=Some((dlg.target_shift.clone(),gr,reason_trim,idem,false));
                            }
                        }
                    }
                    }
                  }
                }
                ui.add_space(6.0);
                ui.horizontal(|ui|{
                    let r_close=ui.scope(|ui|button(ui,"Đóng",true,false));
                    #[cfg(test)] {self.test_rects.insert("shift:close".into(),r_close.response.rect);}
                    if r_close.inner{close=true;}
                });
            });
            if !open||close{
                if dlg.request_close(explicit_discard){
                    self.shift_change_dialog=None;
                }else{
                    self.shift_change_dialog=Some(dlg);
                }
            }else{
                // Persist non-dispatch UI edits (target_shift, reason, resolve_date_input, checkboxes)
                // first, then dispatch through shared helpers which own loading/submitting/error state.
                self.shift_change_dialog=Some(dlg);
                if let Some((keys,res_date))=send_preview{
                    self.dispatch_shift_preview(keys,res_date);
                }else if let Some((sc,gr,rs,ik,is_retry))=send_change{
                    self.dispatch_shift_change(sc,gr,rs,ik,is_retry);
                }
            }
        }
        // ---- Dialog: Xem chi tiết & Nhật ký thiết bị (hỗ trợ cả PDA đã enroll và tài sản nhập tay) ----
        if let Some(target_id)=self.detail_target.clone(){
            let mut open=true;let mut close=false;
            let row=self.rows.iter().find(|r|asset_selection_id(r)==target_id).cloned();
            if let Some(r)=row{
                let serial=string(&r,"serial").to_owned();
                let at=now();
                let dk=string(&r,"device_key").to_owned();
                let live_locked=!dk.is_empty()&&self.live_locked_keys().contains(&dk);
                let ota_target=model::extract_ota_target(self.stats.as_ref());
                let launcher=model::launcher_column_display(&r,at,live_locked,ota_target.as_ref());
                let (ext_lbl,_)=model::exterior_column_display(&r);
                let ext_detail=if model::review_flag(&r){format!("{ext_lbl} • Cần đối soát")}else{ext_lbl.to_owned()};
                let cls=model::classify_row(&r,at,live_locked,ota_target.as_ref());
                let (conn,_,_)=v2_presence_cell(&r,at,self.online,&self.live_presence,&self.live_screen);
                let (bat,_,_)=v2_battery_cell(&r,conn=="Online"||conn=="Trực tuyến",&self.live_batteries);
                centered_window(ctx,format!("Chi tiết PDA • {serial}"),520.0).id(egui::Id::new("v21-detail-modal")).open(&mut open).resizable(false).show(ctx,|ui|{
                    egui::Grid::new("detail-grid").num_columns(2).striped(true).spacing([14.0,4.0]).show(ui,|ui|{
                        ui.label(T::new("Model").color(ui_muted()));ui.label(if string(&r,"model").is_empty(){"—"}else{string(&r,"model")});ui.end_row();
                        ui.label(T::new("Tài sản").color(ui_muted()));ui.label(cls.map_or("Chờ duyệt",|c|if c.asset_available{"Khả dụng"}else{"Không khả dụng"}));ui.end_row();
                        ui.label(T::new("Tình trạng").color(ui_muted()));ui.label(cls.map_or("Chờ duyệt",|c|c.status.table_label()));ui.end_row();
                        ui.label(T::new("Ngoại quan").color(ui_muted()));ui.label(&ext_detail);ui.end_row();
                        ui.label(T::new("Launcher & Version").color(ui_muted()));ui.label(&launcher.label);ui.end_row();
                        let detail_lock=model::classify_timed_lock(&r,at);
                        ui.label(T::new("Trạng thái khóa").color(ui_muted()));ui.label(detail_lock.combined_summary());ui.end_row();
                        let detail_shift=model::shift_column_display(&r,self.server_shift_v1());
                        ui.label(T::new("Ca làm việc").color(ui_muted()));ui.label(detail_shift.tooltip.replace('\n'," • "));ui.end_row();
                        ui.label(T::new("Kết nối & Pin").color(ui_muted()));ui.label(format!("{conn} • {bat}"));ui.end_row();
                        ui.label(T::new("Nhân viên giữ máy").color(ui_muted()));ui.label(format!("{} • {} ({})",string(&r,"employee"),string(&r,"full_name"),string(&r,"contractor")));ui.end_row();
                    });
                    if let Some(tracked)=self.b2_closures.get(&dk){
                        let view=model::reconcile_b2_closure(tracked,Some(&r));
                        ui.add_space(6.0);
                        ui.separator();
                        ui.label(bold_text(if view.superseded_by_new_loan{"Trạng thái đóng phiên B2 gần nhất (phiên trước)"}else{"Trạng thái đóng phiên B2"}));
                        muted(ui,format!("{} • {} • {}",view.service_label,view.launcher_label,view.picker_label));
                    }
                    let perm=model::permission_report_summary(&r);
                    ui.add_space(6.0);
                    ui.separator();
                    ui.label(bold_text("Báo cáo quyền & Ngoại lệ (chỉ để xem)"));
                    ui.label(T::new(&perm.headline).color(if !perm.reported{ui_muted()}else if perm.missing_badge_count>0{amber()}else{green()}));
                    if perm.reported{
                        if !perm.grantable_missing.is_empty(){
                            muted(ui,format!("Thiếu quyền cấp được: {}",perm.grantable_missing.join(", ")));
                        }
                        if !perm.os_or_hw_limits.is_empty(){
                            muted(ui,format!("Giới hạn OS/ROM/phần cứng: {}",perm.os_or_hw_limits.join(", ")));
                        }
                        if !perm.policy_items.is_empty(){
                            muted(ui,format!("Quản lý theo chính sách: {}",perm.policy_items.join(", ")));
                        }
                        muted(ui,format!("Ngoại lệ hiện hành: {}",perm.exceptions_summary));
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui|{
                        if button(ui,"Mở nhật ký quản trị",self.service_ready()&&!self.barrier_busy(),false){self.audit_open=true;self.send(Cmd::AuditList);close=true;}
                        if button(ui,"Đóng",true,true){close=true;}
                    });
                });
            }else{close=true;}
            if !open||close{self.detail_target=None;}
        }
        // ---- Dialog: Xóa hàng loạt (Preview hỗn hợp manual + enrolled, xác thực OWNER một lần) ----
        if !self.delete_batch_targets.is_empty(){
            let targets=self.delete_batch_targets.clone();
            let is_owner=self.user.trim().eq_ignore_ascii_case("tamnv2");
            let base_ready=self.service_ready()&&!self.busy&&!self.adb_panel.busy()&&self.drafts.is_empty()&&is_owner;
            let now_ms=now();
            let mut normal_items:Vec<DeleteBatchItem>=Vec::new();
            let mut emergency_items:Vec<DeleteBatchItem>=Vec::new();
            let mut preview_lines:Vec<(String,String,egui::Color32)>=Vec::new();
            let mut scope_changed=false;
            let mut refreshed_targets:Vec<(String,String,i64)>=Vec::new();
            for (key,serial,rev) in &targets{
                let Some(row)=self.rows.iter().find(|r|string(r,"device_key")==key&&!pending(r)) else {
                    scope_changed=true;
                    preview_lines.push((serial.clone(),"Đã xóa / không còn trong danh sách".into(),ui_muted()));
                    continue;
                };
                let cur_rev=number(row,"state_rev");
                let cur_serial=string(row,"serial").to_owned();
                refreshed_targets.push((key.clone(),cur_serial.clone(),cur_rev));
                if cur_rev!=*rev||cur_serial!=*serial{
                    scope_changed=true;
                    preview_lines.push((cur_serial,"Xung đột trạng thái (đã thay đổi revision — cần xem trước lại)".into(),red()));
                    continue;
                }
                let kind_tag=if model::manual_asset_only(row){"Nhập tay"}else{"Đã đăng ký"};
                match model::classify_delete_eligibility(row,is_owner,now_ms){
                    model::DeleteEligibility::EligibleNormal=>{
                        preview_lines.push((format!("{serial} ({kind_tag})"),"Đủ điều kiện xóa thường".into(),green()));
                        normal_items.push(DeleteBatchItem{device:key.clone(),serial:serial.clone(),revision:*rev,mode:"normal".into(),reason:String::new()});
                    }
                    model::DeleteEligibility::RequiresEmergency(why)=>{
                        let emp=string(row,"employee");
                        let label=if emp.is_empty(){why.to_owned()}else{format!("{why} (MNV: {emp})")};
                        preview_lines.push((format!("{serial} ({kind_tag})"),label,amber()));
                        emergency_items.push(DeleteBatchItem{device:key.clone(),serial:serial.clone(),revision:*rev,mode:"emergency".into(),reason:AUTO_REASON_EMERGENCY_DELETE.to_owned()});
                    }
                    model::DeleteEligibility::Denied(why)=>{
                        preview_lines.push((format!("{serial} ({kind_tag})"),why.to_owned(),red()));
                    }
                }
            }
            let total_actionable=normal_items.len()+emergency_items.len();
            let emergency_ready=emergency_items.is_empty()||self.delete_emergency_ack;
            let can_submit=base_ready&&!scope_changed&&total_actionable>0&&emergency_ready&&!self.delete_proof.trim().is_empty();
            let mut open=true;let mut close=false;let mut re_preview=false;
            centered_window(ctx,"Xem trước xóa hàng loạt (OWNER)",560.0).id(egui::Id::new("v21-delete-batch")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(bold_text(format!(
                    "Đã chọn {}: {} xóa thường • {} cần thu hồi khẩn cấp",
                    targets.len(),normal_items.len(),emergency_items.len()
                )).color(red()));
                muted(ui,"Mỗi thiết bị được kiểm tra lại quyền và revision độc lập qua luồng xóa chuẩn. Xác thực OWNER một lần cho toàn batch.");
                if scope_changed{
                    ui.label(T::new("Phạm vi hoặc revision đã thay đổi sau khi chọn — cần bấm 'Xem trước lại' trước khi thực thi.").color(red()));
                }
                ui.add_space(4.0);
                egui::ScrollArea::vertical().id_salt("delete-batch-list").max_height(170.0).show(ui,|ui|{
                    for (name,desc,color) in &preview_lines{
                        ui.horizontal_wrapped(|ui|{
                            ui.label(bold_text(format!("• {name}:")));
                            ui.label(T::new(desc).color(*color));
                        });
                    }
                });
                if !emergency_items.is_empty(){
                    ui.add_space(6.0);
                    ui.separator();
                    ui.label(bold_text(format!("Phần thu hồi khẩn cấp ({} thiết bị) — cần xác nhận riêng:",emergency_items.len())).color(amber()));
                    muted(ui,"Đóng phiên mượn trên máy chủ, thu hồi credential cũ, giữ tài sản vật lý và lịch sử. Không reset Android, không gỡ APK.");
                    ui.checkbox(&mut self.delete_emergency_ack,format!("Tôi xác nhận Thu hồi khẩn cấp cho {} PDA không ở trạng thái an toàn",emergency_items.len()));
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui|{
                    if button(ui,"Gửi OTP Email",base_ready,false){self.send(Cmd::RequestCode("tamnv2".into()));}
                    ui.add_sized([200.0,32.0],egui::TextEdit::singleline(&mut self.delete_proof).id(egui::Id::new("otp-delete-batch-proof")).vertical_align(Align::Center).hint_text("OTP PDA / xác thực OWNER"));
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui|{
                    if scope_changed&&button(ui,"Xem trước lại",!refreshed_targets.is_empty(),false){re_preview=true;}
                    if button(ui,&format!("Xác nhận xóa ({total_actionable} thiết bị)"),can_submit,true){
                        let mut batch_items=normal_items.clone();
                        batch_items.extend(emergency_items.clone());
                        let proof=Zeroizing::new(std::mem::take(&mut self.delete_proof));
                        let batch_id=if self.delete_idem_key.is_empty(){format!("batch-{}",uuid::Uuid::new_v4())}else{self.delete_idem_key.clone()};
                        self.send(Cmd::DeleteDeviceBatch{batch_id,targets:batch_items,proof});
                        close=true;
                    }
                    if button(ui,"Đóng",true,false){close=true;}
                });
            });
            if re_preview{
                self.delete_batch_targets=refreshed_targets;
                self.delete_idem_key=format!("batch-{}",uuid::Uuid::new_v4());
                self.delete_emergency_ack=false;
            }else if !open||close{
                self.delete_batch_targets.clear();
                self.delete_proof.zeroize();
                self.delete_reason.clear();
                self.delete_emergency_ack=false;
                self.delete_idem_key.clear();
            }
        }
        // ---- Dialog: Recall Loan / Server-Immediate Force Return (single & batch) ----
        if (!self.recall_preview_targets.is_empty()||!self.recall_targets.is_empty())
            &&(self.locked||!self.online||self.recall_session_gen!=self.cmd_queue.session_gen())
        {
            self.recall_targets.clear();
            self.recall_preview_targets.clear();
            self.recall_reason.clear();
            self.recall_mode_immediate=false;
            self.recall_immediate_confirm=false;
            self.recall_batch_id.clear();
        }
        if !self.recall_preview_targets.is_empty()||!self.recall_targets.is_empty(){
            let mut open=true;
            let mut close=false;
            let preview_targets=self.recall_preview_targets.clone();
            let launcher_targets=self.recall_targets.clone();
            let server_cap=self.server_supports_immediate_force_return;
            if self.recall_mode_immediate&&!server_cap{
                self.recall_mode_immediate=false;
            }
            let active_count=if self.recall_mode_immediate{preview_targets.len()}else{launcher_targets.len()};
            centered_window(ctx,"Thoát MNV",540.0).id(egui::Id::new("v2-recall")).open(&mut open).resizable(false).show(ctx,|ui|{
                ui.label(bold_text(format!("Phạm vi: {} PDA đang có phiên mượn",preview_targets.len().max(launcher_targets.len()))).color(amber()));
                ui.add_space(4.0);
                ui.horizontal(|ui|{
                    ui.add_enabled_ui(server_cap,|ui|{
                        if ui.radio(self.recall_mode_immediate,"Thoát ngay trên server (mặc định)").clicked(){
                            self.recall_mode_immediate=true;
                            self.recall_immediate_confirm=false;
                        }
                    });
                    if ui.radio(!self.recall_mode_immediate,"Thu hồi qua Launcher (tùy chọn)").clicked(){
                        self.recall_mode_immediate=false;
                        self.recall_immediate_confirm=false;
                    }
                });
                if !server_cap{
                    ui.label(T::new("Backend hiện tại chưa hỗ trợ Thoát ngay trên server (B2). Chỉ cho phép chọn Thu hồi qua Launcher cũ.").size(12.0).color(amber()));
                }
                if self.recall_mode_immediate{
                    ui.label(bold_text("Đóng phiên ngay trên Service, đồng bộ Launcher và gửi yêu cầu đăng xuất Báo hàng 1291. PDA ngoại tuyến sẽ tự đồng bộ khi trực tuyến trở lại.").size(12.0).color(amber()));
                }else{
                    muted(ui,"Gửi lệnh RECALL_LOAN tới Launcher. Nếu PDA ngoại tuyến, phiên chỉ đóng sau khi thiết bị nhận và thực thi lệnh.");
                }
                ui.add_space(4.0);
                egui::ScrollArea::vertical().id_salt("recall-targets-list").max_height(130.0).show(ui,|ui|{
                    for t in &preview_targets{
                        let conn=if t.online{"Trực tuyến"}else{"Ngoại tuyến"};
                        let has_recall=self.live_commands.values().any(|c|c.device_key==t.device_key&&c.command_type==v2_contract::CommandType::RecallLoan&&matches!(c.state,v2_contract::CommandState::Queued|v2_contract::CommandState::Sent|v2_contract::CommandState::Acked));
                        let mut flags=vec![conn];
                        if t.return_pending{flags.push("Chờ trả");}
                        if has_recall{flags.push("Đã gửi thu hồi");}
                        ui.label(format!("• {} | MNV: {} | {}",t.serial,if t.employee.is_empty(){"—"}else{t.employee.as_str()},flags.join(", ")));
                    }
                });
                if self.recall_mode_immediate{
                    ui.checkbox(&mut self.recall_immediate_confirm,"Tôi xác nhận đóng phiên ngay trên Service và gửi yêu cầu đăng xuất Báo hàng 1291.");
                }
                if active_count==0{
                    muted(ui,if self.recall_mode_immediate{"Không có PDA nào đủ điều kiện thoát ngay trên server."}else{"Không có PDA nào đủ điều kiện Thu hồi qua Launcher (các máy đang Chờ trả cần chọn Thoát ngay trên server)."});
                }else if active_count>100{
                    muted(ui,"Thao tác hàng loạt hỗ trợ tối đa 100 PDA mỗi lượt.");
                }
                let can_submit=self.service_ready()&&!self.busy&&active_count>0&&active_count<=100&&(!self.recall_mode_immediate||(server_cap&&self.recall_immediate_confirm));
                if self.service_unreachable{ui.label(T::new("Không kết nối được dịch vụ — thao tác đã bị khóa.").size(12.0).color(red()));}
                ui.horizontal(|ui|{
                    let submit_label=if self.recall_mode_immediate{"Xác nhận thoát ngay trên server"}else{"Xác nhận thu hồi"};
                    let r_sub=ui.scope(|ui|button(ui,submit_label,can_submit,true));
                    #[cfg(test)] {self.test_rects.insert("recall:confirm".into(),r_sub.response.rect);}
                    if r_sub.inner{
                        let immediate=self.recall_mode_immediate;
                        self.recall_reason.clear();
                        let session_ok=self.recall_session_gen==self.cmd_queue.session_gen();
                        let targets_still_valid=if immediate{
                            !preview_targets.is_empty()&&preview_targets.iter().all(|t|{
                                self.rows.iter().any(|r|string(r,"device_key")==t.device_key&&!pending(r)&&!model::is_unenrolled_asset(r)&&string(r,"session")==t.session&&number(r,"loan_rev")==t.loan_rev&&number(r,"state_rev")==t.state_rev)
                            })
                        }else{
                            !launcher_targets.is_empty()&&launcher_targets.iter().all(|(k,sess,loan_rev,state_rev)|{
                                self.rows.iter().any(|r|string(r,"device_key")==k&&!pending(r)&&!model::is_unenrolled_asset(r)&&string(r,"session")==sess&&number(r,"loan_rev")==*loan_rev&&number(r,"state_rev")==*state_rev)
                            })
                        };
                        if !self.service_ready()||!session_ok||!targets_still_valid{
                            self.status=if !self.service_ready(){"Không kết nối được dịch vụ — thao tác thoát MNV đã bị khóa.".into()}else{"Phiên mượn hoặc PDA đích đã thay đổi — thao tác thoát MNV đã dừng.".into()};
                        }else if immediate{
                            let batch_id=if self.recall_batch_id.len()>=8{self.recall_batch_id.clone()}else{format!("frb-{}",uuid::Uuid::new_v4().simple())};
                            let items:Vec<supra_pda_manager_core::store::DurableForceReturnItem>=preview_targets.iter().map(|t|supra_pda_manager_core::store::DurableForceReturnItem{
                                device_key:t.device_key.clone(),
                                serial:t.serial.clone(),
                                employee:t.employee.clone(),
                                expected_loan_session_id:t.session.clone(),
                                expected_loan_rev:t.loan_rev,
                                expected_revision:t.state_rev,
                                idempotency_key:model::force_return_batch_item_idempotency_key(&batch_id,&t.device_key),
                                state:"pending".into(),
                                detail:String::new(),
                            }).collect();
                            self.send(Cmd::ForceReturnImmediateBatch{batch_id,reason:AUTO_REASON_FORCE_RETURN_IMMEDIATE.to_owned(),items});
                        }else{
                            let targets=std::mem::take(&mut self.recall_targets);
                            if targets.len()==1{
                                let (k,sess,rev,_)=targets[0].clone();
                                self.send(Cmd::V2RecallLoan(k,String::new(),sess,rev));
                            }else{
                                let keys:Vec<String>=targets.iter().map(|(k,_,_,_)|k.clone()).collect();
                                match supra_pda_manager_core::v2_contract::recall_batch_extra(&targets,AUTO_REASON_RECALL_BATCH){
                                    Ok(extra)=>{self.send(Cmd::V2Batch{op:"recall".into(),keys,extra});}
                                    Err(_)=>self.status="Không tạo được lệnh thu hồi hàng loạt: thiếu thông tin phiên mượn của PDA; hãy chọn lại.".into(),
                                }
                            }
                        }
                        close=true;
                    }
                    let r_can=ui.scope(|ui|button(ui,"Hủy",true,false));
                    #[cfg(test)] {self.test_rects.insert("recall:cancel".into(),r_can.response.rect);}
                    if r_can.inner{close=true;}
                });
            });
            if !open||close{
                self.recall_targets.clear();
                self.recall_preview_targets.clear();
                self.recall_reason.clear();
                self.recall_mode_immediate=false;
                self.recall_immediate_confirm=false;
                self.recall_batch_id.clear();
            }
        }
        // ---- Dialog: Reassign Revoke Lock ----
        if let Some((from_key,from_serial,from_rev))=self.reassign_from.clone(){
            let mut open=true;let mut close=false;
            centered_window(ctx,"Chuyển máy cưỡng chế",460.0).id(egui::Id::new("v2-reassign")).open(&mut open).resizable(false).show(ctx,|ui|{
                title(ui,&format!("Từ PDA: {from_serial}"));
                muted(ui,"Thực hiện đồng bộ một bước: thu hồi phiên trên máy cũ, cấp máy mới và gửi lệnh khóa xuống máy cũ.");
                let current_to=self.rows.iter().find(|r|string(r,"device_key")==self.reassign_to)
                    .map(|r|format!("{} • {}",string(r,"serial"),string(r,"model")))
                    .unwrap_or_else(||"Chọn PDA khả dụng thay thế".into());
                let mut picked_to=None;
                let at=now();
                egui::ComboBox::from_id_salt("v2-reassign-to").selected_text(current_to).width(400.0).show_ui(ui,|ui|{
                    for r in &self.rows{
                        let k=string(r,"device_key");
                        if !is_reassign_target_available(r,&from_key,at,&self.live_commands){continue;}
                        if ui.selectable_label(k==self.reassign_to,format!("{} • {}",string(r,"serial"),string(r,"model"))).clicked(){
                            picked_to=Some(k.to_owned());
                        }
                    }
                });
                if let Some(k)=picked_to{self.reassign_to=k;}
                let to_rev=self.rows.iter().find(|r|string(r,"device_key")==self.reassign_to).map(|r|number(r,"state_rev"));
                let valid=self.service_ready()&&!self.busy&&self.reassign_to.len()==64&&self.reassign_to!=from_key;
                ui.horizontal(|ui|{
                    let r_ok=ui.scope(|ui|button(ui,"Xác nhận chuyển máy",valid,true));
                    #[cfg(test)] {self.test_rects.insert("reassign:confirm".into(),r_ok.response.rect);}
                    if r_ok.inner{
                        let to=std::mem::take(&mut self.reassign_to);
                        self.reassign_reason.clear();
                        self.send(Cmd::V2ReassignRevokeLock{from:from_key.clone(),to,reason:AUTO_REASON_REASSIGN.to_owned(),from_rev:Some(from_rev),to_rev});
                        close=true;
                    }
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if !open||close{self.reassign_from=None;self.reassign_to.clear();self.reassign_reason.clear();}
        }
        if let Some(mut dlg)=self.asset_update_dialog.clone(){
            let mut open=true;let mut close=false;let mut submit=false;let mut reload=false;let mut retry_targets:Option<Vec<AssetBatchTarget>>=None;
            let is_batch=dlg.is_batch();
            let win_w=if is_batch{540.0}else{460.0};
            let win_title=if is_batch{format!("Cập nhật {} tài sản",dlg.items.len())}else{"Cập nhật tài sản".to_owned()};
            centered_window(ctx,win_title,win_w).id(egui::Id::new("v21-asset-update")).open(&mut open).resizable(false).vscroll(true).show(ctx,|ui|{
                if is_batch{
                    let (eligible,skipped)=dlg.plan_batch();
                    title(ui,&format!("{} tài sản đã chọn",dlg.items.len()));
                    let serial_preview:String=dlg.items.iter().take(8).map(|i|i.serial.as_str()).collect::<Vec<_>>().join(", ");
                    let suffix=if dlg.items.len()>8{format!(" (+{} khác)",dlg.items.len()-8)}else{String::new()};
                    muted(ui,format!("Phạm vi: {serial_preview}{suffix}"));
                    ui.add_space(4.0);
                    ui.label(bold_text("Trạng thái tài sản"));
                    ui.horizontal_wrapped(|ui|{
                        ui.selectable_value(&mut dlg.batch_asset_state,None,"Giữ nguyên");
                        for st in [
                            v2_contract::AssetState::Available,
                            v2_contract::AssetState::SentForRepair,
                            v2_contract::AssetState::DamagedAtDc,
                        ]{
                            ui.selectable_value(&mut dlg.batch_asset_state,Some(st),st.label());
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(bold_text("Ngoại quan"));
                    ui.horizontal_wrapped(|ui|{
                        ui.selectable_value(&mut dlg.batch_exterior,None,"Giữ nguyên");
                        for ext in [v2_contract::Exterior::Good,v2_contract::Exterior::ScreenBroken]{
                            ui.selectable_value(&mut dlg.batch_exterior,Some(ext),ext.label());
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(bold_text("Cần kiểm tra lại"));
                    ui.horizontal_wrapped(|ui|{
                        for flag in [TriStateFlag::Keep,TriStateFlag::Yes,TriStateFlag::No]{
                            ui.selectable_value(&mut dlg.batch_review_required,flag,flag.label());
                        }
                    });
                    ui.add_space(4.0);
                    muted(ui,format!("Sẽ cập nhật: {} • Bỏ qua: {}",eligible.len(),skipped.len()));
                    if !skipped.is_empty(){
                        egui::ScrollArea::vertical().id_salt("asset-batch-skip").max_height(88.0).show(ui,|ui|{
                            for (ser,reason) in &skipped{
                                ui.label(T::new(format!("• {ser}: {reason}")).size(11.5).color(amber()));
                            }
                        });
                    }
                    if let Some(report)=&dlg.batch_report{
                        let (ok,conflict,failed,unknown)=report.counts();
                        ui.add_space(4.0);
                        egui::Frame::new().fill(panel()).stroke(Stroke::new(1.0_f32,if conflict+failed+unknown>0{amber()}else{green()})).corner_radius(5).inner_margin(7).show(ui,|ui|{
                            ui.label(bold_text(format!("Kết quả: {ok} xong • {conflict} xung đột • {failed} lỗi • {unknown} chưa rõ")));
                            egui::ScrollArea::vertical().id_salt("asset-batch-results").max_height(110.0).show(ui,|ui|{
                                for r in &report.results{
                                    let col=match r.outcome{
                                        AssetBatchItemOutcome::Succeeded=>green(),
                                        AssetBatchItemOutcome::Conflict|AssetBatchItemOutcome::UnknownTimeout=>amber(),
                                        AssetBatchItemOutcome::Failed=>red(),
                                    };
                                    ui.label(T::new(format!("• {}: {}",r.target.serial,r.message)).size(11.5).color(col));
                                }
                            });
                            let retryable=report.retryable_targets();
                            if !retryable.is_empty(){
                                let r_retry=ui.scope(|ui|button(ui,&format!("Thử lại {} mục chưa xong",retryable.len()),self.service_ready()&&!self.barrier_busy(),true));
                                #[cfg(test)] {self.test_rects.insert("asset:batch_retry".into(),r_retry.response.rect);}
                                if r_retry.inner{
                                    retry_targets=Some(retryable);
                                }
                            }
                            if conflict>0{
                                let reload_en=if dlg.is_manual{self.service_ready()}else{self.online}&&!self.barrier_busy();
                                let r_br=ui.scope(|ui|button(ui,"Tải lại & xem trước mới",reload_en,false));
                                #[cfg(test)] {self.test_rects.insert("asset:batch_reload".into(),r_br.response.rect);}
                                if r_br.inner{
                                    reload=true;
                                }
                            }
                        });
                    }
                    if self.service_unreachable{ui.label(T::new("Không kết nối được dịch vụ — không thể lưu hoặc thử lại lúc này.").size(12.0).color(red()));}
                    ui.add_space(6.0);
                    let can_save=self.service_ready()&&!self.barrier_busy()&&dlg.has_changes()&&!eligible.is_empty()&&dlg.batch_report.is_none();
                    ui.horizontal(|ui|{
                        let r_bs=ui.scope(|ui|button(ui,&format!("Lưu ({} tài sản)",eligible.len()),can_save,true));
                        #[cfg(test)] {self.test_rects.insert("asset:batch_save".into(),r_bs.response.rect);}
                        if r_bs.inner{submit=true;}
                        if button(ui,"Đóng",true,false){close=true;}
                    });
                }else{
                    title(ui,&format!("{} • {}",dlg.serial,if dlg.is_manual{"Tài sản nhập tay"}else{"Thiết bị đã đăng ký"}));
                    ui.add_space(4.0);
                    ui.label(bold_text("Trạng thái tài sản"));
                    let has_active_session=dlg.items.first().is_some_and(|i|i.has_active_session);
                    let dept_pending_sync=dlg.items.first().is_some_and(|i|i.dept_loan_pending_sync);
                    ui.horizontal_wrapped(|ui|{
                        for st in [
                            v2_contract::AssetState::Available,
                            v2_contract::AssetState::LentOut,
                            v2_contract::AssetState::SentForRepair,
                            v2_contract::AssetState::DamagedAtDc,
                        ]{
                            let enabled=!has_active_session||st==dlg.initial_asset_state;
                            ui.add_enabled_ui(enabled,|ui|{ui.selectable_value(&mut dlg.asset_state,st,st.label());});
                        }
                    });
                    if has_active_session{
                        muted(ui,"Đang có phiên MNV — hãy thoát MNV trước khi chuyển sang Bộ phận khác mượn hoặc đổi trạng thái; vẫn sửa được ngoại quan và cờ kiểm tra.");
                    }else if dept_pending_sync{
                        ui.label(T::new("Đang chờ PDA đồng bộ xác nhận khóa mượn mới (đã chặn mượn online).").color(amber()));
                    }
                    if dlg.expected_asset_revision<=0{
                        ui.label(T::new("Thiếu asset_revision — vui lòng tải lại dữ liệu trước khi lưu.").color(amber()));
                    }
                    ui.add_space(4.0);
                    ui.label(bold_text("Ngoại quan"));
                    ui.horizontal_wrapped(|ui|{
                        for ext in [v2_contract::Exterior::Good,v2_contract::Exterior::ScreenBroken]{
                            let r=ui.selectable_value(&mut dlg.exterior,ext,ext.label());
                            #[cfg(test)] if ext==v2_contract::Exterior::ScreenBroken{self.test_rects.insert("asset:ext_broken".into(),r.rect);}
                        }
                    });
                    ui.add_space(4.0);
                    ui.checkbox(&mut dlg.review_required,"Cần kiểm tra lại");
                    if let Some(conflict)=&dlg.conflict_message{
                        ui.add_space(6.0);
                        egui::Frame::new().fill(status_background(red())).stroke(Stroke::new(1.0_f32,red())).corner_radius(5).inner_margin(8).show(ui,|ui|{
                            ui.label(bold_text("Dữ liệu đã thay đổi").color(red()));
                            ui.label(T::new(conflict).size(12.5).color(white()));
                            ui.add_space(4.0);
                            let reload_en=if dlg.is_manual{self.service_ready()}else{self.online}&&!self.barrier_busy();
                            let r_sr=ui.scope(|ui|button(ui,"Tải lại dữ liệu mới nhất",reload_en,true));
                            #[cfg(test)] {self.test_rects.insert("asset:single_reload".into(),r_sr.response.rect);}
                            if r_sr.inner{reload=true;}
                        });
                    }else if let Some(err_msg)=&dlg.error_message{
                        ui.add_space(4.0);
                        ui.label(T::new(err_msg).color(red()));
                    }
                    ui.add_space(6.0);
                    let has_conflict=dlg.conflict_message.is_some();
                    if self.service_unreachable{ui.label(T::new("Không kết nối được dịch vụ — không thể lưu thay đổi lúc này.").size(12.0).color(red()));}
                    ui.horizontal(|ui|{
                        let save_en=self.service_ready()&&!self.barrier_busy()&&!has_conflict&&!dlg.awaiting_reload&&dlg.expected_asset_revision>0&&dlg.has_changes();
                        let save_r=ui.scope(|ui|button(ui,"Lưu",save_en,true));
                        #[cfg(test)] {self.test_rects.insert("asset:save".into(),save_r.response.rect);}
                        if save_r.inner{submit=true;}
                        if button(ui,"Đóng",true,false){close=true;}
                    });
                }
            });
            if let Some(targets)=retry_targets{
                let ctx_meta=AssetOpContext{session_gen:dlg.session_gen,dialog_id:dlg.dialog_id,targets:dlg.canonical_targets()};
                if let Some(op_id)=self.send(Cmd::V2AssetUpdateBatch(targets)){
                    dlg.pending_op_id=Some(op_id);
                    self.asset_op_meta.insert(op_id,ctx_meta);
                }
                self.asset_update_dialog=Some(dlg);
            }else if reload{
                let is_manual=dlg.is_manual;
                let cmd=if is_manual{Cmd::ManualAssets}else{Cmd::RefreshState};
                if self.send(cmd).is_some(){
                    if dlg.is_batch(){
                        self.asset_update_dialog=None;
                    }else{
                        dlg.awaiting_reload=true;
                        self.asset_update_dialog=Some(dlg);
                    }
                }else{
                    self.asset_update_dialog=Some(dlg);
                }
            }else if submit{
                if dlg.is_batch(){
                    let (eligible,_)=dlg.plan_batch();
                    let ctx_meta=AssetOpContext{session_gen:dlg.session_gen,dialog_id:dlg.dialog_id,targets:dlg.canonical_targets()};
                    if let Some(op_id)=self.send(Cmd::V2AssetUpdateBatch(eligible)){
                        dlg.pending_op_id=Some(op_id);
                        self.asset_op_meta.insert(op_id,ctx_meta);
                    }
                    self.asset_update_dialog=Some(dlg);
                }else{
                    let req=dlg.to_request();
                    let prev_err=dlg.error_message.take();
                    let ctx_meta=AssetOpContext{session_gen:dlg.session_gen,dialog_id:dlg.dialog_id,targets:dlg.canonical_targets()};
                    if let Some(op_id)=self.send(Cmd::V2AssetUpdate(req)){
                        dlg.pending_op_id=Some(op_id);
                        self.asset_op_meta.insert(op_id,ctx_meta);
                    }else{
                        dlg.error_message=prev_err;
                    }
                    self.asset_update_dialog=Some(dlg);
                }
            }else if !open||close||!self.online{
                self.asset_update_dialog=None;
            }else{
                self.asset_update_dialog=Some(dlg);
            }
        }
        // ---- V2 Dialog: 3-level independent condition update (with visible 6-digit OTP) ----
        if let Some((key,serial,revision))=self.v2_cond_target.clone(){
            let mut open=true;let mut close=false;
            centered_window(ctx,"Cập nhật tình trạng máy",420.0).id(egui::Id::new("v2-cond")).open(&mut open).resizable(false).show(ctx,|ui|{
                title(ui,&serial);
                muted(ui,"Tình trạng độc lập với phiên mượn/khóa.");
                ui.horizontal_wrapped(|ui|{
                    for cond in [Condition::Intact,Condition::ScreenBroken,Condition::Damaged]{
                        ui.selectable_value(&mut self.v2_cond_state,cond,cond.label());
                    }
                });
                ui.add_space(4.0);
                // Spec §05: OTP digits displayed directly without * masking.
                let resp=ui.add(egui::TextEdit::singleline(&mut self.v2_cond_code).id(egui::Id::new("otp-v2-cond-code")).char_limit(6).hint_text("OTP xác nhận (6 số)").desired_width(220.0).vertical_align(Align::Center));
                if resp.changed(){self.v2_cond_code.retain(|c|c.is_ascii_digit());}
                let valid=self.service_ready()&&!self.barrier_busy()&&!self.target_busy(&key)&&self.v2_cond_code.len()==6;
                ui.horizontal(|ui|{
                    if button(ui,"Lưu tình trạng",valid,true){
                        let code=Zeroizing::new(std::mem::take(&mut self.v2_cond_code));
                        self.send(Cmd::V2UpdateCondition{key:key.clone(),serial:serial.clone(),revision,condition:self.v2_cond_state,code});
                        close=true;
                    }
                    if button(ui,"Hủy",true,false){close=true;}
                });
            });
            if !open||close{self.v2_cond_target=None;self.v2_cond_code.zeroize();}
        }
        self.render_toasts(ctx);
    }
    fn render_toasts(&mut self,ctx:&egui::Context){
        let ts=self.toast_now_ms();
        let items=self.toasts.visible(ts);
        if items.is_empty(){return;}
        if let Some(rem)=self.toasts.next_expiry_ms(ts){
            ctx.request_repaint_after(Duration::from_millis(rem.min(5_000)));
        }
        // Paint directly on a non-interactive Tooltip layer so toasts can never intercept clicks.
        let painter=ctx.layer_painter(egui::LayerId::new(egui::Order::Tooltip,egui::Id::new("manager-toast-area")));
        let screen=ctx.screen_rect();
        let pad_x=10.0_f32;
        let pad_y=7.0_f32;
        let max_text_w=320.0_f32;
        let gap=6.0_f32;
        let mut bottom=screen.right()-12.0;
        let mut cur_y=screen.bottom()-12.0;
        for item in items.iter().rev(){
            let color=match item.kind{
                supra_pda_manager_core::command_queue::ToastKind::Success=>green(),
                supra_pda_manager_core::command_queue::ToastKind::Partial=>amber(),
                supra_pda_manager_core::command_queue::ToastKind::Error=>red(),
                supra_pda_manager_core::command_queue::ToastKind::Info=>accent(),
            };
            let heading=if item.repeat_count>1{
                format!("{} (×{})",item.title,item.repeat_count)
            }else{
                item.title.clone()
            };
            let h_galley=painter.layout(heading,egui::FontId::new(12.0,bold_family()),color,max_text_w);
            let d_galley=if item.detail.is_empty(){
                None
            }else{
                Some(painter.layout(item.detail.clone(),egui::FontId::proportional(11.5),white(),max_text_w))
            };
            let content_w=h_galley.size().x.max(d_galley.as_ref().map_or(0.0,|g|g.size().x));
            let content_h=h_galley.size().y+d_galley.as_ref().map_or(0.0,|g|2.0+g.size().y);
            let box_w=content_w+pad_x*2.0;
            let box_h=content_h+pad_y*2.0;
            let rect=egui::Rect::from_min_max(
                egui::pos2(bottom-box_w,cur_y-box_h),
                egui::pos2(bottom,cur_y),
            );
            let _=&mut bottom;
            painter.rect_filled(rect,6.0,panel());
            painter.rect_stroke(rect,6.0,Stroke::new(1.0_f32,color),egui::StrokeKind::Inside);
            let h_pos=egui::pos2(rect.left()+pad_x,rect.top()+pad_y);
            let h_bottom=h_pos.y+h_galley.size().y;
            painter.galley(h_pos,h_galley,color);
            if let Some(dg)=d_galley{
                painter.galley(egui::pos2(rect.left()+pad_x,h_bottom+2.0),dg,white());
            }
            cur_y=rect.top()-gap;
        }
    }
}
impl Drop for Dashboard{fn drop(&mut self){if let Some(tx)=&self.tx{let _=tx.send(Cmd::Exit);}self.proof.zeroize();self.recovery.zeroize();self.maintenance_proof.zeroize();self.delete_proof.zeroize();self.auth_proof.zeroize();self.auth_code.zeroize();self.condition_proof.zeroize();self.lock_code.zeroize();self.lock_password.zeroize();self.lock_pw_code.zeroize();self.offline_otp_code.zeroize();self.v21_otp_challenge_4.zeroize();self.v21_otp_outcome=None;self.v2_cond_code.zeroize();}}
use zeroize::Zeroize;
/// Numeric OTP and short-lived proof fields must never leak through the
/// clipboard. egui has no built-in per-field clipboard switch, so we give each
/// such field a stable id and strip Copy/Cut input events while it has focus.
const PROTECTED_OTP_IDS:[&str;12]=[
    "otp-lock-code","otp-auth-code","otp-maintenance-proof","otp-condition-proof",
    "otp-delete-proof","otp-challenge","otp-offline-challenge","otp-v21-challenge4",
    "otp-v2-cond-code","otp-service-proof","secret-login-proof","secret-auth-proof",
];
fn strip_otp_copy_cut(events:&mut Vec<egui::Event>){
    events.retain(|e|!matches!(e,egui::Event::Copy|egui::Event::Cut));
}
fn otp_copy_cut_blocked(ctx:&egui::Context)->bool{
    ctx.memory(|m|PROTECTED_OTP_IDS.iter().any(|id|m.has_focus(egui::Id::new(*id))))
}
fn block_otp_copy_cut(ctx:&egui::Context){
    if otp_copy_cut_blocked(ctx){
        ctx.input_mut(|i|strip_otp_copy_cut(&mut i.events));
    }
}
impl eframe::App for Dashboard{
    fn update(&mut self,ctx:&egui::Context,_frame:&mut eframe::Frame){
        self.updates();
        if self.tray.is_some(){
            let actions=self.tray.as_ref().unwrap().actions();
            for action in actions{match action{
                crate::desktop::Action::Show=>{if !self.exiting{self.initial_hide=false;self.hidden=false;ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));ctx.send_viewport_cmd(egui::ViewportCommand::Focus);}}
                crate::desktop::Action::Exit=>{self.exiting=true;self.hidden=false;if let Some(tx)=&self.tx{let _=tx.send(Cmd::Exit);}ctx.send_viewport_cmd(egui::ViewportCommand::Close);}
            }}
            if ctx.input(|i|i.viewport().close_requested())&&!self.exiting{
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.hidden=true;
                if !self.was_minimized{self.was_minimized=true;self.gate.set_minimized(true,now_u64());}
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            // The tray and named-event listener restore the native window before
            // asking egui to repaint. No redraw polling while hidden.
            if self.hidden||self.exiting{return;}
        }
        self.tick_lock(ctx);self.note_activity(ctx);self.ota_poll();
        if !self.review&&self.ota_candidate.is_none()&&self.ota_rx.is_none()&&self.ota_checked.map_or(true,|t|t.elapsed()>=Duration::from_secs(6*60*60)){self.ota_check(ctx);}
        let desired=self.ui_mode.light();if desired!=is_light(){apply_theme(ctx,desired);}
        self.render(ctx);
        if let Some(marker)=&self.lifecycle_marker{self.lifecycle_frames+=1;let _=std::fs::write(marker.with_extension("paint"),self.lifecycle_frames.to_string());}
        if self.initial_hide{
            // Bootstrap eframe and its native window once while visible.
            // Starting invisible can suppress initialization/render callbacks.
            self.initial_hide=false;self.hidden=true;
            if !self.was_minimized{self.was_minimized=true;self.gate.set_minimized(true,now_u64());}
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            return;
        }
        if self.locked||self.lock_pending||self.online||self.authenticated||self.auth_cooldown_remaining()>0{ctx.request_repaint_after(Duration::from_secs(1));}else if self.ui_mode==UiMode::Auto{ctx.request_repaint_after(Duration::from_secs(60));}
        if let Some(path)=self.capture.clone(){
            if !self.capture_requested&&self.capture_start.elapsed()>Duration::from_millis(800){
                self.capture_requested=true;ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            }
            let screenshot=ctx.input(|i|i.events.iter().find_map(|e|if let egui::Event::Screenshot{image,..}=e{Some(image.clone())}else{None}));
            if let Some(img)=screenshot{
                let expected=if std::env::args_os().any(|a|a=="--ui-review-compact"){[1280,800]}else if std::env::args_os().any(|a|a=="--ui-review-1366"){[1366,768]}else if std::env::args_os().any(|a|a=="--ui-review-1920"){[1920,1080]}else{[1600,900]};
                let scaled_125=img.size==[expected[0]*5/4,expected[1]*5/4];
                let scaled_150=img.size==[expected[0]*3/2,expected[1]*3/2];
                if img.size!=expected&&!scaled_125&&!scaled_150{
                    let _=std::fs::write(path.with_extension("error.txt"),format!("Expected {:?} (or 125%/150% DPI), actual screenshot {:?}",expected,img.size));
                    std::process::exit(4);
                }
                let bytes:Vec<u8>=img.pixels.iter().flat_map(|p|p.to_array()).collect();
                match image::save_buffer(&path,&bytes,img.size[0] as u32,img.size[1] as u32,image::ColorType::Rgba8){
                    Ok(())=>ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                    Err(e)=>{let _=std::fs::write(path.with_extension("error.txt"),format!("Screenshot save: {e}"));std::process::exit(2);},
                }
            }else if self.capture_start.elapsed()>Duration::from_secs(30){let _=std::fs::write(path.with_extension("error.txt"),"No screenshot event within 30 seconds");std::process::exit(3);}
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}
fn apply_theme(ctx:&egui::Context,light:bool){
    LIGHT_UI.with(|v|v.set(light));
    ctx.set_theme(if light{egui::Theme::Light}else{egui::Theme::Dark});
    let mut style=(*ctx.style()).clone();style.visuals=if light{egui::Visuals::light()}else{egui::Visuals::dark()};
    style.visuals.panel_fill=bg();style.visuals.window_fill=panel();style.visuals.extreme_bg_color=bg();
    style.visuals.override_text_color=Some(white());
    style.visuals.widgets.inactive.bg_fill=panel();style.visuals.widgets.inactive.weak_bg_fill=ui_header();style.visuals.widgets.inactive.bg_stroke=Stroke::new(1.0_f32,border());
    style.visuals.widgets.hovered.bg_fill=ui_header();style.visuals.widgets.hovered.weak_bg_fill=ui_header();style.visuals.widgets.hovered.bg_stroke=Stroke::new(1.2_f32,accent());
    style.visuals.widgets.active.bg_fill=select();style.visuals.widgets.active.bg_stroke=Stroke::new(1.5_f32,accent());
    style.visuals.selection.bg_fill=select();style.visuals.selection.stroke=Stroke::new(1.5_f32,accent());
    style.spacing.item_spacing=Vec2::new(6.0,4.0);style.spacing.interact_size=Vec2::new(40.0,28.0);style.spacing.button_padding=Vec2::new(8.0,4.0);
    for (key,size) in [(egui::TextStyle::Body,14.0),(egui::TextStyle::Button,14.0),(egui::TextStyle::Heading,23.0)]{style.text_styles.insert(key,egui::FontId::proportional(size));}
    ctx.set_style(style);
}
fn configure(ctx:&egui::Context){
    apply_theme(ctx,true);
    let windir=std::env::var_os("WINDIR").map(PathBuf::from).unwrap_or_else(||PathBuf::from("C:\\Windows"));
    let dir=windir.join("Fonts");
    let mut fonts=egui::FontDefinitions::default();
    // Use Windows Arial regular and true bold; do not redistribute font files.
    let mut regular=fonts.families.get(&egui::FontFamily::Proportional).cloned().unwrap_or_default();
    for file in ["arial.ttf","segoeui.ttf"]{if let Ok(bytes)=std::fs::read(dir.join(file)){fonts.font_data.insert("UI Regular".into(),egui::FontData::from_owned(bytes).into());regular.insert(0,"UI Regular".into());break;}}
    let mut bold=regular.clone();
    for file in ["arialbd.ttf","segoeuib.ttf"]{if let Ok(bytes)=std::fs::read(dir.join(file)){fonts.font_data.insert("UI Bold Face".into(),egui::FontData::from_owned(bytes).into());bold.insert(0,"UI Bold Face".into());break;}}
    let mut mono=fonts.families.get(&egui::FontFamily::Monospace).cloned().unwrap_or_default();
    for file in ["consola.ttf","cour.ttf"]{if let Ok(bytes)=std::fs::read(dir.join(file)){fonts.font_data.insert("UI Mono".into(),egui::FontData::from_owned(bytes).into());mono.insert(0,"UI Mono".into());break;}}
    for name in &regular{if !mono.contains(name){mono.push(name.clone());}}
    fonts.families.insert(egui::FontFamily::Monospace,mono);
    fonts.families.insert(egui::FontFamily::Proportional,regular);
    fonts.families.insert(bold_family(),bold);
    ctx.set_fonts(fonts);
}
pub fn review_path()->Option<PathBuf>{
    let args:Vec<_>=std::env::args_os().collect();
    args.iter().position(|a|a=="--ui-review").and_then(|i|args.get(i+1)).map(PathBuf::from)
}
fn lifecycle_review_path()->Option<PathBuf>{
    let args:Vec<_>=std::env::args_os().collect();
    args.iter().position(|a|a=="--lifecycle-review").and_then(|i|args.get(i+1)).map(PathBuf::from)
}
#[cfg(all(debug_assertions,feature="ui-preview"))]
pub fn run_ui_preview()->Result<(),String>{
    let capture=review_path();
    let compact=std::env::args_os().any(|a|a=="--ui-review-compact");
    let medium=std::env::args_os().any(|a|a=="--ui-review-1366");
    let full_hd=std::env::args_os().any(|a|a=="--ui-review-1920");
    let size=if capture.is_some()&&compact{[1280.0,800.0]}else if capture.is_some()&&medium{[1366.0,768.0]}else if capture.is_some()&&full_hd{[1920.0,1080.0]}else{[1600.0,900.0]};
    let viewport=egui::ViewportBuilder::default().with_visible(true).with_inner_size(size).with_min_inner_size([960.0,640.0]).with_clamp_size_to_monitor_size(capture.is_none()).with_icon(egui::IconData{rgba:crate::brand_icon::rgba(64),width:64,height:64});
    let options=eframe::NativeOptions{viewport,centered:capture.is_none(),renderer:eframe::Renderer::Wgpu,..Default::default()};
    eframe::run_native("SUPRA PDA Manager | UI PREVIEW",options,Box::new(move|cc|{
        configure(&cc.egui_ctx);
        let mut d=Dashboard::ui_preview_fixture();
        d.capture=capture;
        if std::env::args_os().any(|a|a=="--ui-review-dark"){d.ui_mode=UiMode::Dark;}
        if std::env::args_os().any(|a|a=="--ui-review-light"){d.ui_mode=UiMode::Light;}
        if std::env::args_os().any(|a|a=="--ui-preview-main"){
            d.adb_panel.open=false;d.page=Page::Pda;
            if let Some(first_key)=d.rows.first().and_then(|r|r.get("device_key")).and_then(Value::as_str).map(str::to_owned){
                d.selected.insert(first_key.clone());
                if let Some(r0)=d.rows.first_mut().and_then(Value::as_object_mut){
                    r0.insert("notice_summary".into(),serde_json::json!({"unread_count":2,"latest_unread_message_id":"11111111-aaaa-4bbb-8ccc-111111111111","unread_message_ids":["11111111-aaaa-4bbb-8ccc-111111111111","22222222-aaaa-4bbb-8ccc-222222222222"]}));
                }
                d.b2_closures.insert(first_key.clone(),model::B2TrackedClosure{
                    device_key:first_key,serial:"PDA-000812".into(),closed_employee:"NV101".into(),
                    closed_session:"sess-preview-1".into(),session_revision:2,server_closed:true,
                    initial_device_synced:false,initial_picker_status:"COMPLETED".into(),
                    initial_picker_error:String::new(),
                });
            }
            if let Some(second_key)=d.rows.get(1).and_then(|r|r.get("device_key")).and_then(Value::as_str).map(str::to_owned){
                d.selected.insert(second_key);
            }
        }else if std::env::args_os().any(|a|a=="--ui-preview-lock"){
            d.adb_panel.open=false;d.locked=true;d.authenticated=true;d.lock_code="042".into();
        }else if std::env::args_os().any(|a|a=="--ui-preview-idle-popup"){
            d.adb_panel.open=false;d.page=Page::Pda;d.idle_popup_open=true;d.idle_draft_minutes=None;d.idle_custom_input="7".into();d.idle_custom_error.clear();
        }else if std::env::args_os().any(|a|a=="--ui-preview-notice-send"){
            d.adb_panel.open=false;d.page=Page::Pda;d.notice_open=true;d.notice_session_gen=d.cmd_queue.session_gen();d.notice_tab=0;
            d.notice_targets=vec![d.rows.first().and_then(|r|r.get("device_key")).and_then(Value::as_str).unwrap_or("").to_owned()];
            d.notice_text="Vui lòng kiểm tra khu vực xuất hàng trước 15:00.".into();
            d.stats=Some(serde_json::json!({"notice_revoke_v1":true}));
        }else if std::env::args_os().any(|a|a=="--ui-preview-notice-active"){
            d.adb_panel.open=false;d.page=Page::Pda;d.notice_open=true;d.notice_session_gen=d.cmd_queue.session_gen();d.notice_tab=1;d.notice_list_scope="active".into();d.notice_list_state=NoticeListState::Loaded;
            d.stats=Some(serde_json::json!({"notice_revoke_v1":true}));
            d.notice_list=vec![
                serde_json::json!({"message_id":"11111111-aaaa-4bbb-8ccc-111111111111","actor":"tamnv2","text":"Kiểm tra lại đơn hàng khu A trước 15:00","ttl_minutes":30,"summary":{"total":2,"read":0,"unread":1,"revoke_pending":1,"revoke_confirmed":0,"expired":0},"targets":[{"device_key":"0000000000000000000000000000000000000000000000000000000000000001","serial":"PDA-000812","launcher_version":"0.4.23","connectivity":"ONLINE","revoke_supported":true,"status":"displayed"},{"device_key":"0000000000000000000000000000000000000000000000000000000000000002","serial":"PDA-000813","launcher_version":"0.4.23","connectivity":"OFFLINE","revoke_supported":true,"status":"revoked_pending"}]}),
                serde_json::json!({"message_id":"22222222-aaaa-4bbb-8ccc-222222222222","actor":"op_ca_sang","text":"Bàn giao PDA về tủ sạc cuối ca","ttl_minutes":60,"summary":{"total":1,"read":0,"unread":1,"revoke_pending":0,"revoke_confirmed":0},"targets":[{"device_key":"0000000000000000000000000000000000000000000000000000000000000003","serial":"PDA-000814","launcher_version":"0.4.23","connectivity":"ONLINE","revoke_supported":true,"status":"sent"}]}),
            ];
            d.notice_revoke_id="11111111-aaaa-4bbb-8ccc-111111111111".into();
        }else if std::env::args_os().any(|a|a=="--ui-preview-notice-error"){
            d.adb_panel.open=false;d.page=Page::Pda;d.notice_open=true;d.notice_session_gen=d.cmd_queue.session_gen();d.notice_tab=1;d.notice_list_scope="active".into();
            d.stats=Some(serde_json::json!({"notice_revoke_v1":true}));
            d.notice_list_state=NoticeListState::Error("HTTP 503: Dịch vụ tạm gián đoạn — bấm Thử lại để tải danh sách thông báo.".into());
        }else if std::env::args_os().any(|a|a=="--ui-preview-shift"){
            d.adb_panel.open=false;d.page=Page::Pda;d.authenticated=true;
            d.stats=Some(serde_json::json!({"shift_v1":true}));
            let dk_a=format!("{:064x}",1);let dk_b=format!("{:064x}",2);
            let req_id=3u64;let sg=d.cmd_queue.session_gen();d.shift_req_seq=req_id;
            d.shift_change_dialog=Some(ShiftChangeDialogState{
                session_gen:sg,req_id,selected_keys:vec![dk_a.clone(),dk_b.clone()],active_scope:vec![dk_a.clone(),dk_b.clone()],
                active_resolve_date:Some("2026-12-29".into()),active_preview_req:ShiftPreviewContext{device_keys:vec![dk_a.clone(),dk_b.clone()],resolve_business_date:Some("2026-12-29".into())},
                preview_matches_active:false,pending_op_id:None,resolve_keys_selected:BTreeSet::new(),resolve_date_input:"2026-12-29".into(),
                resolve_cal_open:false,resolve_cal_year:2026,resolve_cal_month:12,date_changed_needs_preview:false,loading:true,submitting:false,
                preview:None,preview_error:String::new(),target_shift:"CA_2".into(),reason:"Điều chuyển ca mẫu (fixture)".into(),
                last_intent_sig:String::new(),idempotency_key:String::new(),pending_retry_payload:None,submit_error:String::new(),submit_uncertain:false,confirm_discard_retry:false,result:None,
            });
            d.apply_shift_preview_update(ShiftPreviewUpdate{
                req_id,resolve_business_date:Some("2026-12-29".into()),
                result:Ok(serde_json::json!({
                    "summary":{"affected_employee_count":1,"total_affected_device_count":2,"extra_affected_device_count":0,"unresolved_time_count":0,"skipped_count":0},
                    "groups":[{"employee_code":"NV1001","full_name":"Trần Văn An","business_date":"2026-12-29","current_shift_code":"CA_1","current_shift_label":"Ca 1","current_shift_revision":1,"selected_device_keys":[dk_a.clone(),dk_b.clone()],"extra_device_keys":[],"all_device_keys":[dk_a,dk_b],"all_sessions":{format!("{:064x}",1):"sess-1",format!("{:064x}",2):"sess-2"},"unresolved_device_keys":[]}],
                    "unresolved_time_devices":[],"skipped":[]
                })),
            },Some(sg));
        }else if std::env::args_os().any(|a|a=="--ui-preview-history"){
            d.adb_panel.open=false;d.page=Page::History;d.history=preview_history_rows();
        }else if std::env::args_os().any(|a|a=="--ui-preview-recall"){
            d.adb_panel.open=false;d.page=Page::Pda;d.server_supports_immediate_force_return=true;
            d.recall_session_gen=d.cmd_queue.session_gen();
            d.recall_mode_immediate=true;
            d.recall_preview_targets=vec![
                model::ForceReturnTarget{device_key:"1".repeat(64),serial:"PDA-000812".into(),employee:"NV101".into(),session:"sess-preview-1".into(),loan_rev:2,state_rev:5,return_pending:false,online:true},
                model::ForceReturnTarget{device_key:"2".repeat(64),serial:"PDA-000813".into(),employee:"NV102".into(),session:"sess-preview-2".into(),loan_rev:1,state_rev:3,return_pending:false,online:false},
            ];
            d.recall_targets=vec![("1".repeat(64),"sess-preview-1".into(),2,5),("2".repeat(64),"sess-preview-2".into(),1,3)];
        }else if std::env::args_os().any(|a|a=="--ui-preview-otp"){
            d.adb_panel.open=false;d.page=Page::Pda;d.authenticated=true;
            d.offline_otp_open=true;d.offline_otp_session_gen=d.cmd_queue.session_gen();
            d.offline_otp_device="1".repeat(64);d.offline_otp_serial="PDA-000812".into();
            d.offline_otp_purpose=Some(supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession);
            d.v21_otp_challenge_4="0427".into();
        }else if std::env::args_os().any(|a|a=="--ui-preview-manual"){
            d.adb_panel.open=false;d.page=Page::Pda;d.manual_open=true;
            d.manual_assets=Some(serde_json::json!({"unmerged":2,"truncated":false,"assets":[
                {"serial":"PDA-M001","model":"NLS-MT90","asset_state":"AVAILABLE","exterior":"GOOD","merged":false,"note":"Kho DC1"},
                {"serial":"PDA-M002","model":"DT50","asset_state":"DAMAGED_AT_DC","exterior":"SCREEN_BROKEN","merged":false,"note":"Chờ gửi sửa"}
            ]}));
        }else if std::env::args_os().any(|a|a=="--ui-preview-policy"){
            d.adb_panel.open=false;d.page=Page::Pda;d.policy_batch_open=true;
        }else if std::env::args_os().any(|a|a=="--ui-preview-lock-dialog"){
            d.adb_panel.open=false;d.page=Page::Pda;
            d.lock_dialog_session_gen=d.cmd_queue.session_gen();
            d.lock_dialog_kind=0;d.lock_dur=2;
            let dk=d.rows.first().and_then(|r|r.get("device_key")).and_then(Value::as_str).unwrap_or("").to_owned();
            d.lock_unlock_dialog=Some((vec![dk],LockUnlockChoice::LockLauncher,String::new()));
        }
        apply_theme(&cc.egui_ctx,d.ui_mode.light());
        Ok(Box::new(d))
    })).map_err(|e|format!("Không khởi tạo được UI Preview: {e}"))
}
pub fn run()->Result<(),String>{
    let capture=review_path();
    let lifecycle=lifecycle_review_path();
    let path=if capture.is_none()&&lifecycle.is_none(){Some(data_path()?)}else{None};
    let compact=std::env::args_os().any(|a|a=="--ui-review-compact");
    let medium=std::env::args_os().any(|a|a=="--ui-review-1366");
    let full_hd=std::env::args_os().any(|a|a=="--ui-review-1920");
    let size=if capture.is_some()&&compact{[1280.0,800.0]}else if capture.is_some()&&medium{[1366.0,768.0]}else if capture.is_some()&&full_hd{[1920.0,1080.0]}else{[1600.0,900.0]};
    let start_hidden=capture.is_none()&&std::env::args_os().any(|a|a=="--background");
    let viewport=egui::ViewportBuilder::default().with_visible(true).with_inner_size(size).with_min_inner_size([960.0,640.0]).with_clamp_size_to_monitor_size(capture.is_none()).with_icon(egui::IconData{rgba:crate::brand_icon::rgba(64),width:64,height:64});
    let options=eframe::NativeOptions{viewport,centered:capture.is_none(),renderer:eframe::Renderer::Wgpu,..Default::default()};
    eframe::run_native("SUPRA PDA Manager | Pick Pack 1291",options,Box::new(move|cc|{
        configure(&cc.egui_ctx);
        let mut d=if let Some(path)=path{Dashboard::production(&cc.egui_ctx,path)}else{Dashboard::fixture()};
        d.capture=capture;d.lifecycle_marker=lifecycle.clone();
        if d.capture.is_some()&&std::env::args_os().any(|a|a=="--ui-review-light"){d.ui_mode=UiMode::Light;}
        if d.capture.is_some()&&std::env::args_os().any(|a|a=="--ui-review-dark"){d.ui_mode=UiMode::Dark;}
        if d.capture.is_some()&&std::env::args_os().any(|a|a=="--ui-review-autosize"){d.auto_size_pda=true;}
        apply_theme(&cc.egui_ctx,d.ui_mode.light());
        if d.capture.is_some()&&std::env::args_os().any(|a|a=="--ui-review-setup"){d.adb_panel.prepare_review();}
        if d.capture.is_some()&&std::env::args_os().any(|a|a=="--ui-review-shift-preview-err"){
            d.authenticated=true;
            d.stats=Some(serde_json::json!({"shift_v1":true,"ota_target":{"status":"verified","version":"0.4.18","release_tag":"v0.4.18","stale":false}}));
            let dk_a=format!("{:064x}",1);
            let dk_b=format!("{:064x}",2);
            let dk_c=format!("{:064x}",3);
            let req_id=2u64;
            let sg=d.cmd_queue.session_gen();
            d.shift_req_seq=req_id;
            d.shift_change_dialog=Some(ShiftChangeDialogState{
                session_gen:sg,
                req_id,
                selected_keys:vec![dk_a,dk_b.clone(),dk_c],
                active_scope:vec![dk_b.clone()],
                active_resolve_date:Some("2026-12-28".into()),
                active_preview_req:ShiftPreviewContext{device_keys:vec![dk_b],resolve_business_date:Some("2026-12-28".into())},
                preview_matches_active:false,
                pending_op_id:None,
                resolve_keys_selected:BTreeSet::new(),
                resolve_date_input:"2026-12-28".into(),
                resolve_cal_open:false,
                resolve_cal_year:2026,
                resolve_cal_month:12,
                date_changed_needs_preview:false,
                loading:true,
                submitting:false,
                preview:None,
                preview_error:String::new(),
                target_shift:String::new(),
                reason:String::new(),
                last_intent_sig:String::new(),
                idempotency_key:String::new(),
                pending_retry_payload:None,
                submit_error:String::new(),
                submit_uncertain:false,
                confirm_discard_retry:false,
                result:None,
            });
            d.apply_shift_preview_update(ShiftPreviewUpdate{
                req_id,
                resolve_business_date:Some("2026-12-28".into()),
                result:Err("Lỗi mạng tạm thời (dữ liệu mẫu fixture) — bấm Xem trước lại để gửi lại đúng nhóm B.".into()),
            },Some(sg));
        }
        if d.capture.is_some()&&std::env::args_os().any(|a|a=="--ui-review-shift-send-err"){
            d.authenticated=true;
            d.stats=Some(serde_json::json!({"shift_v1":true,"ota_target":{"status":"verified","version":"0.4.18","release_tag":"v0.4.18","stale":false}}));
            let dk_a=format!("{:064x}",1);
            let dk_b=format!("{:064x}",2);
            let req_id=3u64;
            let sg=d.cmd_queue.session_gen();
            d.shift_req_seq=req_id;
            d.shift_change_dialog=Some(ShiftChangeDialogState{
                session_gen:sg,
                req_id,
                selected_keys:vec![dk_a.clone(),dk_b.clone()],
                active_scope:vec![dk_a.clone(),dk_b.clone()],
                active_resolve_date:Some("2026-12-28".into()),
                active_preview_req:ShiftPreviewContext{device_keys:vec![dk_a.clone(),dk_b.clone()],resolve_business_date:Some("2026-12-28".into())},
                preview_matches_active:false,
                pending_op_id:None,
                resolve_keys_selected:BTreeSet::new(),
                resolve_date_input:"2026-12-28".into(),
                resolve_cal_open:false,
                resolve_cal_year:2026,
                resolve_cal_month:12,
                date_changed_needs_preview:false,
                loading:true,
                submitting:false,
                preview:None,
                preview_error:String::new(),
                target_shift:"CA_2".into(),
                reason:"Điều chuyển ca mẫu (fixture)".into(),
                last_intent_sig:String::new(),
                idempotency_key:String::new(),
                pending_retry_payload:None,
                submit_error:String::new(),
                submit_uncertain:false,
                confirm_discard_retry:false,
                result:None,
            });
            d.apply_shift_preview_update(ShiftPreviewUpdate{
                req_id,
                resolve_business_date:Some("2026-12-28".into()),
                result:Ok(serde_json::json!({
                    "summary":{"affected_employee_count":1,"total_affected_device_count":2,"extra_affected_device_count":0,"unresolved_time_count":0,"skipped_count":0},
                    "groups":[{
                        "employee_code":"NV1001",
                        "full_name":"Trần Văn An",
                        "business_date":"2026-12-28",
                        "current_shift_code":"CA_1",
                        "current_shift_label":"Ca 1",
                        "current_shift_revision":1,
                        "selected_device_keys":[dk_a,dk_b],
                        "extra_device_keys":[],
                        "all_device_keys":[dk_a,dk_b],
                        "all_sessions":{format!("{:064x}",1):"sess-1",format!("{:064x}",2):"sess-2"},
                        "unresolved_device_keys":[]
                    }],
                    "unresolved_time_devices":[],
                    "skipped":[]
                })),
            },Some(sg));
            if let Some(dlg)=d.shift_change_dialog.as_mut(){
                dlg.submitting=false;
                dlg.submit_error="Không thể đưa yêu cầu đổi Ca vào hàng đợi (dữ liệu mẫu fixture — đang bận hoặc chưa sẵn sàng).".into();
                dlg.submit_uncertain=false;
            }
        }
        if d.capture.is_none(){
            use raw_window_handle::{HasWindowHandle,RawWindowHandle};
            let hwnd=cc.window_handle().ok().and_then(|h|match h.as_raw(){RawWindowHandle::Win32(w)=>Some(w.hwnd.get() as usize),_=>None}).unwrap_or(0);
            d.window_hwnd=hwnd;
            if lifecycle.is_none(){d.startup=crate::desktop::startup_enabled().unwrap_or(false);}
            let tx=d.tx.clone();
            match crate::desktop::Tray::new(&cc.egui_ctx,hwnd,move||{if let Some(tx)=&tx{let _=tx.send(Cmd::RefreshState);}}){
                Ok(tray)=>{
                    if let Some(marker)=lifecycle.as_ref(){tray.start_review(marker.clone());}
                    d.tray=Some(tray);d.initial_hide=start_hidden;d.hidden=false;
                }
                Err(e)=>{
                    crate::desktop::reveal(hwnd);cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    d.hidden=false;d.status=e;
                    if let Some(marker)=lifecycle.as_ref(){let _=std::fs::write(marker.with_extension("error"),&d.status);std::process::exit(6);}
                }
            }
        }
        Ok(Box::new(d))
    })).map_err(|e|format!("Không khởi tạo được giao diện Rust: {e}"))
}
pub fn self_test()->Result<(),String>{
    let s=Store::open(":memory:").map_err(|_|"SQLite")?;
    let v=Vault::create(&s,"synthetic-test-password")?;
    let d="a".repeat(64);let material=[21u8;64];v.save_device(&s,&d,&material)?;
    if *Vault::unlock(&s,"synthetic-test-password")?.device(&s,&d)?!=material{return Err("Vault roundtrip".into());}
    if Vault::unlock(&s,"wrong-test-password").is_ok(){return Err("Vault proof".into());}
    let ctx=egui::Context::default();configure(&ctx);let mut d=Dashboard::fixture();
    if d.selected.len()!=3||d.apps.len()!=5||d.drafts.len()!=3{return Err("Selection / app intersection fixture".into());}
    for (w,h) in [(1600.0,900.0),(1280.0,800.0)]{
        let result=ctx.run(egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(w,h))),..Default::default()},|ctx|d.render(ctx));
        if result.shapes.len()<80{return Err("Dashboard widget tree did not render".into());}
    }
    Ok(())
}

#[cfg(test)]
mod dashboard_tests{
    use super::*;
    #[test]fn shared_dialog_geometry_centers_after_resize(){
        let ctx=egui::Context::default();configure(&ctx);
        for (w,h) in [(1600.0,900.0),(1280.0,800.0),(960.0,640.0),(1600.0,900.0)]{
            let viewport=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(w,h));
            for width in [420.0,520.0,680.0,1120.0]{
                let mut rect=None;
                for _ in 0..5{
                    let _=ctx.run(egui::RawInput{screen_rect:Some(viewport),..Default::default()},|ctx|{
                        rect=centered_window(ctx,format!("Dialog geometry {width}"),width).vscroll(true).show(ctx,|ui|{
                            ui.label("Synthetic dialog");ui.add_space(48.0);
                        }).map(|r|r.response.rect);
                    });
                }
                let rect=rect.expect("dialog rendered");
                assert!(viewport.expand(1.0).contains(rect.min)&&viewport.expand(1.0).contains(rect.max),"dialog clipped at {w}x{h}, width={width}: {rect:?}");
            }
        }
    }
    #[test]fn locked_hides_setup_and_admin_dialogs(){
        let input=egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1600.0,900.0))),..Default::default()};
        let ctx1=egui::Context::default();configure(&ctx1);
        let mut locked=Dashboard::fixture();locked.locked=true;
        let locked_shapes=ctx1.run(input.clone(),|ctx|locked.render(ctx)).shapes.len();
        let ctx2=egui::Context::default();configure(&ctx2);
        let mut d=Dashboard::fixture();
        d.locked=true;d.adb_panel.open=true;d.admin_menu=Some("synthetic-admin-menu".into());
        let setup_shapes=ctx2.run(input,|ctx|d.render(ctx)).shapes.len();
        assert_eq!(setup_shapes,locked_shapes,"locked window must hide Setup CMD and every admin dialog");
        assert_eq!(d.admin_menu.as_deref(),Some("synthetic-admin-menu"),"closing is deferred until unlock; no dialog is rendered while locked");
    }
    #[test]fn session_gate_pauses_during_long_task_and_locks_with_audit(){
        let mut d=Dashboard::fixture();d.review=false;d.online=true;d.authenticated=true;d.user="tester".into();
        d.local_store=Some(Store::open(":memory:").unwrap());
        d.idle_minutes=5;
        d.gate.set_policy(crate::lock::idle_policy_from_minutes(5),0);
        // Long task running prevents idle lock
        d.gate.task_begin();
        assert!(!d.gate.tick(10*60_000));
        d.gate.task_end(10*60_000);
        assert!(!d.gate.tick(14*60_000));
        assert!(d.gate.tick(15*60_000));
        d.sync_locked_from_gate();
        assert!(d.locked);
        let entries=d.local_store.as_ref().unwrap().lock_audit_entries(20).unwrap();
        assert!(entries.iter().any(|e|e.1=="screen_locked"&&e.4=="idle"));
    }
    #[test]fn fresh_activity_prevents_idle_lock(){
        let ctx=egui::Context::default();
        let mut d=Dashboard::fixture();d.review=false;d.online=true;d.authenticated=true;d.local_store=Some(Store::open(":memory:").unwrap());
        d.idle_minutes=5;d.gate.set_policy(crate::lock::idle_policy_from_minutes(5),now_u64());
        d.tick_lock(&ctx);
        assert!(!d.locked);
    }
    #[test]fn locked_dashboard_refuses_new_v2_mutations_and_wraps_permitted_ones(){
        let mut d=Dashboard::fixture();d.review=false;d.online=true;d.authenticated=true;
        let (tx,rx)=mpsc::channel();d.tx=Some(tx);
        d.send(Cmd::V2SecurityLock("a".repeat(64),"lost".into()));
        assert!(matches!(rx.try_recv().unwrap(),Cmd::Tracked{cmd,..} if matches!(*cmd,Cmd::Guarded(_,ref inner) if matches!(**inner,Cmd::V2SecurityLock(..)))));
        d.busy=false;
        d.request_lock("manual");
        assert!(d.locked);
        d.send(Cmd::V2SecurityLock("a".repeat(64),"lost".into()));
        assert!(matches!(rx.try_recv(),Err(mpsc::TryRecvError::Empty)));
    }
    #[test]fn v2_lock_and_command_cell_shows_three_step_lifecycle_and_lock_levels(){
        let key="a".repeat(64);
        let row=serde_json::json!({"device_key":key,"serial":"PDA-1"});
        let mut cmds=BTreeMap::new();
        cmds.insert(key.clone(),CommandView{command_id:"c1".into(),device_key:key.clone(),command_type:v2_contract::CommandType::SecurityLock,state:CommandState::Acked,lock_level:None,error_code:String::new()});
        assert_eq!(v2_lock_and_command_cell(&row,0,&cmds).0,"Đã nhận");
        cmds.insert(key.clone(),CommandView{command_id:"c1".into(),device_key:key.clone(),command_type:v2_contract::CommandType::SecurityLock,state:CommandState::Executed,lock_level:Some(LockLevel::FullDo),error_code:String::new()});
        assert_eq!(v2_lock_and_command_cell(&row,0,&cmds).0,"Đã thực thi • Khóa toàn phần");
        cmds.insert(key.clone(),CommandView{command_id:"c1".into(),device_key:key.clone(),command_type:v2_contract::CommandType::SecurityLock,state:CommandState::Executed,lock_level:Some(LockLevel::LimitedOverlay),error_code:String::new()});
        assert_eq!(v2_lock_and_command_cell(&row,0,&cmds).0,"Đã thực thi • Khóa hạn chế");
    }
    #[test]fn manual_admin_password_unlock_succeeds_without_network(){
        let store=Store::open(":memory:").unwrap();
        let session=uuid::Uuid::new_v4();
        crate::lock::cache_admin_password(&store,"tester",session,"synthetic-admin-password-1291").unwrap();
        let mut d=Dashboard::fixture();d.review=false;d.online=false;d.authenticated=false;d.user="tester".into();d.local_store=Some(store);d.verifier_session=Some(session);
        d.locked=true;d.lock_method=UnlockMethod::ManagerAdminPassword;d.lock_password="synthetic-admin-password-1291".into();
        d.try_unlock();
        assert!(!d.locked,"admin password must unlock offline");
        assert!(d.lock_password.is_empty(),"password must be zeroized/cleared");
        let entries=d.local_store.as_ref().unwrap().lock_audit_entries(10).unwrap();
        assert!(entries.iter().any(|e|e.1=="unlock_success"&&e.3=="manager_admin_password"&&e.2=="tester"));
        assert!(entries.iter().all(|e|!e.4.contains("synthetic")));
    }
    #[test]fn offline_authenticator_rescue_ignores_expired_business_session(){
        let key=zeroize::Zeroizing::new([7u8;32]);
        let epoch_ms=1_700_000_000_000u64;let anchor=Instant::now();let deadline=Instant::now()-Duration::from_secs(1);
        let clock=FleetClock{key:key.clone(),epoch_ms,anchor,deadline};
        let t=(epoch_ms+clock.anchor.elapsed().as_millis() as u64)/30_000;
        let seed=supra_pda_manager_core::authenticator_fleet_seed(&clock.key);
        let code=supra_pda_manager_core::authenticator_totp(seed.as_ref(),t);
        assert!(clock.verify_authenticator_offline(&code));
        assert!(clock.verify_business_code(&code).is_none(),"expired business sessions must still reject business OTP");
        let old=fleet_totp(&clock.key,t);
        if old!=code{assert!(!clock.verify_authenticator_offline(&old),"business OTP must never be accepted for rescue");}
    }
    #[test]fn pending_approval_and_confirmation_are_inside_visible_clip(){
        for (w,h) in [(1600.0,900.0),(1280.0,800.0),(1200.0,720.0)]{
            for recover in [false,true]{
                let ctx=egui::Context::default();configure(&ctx);
                let mut d=Dashboard::fixture();
                d.rows=vec![serde_json::json!({"device_key":"c".repeat(64),"credential_hash":"d".repeat(64),"serial":"SYNTHETIC-PDA","model":"NLS-MT90","pending":true,"recovery":if recover{1}else{0}})];
                let id=identity(&d.rows[0]);d.selected.clear();d.selected.insert(id.clone());d.drafts.clear();d.draft_rev=None;d.rebuild_apps();
                let render=|d:&mut Dashboard|{let _=ctx.run(egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(w,h))),..Default::default()},|ctx|d.render(ctx));};
                render(&mut d);
                assert!(d.approval_bounds.is_none(),"selection alone must not open approval");
                d.open_approval(&id);
                d.selected.clear();d.focused_device=None;
                for _ in 0..3{render(&mut d);}
                let (rect,clip)=d.approval_bounds.expect("explicit approval dialog rendered");
                assert!(clip.expand(1.0).contains(rect.min)&&clip.expand(1.0).contains(rect.max),"approval clipped at {w}x{h}, recovery={recover}: {rect:?} vs {clip:?}");
                assert_eq!(d.approval_target.as_ref().map(|(target,_)|target),Some(&id));
                d.rows[0]["credential_hash"]=serde_json::json!("e".repeat(64));
                render(&mut d);
                assert!(d.approval_target.is_none(),"changed credential must require a new explicit review");
            }
        }
    }
    #[test]fn no_service_command_before_save_and_exact_selected_scope(){
        let mut d=Dashboard::fixture();d.review=false;d.drafts.clear();d.draft_rev=None;
        let (tx,rx)=mpsc::channel();d.tx=Some(tx);
        let a=d.apps.iter().find(|a|a.key.0=="vn.supra.print").unwrap().clone();
        d.stage_app(&a,true);assert_eq!(d.drafts.len(),3);
        assert!(matches!(rx.try_recv(),Err(mpsc::TryRecvError::Empty)));
        d.save();let cmd=rx.try_recv().unwrap();
        let cmd=match cmd{Cmd::Tracked{cmd,..}=>*cmd,other=>other};
        let Cmd::Save(edits,rev)=(match cmd{Cmd::Guarded(_,inner)=>*inner,other=>other})else{panic!("expected only Save");};
        assert_eq!(rev,7);assert_eq!(edits.len(),3);assert!(edits.iter().all(|e|e.allow&&a.devices.contains_key(&e.key.0)));
        d.save();assert!(matches!(rx.try_recv(),Err(mpsc::TryRecvError::Empty)));
    }
    #[test]fn row_focus_does_not_change_bulk_selection_or_return_target(){
        let mut d=Dashboard::fixture();d.drafts.clear();d.draft_rev=None;
        let checked=d.selected.clone();let first=asset_selection_id(&d.rows[0]);
        // M4: when checkboxes are ticked, checkbox set is the primary source; focusing another row never clears or overrides it
        d.focused_device=Some(first.clone());d.rebuild_apps();
        assert_eq!(d.selected,checked);
        assert_eq!(d.view_ids(),checked);
        // When no checkboxes are ticked, clicking/focusing a row selects that single device
        d.selected.clear();d.rebuild_apps();
        assert_eq!(d.view_ids(),[first].into_iter().collect::<BTreeSet<_>>());
        let r=serde_json::json!({"device_key":"a".repeat(64),"session":"loan-a","loan_rev":7,"state_rev":11,"return_pending":0});
        assert_eq!(Dashboard::return_item(&r),Some(("a".repeat(64),"loan-a".into(),7,11)));
        for bad in [serde_json::json!({"device_key":"a".repeat(64),"session":"loan-a","loan_rev":7,"state_rev":11,"return_pending":1}),
                    serde_json::json!({"device_key":"a".repeat(64),"session":"loan-a","state_rev":11}),
                    serde_json::json!({"device_key":"a".repeat(64),"session":"","loan_rev":7,"state_rev":11}),
                    serde_json::json!({"device_key":"a".repeat(64),"session":"loan-a","loan_rev":7})]{
            assert!(Dashboard::return_item(&bad).is_none());
        }
    }
    #[test]fn splitter_preserves_minimum_panel_widths(){
        assert_eq!(panel_left_width(1000.0,0.60),600.0);
        assert_eq!(panel_left_width(1000.0,0.1),360.0);
        assert_eq!(panel_left_width(1000.0,0.99),700.0);
        assert_eq!(panel_left_width(660.0,0.60),360.0);
    }
    #[test]fn device_status_filters_match_display_and_sort(){
        let mut d=Dashboard::fixture();d.active_only=false;d.search.clear();
        let at=now();
        d.rows=vec![
            serde_json::json!({"serial":"A","session":"loan"}),
            serde_json::json!({"serial":"B"}),
            serde_json::json!({"serial":"C","pending":true}),
            serde_json::json!({"serial":"D","conflict_session":"conflict"}),
            serde_json::json!({"serial":"E","return_pending":1}),
            serde_json::json!({"serial":"F","pending":true,"recovery":1}),
            serde_json::json!({"serial":"G","lock_revision":2,"lock_received_revision":1}),
            serde_json::json!({"serial":"H","lock_revision":2,"lock_received_revision":2,"lock_applied_revision":1}),
            serde_json::json!({"serial":"I","lock_until_ms":at+600000,"lock_revision":2,"lock_received_revision":2,"lock_applied_revision":2}),
        ];
        for status in 1u8..=9{
            d.filter_status=status;
            assert_eq!(d.visible(),vec![(status-1) as usize]);
            assert_eq!(device_status(&d.rows[(status-1) as usize],at).0,status);
        }
        d.filter_status=0;d.device_sort=(3,true);
        let asc=d.visible();assert_eq!(asc.len(),9);
        // M11: pending rows (indices 2 and 5) stay pinned on top in both asc and desc sorts.
        assert!(pending(&d.rows[asc[0]])&&pending(&d.rows[asc[1]]));
        assert!(asc[2..].iter().all(|i|!pending(&d.rows[*i])));
        d.device_sort=(3,false);
        let desc=d.visible();
        assert!(pending(&d.rows[desc[0]])&&pending(&d.rows[desc[1]]));
        assert_eq!(&desc[2..],&asc[2..].iter().rev().copied().collect::<Vec<_>>()[..]);
        assert_eq!(device_status(&d.rows[8],at+600001).0,2);
    }
    #[test]fn stale_revision_blocks_save_and_selection_change_does_not_retarget(){
        let mut d=Dashboard::fixture();d.review=false;let (tx,rx)=mpsc::channel();d.tx=Some(tx);
        let before=d.drafts.clone();d.selected.clear();d.selected.insert(identity(&d.rows[0]));d.rebuild_apps();
        assert_eq!(d.drafts,before);
        d.revision=8;d.save();assert!(matches!(rx.try_recv(),Err(mpsc::TryRecvError::Empty)));
    }
    #[test]fn launcher_password_error_maps_safe_codes_and_retry(){
        let too=launcher_password_error(429,&serde_json::json!({"error":"too_many_attempts","retry_after_seconds":42}));
        assert_eq!(too,"Nhập sai quá nhiều lần; thử lại sau 42 giây.");
        let reset=launcher_password_error(429,&serde_json::json!({"error":"reset_cooldown","reset_cooldown_seconds":17}));
        assert_eq!(reset,"Chỉ gửi lại mã sau 17 giây.");
        let unknown=launcher_password_error(500,&serde_json::json!({"error":"SECRET_CODE"}));
        assert!(unknown.contains("HTTP 500"));
        assert!(!unknown.contains("SECRET_CODE"));
    }
    #[test]fn global_policy_scope_requires_matching_preview(){
        let mut d=Dashboard::fixture();
        let app=d.apps[0].clone();d.focused_app=Some(app.key.clone());
        let preview=|affected:Option<i64>|{let mut p=serde_json::json!({"package_name":app.key.0,"cert_hash":app.key.1,"total_devices":5});if let Some(n)=affected{p["affected_count"]=serde_json::json!(n);}p};
        d.policy_preview=Some(preview(Some(2)));assert!(d.global_preview_ready());
        d.policy_preview=Some(preview(None));assert!(!d.global_preview_ready());
        d.policy_preview=Some(serde_json::json!({"package_name":"other","cert_hash":app.key.1,"total_devices":5,"affected_count":2}));assert!(!d.global_preview_ready());
        d.policy_preview=Some(preview(Some(2)));d.focused_app=None;assert!(!d.global_preview_ready());
    }
    #[test]fn server_lifecycle_is_typed_before_legacy_fallbacks(){
        let at=now();
        assert_eq!(device_status(&serde_json::json!({"lifecycle":"AVAILABLE"}),at).0,2);
        assert_eq!(device_status(&serde_json::json!({"lifecycle":"BORROWED"}),at).0,1);
        assert_eq!(device_status(&serde_json::json!({"lifecycle":"PENDING_REPAIR"}),at).0,10);
        assert_eq!(device_status(&serde_json::json!({"lifecycle":"RETIRED"}),at).0,11);
        assert_eq!(device_status(&serde_json::json!({"lifecycle":"LOCKED"}),at).0,9);
    }
    #[test]fn worker_reason_and_handover_validation_are_strict(){
        assert_eq!(valid_reason("  bàn giao ca  ").unwrap(),"bàn giao ca");
        assert!(valid_reason("  ").is_err());
        assert!(valid_reason(&"a".repeat(501)).is_err());
        assert!(valid_reason("lý do\u{0007}").is_err());
        assert_eq!(split_handover("[\"S1\",\"M1\",\"\"]").unwrap(),("S1".to_string(),"M1".to_string(),String::new()));
        assert!(split_handover("[\"\",\"M1\",\"\"]").is_err());
        assert!(split_handover("[\"S1\",\"M1\"]").is_err());
    }
    #[test]fn lock_wipes_fleet_clock_and_logout_from_lock_stays_locked_until_confirmed(){
        let mut d=Dashboard::fixture();d.review=false;d.online=true;d.authenticated=true;d.user="tamnv2".into();
        d.history=vec![serde_json::json!({"session":"s1"})];
        let clock=FleetClock{key:Zeroizing::new([9u8;32]),epoch_ms:1_700_000_000_000,anchor:Instant::now(),deadline:Instant::now()+Duration::from_secs(600)};
        *d.fleet.lock().unwrap()=Some(clock);
        let (tx,rx)=mpsc::channel();let (utx,urx)=mpsc::channel();
        d.tx=Some(tx);d.rx=Some(urx);
        // Locking must wipe self.fleet immediately via set_on_lock hook
        d.request_lock("manual");
        assert!(d.locked);
        assert!(d.fleet.lock().unwrap().is_none(),"self.fleet must be wiped on lock");
        // Clicking logout while locked must wipe local state AND stay locked while HTTP logout is in-flight
        let generation=d.hello_tracker.lock_generation();
        d.begin_logout_from_lock();
        assert!(d.locked,"must remain locked until logout update arrives");
        assert_eq!(d.hello_tracker.lock_generation(),generation.wrapping_add(1),"logout invalidates in-flight Windows Hello results");
        assert!(d.hello_rx.is_none()&&!d.hello_tracker.is_busy());
        assert!(!d.online&&!d.authenticated);
        assert!(d.rows.is_empty()&&d.history.is_empty());
        assert!(d.fleet.lock().unwrap().is_none());
        let (logout_op_id,logout_gen)=match rx.try_recv().unwrap(){
            Cmd::Tracked{op_id,session_gen,cmd} if matches!(*cmd,Cmd::Logout)=>(op_id,session_gen),
            _=>panic!("expected tracked Logout"),
        };
        // Once worker confirms logout, lock clears to clean unauthenticated login screen
        let mut u=Update::blank();u.command_done=true;u.completed_op_id=Some(logout_op_id);u.op_session_gen=Some(logout_gen);u.online=false;u.authenticated=false;u.rows=Some(Vec::new());
        utx.send(u).unwrap();
        d.updates();
        assert!(!d.locked);
        assert!(!d.online&&!d.authenticated);
        assert!(d.rows.is_empty());
    }
    #[test]fn device_status_prioritizes_v2_five_values_and_reassign_filters_unavailable(){
        let at=now();
        for (raw,label) in [("PENDING_APPROVAL","Chờ duyệt"),("AVAILABLE","Khả dụng"),("IN_USE","Đang mượn"),("DAMAGED","Hư hỏng"),("IN_REPAIR","Gửi sửa chữa")]{
            assert_eq!(device_status(&serde_json::json!({"status":raw,"lifecycle":"AVAILABLE"}),at).1,label);
        }
        let from="a".repeat(64);let ok_key="b".repeat(64);
        let cmds=BTreeMap::new();
        let avail=serde_json::json!({"device_key":ok_key,"status":"AVAILABLE","session":"","return_pending":0,"conflict_session":"","lock_until_ms":0});
        assert!(is_reassign_target_available(&avail,&from,at,&cmds));
        assert!(!is_reassign_target_available(&avail,&ok_key,at,&cmds));
        for bad in [
            serde_json::json!({"device_key":ok_key,"status":"DAMAGED","condition_state":"DAMAGED","damaged":true}),
            serde_json::json!({"device_key":ok_key,"status":"AVAILABLE","repair_v2":{"status":"REQUESTED"}}),
            serde_json::json!({"device_key":ok_key,"status":"AVAILABLE","lock_until_ms":at+60_000}),
            serde_json::json!({"device_key":ok_key,"status":"AVAILABLE","return_pending":1}),
            serde_json::json!({"device_key":ok_key,"status":"AVAILABLE","conflict_session":"c1"}),
        ]{
            assert!(!is_reassign_target_available(&bad,&from,at,&cmds));
        }
        let mut locked_cmds=BTreeMap::new();
        locked_cmds.insert(ok_key.clone(),CommandView{command_id:"c1".into(),device_key:ok_key.clone(),command_type:v2_contract::CommandType::SecurityLock,state:CommandState::Executed,lock_level:Some(LockLevel::FullDo),error_code:String::new()});
        assert!(row_is_locked(&avail,at,&locked_cmds));
        assert!(!is_reassign_target_available(&avail,&from,at,&locked_cmds));
    }
    #[test]fn stale_windows_hello_result_is_ignored_after_logout_or_generation_change(){
        for (stale_gen_offset,logout_pending,authenticated) in [(1u64,false,true),(0u64,true,true),(0u64,false,false)]{
            let mut d=Dashboard::fixture();
            d.review=false;d.online=true;d.authenticated=true;d.user="tamnv2".into();
            d.gate.lock(LockReason::Manual);
            d.locked=true;d.logout_pending=logout_pending;d.authenticated=authenticated;
            let (attempt_id,lock_gen)=d.hello_tracker.begin_attempt().unwrap();
            if stale_gen_offset>0{d.hello_tracker.bump_generation();}
            d.status="stale-guard".into();d.hello_message="stale-guard".into();
            let (tx,rx)=mpsc::channel();
            tx.send((attempt_id,lock_gen,Ok(HelloOutcome::Verified))).unwrap();
            d.hello_rx=Some(rx);
            d.poll_windows_hello();
            assert!(d.locked,"a late Windows Hello success must never unlock");
            assert!(d.gate.is_locked(),"the SessionGate must remain locked");
            assert_eq!(d.status,"stale-guard","no status/audit text may change");
            assert_eq!(d.hello_message,"stale-guard");
            assert!(d.hello_rx.is_none()&&!d.hello_tracker.is_busy());
        }
    }
    #[test]fn windows_hello_current_verified_result_unlocks_on_ui(){
        let mut d=Dashboard::fixture();
        d.authenticated=true;
        d.gate.lock(LockReason::Manual);
        d.locked=true;
        let (attempt_id,lock_gen)=d.hello_tracker.begin_attempt().unwrap();
        let (tx,rx)=mpsc::channel();
        tx.send((attempt_id,lock_gen,Ok(HelloOutcome::Verified))).unwrap();
        d.hello_rx=Some(rx);
        assert!(d.gate.is_locked());
        d.poll_windows_hello();
        assert!(!d.locked);
        assert!(!d.gate.is_locked());
    }
    #[test]fn m2_five_kpi_identities_and_exact_table_filter_match(){
        use serde_json::json;
        let mut d=Dashboard::fixture();
        d.active_only=false;d.search.clear();d.filter_status=0;d.kpi_filter=KpiFilter::All;
        let at=now();
        d.rows=vec![
            // 1. Enrolled idle, intact, OTA outdated
            json!({"asset_id":"a1","device_key":"1".repeat(64),"serial":"MT90-01","session":"","exterior":"GOOD","launcher_version":"0.4.13"}),
            // 2. Enrolled in_use, screen_broken, locked
            json!({"asset_id":"a2","device_key":"2".repeat(64),"serial":"MT90-02","session":"sess-2","employee":"NV01","exterior":"SCREEN_BROKEN","lock_until_ms":at+600_000,"launcher_version":"0.4.14"}),
            // 3. Enrolled lent_out (no session), intact
            json!({"asset_id":"a3","device_key":"3".repeat(64),"serial":"MT90-03","session":"","asset_state":"LENT_OUT","exterior":"GOOD","launcher_version":"0.4.14"}),
            // 4. Enrolled damaged_at_dc, review_required=true (legacy DAMAGED)
            json!({"asset_id":"a4","device_key":"4".repeat(64),"serial":"MT90-04","session":"","asset_state":"DAMAGED_AT_DC","condition_state":"DAMAGED","damaged":true,"review_required":true,"launcher_version":"0.4.14"}),
            // 5. Enrolled sent_for_repair, screen_broken
            json!({"asset_id":"a5","device_key":"5".repeat(64),"serial":"MT90-05","session":"","asset_state":"SENT_FOR_REPAIR","exterior":"SCREEN_BROKEN","launcher_version":"0.4.14"}),
            // 6. Unenrolled manual asset (idle, intact) -> counts in Khả dụng/Đang rảnh, NEVER in Khóa Launcher or OTA
            json!({"asset_id":"manual:MT90-MAN1","manual_asset_only":true,"serial":"MT90-MAN1","session":"","condition_state":"INTACT","lock_until_ms":at+600_000,"ota_outdated":true}),
        ];
        d.stats=Some(json!({"ota_target":{"status":"verified","version":"0.4.14","stale":false}}));
        let locked_keys=d.live_locked_keys();
        let kpi=model::compute_kpi_12(&d.rows,d.stats.as_ref(),&locked_keys,at);
        // Hard identities:
        assert_eq!(kpi.available,kpi.idle+kpi.in_use,"Khả dụng = Đang rảnh + Đang sử dụng");
        assert_eq!(kpi.unavailable,kpi.lent_out+kpi.damaged_at_dc+kpi.sent_for_repair,"Không khả dụng = Cho mượn + Hư hỏng tại DC + Hư hỏng gửi đi sửa chữa");
        assert_eq!(kpi.total,kpi.available+kpi.unavailable,"Tổng PDA = Khả dụng + Không khả dụng");
        assert_eq!(kpi.intact+kpi.screen_broken+kpi.exterior_unknown,kpi.total,"Nguyên vẹn + Vỡ màn hình + Chưa xác định = Tổng PDA");
        assert_eq!(kpi.launcher_locked,1,"manual asset must NEVER count toward Khóa Launcher");
        assert_eq!(kpi.ota_outdated,1,"manual asset must NEVER count toward Chưa cập nhật OTA");
        // Every single KPI tile filter matches 100% the visible table row count!
        for f in [
            KpiFilter::All,KpiFilter::Available,KpiFilter::Unavailable,
            KpiFilter::LentOut,KpiFilter::DamagedAtDc,KpiFilter::SentForRepair,
            KpiFilter::ExteriorIntact,KpiFilter::ExteriorBroken,
            KpiFilter::Idle,KpiFilter::InUse,KpiFilter::LauncherLocked,KpiFilter::OtaOutdated,
        ]{
            d.kpi_filter=f;
            assert_eq!(d.visible().len(),kpi.count_for(f),"KPI filter {:?} mismatch",f);
        }
        // Column 4 Exterior: NEVER shows "Hư hỏng" and NEVER replaces label with "Cần đối soát"; review_flag is independent.
        assert_eq!(model::exterior_column_display(&d.rows[3]).0,"Chưa xác định");
        assert!(model::review_flag(&d.rows[3]));
        for r in &d.rows{
            assert_ne!(model::exterior_column_display(r).0,"Hư hỏng");
            assert_ne!(model::exterior_column_display(r).0,"Cần đối soát");
        }
    }
    #[test]fn m4_asset_id_selection_and_capability_gating(){
        use serde_json::json;
        let at=now();
        let manual=json!({"asset_id":"manual:SN-M1","manual_asset_only":true,"serial":"SN-M1","session":""});
        let enrolled=json!({"asset_id":"e1","device_key":"a".repeat(64),"serial":"SN-E1","session":"s1","reapproval_supported":true});
        assert_eq!(asset_selection_id(&manual),"manual:SN-M1");
        assert_eq!(asset_selection_id(&enrolled),"e1");
        // Unenrolled manual asset: ONLY update asset, detail/log, delete are enabled!
        let m_caps=model::compute_selection_capabilities(&[&manual],true,true,false,true,at);
        assert!(m_caps.can_update_asset&&m_caps.can_view_detail_log&&m_caps.can_delete_device);
        assert!(!m_caps.can_lock_unlock&&!m_caps.can_notice&&!m_caps.can_exit_mnv&&!m_caps.can_offline_otp&&!m_caps.can_timed_lock&&!m_caps.can_sync_now&&!m_caps.can_remote_uninstall&&!m_caps.can_reset_approval);
        // Exactly 1 enrolled PDA -> Offline OTP enabled; 2 enrolled PDAs -> Offline OTP disabled!
        let e1_caps=model::compute_selection_capabilities(&[&enrolled],true,true,false,true,at);
        assert!(e1_caps.can_offline_otp&&e1_caps.can_lock_unlock&&e1_caps.can_notice&&e1_caps.can_exit_mnv);
        let e2_caps=model::compute_selection_capabilities(&[&enrolled,&enrolled],true,true,false,true,at);
        assert!(!e2_caps.can_offline_otp,"Cấp Offline OTP must only be enabled when selecting exactly 1 enrolled PDA");
    }
    #[test]fn m3_launcher_capabilities_and_header_without_bottom_footer(){
        use serde_json::json;
        let at=now();
        let row=json!({
            "device_key":"a".repeat(64),
            "serial":"MT90-CAP",
            "launcher_version":"0.4.14",
            "launcher_capabilities":{
                "reported":true,
                "launcher_mode":"DEVICE_OWNER",
                "enforcement_health":"DEGRADED",
                "lock_level":"FULL_DO",
                "home_verified":false,
                "guard_connected":true,
                "updated_at":1733300000000i64
            }
        });
        let target_414=model::OtaTarget{version:"0.4.14".into(),semver:(0,4,14),stale:false};
        let info=model::launcher_column_display(&row,at,false,Some(&target_414));
        assert_eq!(info.label,"Owner_v0.4.14");
        assert!(info.health_warning);
        assert!(!info.ota_outdated);
        // Legacy fallback when launcher_capabilities is absent
        let legacy=json!({"device_key":"b".repeat(64),"serial":"MT90-OLD","device_info":{"launcher_version":"0.4.13","owner":"Không"}});
        let legacy_info=model::launcher_column_display(&legacy,at,false,Some(&target_414));
        assert_eq!(legacy_info.label,"Thường_v0.4.13");
        assert!(legacy_info.ota_outdated);
        assert!(!legacy_info.health_warning);
        // Verify source has copyright on header and NO bottom copyright-footer
        let src=include_str!("gui.rs");
        assert!(src.contains("COPYRIGHT_NOTICE"));
        assert!(!src.contains("TopBottomPanel::bottom(\"copyright-footer\")"));
    }
    #[test]fn totp_step_persist_failure_fails_closed(){
        let dir=std::env::current_dir().unwrap().join(".tmp");
        std::fs::create_dir_all(&dir).unwrap();
        let path=dir.join(format!("supra-pda-totp-fail-{}.db",uuid::Uuid::new_v4()));
        let store=Store::open(&path).unwrap();
        let key=Zeroizing::new([7u8;32]);
        supra_pda_manager_core::fleet_cache::FleetKeyCache::new(supra_pda_manager_core::fleet_cache::Dpapi).save(&store,"tamnv2",&supra_pda_manager_core::fleet_cache::FleetKey::new(*key)).unwrap();
        let step=now_u64()/1000/30;
        let code=supra_pda_manager_core::authenticator_totp(supra_pda_manager_core::authenticator_fleet_seed(&key).as_ref(),step);
        // Force the real SQLite save to fail with a trigger, without any test-only
        // hook in the production Store.
        let guard=rusqlite::Connection::open(&path).unwrap();
        guard.execute_batch(r#"
            CREATE TRIGGER fail_totp_step_insert BEFORE INSERT ON local_settings
            WHEN NEW.key='manager_lock_totp_step_v1'
            BEGIN SELECT RAISE(ABORT,'forced test failure'); END;
            CREATE TRIGGER fail_totp_step_update BEFORE UPDATE ON local_settings
            WHEN NEW.key='manager_lock_totp_step_v1'
            BEGIN SELECT RAISE(ABORT,'forced test failure'); END;
        "#).unwrap();
        let mut d=Dashboard::fixture();
        d.review=false;d.online=false;d.authenticated=false;d.user="tamnv2".into();d.local_store=Some(store);
        d.gate.lock(LockReason::Manual);
        d.locked=true;d.lock_method=UnlockMethod::OfflineAuthenticator;d.lock_code=code;
        d.try_unlock();
        assert!(d.locked);
        assert!(d.gate.is_locked(),"TOTP must not unlock the gate when its replay step cannot be saved");
        assert!(d.lock_last_totp_step.is_none(),"a failed save must not advance the in-memory replay step");
        assert!(d.lock_error.contains("Không lưu được bước chống phát lại TOTP"));
        let entries=d.local_store.as_ref().unwrap().lock_audit_entries(20).unwrap();
        assert!(entries.iter().any(|e|e.1=="unlock_failed"&&e.4=="totp_step_persist_failed"));
        assert!(!entries.iter().any(|e|e.1=="unlock_success"));
        drop(entries);drop(d);drop(guard);
        for suffix in ["","-wal","-shm"]{
            let mut file=path.as_os_str().to_os_string();file.push(suffix);let _=std::fs::remove_file(file);
        }
    }
    #[test]fn otp_fields_block_copy_and_cut_events(){
        let ctx=egui::Context::default();
        ctx.memory_mut(|m|m.request_focus(egui::Id::new("otp-lock-code")));
        ctx.input_mut(|i|i.events=vec![egui::Event::Copy,egui::Event::Cut,egui::Event::Text("123456".into())]);
        block_otp_copy_cut(&ctx);
        assert!(ctx.input(|i|i.events.iter().all(|e|!matches!(e,egui::Event::Copy|egui::Event::Cut))));
        assert_eq!(ctx.input(|i|i.events.len()),1);
        // Non-OTP fields keep normal clipboard behavior.
        ctx.memory_mut(|m|m.request_focus(egui::Id::new("search")));
        ctx.input_mut(|i|i.events=vec![egui::Event::Copy,egui::Event::Cut]);
        block_otp_copy_cut(&ctx);
        assert_eq!(ctx.input(|i|i.events.len()),2);
    }
}

#[cfg(test)]
mod app_policy_summary_tests{
    use super::*;
    #[test]
    fn empty_scope_is_not_reported_as_success(){
        let (applied,label)=app_policy_summary(0,0,0);assert!(!applied);assert_eq!(label,"Chưa chọn PDA • Chưa có trạng thái áp dụng");
        let (applied,label)=app_policy_summary(2,0,0);assert!(!applied);assert_eq!(label,"Đã chọn 2 PDA • Chưa có trạng thái áp dụng");
    }
    #[test]
    fn complete_and_partial_scopes_have_distinct_status(){
        assert!(app_policy_summary(3,3,3).0);assert!(!app_policy_summary(3,2,3).0);
        let (applied,label)=app_policy_summary(4,3,3);assert!(!applied);assert_eq!(label,"Đã chọn 4 PDA • Đã áp dụng 3/3 PDA đủ điều kiện");
    }
}
#[derive(Default)]
struct RemotePanel{
    open:bool,aapt:String,java:String,jar:String,path:String,proof:String,id:String,lookup_id:String,ttl:u32,
    manifest:Option<supra_pda_manager_core::remote_apk::Manifest>,result:Option<Value>,targets:Vec<String>,target_labels:Vec<String>,attempted:bool,remove:Option<(String,u64,String)>,inspect_cancel:Option<Arc<AtomicBool>>,
}
impl Drop for RemotePanel{fn drop(&mut self){if let Some(cancel)=&self.inspect_cancel{cancel.store(true,std::sync::atomic::Ordering::Release);}self.proof.zeroize();}}
impl RemotePanel{
    fn show(&mut self,ctx:&egui::Context,ready:bool)->Option<Cmd>{
        if !self.open{return None}
        if self.id.is_empty(){self.id=uuid::Uuid::new_v4().to_string();self.ttl=1440;}
        let mut open=self.open;let mut cmd=None;let mut new_job=false;
        centered_window(ctx,"Phân phối APK từ xa • OWNER",650.0).open(&mut open).vscroll(true).show(ctx,|ui|{
            let mut changed=false;
            if let Some((pkg,version,cert))=&self.remove{
                ui.label(format!("GỠ APP: {pkg} • versionCode {version}"));
                ui.label(format!("Signer: {cert}"));
                ui.label(T::new("Thao tác có thể xóa dữ liệu APP. Chỉ thực hiện khi PDA rảnh.").color(amber()));
                ui.add_enabled_ui(ready&&!self.attempted,|ui|{ui.add(egui::Slider::new(&mut self.ttl,1..=1440).text("Thời hạn phút"));});
            }else{
            ui.add_enabled_ui(ready&&!self.attempted,|ui|{
                for (label,v) in [("aapt.exe",&mut self.aapt),("java.exe",&mut self.java),("apksigner.jar",&mut self.jar),("APK",&mut self.path)]{
                    ui.label(label);changed|=ui.text_edit_singleline(v).changed();
                }
                ui.add(egui::Slider::new(&mut self.ttl,1..=1440).text("Thời hạn phút"));
            });
            if changed{self.manifest=None;}
            if ui.add_enabled(ready&&!self.attempted,egui::Button::new("Kiểm tra APK")).clicked(){
                self.manifest=None;
                let cancel=Arc::new(AtomicBool::new(false));self.inspect_cancel=Some(cancel.clone());
                cmd=Some(Cmd::ApkInspect(self.aapt.trim().into(),self.java.trim().into(),self.jar.trim().into(),self.path.trim().into(),cancel));
            }
            if let Some(m)=&self.manifest{
                ui.label(format!("{} • versionCode {} • {} byte",m.package,m.version,m.bytes));
                ui.label(format!("SHA-256: {}",m.hash));ui.label(format!("Signer: {}",m.cert));
            }
            }
            // Freeze the target list at dialog open; background selection changes cannot retarget a job.
            ui.label(format!("{} PDA đã chọn • Job {}",self.targets.len(),self.id));
            if !self.target_labels.is_empty(){ui.label(self.target_labels.join(", "));}
            ui.horizontal(|ui|{
                ui.add_enabled(ready,egui::TextEdit::singleline(&mut self.lookup_id).vertical_align(Align::Center).hint_text("Mã job cũ"));
                if ui.add_enabled(ready&&valid_apk_job_id(self.lookup_id.trim()),egui::Button::new("Mở job cũ")).clicked(){
                    self.id=self.lookup_id.trim().to_owned();self.attempted=true;self.manifest=None;self.remove=None;self.targets.clear();self.target_labels.clear();self.result=None;
                    cmd=Some(Cmd::ApkStatus(self.id.clone(),false,Zeroizing::new(std::mem::take(&mut self.proof))));
                }
            });
            ui.add_enabled(ready,egui::TextEdit::singleline(&mut self.proof).id(egui::Id::new("otp-service-proof")).vertical_align(Align::Center).hint_text("OTP PDA / xác thực OWNER"));
            if ui.add_enabled(ready,egui::Button::new("Gửi OTP Email")).clicked(){cmd=Some(Cmd::RequestCode("tamnv2".into()));}
            if let Some((pkg,version,cert))=self.remove.clone(){
                if ui.add_enabled(ready&&self.targets.len()==1&&!self.proof.is_empty(),egui::Button::new("Xác nhận gỡ APP / thử lại cùng mã")).clicked(){
                    self.attempted=true;
                    cmd=Some(Cmd::ApkRemove(self.id.clone(),self.targets[0].clone(),pkg,version,cert,self.ttl,Zeroizing::new(std::mem::take(&mut self.proof))));
                }
            }
            if ui.add_enabled(ready&&self.remove.is_none()&&self.manifest.is_some()&&!self.targets.is_empty()&&(!self.proof.is_empty()||self.attempted),egui::Button::new("Xác nhận đẩy / thử lại cùng mã")).clicked(){
                self.attempted=true;
                cmd=Some(Cmd::ApkSend(self.id.clone(),self.targets.clone(),self.ttl,self.manifest.clone().unwrap(),self.path.trim().into(),Zeroizing::new(std::mem::take(&mut self.proof))));
            }
            if ui.add_enabled(ready&&self.attempted,egui::Button::new("Kiểm tra trạng thái")).clicked(){cmd=Some(Cmd::ApkStatus(self.id.clone(),false,Zeroizing::new(std::mem::take(&mut self.proof))));}
            if ui.add_enabled(ready&&self.attempted,egui::Button::new("Hủy tác vụ chưa thực thi")).clicked(){cmd=Some(Cmd::ApkStatus(self.id.clone(),true,Zeroizing::new(std::mem::take(&mut self.proof))));}
            if let Some(v)=&self.result{
                ui.label(format!("Đã tải {}/{} phần • Dispatch: {}",v["uploaded_chunks"],v["chunk_count"],v["dispatched"]));
                ui.label(format!("{} • versionCode {}",string(v,"package_name"),v["version_code"]));
                if let Some(rows)=v["targets"].as_array(){for row in rows{ui.label(format!("{} • {} • {}",string(row,"device_key"),string(row,"status"),string(row,"error_code")));}}
            }
            if ui.add_enabled(ready,egui::Button::new("Job mới")).clicked(){self.id=uuid::Uuid::new_v4().to_string();self.attempted=false;self.result=None;self.manifest=None;self.remove=None;self.targets.clear();self.target_labels.clear();new_job=true;}
        });
        self.open=open&&!new_job;if !self.open{if let Some(cancel)=&self.inspect_cancel{cancel.store(true,std::sync::atomic::Ordering::Release);}self.proof.zeroize();}cmd
    }
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;
    #[test]
    fn contact_age_and_unknown_are_not_live_proof(){
        let r=serde_json::json!({"telemetry_v1":{"battery_pct":86,"charging":true,"contact_at":1_000_000}});
        assert_eq!(telemetry_contact(&r,1_100_000,true).0,"Online");
        assert_eq!(telemetry_contact(&r,1_400_000,true).0,"Chờ xác nhận");
        assert_eq!(telemetry_contact(&r,2_900_000,true).0,"Offline");
        assert_eq!(telemetry_contact(&r,1_100_000,false).0,"Chưa rõ");
        assert_eq!(telemetry_contact(&serde_json::json!({}),1_100_000,true).0,"—");
        assert_eq!(telemetry_battery(&r,true).0,"Sạc 86%");
        assert_eq!(telemetry_battery(&serde_json::json!({"telemetry_v1":{"battery_pct":0,"battery_at":0,"contact_at":0}}),true).0,"—");
        assert_eq!(telemetry_battery(&serde_json::json!({"manual_asset_only":true,"telemetry_v1":{"battery_pct":50,"battery_at":100,"contact_at":100}}),true).0,"—");
        assert_eq!(telemetry_battery(&serde_json::json!({"telemetry_v1":{"battery_pct":101,"battery_at":100,"contact_at":100}}),true).0,"—");
    }
    #[test]
    fn remote_apk_ui_is_hidden_while_legacy_module_stays_compiled(){
        assert!(!REMOTE_APK_UI_ENABLED,"Mục 12 Phase 1 must keep remote APK UI hidden");
        assert!(!RemotePanel::default().open);
        let _legacy:Option<Cmd>=Some(Cmd::ApkInspect(PathBuf::new(),PathBuf::new(),PathBuf::new(),PathBuf::new(),Arc::new(AtomicBool::new(false))));
    }
    #[test]
    fn copyright_notice_and_version_1021_match_contract(){
        assert_eq!(COPYRIGHT_NOTICE,"Phát triển hệ thống bởi tamnv2 - Pick Pack 1291");
        assert_eq!(env!("CARGO_PKG_VERSION"),"1.0.29");
    }
    #[test]
    fn asset_update_dialog_handles_enrolled_manual_and_revision_conflict_reload(){
        let enrolled_row=serde_json::json!({
            "device_key":"a".repeat(64),
            "serial":"PDA-01",
            "asset_state":"LENT_OUT",
            "exterior":"SCREEN_BROKEN",
            "asset_revision":5,
            "review_required":true
        });
        let mut dlg=AssetUpdateDialogState::from_row(&enrolled_row);
        assert!(!dlg.is_manual);
        assert_eq!(dlg.device_key.as_deref(),Some("a".repeat(64).as_str()));
        assert_eq!(dlg.expected_asset_revision,5);
        assert_eq!(dlg.asset_state,v2_contract::AssetState::LentOut);
        assert_eq!(dlg.exterior,v2_contract::Exterior::ScreenBroken);
        let req=dlg.to_request();
        assert_eq!(req.expected_asset_revision,5);
        // Simulate RevisionConflict followed by reload with fresher revision 7
        dlg.conflict_message=Some(v2_contract::REVISION_CONFLICT_PROMPT.into());
        dlg.awaiting_reload=true;
        let refreshed=serde_json::json!({
            "device_key":"a".repeat(64),
            "serial":"PDA-01",
            "asset_state":"AVAILABLE",
            "exterior":"GOOD",
            "asset_revision":7,
            "review_required":false
        });
        dlg.refresh_from_row(&refreshed);
        assert_eq!(dlg.expected_asset_revision,7);
        assert_eq!(dlg.asset_state,v2_contract::AssetState::Available);
        assert!(dlg.conflict_message.is_none());
        assert!(!dlg.awaiting_reload);

        let manual_row=serde_json::json!({
            "serial":"MAN-99",
            "manual_asset_only":true,
            "asset_state":"DAMAGED_AT_DC",
            "exterior":"GOOD",
            "asset_revision":2
        });
        let manual_dlg=AssetUpdateDialogState::from_row(&manual_row);
        assert!(manual_dlg.is_manual);
        assert!(manual_dlg.device_key.is_none());
        assert_eq!(manual_dlg.expected_asset_revision,2);
        let manual_req=manual_dlg.to_request();
        assert_eq!(manual_req.allow_loan_recall,Some(false));
        let wire=serde_json::to_value(&manual_req).unwrap();
        assert_eq!(wire["allow_loan_recall"],false);
        assert_eq!(wire["expected_manual_only"],true);
        assert!(wire.get("device_key").is_none());
        assert!(wire.get("asset_state").is_none());
        assert!(wire.get("review_required").is_none());

        // Missing asset_revision MUST NOT substitute state_rev
        let no_rev_row=serde_json::json!({
            "device_key":"b".repeat(64),
            "serial":"PDA-NO-REV",
            "state_rev":99,
            "asset_state":"AVAILABLE",
            "exterior":"GOOD"
        });
        let no_rev_dlg=AssetUpdateDialogState::from_row(&no_rev_row);
        assert_eq!(no_rev_dlg.expected_asset_revision,0);
        assert!(no_rev_dlg.items[0].missing_asset_revision);
        let (elig,skipped)=no_rev_dlg.plan_batch();
        assert!(elig.is_empty());
        assert_eq!(skipped.len(),1);
        assert!(skipped[0].1.contains("asset_revision"));
    }
    #[test]
    fn send_keeps_worker_initialization_error_instead_of_generic_channel_message(){
        let mut d=Dashboard::empty();
        let (tx,rx)=mpsc::channel();drop(rx);d.tx=Some(tx);
        d.worker_init_error=Some("Không mở được kho dữ liệu local. Xem worker-startup.log".into());
        d.send(Cmd::Sync);
        assert_eq!(d.status,"Không mở được kho dữ liệu local. Xem worker-startup.log");
        assert_ne!(d.status,"Không kết nối được luồng xử lý");
    }
    #[test]
    fn stage_app_blocks_disabling_protected_packages_in_dashboard(){
        let mut d=Dashboard::empty();
        d.online=true;d.revision=3;
        let cert="a".repeat(64);
        let dev="b".repeat(64);
        let mut devices=BTreeMap::new();
        devices.insert(dev.clone(),Some(true));
        let protected_row=AppRow{
            key:("vn.supra.pdalauncher".into(),cert.clone()),
            label:"SUPRA Launcher".into(),
            devices:devices.clone(),
            total:1,
        };
        d.stage_app(&protected_row,false);
        assert!(d.drafts.is_empty(),"protected package must never be staged as disabled");
        assert!(d.status.contains("bảo vệ"));

        let normal_row=AppRow{
            key:("com.example.extra".into(),cert),
            label:"Extra App".into(),
            devices,
            total:1,
        };
        d.stage_app(&normal_row,false);
        assert_eq!(d.drafts.len(),1,"non-protected package can be staged as disabled");
    }
    #[test]
    fn v21_otp_outcome_redacts_code_in_debug_and_legacy_fallback_works(){
        let outcome=V21OtpOutcome{
            device_key:"a".repeat(64),
            serial:"SN-01".into(),
            challenge_4:"0123".into(),
            purpose:None,
            code:Some(Zeroizing::new("048291".into())),
            mode_label:"Khóa tự động riêng theo thiết bị",
            state_label:"Đang hoạt động",
            key_version:Some(2),
            used_legacy_fallback:false,
            message:"ok".into(),
        };
        let dbg=format!("{outcome:?}");
        assert!(!dbg.contains("048291"),"OTP code must be redacted in Debug");
        assert!(!dbg.contains("0123"),"challenge_4 must be redacted in Debug");
        assert!(dbg.contains("[REDACTED]"));

        // Verify legacy 0.4.13 fallback path (both TOTP and 4->6 recovery)
        struct TestTempDir{path:std::path::PathBuf,cleanup_parent:bool}
        impl TestTempDir{
            fn new(prefix:&str)->Self{
                let name=format!("{prefix}-{}",uuid::Uuid::new_v4());
                let primary=std::env::temp_dir().join(&name);
                if std::fs::create_dir_all(&primary).is_ok(){return Self{path:primary,cleanup_parent:false}}
                let fallback=std::env::current_dir().expect("test working directory").join(".tmp").join(&name);
                std::fs::create_dir_all(&fallback).expect("create test fallback directory");
                Self{path:fallback,cleanup_parent:true}
            }
        }
        impl Drop for TestTempDir{
            fn drop(&mut self){
                let _=std::fs::remove_dir_all(&self.path);
                if self.cleanup_parent{
                    if let Some(parent)=self.path.parent(){let _=std::fs::remove_dir(parent);}
                }
            }
        }
        let dir=TestTempDir::new("supra-v21-otp-fallback");
        let fleet:FleetState=Arc::new(Mutex::new(Some(FleetClock{
            key:Zeroizing::new([7u8;32]),
            epoch_ms:1_704_067_200_000,
            anchor:Instant::now(),
            deadline:Instant::now()+Duration::from_secs(600),
        })));
        let worker=Worker::open(
            dir.path.join("test.sqlite"),
            fleet,
            Arc::new(FleetKeyCache::new(Dpapi)),
            Arc::new(SessionGate::new(crate::lock::idle_policy_from_minutes(15),now_u64())),
            Arc::new(PairingDisplay::default()),
        ).unwrap();
        let dk="c".repeat(64);
        let totp=worker.compute_legacy_otp_fallback(&dk,"").unwrap();
        assert_eq!(totp.len(),6);
        let rec=worker.compute_legacy_otp_fallback(&dk,"1234").unwrap();
        assert_eq!(rec,admin_recovery(&[7u8;32],&dk,"1234").unwrap());
        drop(worker);
    }
}

#[cfg(test)]
mod ui_refinement_tests{
    use super::*;
    use serde_json::json;
    #[test]
    fn lent_out_label_is_renamed_everywhere_but_wire_stays(){
        assert_eq!(model::OperationalStatus::LentOut.table_label(),"Bộ phận khác mượn");
        assert_eq!(KpiFilter::LentOut.label(),"Bộ phận khác mượn");
        assert_eq!(v2_contract::AssetState::LentOut.label(),"Bộ phận khác mượn");
        assert_eq!(v2_contract::AssetState::LentOut.wire(),"LENT_OUT");
        let spec=include_str!("../../docs/PDA_UI_SPEC_V21_LOCKED.md");
        assert!(spec.contains("Bộ phận khác mượn")&&!spec.contains("Cho mượn"));
    }
    #[test]
    fn lock_screen_has_no_technical_text(){
        let src=include_str!("gui.rs");
        let body=src.split("fn lock_screen(").nth(1).and_then(|s|s.split("fn try_unlock(").next()).unwrap();
        for banned in ["Usage Service","TOTP","Setup ADB","hiển thị trực tiếp","Google Authenticator","100% cục bộ"]{assert!(!body.contains(banned),"{banned}");}
        for wanted in ["Supra PDA Manager - User : ","Mở khóa bằng Windows Hello","Đăng xuất"]{assert!(body.contains(wanted),"{wanted}");}
        assert!(!body.contains("Nhập OTP để mở khóa"),"redundant OTP switch button must be removed");
    }
    #[test]
    fn exterior_column_matches_kpi_on_legacy_backend(){
        let k=|c:char|c.to_string().repeat(64);
        // Backend cũ: DAMAGED không có exterior -> "Chưa xác định", không mặc định Nguyên vẹn hay Vỡ màn hình.
        let rows=vec![
            json!({"device_key":k('a'),"serial":"A","session":"","condition_state":"INTACT"}),
            json!({"device_key":k('b'),"serial":"B","session":"","condition_state":"SCREEN_BROKEN"}),
            json!({"device_key":k('c'),"serial":"C","session":"","condition_state":"DAMAGED","damaged":true,"broken":false,"review_required":true}),
        ];
        let labels:Vec<_>=rows.iter().map(|r|model::exterior_column_display(r).0).collect();
        assert_eq!(labels,["Nguyên vẹn","Vỡ màn hình","Chưa xác định"]);
        let kpi=model::compute_kpi_12(&rows,None,&BTreeSet::new(),now());
        assert_eq!(labels.iter().filter(|l|**l=="Nguyên vẹn").count(),kpi.intact);
        assert_eq!(labels.iter().filter(|l|**l=="Vỡ màn hình").count(),kpi.screen_broken);
        assert_eq!(kpi.exterior_unknown,1);
        // Backend mới trả cờ cùng trường tài sản: review_flag độc lập, nhãn ngoại quan giữ nguyên.
        let fresh=json!({"device_key":k('d'),"asset_state":"DAMAGED_AT_DC","exterior":"SCREEN_BROKEN","condition_state":"DAMAGED","review_required":true});
        assert_eq!(model::exterior_column_display(&fresh).0,"Vỡ màn hình");
        assert!(model::review_flag(&fresh));
    }
    #[test]
    fn hotfix_1023_3a_otp_card_single_row_all_resolutions_dpi_themes_and_states(){
        let resolutions=[(1366.0_f32,768.0_f32),(1920.0,1080.0),(2880.0,1720.0)];
        let dpis=[1.0_f32,1.25,1.5];
        for (pw,ph) in resolutions{
            for dpi in dpis{
                let lw=(pw/dpi).round();
                let lh=(ph/dpi).round();
                for light in [true,false]{
                    for state in 0..4{
                        let ctx=egui::Context::default();
                        configure(&ctx);
                        apply_theme(&ctx,light);
                        let mut d=Dashboard::fixture();
                        d.ui_mode=if light{UiMode::Light}else{UiMode::Dark};
                        match state{
                            0=>{d.review=false;d.online=false;} // chưa tạo (------)
                            1=>{d.review=true;d.online=true;d.otp_copied=None;} // đang hiện
                            2=>{d.review=true;d.online=true;d.otp_copied=Some(Instant::now());} // đã chép
                            _=>{d.review=true;d.online=true;d.otp_copied=None;} // gần hết hạn
                        }
                        let input=egui::RawInput{
                            screen_rect:Some(egui::Rect::from_min_size(egui::pos2(0.0,0.0),egui::vec2(lw,lh))),
                            ..Default::default()
                        };
                        let _=ctx.run(input,|ctx|{
                            egui::CentralPanel::default().show(ctx,|ui|{d.top(ui,ctx);});
                        });
                        let card_r:egui::Rect=ctx.data(|data|data.get_temp(egui::Id::new("test-otp-card-rect"))).expect("otp card rect");
                        let dig_r:egui::Rect=ctx.data(|data|data.get_temp(egui::Id::new("test-otp-digits-rect"))).expect("otp digits rect");
                        let gen_r:egui::Rect=ctx.data(|data|data.get_temp(egui::Id::new("test-otp-gen-rect"))).expect("otp gen rect");
                        let cpy_r:egui::Rect=ctx.data(|data|data.get_temp(egui::Id::new("test-otp-copy-rect"))).expect("otp copy rect");
                        // Same horizontal row: vertical centers aligned within 6px
                        assert!((dig_r.center().y-gen_r.center().y).abs()<=6.0,"OTP digits and Tạo OTP not on same row at {pw}x{ph}@{dpi} light={light} state={state}: dig={dig_r:?} gen={gen_r:?}");
                        assert!((gen_r.center().y-cpy_r.center().y).abs()<=6.0,"Tạo OTP and Sao chép not on same row at {pw}x{ph}@{dpi}");
                        // Strict left-to-right order, no overlap
                        assert!(dig_r.right()<=gen_r.left()+0.5,"digits overlap Tạo OTP at {pw}x{ph}@{dpi}: {dig_r:?} vs {gen_r:?}");
                        assert!(gen_r.right()<=cpy_r.left()+0.5,"Tạo OTP overlap Sao chép at {pw}x{ph}@{dpi}: {gen_r:?} vs {cpy_r:?}");
                        // All inside card bounds
                        assert!(dig_r.left()>=card_r.left()-1.0&&cpy_r.right()<=card_r.right()+1.0,"OTP controls overflow card at {pw}x{ph}@{dpi}: card={card_r:?} copy={cpy_r:?}");
                        assert!(dig_r.top()>=card_r.top()-1.0&&dig_r.bottom()<=card_r.bottom()+1.0,"OTP digits overflow card vertically at {pw}x{ph}@{dpi}");
                    }
                }
            }
        }
    }
    #[test]
    fn manual_add_and_lock_menu_labels_are_present(){
        let src=include_str!("gui.rs");
        let toolbar=src.split("fn devices_panel(").nth(1).and_then(|s|s.split("fn apps_panel(").next()).unwrap();
        assert!(toolbar.contains("Thêm PDA thủ công")&&toolbar.contains("lock_button_label"));
        assert!(!toolbar.contains("Khóa hẹn giờ"));
        assert!(toolbar.contains("\"Kết nối\",\"Pin\""));
    }
    #[test]
    fn manual_add_payload_omits_model_and_preserves_asset_state(){
        let cmd=manual_add_command("SN-01".into(),"SCREEN_BROKEN".into(),"note".into(),v2_contract::AssetState::DamagedAtDc);
        match cmd{
            Cmd::AddAsset(serial,condition,note,model,state)=>{
                assert_eq!(serial,"SN-01");
                assert_eq!(condition,"SCREEN_BROKEN");
                assert_eq!(note,"note");
                assert_eq!(model,"");
                assert_eq!(state,v2_contract::AssetState::DamagedAtDc);
            }
            _=>panic!("manual add must use AddAsset payload"),
        }
    }
    #[test]
    fn lock_screen_real_egui_layout_across_sizes_dpi_and_themes(){
        let cases=[
            (480.0_f32,360.0_f32,1.0_f32,UiMode::Light),
            (640.0,480.0,1.25,UiMode::Dark),
            (1366.0,768.0,1.0,UiMode::Light),
            (1366.0,768.0,1.25,UiMode::Dark),
            (1920.0,1080.0,1.0,UiMode::Light),
            (1920.0,1080.0,1.5,UiMode::Dark),
        ];
        for (w,h,ppp,mode) in cases{
            let ctx=egui::Context::default();
            configure(&ctx);
            apply_theme(&ctx,matches!(mode,UiMode::Light));
            let mut d=Dashboard::empty();
            d.ui_mode=mode;
            d.locked=true;
            d.authenticated=true;
            d.user="nguyen.van.truong.kho.supra.inventory.manager.long.username@supra.vn".into();
            d.lock_error="Mã xác thực không đúng hoặc đã được sử dụng trước đó. Vui lòng kiểm tra lại đồng hồ thiết bị và nhập mã mới nhất từ ứng dụng Authenticator.".into();
            d.hello_message="Windows Hello chưa bật hoặc không khả dụng trên máy này — hãy dùng mã 6 số hoặc mật khẩu.".into();
            let raw=egui::RawInput{
                screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(w/ppp,h/ppp))),
                ..Default::default()
            };
            ctx.set_pixels_per_point(ppp);
            // Run 2 frames so cached card height converges
            for _ in 0..2{
                let _=ctx.run(raw.clone(),|ctx|{
                    egui::CentralPanel::default().show(ctx,|ui|{
                        d.lock_screen(ui,ctx);
                    });
                });
            }
            let card=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new("test-lock-card-rect"))).expect("lock card rect");
            let otp=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new("test-lock-otp-rect"))).expect("otp input rect");
            assert!(card.width()>=270.0&&card.width()<=470.0,"case {w}x{h}@{ppp}: card width {} out of bounds",card.width());
            assert!(card.height()>=180.0&&card.height()<=760.0,"case {w}x{h}@{ppp}: card height {} collapsed/exploded",card.height());
            assert!(otp.width()>=220.0,"case {w}x{h}@{ppp}: otp width {} too narrow",otp.width());
            assert!(otp.height()>=24.0&&otp.height()<=90.0,"case {w}x{h}@{ppp}: otp height {} unexpected",otp.height());
            assert!(otp.left()>=card.left()&&otp.right()<=card.right()+1.0,"case {w}x{h}@{ppp}: otp overflows card");
        }
        // Interactive test: typing digits filters non-digits and preserves layout in password mode too
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let mut d=Dashboard::empty();
        d.locked=true;d.authenticated=true;d.user="admin".into();
        d.lock_code="12ab3".into();
        let raw=egui::RawInput{
            screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0))),
            ..Default::default()
        };
        let _=ctx.run(raw,|ctx|{egui::CentralPanel::default().show(ctx,|ui|{d.lock_screen(ui,ctx);});});
        let card=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new("test-lock-card-rect"))).expect("card");
        assert!(card.center().x>500.0&&card.center().x<866.0,"lock card should be horizontally centered, got center_x={}",card.center().x);
    }
    #[test]fn pack3_r2_batch_asset_update_preserves_fields_dedups_and_guards_lent_out(){
        use serde_json::json;
        let manual=json!({
            "serial":"MAN-01",
            "manual_asset_only":true,
            "asset_state":"AVAILABLE",
            "exterior":"GOOD",
            "review_required":true,
            "asset_revision":2
        });
        let enrolled_idle=json!({
            "device_key":"a".repeat(64),
            "serial":"PDA-IDLE",
            "asset_state":"AVAILABLE",
            "exterior":"SCREEN_BROKEN",
            "review_required":false,
            "session":"",
            "asset_revision":5
        });
        let enrolled_lent=json!({
            "device_key":"b".repeat(64),
            "serial":"PDA-LENT",
            "asset_state":"LENT_OUT",
            "exterior":"GOOD",
            "review_required":false,
            "session":"sess-9",
            "asset_revision":8
        });
        let pending_row=json!({
            "device_key":"c".repeat(64),
            "serial":"PDA-PEND",
            "pending":true,
            "asset_revision":1
        });
        // Include duplicate serial/key to verify dedup
        let mut dlg=AssetUpdateDialogState::from_rows(&[&manual,&manual,&enrolled_idle,&enrolled_lent,&pending_row]).unwrap();
        assert!(dlg.is_batch());
        assert_eq!(dlg.items.len(),4,"duplicate manual row must be deduplicated");
        // All fields default to "Giữ nguyên" -> Save disabled
        assert!(!dlg.has_changes());

        // Exterior-only update on batch allows lent-out PDA safely (no state change side effect)
        dlg.batch_exterior=Some(v2_contract::Exterior::Good);
        assert!(dlg.has_changes());
        let (elig,skipped)=dlg.plan_batch();
        assert_eq!(elig.len(),3);
        assert_eq!(skipped.len(),1,"only pending row skipped on exterior-only update");
        for t in &elig{
            assert!(t.request.asset_state.is_none());
            assert!(t.request.review_required.is_none());
            assert_eq!(t.request.exterior,Some(v2_contract::Exterior::Good));
            if t.is_manual{assert_eq!(t.request.expected_manual_only,Some(true));}
            else{assert!(t.request.expected_manual_only.is_none());}
        }

        // Changing asset_state separates active MNV session PDA instead of silently recalling MNV (1A)
        dlg.batch_asset_state=Some(v2_contract::AssetState::SentForRepair);
        let (elig2,skipped2)=dlg.plan_batch();
        assert_eq!(elig2.len(),2);
        assert_eq!(skipped2.len(),2);
        assert!(skipped2.iter().any(|(s,r)|s=="PDA-LENT"&&r.contains("MNV")));

        // 2A: Setting LENT_OUT (Bộ phận khác mượn) allows idle manual & idle enrolled assets, skips active MNV session & pending
        dlg.batch_asset_state=Some(v2_contract::AssetState::LentOut);
        let (elig3,skipped3)=dlg.plan_batch();
        assert_eq!(elig3.len(),2,"MAN-01 and PDA-IDLE must be eligible for LENT_OUT");
        assert!(elig3.iter().any(|t|t.serial=="MAN-01"));
        assert!(elig3.iter().any(|t|t.serial=="PDA-IDLE"));
        assert!(skipped3.iter().any(|(s,r)|s=="PDA-LENT"&&r.contains("MNV")));
        assert!(skipped3.iter().any(|(s,_)|s=="PDA-PEND"));
    }
    #[test]fn pack3_r3_unified_offline_otp_dialog_single_pda_purpose_and_invalidation(){
        use supra_pda_manager_core::offline_otp::OtpPurpose;
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let mut d=Dashboard::empty();
        d.authenticated=true;
        d.online=true;
        d.locked=false;
        let (_upd_tx,upd_rx)=std::sync::mpsc::channel::<Update>();
        d.rx=Some(upd_rx);
        let dk="a".repeat(64);
        d.rows=vec![serde_json::json!({
            "device_key":dk,
            "serial":"SN-OTP-01",
            "model":"NLS-MT90",
            "employee":"NV001",
            "otp_key_version":2,
            "asset_state":"AVAILABLE",
            "exterior":"GOOD",
            "asset_revision":1
        })];
        let (tx,rx)=std::sync::mpsc::channel::<Cmd>();
        d.tx=Some(tx);
        d.offline_otp_open=true;
        d.offline_otp_device=dk.clone();
        d.offline_otp_serial="SN-OTP-01".into();
        d.offline_otp_session_gen=d.cmd_queue.session_gen();
        d.offline_otp_purpose=None;
        d.v21_otp_challenge_4="0042".into();

        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1280.0,800.0));
        // Warmup frames so egui::Window settles at its centered rect before reading button rects
        for _ in 0..3{
            let _=ctx.run(egui::RawInput{screen_rect:Some(screen),..Default::default()},|ctx|{d.render(ctx);});
        }
        let issue_rect=d.test_rects.get("otp:issue").copied().expect("otp:issue rect");
        let exit_rect=d.test_rects.get("otp:purpose_exit").copied().expect("otp:purpose_exit rect");
        let admin_rect=d.test_rects.get("otp:purpose_admin").copied().expect("otp:purpose_admin rect");

        let click=|ctx:&egui::Context,d:&mut Dashboard,pos:egui::Pos2|{
            let _=ctx.run(egui::RawInput{
                screen_rect:Some(screen),
                events:vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:Default::default()},
                ],
                ..Default::default()
            },|ctx|{d.render(ctx);});
            let _=ctx.run(egui::RawInput{
                screen_rect:Some(screen),
                events:vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:Default::default()},
                ],
                ..Default::default()
            },|ctx|{d.render(ctx);});
        };
        // Click Issue while purpose is None -> nothing sent
        click(&ctx,&mut d,issue_rect.center());
        assert!(rx.try_recv().is_err(),"Issue must stay disabled until purpose is explicitly chosen");

        // Click "Thoát phiên nhân viên", let layout settle, then click Issue -> emits V21OtpIssue(ExitSession, "0042")
        click(&ctx,&mut d,exit_rect.center());
        assert_eq!(d.offline_otp_purpose,Some(OtpPurpose::ExitSession));
        for _ in 0..2{
            let _=ctx.run(egui::RawInput{screen_rect:Some(screen),..Default::default()},|ctx|{d.render(ctx);});
        }
        let issue_rect2=d.test_rects.get("otp:issue").copied().expect("otp:issue rect2");
        click(&ctx,&mut d,issue_rect2.center());
        d.pump_queue();
        let mut sent=rx.try_recv().ok();
        while let Some(c)=sent{
            match c{
                Cmd::Tracked{cmd,..}|Cmd::Guarded(_,cmd)=>{sent=Some(*cmd);}
                other=>{sent=Some(other);break;}
            }
        }
        match sent{
            Some(Cmd::V21OtpIssue{device_key,serial,challenge_4,purpose})=>{
                assert_eq!(device_key,dk);
                assert_eq!(serial,"SN-OTP-01");
                assert_eq!(challenge_4,"0042");
                assert_eq!(purpose,OtpPurpose::ExitSession);
            }
            _=>panic!("Expected V21OtpIssue(ExitSession)"),
        }

        // Simulate receiving outcome, then switching purpose to Admin -> must clear old outcome immediately
        d.v21_otp_outcome=Some(V21OtpOutcome{
            device_key:dk.clone(),
            serial:"SN-OTP-01".into(),
            challenge_4:"0042".into(),
            purpose:Some(OtpPurpose::ExitSession),
            code:Some(Zeroizing::new("952950".into())),
            mode_label:"Thoát phiên nhân viên",
            state_label:"Đang hoạt động",
            key_version:Some(2),
            used_legacy_fallback:false,
            message:"Đã tạo mã OTP 6 số".into(),
        });
        let admin_rect2=d.test_rects.get("otp:purpose_admin").copied().expect("otp:purpose_admin rect2");
        click(&ctx,&mut d,admin_rect2.center());
        assert_eq!(d.offline_otp_purpose,Some(OtpPurpose::Admin));
        assert!(d.v21_otp_outcome.is_none(),"switching purpose must invalidate prior OTP outcome");

        // Locking session must close dialog and clear OTP state
        d.locked=true;
        let _=ctx.run(egui::RawInput{screen_rect:Some(screen),..Default::default()},|ctx|{d.render(ctx);});
        assert!(!d.offline_otp_open);
        assert!(d.v21_otp_challenge_4.is_empty());
        assert!(d.v21_otp_outcome.is_none());
    }
    #[test]fn pack5_c_late_v21_otp_outcome_rejected_on_challenge_or_session_change(){
        use supra_pda_manager_core::offline_otp::OtpPurpose;
        let mut d=Dashboard::empty();
        let dk="a".repeat(64);
        let (upd_tx,upd_rx)=std::sync::mpsc::channel::<Update>();
        d.rx=Some(upd_rx);
        d.authenticated=true;
        d.offline_otp_open=true;
        d.offline_otp_device=dk.clone();
        d.offline_otp_serial="SN-01".into();
        d.offline_otp_purpose=Some(OtpPurpose::Admin);
        d.offline_otp_session_gen=d.cmd_queue.session_gen();
        d.v21_otp_challenge_4="1234".into();

        // Late outcome for old challenge "0001" while user already typed "1234" -> MUST be discarded
        let mut stale_ch=Update::blank();
        stale_ch.authenticated=true;
        stale_ch.op_session_gen=Some(d.cmd_queue.session_gen());
        stale_ch.v21_otp_outcome=Some(V21OtpOutcome{
            device_key:dk.clone(),serial:"SN-01".into(),challenge_4:"0001".into(),
            purpose:Some(OtpPurpose::Admin),code:Some(Zeroizing::new("111111".into())),
            mode_label:"Quản trị",state_label:"ok",key_version:Some(1),used_legacy_fallback:false,message:"ok".into(),
        });
        upd_tx.send(stale_ch).unwrap();
        d.updates();
        assert!(d.v21_otp_outcome.is_none(),"stale challenge_4 outcome must be rejected");

        // Late outcome for wrong session_gen -> MUST be discarded
        let mut stale_gen=Update::blank();
        stale_gen.authenticated=true;
        stale_gen.op_session_gen=Some(d.cmd_queue.session_gen()+99);
        stale_gen.v21_otp_outcome=Some(V21OtpOutcome{
            device_key:dk.clone(),serial:"SN-01".into(),challenge_4:"1234".into(),
            purpose:Some(OtpPurpose::Admin),code:Some(Zeroizing::new("222222".into())),
            mode_label:"Quản trị",state_label:"ok",key_version:Some(1),used_legacy_fallback:false,message:"ok".into(),
        });
        upd_tx.send(stale_gen).unwrap();
        d.updates();
        assert!(d.v21_otp_outcome.is_none(),"stale session_gen outcome must be rejected");

        // Matching device + purpose + challenge_4 + session_gen -> accepted!
        let mut fresh=Update::blank();
        fresh.authenticated=true;
        fresh.op_session_gen=Some(d.cmd_queue.session_gen());
        fresh.v21_otp_outcome=Some(V21OtpOutcome{
            device_key:dk,serial:"SN-01".into(),challenge_4:"1234".into(),
            purpose:Some(OtpPurpose::Admin),code:Some(Zeroizing::new("512536".into())),
            mode_label:"Quản trị",state_label:"ok",key_version:Some(1),used_legacy_fallback:false,message:"ok".into(),
        });
        upd_tx.send(fresh).unwrap();
        d.updates();
        assert_eq!(d.v21_otp_outcome.as_ref().and_then(|o|o.code.as_ref()).map(|z|z.as_str()),Some("512536"));
    }
    #[test]fn pack3_r2_layout_centering_drag_version_and_toast_matrix(){
        let cases=[
            (900.0_f32,600.0_f32,1.0_f32,true),
            (1366.0,768.0,1.25,true),
            (1920.0,1080.0,1.5,false),
        ];
        for (w,h,ppp,light) in cases{
            let ctx=egui::Context::default();
            ctx.set_pixels_per_point(ppp);
            configure(&ctx);
            apply_theme(&ctx,light);
            let mut d=Dashboard::fixture();
            d.user="nguyen_van_quan_tri_vien_dai_1291".into();
            let ts=d.toast_now_ms();
            d.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Success,"Đã lưu","PDA-01",ts);
            let vp=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(w,h));
            let out=ctx.run(egui::RawInput{screen_rect:Some(vp),..Default::default()},|ctx|d.render(ctx));
            assert!(out.shapes.len()>50,"dashboard failed to render at {w}x{h}@{ppp}");

            // Measure real rendered text rects in login card: dynamic version MUST sit strictly below title row with no overlap
            let ver_text=format!("v{}",env!("CARGO_PKG_VERSION"));
            let mut title_rect:Option<egui::Rect>=None;
            let mut ver_rect:Option<egui::Rect>=None;
            for cs in &out.shapes{
                if let egui::epaint::Shape::Text(t)=&cs.shape{
                    let s=t.galley.text();
                    let r=egui::Rect::from_min_size(t.pos,t.galley.size());
                    if s=="ĐĂNG NHẬP QUẢN TRỊ"{title_rect=Some(r);}
                    if s==ver_text{ver_rect=Some(r);}
                }
            }
            let title_rect=title_rect.expect("login card title rendered");
            let ver_rect=ver_rect.expect("dynamic version rendered");
            assert!(!title_rect.intersects(ver_rect),"title and version overlap at {w}x{h}@{ppp}: {title_rect:?} vs {ver_rect:?}");
            assert!(ver_rect.top()>=title_rect.bottom()-1.0,"version must sit below title row at {w}x{h}@{ppp}: {title_rect:?} vs {ver_rect:?}");

            // Centered window: open centered, drag by title bar with real pointer events, persist on repaint, stay constrained on resize
            let dlg_id=egui::Id::new("test-center-dlg");
            let mut rect=None;
            for _ in 0..3{
                let _=ctx.run(egui::RawInput{screen_rect:Some(vp),..Default::default()},|ctx|{
                    rect=centered_window(ctx,"Kiểm tra căn giữa",460.0).id(dlg_id).resizable(false).show(ctx,|ui|{
                        ui.label("Nội dung kiểm tra");
                        ui.add_space(120.0);
                    }).map(|r|r.response.rect);
                });
            }
            let initial=rect.expect("centered dialog rendered");
            assert!((initial.center().x-vp.center().x).abs()<24.0,"H-center drift at {w}x{h}: {initial:?}");
            assert!((initial.center().y-vp.center().y).abs()<40.0,"V-center drift at {w}x{h}: {initial:?}");
            assert!(vp.expand(1.0).contains(initial.min)&&vp.expand(1.0).contains(initial.max),"dialog clipped at {w}x{h}");

            // Real pointer drag on title bar
            let start=egui::pos2(initial.center().x,initial.top()+12.0);
            let target=start+egui::vec2(70.0,-35.0);
            let ev_press=egui::Event::PointerButton{pos:start,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE};
            let ev_move=egui::Event::PointerMoved(target);
            let ev_release=egui::Event::PointerButton{pos:target,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE};
            let mut dragged=initial;
            for events in [vec![egui::Event::PointerMoved(start),ev_press],vec![ev_move],vec![ev_release],vec![]]{
                let _=ctx.run(egui::RawInput{screen_rect:Some(vp),events,..Default::default()},|ctx|{
                    dragged=centered_window(ctx,"Kiểm tra căn giữa",460.0).id(dlg_id).resizable(false).show(ctx,|ui|{
                        ui.label("Nội dung kiểm tra");
                        ui.add_space(120.0);
                    }).unwrap().response.rect;
                });
            }
            assert!((dragged.center().x-initial.center().x).abs()>30.0,"title bar drag did not move dialog at {w}x{h}: {initial:?} -> {dragged:?}");
            // Persists across repaints without snapping back
            let mut after_repaint=dragged;
            let _=ctx.run(egui::RawInput{screen_rect:Some(vp),..Default::default()},|ctx|{
                after_repaint=centered_window(ctx,"Kiểm tra căn giữa",460.0).id(dlg_id).resizable(false).show(ctx,|ui|{
                    ui.label("Nội dung kiểm tra");
                    ui.add_space(120.0);
                }).unwrap().response.rect;
            });
            assert!((after_repaint.center().x-dragged.center().x).abs()<2.0,"dragged dialog snapped back at {w}x{h}");

            // Resize smaller keeps title bar inside viewport
            let small_vp=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(640.0,420.0));
            let mut resized=after_repaint;
            let _=ctx.run(egui::RawInput{screen_rect:Some(small_vp),..Default::default()},|ctx|{
                resized=centered_window(ctx,"Kiểm tra căn giữa",460.0).id(dlg_id).resizable(false).show(ctx,|ui|{
                    ui.label("Nội dung kiểm tra");
                    ui.add_space(120.0);
                }).unwrap().response.rect;
            });
            assert!(small_vp.expand(2.0).contains(egui::pos2(resized.center().x,resized.top()+8.0)),"title bar clipped after resize: {resized:?}");

            // Click-through toast: clicking under bottom-right toast activates underlying button
            let toast_ctx=egui::Context::default();
            toast_ctx.set_pixels_per_point(ppp);
            configure(&toast_ctx);
            apply_theme(&toast_ctx,light);
            let mut under_clicked=false;
            let mut btn_rect=egui::Rect::NOTHING;
            let anchor_offset=egui::vec2(-16.0,-16.0);
            for _ in 0..3{
                let _=toast_ctx.run(egui::RawInput{screen_rect:Some(vp),..Default::default()},|ctx|{
                    egui::Area::new(egui::Id::new("under-toast-btn")).anchor(egui::Align2::RIGHT_BOTTOM,anchor_offset).order(egui::Order::Middle).show(ctx,|ui|{
                        btn_rect=ui.add_sized([120.0,36.0],egui::Button::new("Nút dưới")).rect;
                    });
                    d.render_toasts(ctx);
                });
            }
            let btn_pos=btn_rect.center();
            let mut toast_layer=None;
            for events in [
                vec![egui::Event::PointerMoved(btn_pos)],
                vec![egui::Event::PointerButton{pos:btn_pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}],
                vec![egui::Event::PointerButton{pos:btn_pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}],
            ]{
                let _=toast_ctx.run(egui::RawInput{screen_rect:Some(vp),events,..Default::default()},|ctx|{
                    egui::Area::new(egui::Id::new("under-toast-btn")).anchor(egui::Align2::RIGHT_BOTTOM,anchor_offset).order(egui::Order::Middle).show(ctx,|ui|{
                        if ui.add_sized([120.0,36.0],egui::Button::new("Nút dưới")).clicked(){
                            under_clicked=true;
                        }
                    });
                    d.render_toasts(ctx);
                    toast_layer=ctx.layer_id_at(btn_pos);
                });
            }
            assert!(under_clicked,"toast at bottom-right must NOT block clicks to underlying button at {w}x{h}@{ppp}, btn_rect={btn_rect:?}, layer_at_btn={toast_layer:?}");

            // Security modal blocks clicks to background button
            let modal_ctx=egui::Context::default();
            modal_ctx.set_pixels_per_point(ppp);
            configure(&modal_ctx);
            apply_theme(&modal_ctx,light);
            let mut bg_clicked=false;
            let bg_pos=egui::pos2(120.0,120.0);
            for events in [
                vec![],
                vec![egui::Event::PointerMoved(bg_pos)],
                vec![egui::Event::PointerButton{pos:bg_pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}],
                vec![egui::Event::PointerButton{pos:bg_pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}],
            ]{
                let _=modal_ctx.run(egui::RawInput{screen_rect:Some(vp),events,..Default::default()},|ctx|{
                    egui::Area::new(egui::Id::new("bg-btn")).fixed_pos(egui::pos2(60.0,100.0)).order(egui::Order::Background).show(ctx,|ui|{
                        if ui.add_sized([120.0,40.0],egui::Button::new("Nút nền")).clicked(){
                            bg_clicked=true;
                        }
                    });
                    egui::Area::new(egui::Id::new("sec-modal-scrim")).fixed_pos(vp.min).order(egui::Order::Foreground).interactable(true).show(ctx,|ui|{
                        let _=ui.allocate_response(vp.size(),egui::Sense::click_and_drag());
                    });
                });
            }
            assert!(!bg_clicked,"security modal must block clicks to background button at {w}x{h}@{ppp}");
        }
    }
    #[test]fn pack3_r2_non_blocking_queue_allows_b_while_a_inflight_and_blocks_dup(){
        let mut d=Dashboard::empty();
        d.online=true;d.authenticated=true;
        let (tx,rx)=mpsc::channel();
        d.tx=Some(tx);
        let a_key="a".repeat(64);
        let b_key="b".repeat(64);
        d.send(Cmd::V2Unlock(vec![a_key.clone()]));
        assert!(rx.try_recv().is_ok(),"first command A dispatched immediately");
        assert!(d.target_busy(&a_key));
        // Duplicate A blocked
        d.send(Cmd::V2Unlock(vec![a_key.clone()]));
        assert!(rx.try_recv().is_err(),"duplicate A must be rejected");
        assert!(d.status.contains("đang được xử lý"));
        // Independent target B queued cleanly without blocking UI
        d.send(Cmd::V2Unlock(vec![b_key.clone()]));
        assert_eq!(d.cmd_queue.pending_count(),1,"target B must be queued while A is in-flight");
        assert!(d.target_busy(&b_key));
    }
    #[test]fn pack3_r2a_step_a_stale_dialog_and_session_results_isolated(){
        let mut d=Dashboard::empty();
        d.online=true;d.authenticated=true;
        let (tx,cmd_rx)=mpsc::channel();
        let (upd_tx,upd_rx)=mpsc::channel();
        d.tx=Some(tx);d.rx=Some(upd_rx);

        let pda1=serde_json::json!({
            "device_key":"1".repeat(64),"serial":"PDA-001",
            "asset_state":"AVAILABLE","exterior":"GOOD","asset_revision":1
        });
        let pda2=serde_json::json!({
            "device_key":"2".repeat(64),"serial":"PDA-002",
            "asset_state":"AVAILABLE","exterior":"GOOD","asset_revision":2
        });
        // Open A, send A, close A, open B (different PDA), deliver A Ok/Err/batch -> B untouched
        let mut dlg_a=AssetUpdateDialogState::from_row(&pda1);
        dlg_a.asset_state=v2_contract::AssetState::SentForRepair;
        let req_a=dlg_a.to_request();
        d.open_asset_dialog(dlg_a);
        let ctx_a=d.asset_update_dialog.as_ref().map(|x|AssetOpContext{session_gen:x.session_gen,dialog_id:x.dialog_id,targets:x.canonical_targets()}).unwrap();
        let op_id_a=d.send(Cmd::V2AssetUpdate(req_a)).expect("cmd A enqueued");
        d.asset_op_meta.insert(op_id_a,ctx_a.clone());
        let sent_a=cmd_rx.try_recv().expect("cmd A dispatched");
        let (rx_op_id,op_gen_a)=match sent_a{
            Cmd::Tracked{op_id,session_gen,..}=>(op_id,session_gen),
            _=>panic!("expected Cmd::Tracked"),
        };
        assert_eq!(rx_op_id,op_id_a);
        // Close A, open B (same PDA-1!) -> still a NEW dialog_id
        d.asset_update_dialog=None;
        let mut dlg_b=AssetUpdateDialogState::from_row(&pda1);
        dlg_b.exterior=v2_contract::Exterior::ScreenBroken;
        d.open_asset_dialog(dlg_b);
        let dlg_b_id=d.asset_update_dialog.as_ref().unwrap().dialog_id;
        assert_ne!(dlg_b_id,ctx_a.dialog_id,"reopening same PDA must get new dialog_id");

        let mut u=Update::blank();
        u.online=true;u.authenticated=true;u.command_done=true;
        u.completed_op_id=Some(op_id_a);u.op_session_gen=Some(op_gen_a);
        u.op_ok=true;u.status="A ok".into();
        u.asset_update_result=Some(Ok(v2_contract::AssetUpdateResponse{
            ok:true,request_id:"req-a".into(),applied_rule:None,
            asset_state:v2_contract::AssetState::SentForRepair,
            exterior:v2_contract::Exterior::Good,
            recall_state:v2_contract::RecallState::Idle,
            review_required:false,asset_revision:2,
            loan_session_revoked:false,tombstone_id:None,idempotent_replay:false,server_now_ms:None,
        }));
        upd_tx.send(u).unwrap();
        d.updates();
        assert!(d.asset_update_dialog.is_some(),"late A success must NOT close reopened dialog B for same PDA");
        assert_eq!(d.asset_update_dialog.as_ref().unwrap().serial,"PDA-001");
        assert_eq!(d.asset_update_dialog.as_ref().unwrap().exterior,v2_contract::Exterior::ScreenBroken);
        assert_eq!(d.recent_asset_outcomes.len(),1,"closed dialog A outcome retained in same session");

        // Stale snapshot_seq is ignored; newer snapshot updates rows without overwriting open dialog B form
        let mut s_new=Update::blank();
        s_new.online=true;s_new.authenticated=true;s_new.command_done=false;
        s_new.op_session_gen=Some(d.cmd_queue.session_gen());
        s_new.snapshot_seq=5;s_new.rows=Some(vec![pda1.clone(),pda2.clone()]);
        upd_tx.send(s_new).unwrap();
        d.updates();
        assert_eq!(d.rows.len(),2);
        assert_eq!(d.last_snapshot_seq,5);
        assert_eq!(d.asset_update_dialog.as_ref().unwrap().exterior,v2_contract::Exterior::ScreenBroken);

        let mut s_old=Update::blank();
        s_old.online=true;s_old.authenticated=true;s_old.command_done=false;
        s_old.op_session_gen=Some(d.cmd_queue.session_gen());
        s_old.snapshot_seq=3;s_old.rows=Some(vec![pda1.clone()]);
        upd_tx.send(s_old).unwrap();
        d.updates();
        assert_eq!(d.rows.len(),2,"stale snapshot_seq must be ignored");

        // Stale op completion after session change frees in_flight slot and suppresses status/toast leak
        let gen_old=d.cmd_queue.session_gen();
        let op_stale=d.send(Cmd::V2Unlock(vec!["3".repeat(64)])).expect("stale op enqueued");
        let _=cmd_rx.try_recv();
        let _=d.cmd_queue.on_session_change();
        let mut u_stale=Update::blank();
        u_stale.online=true;u_stale.authenticated=true;u_stale.command_done=true;
        u_stale.completed_op_id=Some(op_stale);u_stale.op_session_gen=Some(gen_old);
        u_stale.op_ok=true;u_stale.status="OLD_SESSION_SECRET_LEAK".into();
        let toasts_before=d.toasts.history().count();
        upd_tx.send(u_stale).unwrap();
        d.updates();
        assert!(d.cmd_queue.in_flight().is_none(),"stale completion must still reclaim in_flight slot");
        assert!(!d.busy,"busy cleared after slot reclaimed");
        assert!(!d.status.contains("OLD_SESSION_SECRET_LEAK"),"stale status must not leak");
        assert_eq!(d.toasts.history().count(),toasts_before,"stale toast must not leak");

        // Logout while non-auth barrier Save is pending must NOT deadlock and DOES bump gen cleanly
        let mut d2=Dashboard::empty();
        d2.online=true;d2.authenticated=true;
        let (tx2,_rx2)=mpsc::channel();
        d2.tx=Some(tx2);
        d2.send(Cmd::Save(vec![],1));
        let gen_before=d2.cmd_queue.session_gen();
        assert!(d2.send(Cmd::Logout).is_some(),"Logout must enqueue cleanly past stale Save barrier");
        assert!(d2.cmd_queue.session_gen()>gen_before);
        // Second Logout blocked by active AuthBarrier does NOT bump gen again
        let gen_after_logout=d2.cmd_queue.session_gen();
        assert!(d2.send(Cmd::Logout).is_none());
        assert_eq!(d2.cmd_queue.session_gen(),gen_after_logout,"failed enqueue must not bump session_gen");
    }
    #[test]fn pack3_r2a_step_c_non_blocking_egui_controls_under_slow_network(){
        let mut d=Dashboard::empty();
        d.online=true;d.authenticated=true;d.revision=5;
        let (tx,cmd_rx)=mpsc::channel();
        d.tx=Some(tx);
        let a_key="a".repeat(64);
        let b_key="b".repeat(64);
        d.rows=vec![
            serde_json::json!({"device_key":a_key,"serial":"PDA-A","asset_state":"AVAILABLE","exterior":"GOOD","asset_revision":1,"apps":[]}),
            serde_json::json!({"device_key":b_key,"serial":"PDA-B","asset_state":"AVAILABLE","exterior":"GOOD","asset_revision":1,"apps":[]}),
        ];
        // Dispatch command A on PDA-A and keep it in-flight (busy=true)
        assert!(d.send(Cmd::V2Unlock(vec![a_key.clone()])).is_some());
        assert!(cmd_rx.try_recv().is_ok());
        assert!(d.busy);
        assert!(d.target_busy(&a_key));
        assert!(!d.target_busy(&b_key));
        // Staging policy edits must still be allowed when no barrier is active
        assert!(d.can_stage(),"can_stage must not be blocked by slow non-barrier op A");
        // Headless egui render with manual_open=true & audit_open=true: verify reload buttons remain enabled while A is in-flight
        d.manual_open=true;
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let vp=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1280.0,720.0));
        let mut shapes_count=0;
        let out=ctx.run(egui::RawInput{screen_rect:Some(vp),..Default::default()},|ctx|{
            egui::CentralPanel::default().show(ctx,|ui|{
                d.render(ctx);
                let _=ui;
            });
        });
        shapes_count=out.shapes.len();
        assert!(shapes_count>20);
        // Same-target A blocked, independent target B queued cleanly
        assert!(d.send(Cmd::V2Unlock(vec![a_key])).is_none());
        assert!(d.send(Cmd::V2Unlock(vec![b_key.clone()])).is_some());
        assert_eq!(d.cmd_queue.pending_count(),1);
    }
    #[test]fn pack3_r2a_step_d_all_conflict_batch_is_never_green_and_toast_clock_monotonic(){
        let mut d=Dashboard::empty();
        d.online=true;d.authenticated=true;
        let (tx,cmd_rx)=mpsc::channel();
        let (upd_tx,upd_rx)=mpsc::channel();
        d.tx=Some(tx);d.rx=Some(upd_rx);
        let req=v2_contract::AssetUpdateRequest{
            device_key:Some("1".repeat(64)),serial:Some("PDA-1".into()),
            request_id:"r2a-d-1".into(),expected_asset_revision:1,
            asset_state:Some(v2_contract::AssetState::SentForRepair),
            exterior:None,physical_state:None,employee_code:None,
            expected_loan_session_id:None,expected_revision:None,
            review_required:None,expected_manual_only:None,allow_loan_recall:Some(false),
        };
        let targets=vec![AssetBatchTarget{
            device_key:Some("1".repeat(64)),serial:"PDA-1".into(),is_manual:false,request:req,
        }];
        let op_id=d.send(Cmd::V2AssetUpdateBatch(targets.clone())).unwrap();
        let _=cmd_rx.try_recv();
        let mut u=Update::blank();
        u.online=true;u.authenticated=true;u.command_done=true;
        u.completed_op_id=Some(op_id);u.op_session_gen=Some(d.cmd_queue.session_gen());
        u.op_ok=true; // simulates old worker returning Ok(summary) even with 0 ok, 1 conflict
        u.status="Cập nhật tài sản: 0 xong, 1 xung đột, 0 lỗi, 0 chưa rõ".into();
        u.asset_batch_report=Some(AssetBatchReport{
            results:vec![AssetBatchItemResult{
                target:targets[0].clone(),
                outcome:AssetBatchItemOutcome::Conflict,
                message:"CAS conflict".into(),
                new_revision:None,
            }],
            refresh_failed:false,
        });
        upd_tx.send(u).unwrap();
        d.updates();
        let latest=d.toasts.history().next().expect("toast emitted");
        assert_ne!(latest.kind,supra_pda_manager_core::command_queue::ToastKind::Success,
            "all-conflict batch (0 succeeded) must NEVER emit green Success toast");
        assert_eq!(latest.kind,supra_pda_manager_core::command_queue::ToastKind::Error);

        // Monotonic toast clock: exact 4999ms visible, 5000ms hidden, staggered expiry independent of wall clock
        d.toast_now_override=Some(10_000);
        d.toasts.clear_active();
        d.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Success,"T1","ok",d.toast_now_ms());
        d.toast_now_override=Some(12_000);
        d.toasts.push(supra_pda_manager_core::command_queue::ToastKind::Partial,"T2","partial",d.toast_now_ms());
        d.toast_now_override=Some(14_999);
        assert_eq!(d.toasts.visible(d.toast_now_ms()).len(),2);
        assert_eq!(d.toasts.next_expiry_ms(d.toast_now_ms()),Some(1));
        d.toast_now_override=Some(15_000);
        let vis=d.toasts.visible(d.toast_now_ms());
        assert_eq!(vis.len(),1);
        assert_eq!(vis[0].title,"T2");
        d.toast_now_override=Some(17_000);
        assert_eq!(d.toasts.visible(d.toast_now_ms()).len(),0);
    }
    #[test]fn pack3_r2_final_s2_headless_egui_slow_network_real_clicks_and_worker_gate(){
        use std::sync::mpsc;
        let mut d=Dashboard::empty();
        d.online=true;d.authenticated=true;d.revision=5;d.user="mgr1".into();
        let (cmd_tx,cmd_rx)=mpsc::channel::<Cmd>();
        let (upd_tx,upd_rx)=mpsc::channel::<Update>();
        let (a_arrived_tx,a_arrived_rx)=mpsc::channel::<()>();
        let (release_a_tx,release_a_rx)=mpsc::channel::<()>();
        let (worker_seen_tx,worker_seen_rx)=mpsc::channel::<String>();
        d.tx=Some(cmd_tx);
        d.rx=Some(upd_rx);

        let a_key="a".repeat(64);
        let b_key="b".repeat(64);
        d.rows=vec![
            serde_json::json!({"device_key":a_key,"serial":"PDA-A","asset_state":"AVAILABLE","exterior":"GOOD","asset_revision":1,"apps":[]}),
            serde_json::json!({"device_key":b_key,"serial":"PDA-B","asset_state":"AVAILABLE","exterior":"GOOD","asset_revision":2,"apps":[]}),
        ];

        // Fake worker thread with controlled hold/release for Command A
        let a_key_w=a_key.clone();
        let worker_handle=std::thread::spawn(move||{
            while let Ok(cmd)=cmd_rx.recv(){
                if matches!(cmd,Cmd::Exit){break;}
                let (op_id,op_gen,inner)=match cmd{
                    Cmd::Tracked{op_id,session_gen,cmd}=>(op_id,session_gen,*cmd),
                    other=>(0,1,other),
                };
                let inner=match inner{Cmd::Guarded(_,c)=>*c,other=>other};
                match inner{
                    Cmd::V2AssetUpdate(req)=>{
                        let serial=req.serial.clone().unwrap_or_default();
                        let _=worker_seen_tx.send(format!("asset:{serial}"));
                        if req.device_key.as_deref()==Some(a_key_w.as_str()){
                            let _=a_arrived_tx.send(());
                            let _=release_a_rx.recv();
                        }
                        let mut u=Update::blank();
                        u.online=true;u.authenticated=true;u.command_done=true;
                        u.completed_op_id=Some(op_id);u.op_session_gen=Some(op_gen);
                        u.op_ok=true;u.status=format!("Đã cập nhật {serial}");
                        u.asset_update_result=Some(Ok(v2_contract::AssetUpdateResponse{
                            ok:true,request_id:req.request_id,applied_rule:Some("ASSET_UPDATE".into()),
                            asset_state:req.asset_state.unwrap_or(v2_contract::AssetState::Available),
                            exterior:req.exterior.unwrap_or(v2_contract::Exterior::ScreenBroken),
                            recall_state:v2_contract::RecallState::Idle,
                            review_required:false,asset_revision:req.expected_asset_revision+1,
                            loan_session_revoked:false,tombstone_id:None,idempotent_replay:false,server_now_ms:None,
                        }));
                        let _=upd_tx.send(u);
                    }
                    Cmd::AuditList=>{
                        let _=worker_seen_tx.send("audit".into());
                        let mut u=Update::blank();
                        u.online=true;u.authenticated=true;u.command_done=true;
                        u.completed_op_id=Some(op_id);u.op_session_gen=Some(op_gen);
                        u.audit=Some(serde_json::json!({"events":[]}));
                        let _=upd_tx.send(u);
                    }
                    _=>{
                        let mut u=Update::blank();
                        u.online=true;u.authenticated=true;u.command_done=true;
                        u.completed_op_id=Some(op_id);u.op_session_gen=Some(op_gen);
                        let _=upd_tx.send(u);
                    }
                }
            }
        });

        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let vp=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let run_frame=|d:&mut Dashboard,events:Vec<egui::Event>|{
            d.updates();
            let _=ctx.run(egui::RawInput{screen_rect:Some(vp),events,..Default::default()},|ctx|{
                d.render(ctx);
            });
        };
        let click_pos=|d:&mut Dashboard,pos:egui::Pos2|{
            run_frame(d,vec![egui::Event::PointerMoved(pos)]);
            run_frame(d,vec![egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}]);
            run_frame(d,vec![egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}]);
            run_frame(d,vec![]);
        };
        let click_rect=|d:&mut Dashboard,key:&str|{
            let r=*d.test_rects.get(key).unwrap_or_else(||panic!("missing widget rect {key}"));
            // For table rows, click right of the checkbox column so it selects/focuses the row
            let pos=if key.starts_with("row:"){egui::pos2(r.left()+60.0,r.center().y)}else{r.center()};
            click_pos(d,pos);
        };

        // Initial layout frame
        run_frame(&mut d,vec![]);
        run_frame(&mut d,vec![]);

        // 1. Click PDA-A -> Nghiệp vụ -> Cập nhật tài sản -> Vỡ màn hình -> Lưu (Command A starts and is HELD in worker)
        click_rect(&mut d,"row:PDA-A");
        assert_eq!(d.focused_device.as_deref(),Some(a_key.as_str()));
        click_rect(&mut d,"menu:ops");
        click_rect(&mut d,"menu:update_asset");
        assert_eq!(d.asset_update_dialog.as_ref().map(|x|x.serial.as_str()),Some("PDA-A"));
        click_rect(&mut d,"asset:ext_broken");
        click_rect(&mut d,"asset:save");
        // Wait until worker actually holds A in-flight
        a_arrived_rx.recv_timeout(Duration::from_secs(2)).expect("worker received A");
        assert_eq!(worker_seen_rx.recv_timeout(Duration::from_secs(2)).unwrap(),"asset:PDA-A");
        assert!(d.busy,"A is in-flight");
        assert!(d.target_busy(&a_key));
        // Double-click / duplicate A while in-flight is rejected
        click_rect(&mut d,"asset:save");
        assert_eq!(d.cmd_queue.pending_count(),0,"duplicate A must not enqueue");

        // Close A dialog while A is still held in-flight
        d.asset_update_dialog=None;
        run_frame(&mut d,vec![]);

        // 2. While A is STILL held: open Nhật ký quản trị via real menu click
        click_rect(&mut d,"menu:ops");
        click_rect(&mut d,"menu:audit");
        assert!(d.audit_open,"audit window must open via real click while A is held");
        d.audit_open=false;
        run_frame(&mut d,vec![]);

        // 3. While A is STILL held: select PDA-B via real click, open Cập nhật tài sản, change exterior, click Lưu
        click_rect(&mut d,"row:PDA-B");
        assert_eq!(d.focused_device.as_deref(),Some(b_key.as_str()));
        click_rect(&mut d,"menu:ops");
        click_rect(&mut d,"menu:update_asset");
        assert_eq!(d.asset_update_dialog.as_ref().map(|x|x.serial.as_str()),Some("PDA-B"));
        click_rect(&mut d,"asset:ext_broken");
        click_rect(&mut d,"asset:save");

        // B MUST be queued BEFORE A replies (alongside AuditList queued earlier)
        assert!(d.target_busy(&b_key),"B must be queued while A is still held");
        assert!(d.cmd_queue.pending_count()>=1,"B must be pending in queue before A replies");
        assert!(worker_seen_rx.try_recv().is_err(),"worker must NOT receive B before A is released");

        // 4. Release A -> worker finishes A, pumps queue, executes AuditList and B in order!
        release_a_tx.send(()).unwrap();
        let mut seen=Vec::new();
        for _ in 0..40{
            run_frame(&mut d,vec![]);
            while let Ok(item)=worker_seen_rx.try_recv(){seen.push(item);}
            if seen.iter().any(|s|s=="asset:PDA-B")&&!d.busy&&d.asset_update_dialog.is_none(){break;}
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(seen.contains(&"audit".to_owned()),"queued audit must run after A");
        assert!(seen.contains(&"asset:PDA-B".to_owned()),"queued B must reach worker after A released");
        assert!(d.asset_update_dialog.is_none(),"dialog B closes after B succeeds");
        assert!(!d.busy,"queue drained cleanly");

        // 5. Queue full (32 pending), barrier, and auto-lock dropping pending mutations
        let mut q=supra_pda_manager_core::command_queue::CommandQueue::new();
        let _=q.enqueue(supra_pda_manager_core::command_queue::OpKind::ReadOnly,"in-flight").unwrap();
        let _=q.start_next().unwrap();
        for i in 0..supra_pda_manager_core::command_queue::MAX_QUEUED{
            q.enqueue(supra_pda_manager_core::command_queue::OpKind::ReadOnly,format!("r{i}")).unwrap();
        }
        assert_eq!(
            q.enqueue(supra_pda_manager_core::command_queue::OpKind::ReadOnly,"overflow"),
            Err(supra_pda_manager_core::command_queue::QueueError::Full)
        );
        // Auto-lock drops queued non-auth ops and clears open dialog
        d.request_lock("idle");
        assert!(d.locked);
        assert!(d.asset_update_dialog.is_none());
        assert!(d.send(Cmd::V2Unlock(vec![b_key])).is_none(),"locked state rejects new mutations");

        drop(d.tx.take());
        let _=worker_handle.join();
    }
    #[test]fn pack3_r2_final_s2_delayed_updates_and_all_fields_isolated_across_sessions_and_lock(){
        let mut d=Dashboard::empty();
        d.online=true;d.authenticated=true;d.user="user_a".into();
        d.lock_device_key="9".repeat(64);
        let (tx,cmd_rx)=mpsc::channel();
        let (upd_tx,upd_rx)=mpsc::channel();
        d.tx=Some(tx);d.rx=Some(upd_rx);

        // Start op A in session gen 1
        let old_gen=d.cmd_queue.session_gen();
        let op_a=d.send(Cmd::V2Unlock(vec!["a".repeat(64)])).expect("op A enqueued");
        let _=cmd_rx.try_recv();

        // Wrong (op_id, op_gen) must NOT reclaim op A's in-flight slot!
        let mut wrong_gen=Update::blank();
        wrong_gen.command_done=true;wrong_gen.completed_op_id=Some(op_a);wrong_gen.op_session_gen=Some(old_gen+99);
        wrong_gen.status="SENTINEL_WRONG_GEN".into();
        upd_tx.send(wrong_gen).unwrap();
        d.updates();
        assert!(d.cmd_queue.in_flight().is_some(),"mismatched session_gen must NOT free op A slot");
        assert!(!d.status.contains("SENTINEL_WRONG_GEN"));

        // Lock (bumps session_gen -> 2)
        d.request_lock("idle");
        assert!(d.locked);
        let locked_gen=d.cmd_queue.session_gen();
        assert!(locked_gen>old_gen);

        // Inject delayed completion of A with distinct sentinel values in EVERY field (including launcher_password valid=true!)
        let mut stale_done=Update::blank();
        stale_done.command_done=true;
        stale_done.completed_op_id=Some(op_a);
        stale_done.op_session_gen=Some(old_gen);
        stale_done.online=true;stale_done.authenticated=true;
        stale_done.status="SENTINEL_STATUS_DONE".into();
        stale_done.auth_delivery=Some(serde_json::json!({"status":"code_sent","delivery_status":"SENTINEL_AUTH"}));
        stale_done.policy_preview=Some(serde_json::json!({"package_name":"SENTINEL_PREVIEW"}));
        stale_done.manual_assets=Some(serde_json::json!({"assets":[{"serial":"SENTINEL_MANUAL"}]}));
        stale_done.audit=Some(serde_json::json!({"events":[{"id":"SENTINEL_AUDIT"}]}));
        stale_done.launcher_password=Some(serde_json::json!({"action":"verify","device_key":d.lock_device_key,"http":200,"body":{"valid":true,"revision":1}}));
        stale_done.verifier_session=Some(Some(uuid::Uuid::new_v4()));
        stale_done.offline_exit_code=Some("999888".into());
        stale_done.rows=Some(vec![serde_json::json!({"serial":"SENTINEL_ROW"})]);
        let toasts_before=d.toasts.history().count();
        upd_tx.send(stale_done).unwrap();
        d.updates();

        // Slot IS reclaimed (queue not deadlocked), ZERO sentinels leaked, screen stays LOCKED!
        assert!(d.cmd_queue.in_flight().is_none(),"stale A completion must reclaim in-flight slot");
        assert!(d.locked,"stale launcher_password must NEVER unlock screen");
        assert!(d.auth_delivery.is_none(),"auth_delivery must not leak");
        assert!(d.policy_preview.is_none(),"policy_preview must not leak");
        assert!(d.manual_assets.is_none(),"manual_assets must not leak");
        assert!(d.audit.is_none(),"audit must not leak");
        assert!(d.lock_pw_status.is_none(),"launcher_password status must not leak");
        assert!(d.verifier_session.is_none(),"verifier_session must not leak");
        assert!(d.offline_otp_code.is_empty(),"offline_exit_code must not leak");
        assert!(d.rows.is_empty(),"rows must not leak");
        assert!(!d.status.contains("SENTINEL_STATUS_DONE"),"status must not leak");
        assert_eq!(d.toasts.history().count(),toasts_before,"toast must not leak");

        // Also inject intermediate (command_done=false) and missing-generation (op_session_gen=None) updates -> all blocked!
        for gen_opt in [Some(old_gen),None]{
            let mut inter=Update::blank();
            inter.command_done=false;
            inter.op_session_gen=gen_opt;
            inter.auth_delivery=Some(serde_json::json!({"status":"code_sent"}));
            inter.policy_preview=Some(serde_json::json!({"package_name":"SENTINEL_INTER"}));
            inter.manual_assets=Some(serde_json::json!({"assets":[]}));
            inter.audit=Some(serde_json::json!({"events":[]}));
            inter.launcher_password=Some(serde_json::json!({"action":"status","device_key":d.lock_device_key,"http":200,"body":{"revision":9}}));
            inter.status="SENTINEL_INTER_STATUS".into();
            upd_tx.send(inter).unwrap();
            d.updates();
        }
        assert!(d.auth_delivery.is_none());
        assert!(d.policy_preview.is_none());
        assert!(d.manual_assets.is_none());
        assert!(d.audit.is_none());
        assert!(d.lock_pw_status.is_none());
        assert!(!d.status.contains("SENTINEL_INTER_STATUS"));

        // Unlock into new session -> queue still works and valid current-gen update displays properly!
        d.apply_unlock(AttemptResult::Unlocked);
        assert!(!d.locked);
        let cur_gen=d.cmd_queue.session_gen();
        let op_valid=d.send(Cmd::AuditList).expect("queue still accepts commands after stale reclaim");
        let _=cmd_rx.try_recv();
        let mut valid_u=Update::blank();
        valid_u.online=true;valid_u.authenticated=true;valid_u.command_done=true;
        valid_u.completed_op_id=Some(op_valid);valid_u.op_session_gen=Some(cur_gen);
        valid_u.audit=Some(serde_json::json!({"events":[{"id":"VALID_CURRENT_AUDIT"}]}));
        valid_u.status="Đã tải nhật ký".into();
        upd_tx.send(valid_u).unwrap();
        d.updates();
        assert_eq!(d.audit.as_ref().unwrap()["events"][0]["id"],"VALID_CURRENT_AUDIT");
        assert_eq!(d.status,"Đã tải nhật ký");
    }

    #[test]
    fn pack4_wcag_contrast_ratios_light_and_dark(){
        fn rel_lum(c:C)->f64{
            let ch=|v:u8|{let s=v as f64/255.0;if s<=0.03928{s/12.92}else{((s+0.055)/1.055).powf(2.4)}};
            0.2126*ch(c.r())+0.7152*ch(c.g())+0.0722*ch(c.b())
        }
        fn ratio(a:C,b:C)->f64{
            let (l1,l2)=(rel_lum(a),rel_lum(b));
            (l1.max(l2)+0.05)/(l1.min(l2)+0.05)
        }
        for light in [true,false]{
            LIGHT_UI.with(|v|v.set(light));
            assert!(ratio(white(),panel())>=4.5,"primary text on panel (light={light})");
            assert!(ratio(white(),bg())>=4.5,"primary text on bg (light={light})");
            assert!(ratio(ui_muted(),panel())>=4.5,"secondary text on panel (light={light})");
            assert!(ratio(C::WHITE,purple())>=4.5,"white text on primary button (light={light})");
            assert!(ratio(accent(),panel())>=4.5,"accent on panel (light={light})");
            assert!(ratio(green(),panel())>=4.5,"green on panel (light={light})");
            assert!(ratio(amber(),panel())>=4.5,"amber on panel (light={light})");
            assert!(ratio(red(),panel())>=4.5,"red on panel (light={light})");
            for cluster in 1..=6{
                let (fill,fg)=Dashboard::kpi_cluster_colors(cluster);
                assert!(ratio(fg,fill)>=4.5,"KPI cluster {cluster} count contrast (light={light}): {}",ratio(fg,fill));
                assert!(ratio(ui_muted(),fill)>=4.5,"KPI cluster {cluster} label contrast (light={light}): {}",ratio(ui_muted(),fill));
            }
            // Selected-state contrast (selectable_label / row selection)
            assert!(ratio(white(),select())>=4.5,"selected row primary text contrast (light={light}): {}",ratio(white(),select()));
            assert!(ratio(ui_muted(),select())>=4.0,"selected row muted text contrast (light={light}): {}",ratio(ui_muted(),select()));
        }
    }

    #[test]
    fn pack4_top_four_cards_geometry_matrix_and_version_bounds(){
        // Full 9 combinations: 1366x768, 1920x1080, 2880x1720 x 100%, 125%, 150%
        let matrix=[
            (1366.0_f32,768.0_f32,1.0_f32),
            (1366.0,768.0,1.25),
            (1366.0,768.0,1.5),
            (1920.0,1080.0,1.0),
            (1920.0,1080.0,1.25),
            (1920.0,1080.0,1.5),
            (2880.0,1720.0,1.0),
            (2880.0,1720.0,1.25),
            (2880.0,1720.0,1.5),
        ];
        for (pw,ph,ppp) in matrix{
            for (logged_in,light) in [(false,true),(false,false),(true,true),(true,false)]{
                let ctx=egui::Context::default();
                configure(&ctx);
                apply_theme(&ctx,light);
                ctx.set_pixels_per_point(ppp);
                let mut d=Dashboard::fixture();
                d.ui_mode=if light{UiMode::Light}else{UiMode::Dark};
                d.online=logged_in;
                d.authenticated=logged_in;
                if logged_in{d.user="nguyen.van.quan.tri.vien.dai.nhat@supra.vn".into();}
                let lw=pw/ppp;let lh=ph/ppp;
                let raw=egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(lw,lh))),..Default::default()};
                for _ in 0..2{
                    let _=ctx.run(raw.clone(),|ctx|{d.render(ctx);});
                }
                let ver=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new("test-login-version-rect"))).expect("version rect");
                let c0_inner=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new("test-top-card-0"))).expect("card0 rect");
                let title_txt=ctx.data(|dt|dt.get_temp::<String>(egui::Id::new("test-login-title-text"))).expect("login title text");
                let title_rect=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new("test-login-title-rect"))).expect("login title rect");
                assert_eq!(title_txt,"ĐĂNG NHẬP QUẢN TRỊ","login title must never be truncated");
                assert!(title_rect.left()>=c0_inner.left()-1.0&&title_rect.right()<=c0_inner.right()+1.0,"login title must stay inside card 0");
                assert!(ver.height()<=20.0,"version row must stay bounded, got {}",ver.height());
                assert!(ver.left()>=c0_inner.left()&&ver.right()<=c0_inner.right()+1.0,"version overflows card 0 horizontally");
                assert!(ver.top()>=c0_inner.top()&&ver.bottom()<=c0_inner.bottom()+1.0,"version overflows card 0 vertically");
                // Assert all 12 KPI labels render cleanly without ellipsis on standard/wide layouts
                for idx in 0..12{
                    let lbl=ctx.data(|dt|dt.get_temp::<String>(egui::Id::new(format!("test-kpi-label-{idx}")))).expect("kpi label");
                    let krect=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new(format!("test-kpi-rect-{idx}")))).expect("kpi rect");
                    assert!(krect.width()>=54.0&&krect.height()>=38.0,"kpi tile {idx} rect too small: {krect:?}");
                    if lw>=1180.0{
                        assert!(!lbl.contains('…'),"wide {pw}x{ph}@{ppp} light={light}: KPI {idx} truncated: {lbl:?}");
                    }
                }
                // Assert apps_panel batch button NEVER overlaps title or policy summary
                if let (Some(&btn_r),Some(&title_r),Some(&sum_r))=(d.test_rects.get("apps:batch_btn"),d.test_rects.get("apps:title"),d.test_rects.get("apps:summary")){
                    assert!(!btn_r.intersects(sum_r),"{pw}x{ph}@{ppp} light={light}: batch button {btn_r:?} overlaps summary {sum_r:?}");
                    assert!(!btn_r.intersects(title_r),"{pw}x{ph}@{ppp} light={light}: batch button {btn_r:?} overlaps title {title_r:?}");
                }
                if lw-16.0>=1180.0{
                    let slots:[egui::Rect;4]=[0,1,2,3].map(|i|ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new(format!("test-card-slot-{i}")))).expect("slot rect"));
                    for i in 1..4{
                        assert!((slots[i].top()-slots[0].top()).abs()<=1.5,"wide {pw}x{ph}@{ppp} logged={logged_in}: card {i} top {} != card 0 top {}",slots[i].top(),slots[0].top());
                        assert!((slots[i].bottom()-slots[0].bottom()).abs()<=2.0,"wide {pw}x{ph}@{ppp} logged={logged_in}: card {i} bottom {} != card 0 bottom {}",slots[i].bottom(),slots[0].bottom());
                    }
                    assert!(slots[0].bottom()<lh*0.45,"top cards must leave ample room for PDA list below");
                }
            }
        }
    }

    #[test]
    fn pack4_lock_screen_otp_leading_zero_paste_no_truncation_and_single_submit(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let mut d=Dashboard::empty();
        d.locked=true;d.authenticated=true;d.user="tamnv2".into();
        let vp=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let step=|d:&mut Dashboard,events:Vec<egui::Event>|{
            let _=ctx.run(egui::RawInput{screen_rect:Some(vp),events,..Default::default()},|ctx|{
                egui::CentralPanel::default().show(ctx,|ui|{d.lock_screen(ui,ctx);});
            });
        };
        // Frame 1: auto-focuses otp-lock-code
        step(&mut d,vec![]);
        step(&mut d,vec![]);
        assert_eq!(ctx.memory(|m|m.focused()),Some(egui::Id::new("otp-lock-code")),"OTP input must auto-focus");

        // Typing leading zero + Backspace
        step(&mut d,vec![egui::Event::Text("0".into())]);
        step(&mut d,vec![egui::Event::Text("1".into())]);
        assert_eq!(d.lock_code,"01","leading zero must be preserved");
        step(&mut d,vec![egui::Event::Key{key:egui::Key::Backspace,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}]);
        assert_eq!(d.lock_code,"0","Backspace must remove last digit");

        // Pasting 7 digits must NOT silently truncate to 6 digits or call try_unlock
        d.lock_code.clear();d.lock_error.clear();
        step(&mut d,vec![egui::Event::Paste("0123456".into())]);
        assert!(d.lock_code.is_empty(),"overlong OTP must be cleared, not truncated");
        assert!(d.lock_error.contains("đúng 6 chữ số"),"overlong OTP must show concise error, got: {}",d.lock_error);

        // Pasting exact 6 digits with leading zero submits ONCE; repaint + Enter does NOT resubmit
        d.lock_error.clear();
        step(&mut d,vec![egui::Event::Paste("012345".into())]);
        assert!(d.lock_code.is_empty(),"try_unlock consumes lock_code immediately");
        assert!(!d.lock_error.is_empty(),"try_unlock ran once and reported missing local store");
        let err_after_first=d.lock_error.clone();
        d.lock_error="SENTINEL_NO_RESUBMIT".into();
        step(&mut d,vec![egui::Event::Key{key:egui::Key::Enter,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}]);
        step(&mut d,vec![]);
        assert_eq!(d.lock_error,"SENTINEL_NO_RESUBMIT","Enter/repaint must not double-submit OTP (first was: {err_after_first})");
    }

    #[test]
    fn pack4_idle_lock_popup_draft_apply_cancel_and_validation(){
        let tmp_dir=std::env::temp_dir().join(format!("spm-idle-lock-test-{}",uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let store_path=tmp_dir.join("idle_lock_minutes.txt");

        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let mut d=Dashboard::fixture();
        d.review=false;
        d.idle_lock_store_path=Some(store_path.clone());
        d.idle_minutes=5;
        let vp=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let step=|d:&mut Dashboard,events:Vec<egui::Event>|{
            let _=ctx.run(egui::RawInput{screen_rect:Some(vp),events,..Default::default()},|ctx|{d.render(ctx);});
        };
        let click=|d:&mut Dashboard,pos:egui::Pos2|{
            step(d,vec![egui::Event::PointerMoved(pos)]);
            step(d,vec![egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}]);
            step(d,vec![egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}]);
            step(d,vec![]);
        };
        let clear_and_type=|d:&mut Dashboard,text:&str|{
            let input_r=*d.test_rects.get("idle:custom_input").expect("custom input rect");
            click(d,input_r.center());
            // Select all + Backspace + type via real egui events (no direct field mutation or request_focus!)
            step(d,vec![egui::Event::Key{key:egui::Key::A,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::COMMAND}]);
            step(d,vec![egui::Event::Key{key:egui::Key::Backspace,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}]);
            if !text.is_empty(){
                step(d,vec![egui::Event::Text(text.into())]);
            }
        };

        step(&mut d,vec![]);
        // 1. Click idle lock button to open popup
        let anchor_c=d.idle_popup_anchor.center();
        click(&mut d,anchor_c);
        assert!(d.idle_popup_open,"popup must open on real click");
        let pop_rect=ctx.data(|dt|dt.get_temp::<egui::Rect>(egui::Id::new("test-idle-popup-rect"))).expect("popup rect");

        // 2. Moving pointer inside popup does NOT close it
        step(&mut d,vec![egui::Event::PointerMoved(pop_rect.center())]);
        assert!(d.idle_popup_open,"pointer move must not close popup");

        // 3. Invalid values 0, empty, 1441 via real clicks & typing + Apply button
        for bad in ["0","","1441"]{
            clear_and_type(&mut d,bad);
            let apply_r=*d.test_rects.get("idle:apply").expect("apply rect");
            click(&mut d,apply_r.center());
            assert_eq!(d.idle_minutes,5,"invalid {bad:?} must not change idle_minutes");
            assert!(!d.idle_custom_error.is_empty(),"invalid {bad:?} must show inline error");
            assert!(d.idle_popup_open,"popup must stay open on validation error");
        }

        // 4. Type "7" via real events, move mouse, click Hủy -> discards draft
        clear_and_type(&mut d,"7");
        step(&mut d,vec![egui::Event::PointerMoved(pop_rect.center())]);
        let cancel_r=*d.test_rects.get("idle:cancel").expect("cancel rect");
        click(&mut d,cancel_r.center());
        assert!(!d.idle_popup_open,"Hủy must close popup");
        assert_eq!(d.idle_minutes,5,"Hủy must discard draft");

        // 5. Reopen via real click, type "7" via real events, press Esc -> discards draft
        let anchor_c=d.idle_popup_anchor.center();
        click(&mut d,anchor_c);
        assert!(d.idle_popup_open);
        clear_and_type(&mut d,"7");
        step(&mut d,vec![egui::Event::Key{key:egui::Key::Escape,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}]);
        assert!(!d.idle_popup_open,"Esc must close popup");
        assert_eq!(d.idle_minutes,5,"Esc must discard draft");

        // 6. Reopen via real click, click input, type "7", move mouse, click Áp dụng -> saves to isolated path
        let anchor_c=d.idle_popup_anchor.center();
        click(&mut d,anchor_c);
        assert!(d.idle_popup_open);
        clear_and_type(&mut d,"7");
        step(&mut d,vec![egui::Event::PointerMoved(pop_rect.center())]);
        let apply_r=*d.test_rects.get("idle:apply").expect("apply rect");
        click(&mut d,apply_r.center());
        assert!(!d.idle_popup_open,"Áp dụng with valid draft must close popup");
        assert_eq!(d.idle_minutes,7,"valid 7 minutes must apply");

        // Reload in a brand new instance from isolated storage (zero writes to real HKCU config!)
        let mut d2=Dashboard::empty();
        d2.idle_minutes=load_idle_lock_minutes_from(&store_path);
        assert_eq!(d2.idle_minutes,7,"new instance must reload 7 minutes from isolated storage");

        // 7. Reopen, type "12", press Enter -> saves 12
        let anchor_c=d.idle_popup_anchor.center();
        click(&mut d,anchor_c);
        clear_and_type(&mut d,"12");
        step(&mut d,vec![egui::Event::Key{key:egui::Key::Enter,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}]);
        assert!(!d.idle_popup_open);
        assert_eq!(d.idle_minutes,12);
        assert_eq!(load_idle_lock_minutes_from(&store_path),12);

        // 8. Preset "Tắt" (0) via real click + Áp dụng -> persists 0
        let anchor_c=d.idle_popup_anchor.center();
        click(&mut d,anchor_c);
        let off_r=*d.test_rects.get("idle:preset:0").expect("preset 0 rect");
        click(&mut d,off_r.center());
        let apply_r=*d.test_rects.get("idle:apply").expect("apply rect");
        click(&mut d,apply_r.center());
        assert!(!d.idle_popup_open);
        assert_eq!(d.idle_minutes,0);
        assert_eq!(load_idle_lock_minutes_from(&store_path),0);

        let _=std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn pack4_history_table_zero_vertical_spacing_and_row_height(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let mut d=Dashboard::fixture();
        d.page=Page::History;
        let at=now();
        d.history=vec![
            serde_json::json!({"serial":"PDA-001","employee":"NV01","name":"An","contractor":"A","borrowed_at":at-1000,"returned_at":Value::Null,"broken":false}),
            serde_json::json!({"serial":"PDA-002","employee":"NV02","name":"Bình","contractor":"B","borrowed_at":at-2000,"returned_at":at-500,"broken":true}),
            serde_json::json!({"serial":"PDA-003","employee":"NV03","name":"Cường","contractor":"A","borrowed_at":at-3000,"returned_at":at-1000,"broken":false}),
        ];
        let vp=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let _=ctx.run(egui::RawInput{screen_rect:Some(vp),..Default::default()},|ctx|{
            egui::CentralPanel::default().show(ctx,|ui|{d.history_page(ui);});
        });
        let rects=ctx.data(|dt|dt.get_temp::<Vec<egui::Rect>>(egui::Id::new("test-history-row-rects"))).expect("history row rects");
        assert_eq!(rects.len(),3);
        for r in &rects{assert!((r.height()-ROW_H1).abs()<=0.5,"row height must be ~30pt, got {}",r.height());}
        assert!((rects[1].top()-rects[0].bottom()).abs()<=0.5,"consecutive rows must touch with 0 vertical gap");
        assert!((rects[2].top()-rects[1].bottom()).abs()<=0.5,"consecutive rows must touch with 0 vertical gap");
    }

    #[test]
    fn pack4_notice_list_state_machine_rejects_stale_and_surfaces_404_error(){
        let mut d=Dashboard::empty();
        d.online=true;d.authenticated=true;
        d.open_notice(vec!["a".repeat(64)]);
        d.notice_tab=1;
        let gen=d.cmd_queue.session_gen();
        assert_eq!(d.notice_list_state,NoticeListState::Unloaded);
        assert_eq!(d.notice_list_scope,"active");

        // Request active scope -> Loading
        d.request_notice_list("active",0);
        assert_eq!(d.notice_list_state,NoticeListState::Loading);
        let req1=d.notice_list_req_id;

        // 404 error transitions to Error (NEVER empty Loaded!)
        assert!(d.apply_notice_list_update(NoticeListUpdate{req_id:req1,min_req_id:req1,scope:"active".into(),offset:0,result:Err("HTTP 404".into())},Some(gen)));
        assert_eq!(d.notice_list_state,NoticeListState::Error("HTTP 404".into()));

        // Malformed schema (missing notices array) MUST become Error, NOT empty Loaded!
        d.request_notice_list("active",0);
        let req_bad=d.notice_list_req_id;
        assert!(d.apply_notice_list_update(NoticeListUpdate{req_id:req_bad,min_req_id:req_bad,scope:"active".into(),offset:0,result:Ok(serde_json::json!({"ok":true}))},Some(gen)));
        assert!(matches!(d.notice_list_state,NoticeListState::Error(_)),"bad schema must error, not show empty");

        // New request req2; stale req1 response must be dropped!
        d.request_notice_list("active",0);
        let req2=d.notice_list_req_id;
        assert!(!d.apply_notice_list_update(NoticeListUpdate{req_id:req1,min_req_id:req1,scope:"active".into(),offset:0,result:Ok(serde_json::json!({"notices":[]}))},Some(gen)));
        assert_eq!(d.notice_list_state,NoticeListState::Loading,"stale req_id must not overwrite Loading");

        // Stale auto-refresh req_id=0 with older min_req_id must be dropped!
        assert!(!d.apply_notice_list_update(NoticeListUpdate{req_id:0,min_req_id:req1,scope:"active".into(),offset:0,result:Ok(serde_json::json!({"notices":[]}))},Some(gen)));
        assert_eq!(d.notice_list_state,NoticeListState::Loading,"stale auto-refresh req_id=0 must be dropped");

        // Wrong session_gen must be dropped!
        assert!(!d.apply_notice_list_update(NoticeListUpdate{req_id:req2,min_req_id:req2,scope:"active".into(),offset:0,result:Ok(serde_json::json!({"notices":[]}))},Some(gen+99)));
        assert_eq!(d.notice_list_state,NoticeListState::Loading);

        // Valid response -> Loaded with data + has_more, then offset>0 appends without duplicates
        assert!(d.apply_notice_list_update(NoticeListUpdate{req_id:req2,min_req_id:req2,scope:"active".into(),offset:0,result:Ok(serde_json::json!({"notices":[{"message_id":"m1","text":"A","targets":[{"device_key":"k1","status":"displayed"}]}],"has_more":true,"history_window_days":7}))},Some(gen)));
        assert_eq!(d.notice_list_state,NoticeListState::Loaded);
        assert_eq!(d.notice_list.len(),1);
        assert_eq!(d.notice_revoke_id,"m1");
        assert!(d.notice_list_has_more);

        // Bind confirmation to m1; when refresh auto-selects m2 (m1 gone), confirmation MUST NOT transfer to m2!
        let bind_m1=NoticeRevokeBinding{session_gen:gen,message_id:"m1".into(),revoke_all:true,device_keys:vec!["k1".into()],reason:"test".into()};
        d.notice_revoke_confirm=Some(bind_m1.clone());
        d.notice_revoke_intent=Some((bind_m1,"idem-m1".into()));
        d.request_notice_list("active",0);
        let req3=d.notice_list_req_id;
        assert!(d.apply_notice_list_update(NoticeListUpdate{req_id:req3,min_req_id:req3,scope:"active".into(),offset:0,result:Ok(serde_json::json!({"notices":[{"message_id":"m2","text":"B","targets":[{"device_key":"k2","status":"sent"}]}],"has_more":false}))},Some(gen)));
        assert_eq!(d.notice_revoke_id,"m2");
        assert!(d.notice_revoke_confirm.is_none(),"confirmation for m1 must NEVER transfer to auto-selected m2");
        assert!(d.notice_revoke_intent.is_none(),"idempotency intent for m1 must clear on switch to m2");

        // Locking mid-Loading resets Loading -> Unloaded so unlock never gets stuck!
        d.request_notice_list("active",0);
        assert_eq!(d.notice_list_state,NoticeListState::Loading);
        d.request_lock("idle");
        assert!(d.locked);
        assert_eq!(d.notice_list_state,NoticeListState::Unloaded,"lock mid-loading must reset to Unloaded");
        assert!(d.notice_revoke_confirm.is_none());
        assert!(!d.apply_notice_list_update(NoticeListUpdate{req_id:0,min_req_id:d.notice_list_req_id,scope:"active".into(),offset:0,result:Ok(serde_json::json!({"notices":[]}))},Some(gen)));
    }

    #[test]
    fn pack4_screen_presence_cell_tooltip_legacy_and_isolation(){
        let k418="a".repeat(64);
        let k417="b".repeat(64);
        let at=1_760_000_000_000_i64;
        let r418=serde_json::json!({"device_key":k418,"serial":"PDA-418","last_sync_at":at-1000});
        let r417=serde_json::json!({"device_key":k417,"serial":"PDA-417","last_sync_at":at-1000,"connectivity":"ONLINE","online":true});
        let mut live_tech=BTreeMap::new();
        live_tech.insert(k418.clone(),Presence::Online);
        live_tech.insert(k417.clone(),Presence::Online);
        let mut live_screen=BTreeMap::new();
        // 418 screen OFF for 300s -> Offline even though technical WS/Presence is Online!
        let sp_off=ScreenPresence::from_wire(&serde_json::json!({
            "supported":true,"interactive":false,"last_active_at":at-400_000,
            "off_since_at":at-300_000,"offline_at":at,"server_now_ms":at,"seq":4,"session_id":"s1"
        }),at).unwrap();
        live_screen.insert(k418.clone(),sp_off);

        assert_eq!(v2_presence_cell(&r418,at-1,true,&live_tech,&live_screen).0,"Online","299.999s -> Online");
        assert_eq!(v2_presence_cell(&r418,at,true,&live_tech,&live_screen).0,"Offline","300s -> Offline even if tech WS Online");
        assert_eq!(v2_presence_cell(&r418,at,false,&live_tech,&live_screen).0,"Chưa rõ","Manager offline -> Chưa rõ");
        // Legacy 417 without screen_presence uses technical connectivity and states source in tooltip
        assert_eq!(v2_presence_cell(&r417,at,true,&live_tech,&live_screen).0,"Online");
        let tip417=v2_presence_tooltip(&r417,at,true,&live_tech,&live_screen);
        assert!(tip417.contains("Launcher cũ"),"legacy tooltip must state fallback source: {tip417}");
        let tip418=v2_presence_tooltip(&r418,at,true,&live_tech,&live_screen);
        assert!(tip418.contains("Màn hình đang tắt")&&tip418.contains("Kết nối kỹ thuật"),"418 tooltip must show screen + tech: {tip418}");
    }

    #[test]
    fn manager_1024_2a_select_10_click_row_11_sort_refresh_all_4_icons_and_edge_cases(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let mut d=Dashboard::empty();
        d.online=true;
        d.authenticated=true;
        d.user="tamnv2".into();
        d.server_supports_immediate_force_return=true;
        d.stats=Some(serde_json::json!({"ota_target":{"status":"verified","version":"0.4.19","release_tag":"v0.4.19","stale":false}}));
        let (tx,rx)=mpsc::channel::<Cmd>();
        d.tx=Some(tx);

        // Build 14 rows:
        // 0..10: selected enrolled PDAs with active loans
        // 10 (11th): unselected enrolled PDA with active loan ("PDA-0011")
        // 11: unenrolled manual asset ("MANUAL-01")
        // 12: enrolled idle PDA without MNV ("PDA-IDLE")
        // 13: offline enrolled PDA with active loan ("PDA-OFFLINE")
        for i in 0..11{
            let dk=format!("{:064x}",i+1);
            let serial=format!("PDA-{:04}",i+1);
            d.rows.push(serde_json::json!({
                "device_key":dk,"serial":serial,"launcher_version":"0.4.19","device_owner":true,
                "asset_state":"AVAILABLE","exterior":"GOOD","online":true,
                "employee":format!("NV{:04}",100+i),"full_name":format!("Nhân viên {}",i+1),
                "contractor":"Inhouse","session":format!("sess-{:02}",i+1),"loan_rev":2,"state_rev":5
            }));
        }
        d.rows.push(serde_json::json!({
            "device_key":format!("{:064x}",12),"serial":"MANUAL-01","manual_asset_only":true,
            "asset_state":"DAMAGED_AT_DC","exterior":"SCREEN_BROKEN"
        }));
        d.rows.push(serde_json::json!({
            "device_key":format!("{:064x}",13),"serial":"PDA-IDLE","launcher_version":"0.4.18","device_owner":false,
            "asset_state":"AVAILABLE","exterior":"GOOD","online":true,"session":"","loan_rev":0,"state_rev":3
        }));
        d.rows.push(serde_json::json!({
            "device_key":format!("{:064x}",14),"serial":"PDA-OFFLINE","launcher_version":"0.4.19","device_owner":true,
            "asset_state":"AVAILABLE","exterior":"GOOD","online":false,
            "employee":"NV9999","full_name":"Offline User","session":"sess-off","loan_rev":4,"state_rev":9
        }));

        // Select first 10 PDAs (indices 0..10), leaving PDA-0011 UNSELECTED
        for i in 0..10{
            d.selected.insert(asset_selection_id(&d.rows[i]));
        }
        d.rebuild_apps();
        let expected_selected=d.selected.clone();
        assert_eq!(expected_selected.len(),10);
        let dk11=format!("{:064x}",11);
        assert!(!expected_selected.contains(&dk11));

        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let run_frame=|d:&mut Dashboard,events:Vec<egui::Event>|{
            let raw=egui::RawInput{screen_rect:Some(screen),events,..Default::default()};
            let _=ctx.run(raw,|ctx|{d.render(ctx);});
        };
        let click_at=|d:&mut Dashboard,pos:egui::Pos2|{
            run_frame(d,vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE},
            ]);
            run_frame(d,vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE},
            ]);
            run_frame(d,vec![]);
        };
        let drain_inner=|rx:&mpsc::Receiver<Cmd>|->Vec<Cmd>{
            let mut out=Vec::new();
            while let Ok(mut c)=rx.try_recv(){
                loop{
                    c=match c{
                        Cmd::Tracked{cmd,..}=>*cmd,
                        Cmd::Guarded(_,cmd)=>*cmd,
                        other=>{out.push(other);break;}
                    };
                }
            }
            out
        };
        let finish_inflight=|d:&mut Dashboard|{
            if let Some(op)=d.cmd_queue.in_flight().cloned(){
                let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
                d.busy=false;
            }
        };

        run_frame(&mut d,vec![]);

        // Clicking column 10 ("Nghiệp vụ") header MUST NOT change device_sort
        let col10_rect=*d.test_rects.get("pda:col10").expect("col10 rect");
        let sort_before=d.device_sort;
        click_at(&mut d,col10_rect.center());
        assert_eq!(d.device_sort,sort_before,"Nghiệp vụ column must not be sortable");

        // 1) Click Lock icon on row 11 while 10 other rows are checked -> sort & refresh before confirm -> ONLY dk11 gets TimedLock
        let lock11=*d.test_rects.get("row_act:PDA-0011:lock").expect("row 11 lock rect");
        click_at(&mut d,lock11.center());
        assert_eq!(d.selected,expected_selected,"clicking row 11 lock must NOT alter 10 checked boxes");
        assert!(d.focused_device.is_none());
        assert!(d.lock_unlock_dialog.is_some());
        // Clicking another row's icon while dialog is open MUST NOT replace open dialog target
        let lock01=*d.test_rects.get("row_act:PDA-0001:lock").expect("row 1 lock rect");
        click_at(&mut d,lock01.center());
        assert_eq!(d.lock_unlock_dialog.as_ref().unwrap().0,vec![dk11.clone()]);
        // Sort & refresh rows before confirming
        d.device_sort=(0,false);
        d.rows.reverse();
        run_frame(&mut d,vec![]);
        let lock_confirm=*d.test_rects.get("lock:confirm").expect("lock confirm rect");
        click_at(&mut d,lock_confirm.center());
        let cmds=drain_inner(&rx);
        assert_eq!(cmds.len(),1);
        match &cmds[0]{
            Cmd::TimedLock(keys,_)=>assert_eq!(keys,&vec![dk11.clone()]),
            _=>panic!("expected TimedLock for dk11 only"),
        }
        assert_eq!(d.selected,expected_selected,"10 checkboxes preserved after lock confirm");
        finish_inflight(&mut d);

        // 2) Click Notice icon on row 11 -> sort & refresh -> confirm -> ONLY dk11 gets NoticeSend
        d.device_sort=(0,true);
        d.rows.reverse();
        run_frame(&mut d,vec![]);
        let notice11=*d.test_rects.get("row_act:PDA-0011:notice").expect("row 11 notice rect");
        click_at(&mut d,notice11.center());
        assert!(d.notice_open);
        assert_eq!(d.notice_targets,vec![dk11.clone()]);
        assert_eq!(d.selected,expected_selected);
        d.notice_text="Kiểm tra bàn giao".into();
        d.device_sort=(7,false);
        run_frame(&mut d,vec![]);
        let notice_send=*d.test_rects.get("notice:send").expect("notice send rect");
        click_at(&mut d,notice_send.center());
        let cmds=drain_inner(&rx);
        assert_eq!(cmds.len(),1);
        match &cmds[0]{
            Cmd::NoticeSend(_,keys,msg,_,_)=>{
                assert_eq!(keys,&vec![dk11.clone()]);
                assert_eq!(msg,"Kiểm tra bàn giao");
            }
            _=>panic!("expected NoticeSend for dk11 only"),
        }
        d.notice_open=false;
        d.notice_targets.clear();
        assert_eq!(d.selected,expected_selected);
        finish_inflight(&mut d);

        // 3) Click Exit MNV icon on row 11 -> sort & refresh -> confirm -> ONLY dk11 gets B2 ForceReturnImmediateBatch (or V2RecallLoan on old backend)
        d.device_sort=(0,true);
        run_frame(&mut d,vec![]);
        let exit11=*d.test_rects.get("row_act:PDA-0011:exit").expect("row 11 exit rect");
        click_at(&mut d,exit11.center());
        assert_eq!(d.recall_preview_targets.len(),1);
        assert_eq!(d.recall_preview_targets[0].device_key,dk11);
        assert_eq!(d.selected,expected_selected);
        if d.recall_mode_immediate{d.recall_immediate_confirm=true;}
        d.device_sort=(9,false);
        run_frame(&mut d,vec![]);
        let recall_confirm=*d.test_rects.get("recall:confirm").expect("recall confirm rect");
        click_at(&mut d,recall_confirm.center());
        let cmds=drain_inner(&rx);
        assert_eq!(cmds.len(),1);
        match &cmds[0]{
            Cmd::ForceReturnImmediateBatch{items,..}=>{
                assert_eq!(items.len(),1);
                assert_eq!(items[0].device_key,dk11);
                assert_eq!(items[0].expected_loan_session_id,"sess-11");
                assert_eq!(items[0].expected_loan_rev,2);
            }
            Cmd::V2RecallLoan(k,_,sess,rev)=>{
                assert_eq!(k,&dk11);
                assert_eq!(sess,"sess-11");
                assert_eq!(*rev,2);
            }
            _=>panic!("expected ForceReturnImmediateBatch or V2RecallLoan for dk11 only"),
        }
        assert_eq!(d.selected,expected_selected);
        finish_inflight(&mut d);

        // 4) Click Offline OTP icon on row 11 -> sort & refresh -> confirm -> ONLY dk11 gets V21OtpIssue
        d.device_sort=(0,true);
        run_frame(&mut d,vec![]);
        let otp11=*d.test_rects.get("row_act:PDA-0011:otp").expect("row 11 otp rect");
        click_at(&mut d,otp11.center());
        assert!(d.offline_otp_open);
        assert_eq!(d.offline_otp_device,dk11);
        assert_eq!(d.selected,expected_selected);
        d.offline_otp_purpose=Some(supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession);
        d.v21_otp_challenge_4="0429".into();
        d.device_sort=(0,false);
        run_frame(&mut d,vec![]);
        let otp_issue=*d.test_rects.get("otp:issue").expect("otp issue rect");
        click_at(&mut d,otp_issue.center());
        let cmds=drain_inner(&rx);
        assert_eq!(cmds.len(),1);
        match &cmds[0]{
            Cmd::V21OtpIssue{device_key,challenge_4,purpose,..}=>{
                assert_eq!(device_key,&dk11);
                assert_eq!(challenge_4,"0429");
                assert_eq!(*purpose,supra_pda_manager_core::offline_otp::OtpPurpose::ExitSession);
            }
            _=>panic!("expected V21OtpIssue for dk11 only"),
        }
        d.offline_otp_open=false;
        assert_eq!(d.selected,expected_selected);
        finish_inflight(&mut d);

        // Edge cases:
        // a) Manual unenrolled row: all 4 icons disabled -> clicking them opens nothing & keeps selection
        d.device_sort=(0,true);
        run_frame(&mut d,vec![]);
        for tag in ["lock","notice","exit","otp"]{
            if let Some(&r)=d.test_rects.get(&format!("row_act:MANUAL-01:{tag}")){
                click_at(&mut d,r.center());
                assert!(!d.any_row_action_dialog_open(),"manual asset {tag} must stay disabled");
            }
        }
        // b) Idle row (no MNV): Exit MNV disabled
        if let Some(&r)=d.test_rects.get("row_act:PDA-IDLE:exit"){
            click_at(&mut d,r.center());
            assert!(!d.any_row_action_dialog_open(),"idle PDA must not open Exit MNV");
        }
        // c) Offline PDA with MNV: Exit MNV works (supports server immediate force return)
        let row_off=d.rows.iter().find(|r|string(r,"serial")=="PDA-OFFLINE").unwrap().clone();
        assert!(d.open_exit_mnv_for_rows(&[&row_off],1_000_000));
        if d.recall_mode_immediate{d.recall_immediate_confirm=true;}
        // If session changes on target before confirm -> stopped safely, 0 commands sent!
        if let Some(r)=d.rows.iter_mut().find(|r|string(r,"serial")=="PDA-OFFLINE"){
            r["session"]=serde_json::json!("sess-changed");
        }
        run_frame(&mut d,vec![]);
        let recall_confirm=*d.test_rects.get("recall:confirm").expect("recall confirm rect");
        click_at(&mut d,recall_confirm.center());
        assert!(drain_inner(&rx).is_empty(),"changed session must block Exit MNV send");
        assert!(d.status.contains("đã thay đổi"));

        // d) Offline Manager (online=false, authenticated=true): Offline OTP icon still allowed
        d.online=false;
        let row11=d.rows.iter().find(|r|string(r,"serial")=="PDA-0011").unwrap().clone();
        assert!(d.open_offline_otp_for_row(&row11),"Offline OTP must not require Manager online");
        d.offline_otp_open=false;

        // e) Session transition invalidates open dialog
        d.online=true;
        assert!(d.open_lock_unlock_for_rows(&[&row11],1_000_000));
        d.cmd_queue.on_session_change();
        run_frame(&mut d,vec![]);
        assert!(d.lock_unlock_dialog.is_none(),"session_gen change must close open lock dialog");

        // f) Toolbar multi-select still sends batch to all 10 selected & NEVER enables batch Offline OTP
        let sel_rows=d.selected_rows();
        let caps_10=model::compute_selection_capabilities(&sel_rows,true,true,false,true,1_000_000);
        assert!(caps_10.can_lock_unlock&&caps_10.can_notice&&caps_10.can_exit_mnv);
        assert!(!caps_10.can_offline_otp,"toolbar must never batch-issue Offline OTP");
        let sel_cloned:Vec<Value>=sel_rows.into_iter().cloned().collect();
        let sel_refs:Vec<&Value>=sel_cloned.iter().collect();
        assert!(d.open_lock_unlock_for_rows(&sel_refs,1_000_000));
        assert_eq!(d.lock_unlock_dialog.as_ref().unwrap().0.len(),10);
    }

    #[test]
    fn manager_1024_3a_table_col10_and_otp_right_anchor_geometry_matrix(){
        let matrix=[
            (1366.0_f32,768.0_f32,1.0_f32),
            (1366.0,768.0,1.25),
            (1920.0,1080.0,1.0),
            (1920.0,1080.0,1.25),
        ];
        for (pw,ph,ppp) in matrix{
            let lw=(pw/ppp).round();
            let lh=(ph/ppp).round();
            for light in [true,false]{
                for auto_size in [false,true]{
                    for otp_state in 0..3{
                        let ctx=egui::Context::default();
                        configure(&ctx);
                        apply_theme(&ctx,light);
                        ctx.set_pixels_per_point(ppp);
                        let mut d=Dashboard::fixture();
                        d.ui_mode=if light{UiMode::Light}else{UiMode::Dark};
                        d.auto_size_pda=auto_size;
                        match otp_state{
                            0=>{d.review=false;d.online=false;} // empty + disabled
                            1=>{d.review=true;d.online=true;d.otp_copied=None;} // active
                            _=>{d.review=true;d.online=true;d.busy=true;} // busy/disabled gen
                        }
                        let raw=egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(lw,lh))),..Default::default()};
                        for _ in 0..2{
                            let _=ctx.run(raw.clone(),|ctx|{d.render(ctx);});
                        }
                        // 3A OTP card right-anchored controls
                        let card_r:egui::Rect=ctx.data(|dt|dt.get_temp(egui::Id::new("test-otp-card-rect"))).expect("otp card rect");
                        let dig_r:egui::Rect=ctx.data(|dt|dt.get_temp(egui::Id::new("test-otp-digits-rect"))).expect("otp digits rect");
                        let bar_r:egui::Rect=ctx.data(|dt|dt.get_temp(egui::Id::new("test-otp-bar-rect"))).expect("otp bar rect");
                        let gen_r:egui::Rect=ctx.data(|dt|dt.get_temp(egui::Id::new("test-otp-gen-rect"))).expect("otp gen rect");
                        let cpy_r:egui::Rect=ctx.data(|dt|dt.get_temp(egui::Id::new("test-otp-copy-rect"))).expect("otp copy rect");
                        assert!(bar_r.left()>=dig_r.left()-0.5&&bar_r.right()<=dig_r.right()+0.5&&bar_r.bottom()<=dig_r.bottom()+1.0,"countdown bar directly under digits");
                        assert!((dig_r.center().y-gen_r.center().y).abs()<=5.0&&(gen_r.center().y-cpy_r.center().y).abs()<=1.5,"same row & vertical axis at {pw}x{ph}@{ppp}");
                        assert!(dig_r.right()<gen_r.left()&&gen_r.right()<cpy_r.left(),"strict order [digits] <gap> [Tạo OTP] [Sao chép] at {pw}x{ph}@{ppp}");
                        let right_inset=(card_r.right()-8.0-cpy_r.right()).abs();
                        assert!(right_inset<=4.5,"[Tạo OTP][Sao chép] must anchor to right inner edge of card at {pw}x{ph}@{ppp} light={light} state={otp_state}: card={card_r:?} copy={cpy_r:?} inset={right_inset}");

                        // 2A/3A PDA table col 10 & 4 row icons geometry
                        if otp_state==1{
                            let header_r=*d.test_rects.get("pda:header").expect("pda header");
                            let col10_r=*d.test_rects.get("pda:col10").expect("pda col10");
                            assert!(col10_r.right()<=header_r.right()+1.0&&col10_r.width()>=80.0,"col10 width valid at {pw}x{ph}@{ppp} auto={auto_size}: {col10_r:?}");
                            let row_r=*d.test_rects.get("row:PDA-000812").expect("first row");
                            let mut prev_right=col10_r.left();
                            // Pack 6 G4 6-icon order: Khóa/Mở khóa -> Thông báo -> Định vị -> Cấp Offline OTP -> Thoát MNV -> Đổi ca
                            for tag in ["lock","notice","locate","otp","exit","shift"]{
                                let ir=*d.test_rects.get(&format!("row_act:PDA-000812:{tag}")).expect("row icon rect");
                                assert!(ir.width()>=16.0&&ir.height()>=16.0,"icon {tag} hitbox >=16px");
                                assert!(ir.left()>=prev_right-0.5,"icon {tag} order/no-overlap at {pw}x{ph}@{ppp}");
                                assert!(ir.right()<=col10_r.right()+1.0,"icon {tag} inside col11 at {pw}x{ph}@{ppp}");
                                assert!((ir.center().y-row_r.center().y).abs()<=1.5,"icon {tag} centered in row");
                                prev_right=ir.right();
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn manager_1024_4a_service_warning_separates_transport_history_and_realtime(){
        let mut d=Dashboard::empty();
        let (tx,rx)=mpsc::channel::<Update>();
        d.rx=Some(rx);
        let gen=d.cmd_queue.session_gen();

        // 1. Healthy login + sync + WS live
        let mut u1=Update::blank();
        u1.command_done=false;u1.op_session_gen=Some(gen);
        u1.online=true;u1.authenticated=true;u1.ws_live=true;
        u1.sync_ok=Some(true);u1.history_incomplete=Some(false);
        u1.latency=Some(45);u1.status="Đã làm mới trạng thái PDA".into();
        tx.send(u1).unwrap();
        d.updates();
        assert!(d.online&&d.ws_live&&!d.sync_degraded&&!d.history_incomplete);
        assert_eq!(d.latency,Some(45));

        // 2. WS still live, HTTP sync fails with RelayError::Transport + history_incomplete=true
        let mut u2=Update::blank();
        u2.command_done=false;u2.op_session_gen=Some(gen);
        u2.online=true;u2.authenticated=true;u2.ws_live=true;
        u2.sync_ok=Some(false);u2.history_incomplete=Some(true);
        u2.op_ok=false;u2.status="Không kết nối được service".into();
        tx.send(u2).unwrap();
        d.updates();
        assert!(d.sync_degraded,"HTTP sync failure must set sync_degraded");
        assert!(d.history_incomplete,"history_incomplete must be preserved independently");
        assert!(d.ws_live,"WS state remains independent");
        assert_eq!(d.status,"Không kết nối được service","must NOT glue history_incomplete onto transport error");

        // 3. Stale error from previous session_gen is rejected
        d.cmd_queue.on_session_change();
        let new_gen=d.cmd_queue.session_gen();
        let mut u_stale=Update::blank();
        u_stale.command_done=false;u_stale.op_session_gen=Some(gen);
        u_stale.online=true;u_stale.authenticated=true;u_stale.ws_live=false;
        u_stale.sync_ok=Some(false);u_stale.status="Lỗi cũ đến muộn".into();
        tx.send(u_stale).unwrap();
        d.updates();
        assert_ne!(d.status,"Lỗi cũ đến muộn","stale session update must be ignored");

        // 4. Reconnect + healthy sync clears sync_degraded, updates latency, keeps history_incomplete
        let mut u3=Update::blank();
        u3.command_done=false;u3.op_session_gen=Some(new_gen);
        u3.online=true;u3.authenticated=true;u3.ws_live=true;
        u3.sync_ok=Some(true);u3.history_incomplete=Some(true);
        u3.latency=Some(82);u3.status="Đã làm mới trạng thái PDA".into();
        tx.send(u3).unwrap();
        d.updates();
        assert!(!d.sync_degraded,"successful sync clears sync_degraded");
        assert!(d.history_incomplete,"history_incomplete must NEVER be silently erased");
        assert_eq!(d.latency,Some(82));

        // 5. Full network loss: WS lost + HTTP sync fails -> never fakes live
        let mut u4=Update::blank();
        u4.command_done=false;u4.op_session_gen=Some(new_gen);
        u4.online=true;u4.authenticated=true;u4.ws_live=false;
        u4.sync_ok=Some(false);u4.op_ok=false;
        u4.status="Không kết nối được service".into();
        tx.send(u4).unwrap();
        d.updates();
        assert!(d.sync_degraded&&!d.ws_live);
    }

    #[test]
    fn pack5_s5_five_row_actions_order_spacing_targeting_and_states(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let (tx_cmd,rx_cmd)=mpsc::channel();
        let (_tx_upd,rx_upd)=mpsc::channel();
        let mut d=Dashboard::empty();
        d.tx=Some(tx_cmd);d.rx=Some(rx_upd);
        d.authenticated=true;d.online=true;d.user="tamnv2".into();d.page=Page::Pda;
        d.stats=Some(serde_json::json!({"timed_lock_v2":true,"locate_v1":true}));
        let dk1=format!("{:064x}",101);
        let dk2=format!("{:064x}",102);
        let dk_man=format!("{:064x}",103);
        let dk_pend=format!("{:064x}",104);
        d.rows=vec![
            serde_json::json!({"device_key":dk1,"serial":"PDA-A","launcher_version":"0.4.19","online":true,"locate_supported":true,"locate_status":"IDLE","session":"s1","employee":"NV001","loan_rev":1,"state_rev":1}),
            serde_json::json!({"device_key":dk2,"serial":"PDA-B","launcher_version":"0.4.19","online":true,"locate_supported":true,"locate_status":"RINGING","session":"s2","employee":"NV002","loan_rev":2,"state_rev":2}),
            serde_json::json!({"device_key":dk_man,"serial":"MAN-01","manual_asset_only":true}),
            serde_json::json!({"device_key":dk_pend,"serial":"PEND-01","pending":true}),
        ];
        d.selected.insert(dk2.clone());

        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let run_dpi=|d:&mut Dashboard,ppp:f32,events:Vec<egui::Event>|{
            ctx.set_pixels_per_point(ppp);
            let raw=egui::RawInput{screen_rect:Some(screen),events,..Default::default()};
            let _=ctx.run(raw,|ctx|{d.render(ctx);});
        };
        let click=|d:&mut Dashboard,pos:egui::Pos2|{
            run_dpi(d,1.0,vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE},
            ]);
            run_dpi(d,1.0,vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE},
            ]);
            run_dpi(d,1.0,vec![]);
        };

        // Check layout geometry at both 100% (1.0) and 150% (1.5) DPI, auto_size false & true
        for (ppp,auto_sz) in [(1.0_f32,false),(1.5_f32,false),(1.0_f32,true),(1.5_f32,true)]{
            d.auto_size_pda=auto_sz;
            run_dpi(&mut d,ppp,vec![]);
            let r_lock=*d.test_rects.get("row_act:PDA-A:lock").expect("lock rect");
            let r_notice=*d.test_rects.get("row_act:PDA-A:notice").expect("notice rect");
            let r_locate=*d.test_rects.get("row_act:PDA-A:locate").expect("locate rect");
            let r_otp=*d.test_rects.get("row_act:PDA-A:otp").expect("otp rect");
            let r_exit=*d.test_rects.get("row_act:PDA-A:exit").expect("exit rect");
            let r_shift=*d.test_rects.get("row_act:PDA-A:shift").expect("shift rect");
            let rects=[r_lock,r_notice,r_locate,r_otp,r_exit,r_shift];
            for w in rects.windows(2){
                assert!(w[0].right()<w[1].left(),"icons must be strictly ordered left-to-right without overlap (ppp={ppp}, auto={auto_sz})");
                let gap=w[1].left()-w[0].right();
                assert!((11.9..=12.1).contains(&gap),"gap must be 12 egui units, got {gap} (ppp={ppp}, auto={auto_sz})");
            }
            for r in rects{
                assert!((r.width()-22.0).abs()<0.5,"button size must not be shrunk, got {}",r.width());
            }
        }

        // Sort + toggle auto-size off -> click Locate on PDA-A (IDLE -> opens confirm modal, 0 cmds until confirmed)
        d.auto_size_pda=false;
        d.device_sort=(0,false);
        run_dpi(&mut d,1.0,vec![]);
        let pos_loc_a=d.test_rects.get("row_act:PDA-A:locate").unwrap().center();
        click(&mut d,pos_loc_a);
        assert!(d.selected.contains(&dk2)&&!d.selected.contains(&dk1),"clicking icon must not alter row selection");
        assert!(d.any_row_action_dialog_open(),"clicking Locate on IDLE must open confirmation modal");
        assert!(rx_cmd.try_recv().is_err(),"must NOT send LocateStart before confirming");
        run_dpi(&mut d,1.0,vec![]);
        let pos_loc_confirm=d.test_rects.get("locate:confirm").expect("locate confirm button rect").center();
        click(&mut d,pos_loc_confirm);
        assert!(!d.any_row_action_dialog_open(),"confirmation modal must close after confirming");
        let mut cmds=Vec::new();
        while let Ok(mut c)=rx_cmd.try_recv(){
            loop{c=match c{Cmd::Tracked{cmd,..}=>*cmd,Cmd::Guarded(_,cmd)=>*cmd,other=>{cmds.push(other);break;}}}
        }
        assert_eq!(cmds.len(),1);
        assert!(matches!(&cmds[0],Cmd::LocateStart(k) if k==&vec![dk1.clone()]),"expected LocateStart(dk1)");

        // Clear in-flight op then click Locate on PDA-B (RINGING -> immediate LocateStop without modal)
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
            d.busy=false;
        }
        run_dpi(&mut d,1.0,vec![]);
        let pos_loc_b=d.test_rects.get("row_act:PDA-B:locate").unwrap().center();
        click(&mut d,pos_loc_b);
        assert!(!d.any_row_action_dialog_open(),"stopping RINGING must NOT open confirmation modal");
        let mut cmds2=Vec::new();
        while let Ok(mut c)=rx_cmd.try_recv(){
            loop{c=match c{Cmd::Tracked{cmd,..}=>*cmd,Cmd::Guarded(_,cmd)=>*cmd,other=>{cmds2.push(other);break;}}}
        }
        assert!(matches!(cmds2.first(),Some(Cmd::LocateStop(k)) if k==&vec![dk2.clone()]),"expected LocateStop(dk2)");

        // Manual & Pending rows: clicking locate/lock/notice/otp/exit must emit 0 commands and open 0 dialogs
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
            d.busy=false;
        }
        run_dpi(&mut d,1.0,vec![]);
        for ser in ["MAN-01","PEND-01"]{
            for tag in ["lock","notice","locate","otp","exit"]{
                let p=d.test_rects.get(&format!("row_act:{ser}:{tag}")).unwrap().center();
                click(&mut d,p);
            }
        }
        assert!(rx_cmd.try_recv().is_err(),"disabled manual/pending icons must not send commands");
        assert!(!d.any_row_action_dialog_open());
    }

    #[test]
    fn pack5_2a_gui_rejected_replacement_keeps_unlock_available_and_never_sticks_on_pending_apply(){
        let at=now();
        let t1=at+8*60_000;
        let dk_r1="1".repeat(64);
        let dk_rej="2".repeat(64);
        let dk_pend="3".repeat(64);

        let r1_active_r2_rej=serde_json::json!({
            "device_key": dk_r1, "serial": "PDA-2A-1", "lifecycle": "LOCKED", "session": "",
            "lock_revision": 2, "lock_received_revision": 2, "lock_applied_revision": 1,
            "lock_status": "LOCKED", "lock_command_status": "REJECTED",
            "lock_reason": "NO_ACTIVE_RECOVERY_KEY", "lock_command_reason": "NO_ACTIVE_RECOVERY_KEY",
            "lock_active": true, "lock_active_revision": 1, "lock_active_mode": "TIMED",
            "lock_active_until_ms": t1, "lock_until_ms": t1, "lock_indefinite_active": false,
            "timed_lock_supported": true, "timed_lock_v2_supported": true
        });
        let no_r1_rej=serde_json::json!({
            "device_key": dk_rej, "serial": "PDA-2A-2", "lifecycle": "AVAILABLE", "session": "",
            "lock_revision": 2, "lock_received_revision": 2, "lock_applied_revision": 1,
            "lock_status": "REJECTED", "lock_command_status": "REJECTED",
            "lock_reason": "NO_ACTIVE_RECOVERY_KEY", "lock_active": false, "lock_until_ms": 0,
            "timed_lock_supported": true, "timed_lock_v2_supported": true
        });
        let pending_lock=serde_json::json!({
            "device_key": dk_pend, "serial": "PDA-2A-3", "lifecycle": "AVAILABLE", "session": "",
            "lock_revision": 1, "lock_received_revision": 0, "lock_applied_revision": 0,
            "lock_status": "PENDING_DELIVERY", "lock_command_status": "PENDING_DELIVERY",
            "lock_active": false, "lock_until_ms": 0,
            "timed_lock_supported": true, "timed_lock_v2_supported": true
        });

        let cmds=BTreeMap::new();
        // 1) device_status and v2_lock_and_command_cell agree: NEVER stuck on "Chờ áp dụng"
        assert_eq!(device_status(&r1_active_r2_rej,at).0,9);
        assert_eq!(device_status(&r1_active_r2_rej,at).1,"Đã khóa ứng dụng");
        let cell1=v2_lock_and_command_cell(&r1_active_r2_rej,at,&cmds).0;
        assert!(cell1.contains("Đang khóa · còn 8 phút"),"got: {cell1}");
        assert!(cell1.contains("Lệnh mới bị từ chối · chưa có mã khôi phục khả dụng"),"got: {cell1}");

        assert_eq!(device_status(&no_r1_rej,at).0,2,"rejected without r1 must NOT stay on Chờ áp dụng (8)");
        let cell2=v2_lock_and_command_cell(&no_r1_rej,at,&cmds).0;
        assert!(cell2.contains("Bị từ chối · chưa có mã khôi phục khả dụng"),"got: {cell2}");

        assert_eq!(device_status(&pending_lock,at).0,7);

        // 2) Opening Lock/Unlock dialog for r1_active_r2_rej opens UNLOCK (failure never hides unlock!)
        let mut d=Dashboard::fixture();
        d.online=true;d.authenticated=true;d.busy=false;d.locked=false;
        d.rows=vec![r1_active_r2_rej.clone(),no_r1_rej.clone(),pending_lock.clone()];
        assert!(d.open_lock_unlock_for_rows(&[&r1_active_r2_rej],at));
        assert_eq!(d.lock_dialog_kind,1,"r1 active + r2 rejected must still offer Unlock");
        assert!(d.lock_unlock_dialog.as_ref().unwrap().1==LockUnlockChoice::UnlockLauncher);

        // 3) Pending lock also allows cancel/unlock
        d.lock_unlock_dialog=None;
        assert!(d.open_lock_unlock_for_rows(&[&pending_lock],at));
        assert_eq!(d.lock_dialog_kind,1,"pending lock must offer Cancel/Unlock");

        // 4) Multi-row mixed selection (locked + unlocked) keeps explicit choice dialog & exact targets
        d.lock_unlock_dialog=None;
        assert!(d.open_lock_unlock_for_rows(&[&r1_active_r2_rej,&no_r1_rej],at));
        assert_eq!(d.lock_dialog_kind,2);
        assert_eq!(d.lock_unlock_dialog.as_ref().unwrap().0,vec![dk_r1,dk_rej]);
    }

    #[test]
    fn pack6_g1_offline_gating_ws_live_business_error_recovery_and_stale_gen(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let (tx_cmd,rx_cmd)=mpsc::channel();
        let (tx_upd,rx_upd)=mpsc::channel();
        let mut d=Dashboard::empty();
        d.tx=Some(tx_cmd);d.rx=Some(rx_upd);d.page=Page::Pda;d.user="tamnv2".into();
        let gen=d.cmd_queue.session_gen();
        let dk=format!("{:064x}",201);
        let row=serde_json::json!({"device_key":dk,"serial":"PDA-OFF-1","launcher_version":"0.4.19","online":true,"locate_supported":true,"locate_status":"IDLE","session":"s1","employee":"NV001","loan_rev":1,"state_rev":1});

        // 1. Healthy login + sync + WS live
        let mut u_ok=Update::blank();
        u_ok.command_done=false;u_ok.op_session_gen=Some(gen);
        u_ok.online=true;u_ok.authenticated=true;u_ok.ws_live=true;
        u_ok.sync_ok=Some(true);u_ok.service_unreachable=Some(false);
        u_ok.rows=Some(vec![row.clone()]);
        u_ok.stats=Some(serde_json::json!({"locate_v1":true}));
        tx_upd.send(u_ok).unwrap();
        d.updates();
        assert!(d.service_ready()&&d.ws_live);
        d.selected.insert(dk.clone());

        // Queue a remote command before offline arrives, verify pump_queue fails it cleanly releasing busy
        let mut u_busy=Update::blank();
        u_busy.command_done=false;u_busy.op_session_gen=Some(gen);
        u_busy.online=true;u_busy.authenticated=true;u_busy.ws_live=true;
        u_busy.service_unreachable=Some(true);
        u_busy.status="Không kết nối được service".into();
        d.locate_confirm=Some(LocateConfirmState{device_key:dk.clone(),serial:"PDA-OFF-1".into(),session_gen:gen,expected_locate_status:"IDLE".into(),opened_this_frame:false});
        tx_upd.send(u_busy).unwrap();
        d.updates();
        assert!(d.online&&d.authenticated&&d.ws_live,"session and WS stay independent");
        assert!(!d.service_ready(),"service_unreachable must block remote ops even when WS is live");
        assert_eq!(d.rows.len(),1,"loaded rows must be preserved");
        assert!(d.selected.contains(&dk),"selection must be preserved");
        assert!(d.locate_confirm.is_some(),"open dialog stays visible with disabled confirm");

        // Remote commands blocked at dispatch; RefreshState, History, OfflineExitOtp remain allowed
        assert!(d.send(Cmd::LocateStart(vec![dk.clone()])).is_none());
        assert!(d.send(Cmd::NoticeSend("id".into(),vec![dk.clone()],"hi".into(),60,1)).is_none());
        assert!(rx_cmd.try_recv().is_err());
        assert!(d.send(Cmd::RefreshState).is_some());
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
            d.busy=false;
        }
        assert!(d.send(Cmd::History(0)).is_some());
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
            d.busy=false;
        }
        assert!(d.send(Cmd::OfflineExitOtp{device_key:dk.clone(),challenge:"1234567890123456".into(),employee:"NV001".into()}).is_some());
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
            d.busy=false;
        }
        while rx_cmd.try_recv().is_ok(){}

        // Confirming open Locate dialog while offline must send 0 commands and keep dialog disabled
        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let _=ctx.run(egui::RawInput{screen_rect:Some(screen),..Default::default()},|ctx|{d.render(ctx);});
        let pos_confirm=d.test_rects.get("locate:confirm").unwrap().center();
        for pressed in [true,false]{
            let _=ctx.run(egui::RawInput{screen_rect:Some(screen),events:vec![egui::Event::PointerMoved(pos_confirm),egui::Event::PointerButton{pos:pos_confirm,button:egui::PointerButton::Primary,pressed,modifiers:egui::Modifiers::NONE}],..Default::default()},|ctx|{d.render(ctx);});
        }
        assert!(rx_cmd.try_recv().is_err(),"confirm must remain blocked while service unreachable");

        // WS reconnect or local update (service_unreachable: None) must NOT unlock
        let mut u_ws=Update::blank();
        u_ws.command_done=false;u_ws.op_session_gen=Some(gen);
        u_ws.online=true;u_ws.authenticated=true;u_ws.ws_live=true;
        u_ws.service_unreachable=None;
        tx_upd.send(u_ws).unwrap();
        d.updates();
        assert!(!d.service_ready(),"WS alone must NOT unlock");

        // Stale session_gen recovery update must be ignored
        d.cmd_queue.on_session_change();
        let new_gen=d.cmd_queue.session_gen();
        let mut u_stale=Update::blank();
        u_stale.command_done=false;u_stale.op_session_gen=Some(gen);
        u_stale.online=true;u_stale.authenticated=true;u_stale.sync_ok=Some(true);
        u_stale.service_unreachable=Some(false);
        tx_upd.send(u_stale).unwrap();
        d.updates();
        assert!(!d.service_ready(),"stale recovery must be ignored");

        // Matching session_gen sync OK recovers
        let mut u_rec=Update::blank();
        u_rec.command_done=false;u_rec.op_session_gen=Some(new_gen);
        u_rec.online=true;u_rec.authenticated=true;u_rec.sync_ok=Some(true);
        u_rec.service_unreachable=Some(false);
        u_rec.rows=Some(vec![row]);
        tx_upd.send(u_rec).unwrap();
        d.updates();
        assert!(d.service_ready(),"fresh sync OK on current session recovers");

        // Non-fault sync_ok=false (e.g. 409/validation) does NOT force service_unreachable
        let mut u_409=Update::blank();
        u_409.command_done=false;u_409.op_session_gen=Some(new_gen);
        u_409.online=true;u_409.authenticated=true;u_409.sync_ok=Some(false);
        u_409.service_unreachable=None;
        tx_upd.send(u_409).unwrap();
        d.updates();
        assert!(d.service_ready()&&d.sync_degraded,"409/non-fault must not lock whole Manager offline");
    }

    #[test]
    fn pack6_g1_toolbar_order_right_align_and_narrow_wrap(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let mut d=Dashboard::fixture();
        d.page=Page::Pda;
        // Wide desktop (1920x1040 reference): single row, left group order, right group flush right in exact L->R order
        let wide=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1920.0,1040.0));
        let _=ctx.run(egui::RawInput{screen_rect:Some(wide),..Default::default()},|ctx|{d.render(ctx);});
        let _=ctx.run(egui::RawInput{screen_rect:Some(wide),..Default::default()},|ctx|{d.render(ctx);});
        let left=[d.test_rects["tb:co_mnv"],d.test_rects["tb:selected"],d.test_rects["tb:auto_size"]];
        let right=[d.test_rects["tb:clear"],d.test_rects["tb:lock"],d.test_rects["tb:notice"],d.test_rects["tb:exit_mnv"],d.test_rects["tb:otp"],d.test_rects["tb:ops"]];
        for w in left.windows(2){assert!(w[0].right()<=w[1].left()+1.0,"left toolbar order broken");}
        for w in right.windows(2){assert!(w[0].right()<=w[1].left()+1.0,"right toolbar L->R order broken");}
        assert!(left[2].right()<right[0].left(),"left and right toolbar groups must not overlap on wide desktop");
        assert!((left[0].center().y-right[0].center().y).abs()<4.0,"wide desktop toolbar should stay on one row");

        // Narrow desktop: right group wraps cleanly onto second row, still L->R order, no overlap with table header
        let narrow=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1024.0,768.0));
        let _=ctx.run(egui::RawInput{screen_rect:Some(narrow),..Default::default()},|ctx|{d.render(ctx);});
        let _=ctx.run(egui::RawInput{screen_rect:Some(narrow),..Default::default()},|ctx|{d.render(ctx);});
        let left_n=[d.test_rects["tb:co_mnv"],d.test_rects["tb:selected"],d.test_rects["tb:auto_size"]];
        let right_n=[d.test_rects["tb:clear"],d.test_rects["tb:lock"],d.test_rects["tb:notice"],d.test_rects["tb:exit_mnv"],d.test_rects["tb:otp"],d.test_rects["tb:ops"]];
        for w in right_n.windows(2){assert!(w[0].right()<=w[1].left()+1.0,"wrapped right toolbar L->R order broken");}
        let hdr=d.test_rects["pda:header"];
        assert!(right_n[0].bottom()<=hdr.top()+1.0,"wrapped toolbar must not cover table header");
        assert!(left_n[0].center().y<right_n[0].center().y,"narrow desktop toolbar should wrap right group to row 2");
    }

    #[test]
    fn pack6_g1_locate_confirm_cancel_esc_pending_stop_and_target_recheck(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let (tx_cmd,rx_cmd)=mpsc::channel();
        let (tx_upd,rx_upd)=mpsc::channel();
        let mut d=Dashboard::empty();
        d.tx=Some(tx_cmd);d.rx=Some(rx_upd);
        d.authenticated=true;d.online=true;d.user="tamnv2".into();d.page=Page::Pda;
        let gen=d.cmd_queue.session_gen();
        d.stats=Some(serde_json::json!({"locate_v1":true}));
        let dk_a=format!("{:064x}",301);
        let dk_p=format!("{:064x}",302);
        let dk_off=format!("{:064x}",303);
        let make_rows=|a_status:&str|vec![
            serde_json::json!({"device_key":dk_a,"serial":"LOC-A","launcher_version":"0.4.19","online":true,"locate_supported":true,"locate_status":a_status}),
            serde_json::json!({"device_key":dk_p,"serial":"LOC-P","launcher_version":"0.4.19","online":true,"locate_supported":true,"locate_status":"PENDING_DELIVERY"}),
            serde_json::json!({"device_key":dk_off,"serial":"LOC-OFF","launcher_version":"0.4.19","online":false,"locate_supported":true,"locate_status":"IDLE"}),
        ];
        d.rows=make_rows("IDLE");
        d.selected.insert(dk_off.clone());
        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let frame=|d:&mut Dashboard,events:Vec<egui::Event>|{
            let _=ctx.run(egui::RawInput{screen_rect:Some(screen),events,..Default::default()},|ctx|{d.render(ctx);});
        };
        let click=|d:&mut Dashboard,pos:egui::Pos2|{
            frame(d,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}]);
            frame(d,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}]);
            frame(d,vec![]);
        };

        // 1. Esc cancels Locate confirm with 0 commands and preserves selection
        frame(&mut d,vec![]);
        let pos_a=d.test_rects["row_act:LOC-A:locate"].center();
        click(&mut d,pos_a);
        assert!(d.locate_confirm.is_some());
        assert!(d.selected.contains(&dk_off));
        assert!(!d.open_lock_unlock_for_rows(&[&d.rows[0].clone()],now()),"must not stack another modal");
        frame(&mut d,vec![egui::Event::Key{key:egui::Key::Escape,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}]);
        assert!(d.locate_confirm.is_none());
        assert!(rx_cmd.try_recv().is_err());

        // 2. Cancel button closes with 0 commands
        click(&mut d,pos_a);
        assert!(d.locate_confirm.is_some());
        let pos_cancel=d.test_rects["locate:cancel"].center();
        click(&mut d,pos_cancel);
        assert!(d.locate_confirm.is_none());
        assert!(rx_cmd.try_recv().is_err());

        // 3. Two consecutive updates IDLE -> RINGING -> IDLE before render: app auto-cancels and NEVER resurrects modal
        click(&mut d,pos_a);
        assert!(d.locate_confirm.is_some());
        let mut u_ring=Update::blank();
        u_ring.command_done=false;u_ring.op_session_gen=Some(gen);
        u_ring.online=true;u_ring.authenticated=true;u_ring.snapshot_seq=2;
        u_ring.rows=Some(make_rows("RINGING"));
        let mut u_idle=Update::blank();
        u_idle.command_done=false;u_idle.op_session_gen=Some(gen);
        u_idle.online=true;u_idle.authenticated=true;u_idle.snapshot_seq=3;
        u_idle.rows=Some(make_rows("IDLE"));
        tx_upd.send(u_ring).unwrap();
        tx_upd.send(u_idle).unwrap();
        d.updates();
        assert!(d.locate_confirm.is_none(),"RINGING transition must permanently cancel open confirm even if IDLE arrives before render");
        frame(&mut d,vec![]);
        assert!(d.locate_confirm.is_none(),"cancelled modal must not resurrect on render");
        assert!(rx_cmd.try_recv().is_err(),"must emit 0 Start/Stop commands");

        // Stale snapshot (seq < last_snapshot_seq) and sort/filter do NOT cancel a newly opened modal
        d.device_sort=(0,false);
        frame(&mut d,vec![]);
        let pos_a=d.test_rects["row_act:LOC-A:locate"].center();
        click(&mut d,pos_a);
        assert!(d.locate_confirm.is_some());
        let mut u_stale=Update::blank();
        u_stale.command_done=false;u_stale.op_session_gen=Some(gen);
        u_stale.online=true;u_stale.authenticated=true;u_stale.snapshot_seq=1;
        u_stale.rows=Some(make_rows("RINGING"));
        tx_upd.send(u_stale).unwrap();
        d.updates();
        assert!(d.locate_confirm.is_some(),"stale snapshot must be ignored");

        // Fresh reopen and confirm sends exactly one LocateStart for dk_a
        frame(&mut d,vec![]);
        let pos_ok=d.test_rects["locate:confirm"].center();
        click(&mut d,pos_ok);
        assert!(d.locate_confirm.is_none());
        let mut start_cmds=Vec::new();
        while let Ok(mut c)=rx_cmd.try_recv(){
            loop{c=match c{Cmd::Tracked{cmd,..}=>*cmd,Cmd::Guarded(_,cmd)=>*cmd,other=>{start_cmds.push(other);break;}}}
        }
        assert_eq!(start_cmds.len(),1);
        assert!(matches!(&start_cmds[0],Cmd::LocateStart(k) if k==&vec![dk_a.clone()]));
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
            d.busy=false;
        }

        // 4. Click outside modal closes it with 0 commands
        frame(&mut d,vec![]);
        let pos_a=d.test_rects["row_act:LOC-A:locate"].center();
        click(&mut d,pos_a);
        assert!(d.locate_confirm.is_some());
        frame(&mut d,vec![]);
        click(&mut d,egui::pos2(10.0,10.0));
        assert!(d.locate_confirm.is_none(),"clicking outside Locate modal must close it");
        assert!(rx_cmd.try_recv().is_err());

        // 5. Session change closes modal
        click(&mut d,pos_a);
        assert!(d.locate_confirm.is_some());
        d.cmd_queue.on_session_change();
        frame(&mut d,vec![]);
        assert!(d.locate_confirm.is_none());

        // 6. PENDING_DELIVERY cancels immediately without modal
        let pos_p=d.test_rects["row_act:LOC-P:locate"].center();
        click(&mut d,pos_p);
        assert!(d.locate_confirm.is_none(),"PENDING_DELIVERY must not open confirm modal");
        let mut got_stop=false;
        while let Ok(mut c)=rx_cmd.try_recv(){
            loop{c=match c{Cmd::Tracked{cmd,..}=>*cmd,Cmd::Guarded(_,cmd)=>*cmd,other=>{if matches!(&other,Cmd::LocateStop(k) if k==&vec![dk_p.clone()]){got_stop=true;}break;}}}
        }
        assert!(got_stop,"expected immediate LocateStop(dk_p)");

        // 7. Manager online + target PDA offline keeps existing Locate policy (enabled)
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            let _=d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
            d.busy=false;
        }
        frame(&mut d,vec![]);
        let pos_off=d.test_rects["row_act:LOC-OFF:locate"].center();
        click(&mut d,pos_off);
        assert!(d.locate_confirm.as_ref().is_some_and(|s|s.device_key==dk_off),"target PDA offline stays allowed when Manager is online");
    }

    #[test]
    fn pack6_g1b_01_auth_notice_asset_offline_disabled_and_no_consume(){
        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let (tx_cmd,rx_cmd)=mpsc::channel();
        let (_tx_upd,rx_upd)=mpsc::channel();
        let mut d=Dashboard::empty();
        d.tx=Some(tx_cmd);d.rx=Some(rx_upd);
        d.authenticated=true;d.online=true;d.service_unreachable=true;d.user="tamnv2".into();d.page=Page::Pda;
        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1600.0,900.0));
        let frame=|d:&mut Dashboard,events:Vec<egui::Event>|{
            let _=ctx.run(egui::RawInput{screen_rect:Some(screen),events,..Default::default()},|ctx|{d.render(ctx);});
        };
        let click=|d:&mut Dashboard,pos:egui::Pos2|{
            frame(d,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}]);
            frame(d,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}]);
            frame(d,vec![]);
        };

        let click_rect=|d:&mut Dashboard,key:&str|{
            let p=d.test_rects.get(key).unwrap_or_else(||panic!("missing test rect {key}")).center();
            click(d,p);
        };

        // 1. Auth card link buttons disabled when online=true && service_unreachable=true
        frame(&mut d,vec![]);
        click_rect(&mut d,"auth:link_login");
        assert!(d.auth_open.is_none(),"auth:link_login must stay disabled when service_unreachable");
        click_rect(&mut d,"auth:link_otp");
        assert!(d.auth_open.is_none(),"auth:link_otp must stay disabled when service_unreachable");

        // 2. Open authenticator_dialog (proof state) while service_unreachable -> disabled + proof NOT consumed
        d.auth_open=Some(true);
        d.auth_proof="secret-pw".into();
        frame(&mut d,vec![]);
        click_rect(&mut d,"auth_dlg:request_code");
        click_rect(&mut d,"auth_dlg:begin_qr");
        assert!(rx_cmd.try_recv().is_err());
        assert_eq!(d.auth_open,Some(true));
        assert_eq!(d.auth_proof,"secret-pw","proof must NOT be consumed when send is blocked");

        // Confirm state: seed & code preserved when blocked
        d.auth_seed=Some((true,Zeroizing::new([7u8;32])));
        d.auth_code="123456".into();
        frame(&mut d,vec![]);
        click_rect(&mut d,"auth_dlg:confirm");
        assert!(rx_cmd.try_recv().is_err());
        assert!(d.auth_seed.is_some(),"seed must NOT be wiped when send is blocked");
        assert_eq!(d.auth_code,"123456","code must NOT be consumed when send is blocked");

        // Recovery re-enables confirm without auto-sending
        d.service_unreachable=false;
        frame(&mut d,vec![]);
        assert!(rx_cmd.try_recv().is_err(),"recovery must NOT auto-resend");
        d.auth_open=None;d.auth_seed=None;d.auth_proof.zeroize();d.auth_code.zeroize();

        // 3. Notice tab 1: scope/refresh/load/retry/load_more disabled while service_unreachable; cache & req_id preserved
        d.service_unreachable=true;
        d.notice_open=true;
        d.notice_session_gen=d.cmd_queue.session_gen();
        d.notice_tab=1;
        d.notice_list_scope="active".into();
        d.notice_list_req_id=9;
        d.notice_list_state=NoticeListState::Loaded;
        d.notice_list_has_more=true;
        d.notice_list=vec![serde_json::json!({"message_id":"m1","actor":"tamnv2","text":"cached","ttl_minutes":30,"summary":{"total":1},"targets":[]})];
        d.notice_revoke_id="m1".into();
        d.notice_revoke_reason="keep-me".into();
        assert!(!d.request_notice_list("history",0));
        assert_eq!(d.notice_list_scope,"active");
        assert_eq!(d.notice_list_req_id,9);
        assert_eq!(d.notice_list_state,NoticeListState::Loaded);
        assert!(!d.notice_list_loading_more);
        assert_eq!(d.notice_revoke_reason,"keep-me");
        frame(&mut d,vec![]);
        for k in ["notice:scope_active","notice:scope_history","notice:refresh_list","notice:load_more"]{
            click_rect(&mut d,k);
        }
        assert!(rx_cmd.try_recv().is_err(),"notice tab 1 buttons must emit 0 cmds when offline");
        assert_eq!(d.notice_list.len(),1,"cached notice list stays viewable");
        d.notice_list_state=NoticeListState::Unloaded;
        frame(&mut d,vec![]);
        click_rect(&mut d,"notice:load_list");
        assert!(rx_cmd.try_recv().is_err());
        d.notice_list_state=NoticeListState::Error("old".into());
        frame(&mut d,vec![]);
        click_rect(&mut d,"notice:retry_list");
        assert!(rx_cmd.try_recv().is_err());
        d.notice_open=false;

        // 4. Asset update dialog: batch save/retry/manual reload disabled when offline; enrolled RefreshState reload stays enabled
        let row_m=serde_json::json!({"serial":"MAN-1","manual_asset_only":true,"asset_revision":1,"asset_state":"AVAILABLE","exterior":"GOOD"});
        let mut dlg_save=AssetUpdateDialogState::from_rows(&[&row_m,&serde_json::json!({"serial":"MAN-2","manual_asset_only":true,"asset_revision":1,"asset_state":"AVAILABLE","exterior":"GOOD"})]).unwrap();
        dlg_save.batch_asset_state=Some(v2_contract::AssetState::DamagedAtDc);
        d.open_asset_dialog(dlg_save);
        frame(&mut d,vec![]);
        click_rect(&mut d,"asset:batch_save");
        assert!(rx_cmd.try_recv().is_err(),"batch save must stay disabled when offline");

        let t1=AssetBatchTarget{
            device_key:None,serial:"MAN-1".into(),is_manual:true,
            request:v2_contract::AssetUpdateRequest{
                device_key:None,serial:Some("MAN-1".into()),request_id:"r1".into(),expected_asset_revision:1,
                asset_state:Some(v2_contract::AssetState::DamagedAtDc),exterior:None,physical_state:None,
                employee_code:None,expected_loan_session_id:None,expected_revision:None,review_required:None,
                expected_manual_only:Some(true),allow_loan_recall:Some(false),
            },
        };
        let t2=AssetBatchTarget{
            device_key:None,serial:"MAN-2".into(),is_manual:true,
            request:v2_contract::AssetUpdateRequest{
                device_key:None,serial:Some("MAN-2".into()),request_id:"r2".into(),expected_asset_revision:1,
                asset_state:Some(v2_contract::AssetState::DamagedAtDc),exterior:None,physical_state:None,
                employee_code:None,expected_loan_session_id:None,expected_revision:None,review_required:None,
                expected_manual_only:Some(true),allow_loan_recall:Some(false),
            },
        };
        let mut dlg=AssetUpdateDialogState::from_rows(&[&row_m,&serde_json::json!({"serial":"MAN-2","manual_asset_only":true,"asset_revision":1,"asset_state":"AVAILABLE","exterior":"GOOD"})]).unwrap();
        dlg.batch_asset_state=Some(v2_contract::AssetState::DamagedAtDc);
        dlg.batch_report=Some(AssetBatchReport{
            results:vec![
                AssetBatchItemResult{target:t1,outcome:AssetBatchItemOutcome::Conflict,message:"conflict".into(),new_revision:None},
                AssetBatchItemResult{target:t2,outcome:AssetBatchItemOutcome::Failed,message:"failed".into(),new_revision:None},
            ],
            refresh_failed:false,
        });
        d.open_asset_dialog(dlg);
        frame(&mut d,vec![]);
        click_rect(&mut d,"asset:batch_retry");
        click_rect(&mut d,"asset:batch_reload");
        assert!(rx_cmd.try_recv().is_err(),"batch retry and manual reload must stay disabled when offline");
        assert!(d.asset_update_dialog.as_ref().is_some_and(|x|x.batch_report.is_some()&&!x.awaiting_reload),"dialog, report, awaiting_reload preserved");

        // Recovery on batch retry/reload: re-enables without auto-sending
        d.service_unreachable=false;
        frame(&mut d,vec![]);
        assert!(rx_cmd.try_recv().is_err());

        // Single enrolled conflict reload stays enabled when service_unreachable (uses RefreshState recovery path)
        d.service_unreachable=true;
        let dk_e=format!("{:064x}",401);
        let row_e=serde_json::json!({"device_key":dk_e,"serial":"ENR-1","asset_revision":1,"asset_state":"AVAILABLE","exterior":"GOOD"});
        let mut s_dlg=AssetUpdateDialogState::from_row(&row_e);
        s_dlg.conflict_message=Some("CAS conflict".into());
        d.open_asset_dialog(s_dlg);
        frame(&mut d,vec![]);
        click_rect(&mut d,"asset:single_reload");
        assert!(matches!(rx_cmd.try_recv(),Ok(Cmd::Tracked{cmd,..}) if matches!(*cmd,Cmd::RefreshState)),"enrolled conflict reload uses RefreshState recovery");
        assert!(d.asset_update_dialog.as_ref().is_some_and(|x|x.awaiting_reload));
    }

    #[test]
    fn pack6_g4_shift_column_groups_retry_stale_modal_permission_and_notice_display(){
        let dk1=format!("{:064x}",11);
        let dk2=format!("{:064x}",12);
        let dk_extra=format!("{:064x}",13);

        // 1. Shift column distinguishes assigned, pending verification, pending selection, idle, unsupported
        let row_assigned=serde_json::json!({"device_key":dk1,"serial":"S1","session":"sess-1","shift_status":"ASSIGNED","shift_code":"CA_1","shift_label":"Ca 1","shift_business_date":"2026-12-28","shift_revision":2,"shift_time_verified":true});
        let row_verify=serde_json::json!({"device_key":dk2,"serial":"S2","session":"offline:99","shift_status":"PENDING_SHIFT_VERIFICATION","shift_status_label":"Chờ xác minh Ca","shift_business_date":serde_json::Value::Null,"shift_time_verified":false});
        let row_sel=serde_json::json!({"device_key":dk_extra,"serial":"S3","session":"sess-3","shift_status":"PENDING_SELECTION","shift_business_date":"2026-12-28","shift_can_select":true});
        let row_idle=serde_json::json!({"device_key":format!("{:064x}",14),"serial":"S4","session":""});
        assert_eq!(model::shift_column_display(&row_assigned,true).label,"Ca 1");
        assert_eq!(model::shift_column_display(&row_assigned,false).tone,model::ShiftTone::Unsupported);
        assert_eq!(model::shift_column_display(&row_verify,true).label,"Chờ xác minh");
        assert_eq!(model::shift_column_display(&row_sel,true).label,"Chờ chọn");
        assert_eq!(model::shift_column_display(&row_idle,true).label,"—");

        // 2. Strict preview-pinned groups[] builder preserves extra_device_keys, expected_shift_revision=0, resolve_device_keys
        let preview_groups=vec![serde_json::json!({
            "employee_code":"00123",
            "business_date":"2026-12-28",
            "current_shift_revision":0,
            "all_device_keys":[dk1,dk2,dk_extra],
            "all_sessions":{
                dk1.clone():"sess-1",
                dk2.clone():"offline:99",
                dk_extra.clone():"sess-extra"
            },
            "unresolved_device_keys":[dk2]
        })];
        let built=model::build_shift_change_groups(&preview_groups).expect("valid shift groups");
        assert_eq!(built.len(),1);
        assert_eq!(built[0]["employee_code"],"00123");
        assert_eq!(built[0]["expected_shift_revision"],0);
        assert_eq!(built[0]["expected_device_keys"].as_array().unwrap().len(),3);
        assert_eq!(built[0]["expected_sessions"].as_object().unwrap().len(),3);
        assert_eq!(built[0]["resolve_device_keys"],serde_json::json!([dk2]));
        assert!(model::build_shift_change_groups(&[serde_json::json!({"employee_code":"00123","business_date":"bad","current_shift_revision":0})]).is_err());

        // 3. Stale preview callback NEVER reopens cancelled modal; uncertain error keeps retry idempotency key
        let mut d=Dashboard::empty();
        let (tx,rx)=mpsc::channel();
        d.tx=Some(tx);
        d.online=true;d.authenticated=true;d.user="admin".into();
        d.stats=Some(serde_json::json!({"shift_v1":true}));
        d.rows=vec![row_assigned.clone(),row_verify.clone()];
        assert!(d.open_shift_change_for_rows(&[&row_assigned]));
        let req_id=d.shift_change_dialog.as_ref().unwrap().req_id;
        let sess_gen=d.cmd_queue.session_gen();
        assert!(matches!(rx.try_recv(),Ok(Cmd::Tracked{cmd,..}) if matches!(*cmd,Cmd::ShiftPreview{..})));
        // Close modal and deliver late callback -> must stay closed
        d.shift_change_dialog=None;
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id,resolve_business_date:None,result:Ok(serde_json::json!({"groups":[]}))},Some(sess_gen)));
        assert!(d.shift_change_dialog.is_none());

        // Reopen and simulate uncertain submit error -> keeps idempotency_key
        assert!(d.open_shift_change_for_rows(&[&row_assigned]));
        let dlg=d.shift_change_dialog.as_mut().unwrap();
        let r2=dlg.req_id;
        dlg.idempotency_key="idem-keep-1".into();
        dlg.submitting=true;
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:r2,idempotency_key:"idem-keep-1".into(),result:Err("timeout".into()),uncertain:true},Some(sess_gen)));
        let dlg_after=d.shift_change_dialog.as_ref().unwrap();
        assert!(dlg_after.submit_uncertain);
        assert_eq!(dlg_after.idempotency_key,"idem-keep-1");

        // Manager offline disables shift change capability
        let offline_caps=model::compute_selection_capabilities(&[&row_assigned],false,true,false,false,0);
        assert!(!offline_caps.can_shift_change);
        let online_caps=model::compute_selection_capabilities(&[&row_assigned],true,true,false,false,0);
        assert!(online_caps.can_shift_change);

        // 4. Permission report distinguishes unreported vs missing grantable vs OS/HW
        let unrep=serde_json::json!({"permission_report":{"reported":false}});
        assert!(!model::permission_report_summary(&unrep).reported);
        assert!(model::permission_report_summary(&unrep).headline.contains("Chưa báo cáo"));
        let rep=serde_json::json!({"permission_report":{
            "reported":true,"mode":"DEVICE_OWNER","missing_badge_count":1,
            "items":[
                {"key":"overlay","category":"SPECIAL_ACCESS","granted":false,"badge":true,"reason":"overlay_permission_missing"},
                {"key":"battery_saver","category":"OS_OR_ROM_LIMITED","granted":true,"badge":false,"reason":"os_restricted_write_secure_settings"}
            ],
            "exceptions":{"ringer":"VIBRATE","volumes":{"RING":5},"toggles":{"BLUETOOTH":true}}
        }});
        let ps=model::permission_report_summary(&rep);
        assert!(ps.reported);
        assert_eq!(ps.mode_label,"Device Owner");
        assert_eq!(ps.grantable_missing.len(),1);
        assert_eq!(ps.os_or_hw_limits.len(),1);
        assert!(ps.exceptions_summary.contains("VIBRATE"));
        assert!(ps.exceptions_summary.contains("BLUETOOTH=BẬT"));

        // 5. All 9 G3C notice display_status enums map cleanly
        for st in ["QUEUED_UNSENT","DELIVERED_UNREPORTED","DEFERRED_BLOCKED","FALLBACK_NOTIFIED","DISPLAYED","DISMISSED","REVOKED_PENDING","REVOKED_CONFIRMED","EXPIRED"]{
            assert_ne!(model::notice_display_status_label(st),"Chưa rõ trạng thái","unmapped status {st}");
        }
    }

    fn unwrap_cmd(mut c:Cmd)->Cmd{
        loop{
            c=match c{
                Cmd::Tracked{cmd,..}=>*cmd,
                Cmd::Guarded(_,cmd)=>*cmd,
                other=>return other,
            };
        }
    }
    fn setup_g4b_dashboard(rows:Vec<Value>)->(Dashboard,mpsc::Receiver<Cmd>){
        let mut d=Dashboard::empty();
        let (tx,rx)=mpsc::channel();
        d.tx=Some(tx);
        d.online=true;d.authenticated=true;d.user="admin".into();
        d.stats=Some(serde_json::json!({"shift_v1":true}));
        d.rows=rows;
        (d,rx)
    }
    fn finish_in_flight(d:&mut Dashboard){
        if let Some(op)=d.cmd_queue.in_flight().cloned(){
            d.cmd_queue.complete(op.id,op.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"ok",false);
        }
        d.pump_queue();
    }
    fn g4b_frame(ctx:&egui::Context,d:&mut Dashboard){
        for _ in 0..2{
            let input=egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1600.0,900.0))),..Default::default()};
            let _=ctx.run(input,|ctx|d.render(ctx));
        }
    }
    fn g4b_click(ctx:&egui::Context,d:&mut Dashboard,key:&str){
        let pos=d.test_rects.get(key).unwrap_or_else(||panic!("missing rect {key}")).center();
        for pressed in [true,false]{
            let input=egui::RawInput{
                screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1600.0,900.0))),
                events:vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed,modifiers:egui::Modifiers::NONE},
                ],
                ..Default::default()
            };
            let _=ctx.run(input,|ctx|d.render(ctx));
        }
        let input=egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1600.0,900.0))),..Default::default()};
        let _=ctx.run(input,|ctx|d.render(ctx));
    }

    #[test]
    fn pack6_g4b_01_partial_result_retry_keeps_only_skipped_group_b_across_error_and_stale_callback(){
        let dk_a=format!("{:064x}",101);
        let dk_b=format!("{:064x}",102);
        let dk_b_extra=format!("{:064x}",104);
        let dk_c=format!("{:064x}",103);
        let row_a=serde_json::json!({"device_key":dk_a,"serial":"PDA-A","session":"s-a","employee":"001","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":1});
        let row_b=serde_json::json!({"device_key":dk_b,"serial":"PDA-B","session":"s-b","employee":"002","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":1});
        let row_c=serde_json::json!({"device_key":dk_c,"serial":"PDA-C","session":"s-c","employee":"003","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":1});
        let (mut d,rx)=setup_g4b_dashboard(vec![row_a.clone(),row_b.clone(),row_c.clone()]);
        let ctx=egui::Context::default();configure(&ctx);
        let sg=d.cmd_queue.session_gen();

        assert!(d.open_shift_change_for_rows(&[&row_a,&row_b,&row_c]));
        let req1=d.shift_change_dialog.as_ref().unwrap().req_id;
        assert!(matches!(unwrap_cmd(rx.try_recv().unwrap()),Cmd::ShiftPreview{req_id,device_keys,resolve_business_date:None} if req_id==req1 && device_keys==vec![dk_a.clone(),dk_b.clone(),dk_c.clone()]));
        finish_in_flight(&mut d);

        let initial_preview=serde_json::json!({
            "summary":{"affected_employee_count":3,"total_affected_device_count":4,"extra_affected_device_count":1,"unresolved_time_count":0,"skipped_count":0},
            "groups":[
                {"employee_code":"001","business_date":"2026-12-28","current_shift_revision":1,"selected_device_keys":[dk_a],"all_device_keys":[dk_a],"all_sessions":{dk_a.clone():"s-a"},"unresolved_device_keys":[]},
                {"employee_code":"002","business_date":"2026-12-28","current_shift_revision":1,"selected_device_keys":[dk_b],"extra_device_keys":[dk_b_extra],"all_device_keys":[dk_b,dk_b_extra],"all_sessions":{dk_b.clone():"s-b",dk_b_extra.clone():"s-bx"},"unresolved_device_keys":[]},
                {"employee_code":"003","business_date":"2026-12-28","current_shift_revision":1,"selected_device_keys":[dk_c],"all_device_keys":[dk_c],"all_sessions":{dk_c.clone():"s-c"},"unresolved_device_keys":[]}
            ],
            "unresolved_time_devices":[],"skipped":[]
        });
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req1,resolve_business_date:None,result:Ok(initial_preview)},Some(sg)));
        d.shift_change_dialog.as_mut().unwrap().target_shift="CA_2".into();
        let partial_res=serde_json::json!({
            "updated_groups":[{"employee_code":"001","business_date":"2026-12-28","previous_shift_code":"CA_1","new_shift_label":"Ca 2"}],
            "noop_groups":[{"employee_code":"003","business_date":"2026-12-28","shift_label":"Ca 2"}],
            "skipped_groups":[{"employee_code":"002","business_date":"2026-12-28","reason":"SHIFT_REVISION_CONFLICT"}]
        });
        d.shift_change_dialog.as_mut().unwrap().result=Some(partial_res);

        // Click "Xem trước lại nhóm bị bỏ qua" -> must request ONLY dk_b (not A, not C, not B_extra)
        g4b_frame(&ctx,&mut d);
        g4b_click(&ctx,&mut d,"shift:retry_skipped");
        let req2=d.shift_change_dialog.as_ref().unwrap().req_id;
        assert_ne!(req2,req1);
        match unwrap_cmd(rx.try_recv().expect("preview for skipped B")){
            Cmd::ShiftPreview{req_id,device_keys,resolve_business_date}=>{
                assert_eq!(req_id,req2);
                assert_eq!(device_keys,vec![dk_b.clone()]);
                assert_eq!(resolve_business_date,None);
            }
            other=>panic!("expected ShiftPreview for B"),
        }
        finish_in_flight(&mut d);

        // Preview B fails, table selection changes to A+C, late callback for req1 arrives -> ignored!
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req2,resolve_business_date:None,result:Err("network error".into())},Some(sg)));
        d.selected.clear();d.selected.insert(dk_a.clone());d.selected.insert(dk_c.clone());
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req1,resolve_business_date:None,result:Ok(serde_json::json!({"groups":[]}))},Some(sg)));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.preview_matches_active,"failed preview must block apply");
            assert_eq!(dlg.active_scope,vec![dk_b.clone()]);
            assert!(dlg.preview.is_none());
        }

        // Click retry preview -> must resend ONLY dk_b!
        g4b_frame(&ctx,&mut d);
        g4b_click(&ctx,&mut d,"shift:retry_preview");
        let req3=d.shift_change_dialog.as_ref().unwrap().req_id;
        match unwrap_cmd(rx.try_recv().expect("retry preview B")){
            Cmd::ShiftPreview{req_id,device_keys,resolve_business_date}=>{
                assert_eq!(req_id,req3);
                assert_eq!(device_keys,vec![dk_b.clone()]);
                assert_eq!(resolve_business_date,None);
            }
            other=>panic!("expected ShiftPreview retry for B"),
        }
        finish_in_flight(&mut d);

        // Fresh preview for B succeeds with extra device B_extra -> submit pins all_device_keys + all_sessions
        let b_preview=serde_json::json!({
            "summary":{"affected_employee_count":1,"total_affected_device_count":2,"extra_affected_device_count":1,"unresolved_time_count":0,"skipped_count":0},
            "groups":[{"employee_code":"002","business_date":"2026-12-28","current_shift_revision":0,"selected_device_keys":[dk_b],"extra_device_keys":[dk_b_extra],"all_device_keys":[dk_b,dk_b_extra],"all_sessions":{dk_b.clone():"s-b",dk_b_extra.clone():"s-bx"},"unresolved_device_keys":[]}],
            "unresolved_time_devices":[],"skipped":[]
        });
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req3,resolve_business_date:None,result:Ok(b_preview)},Some(sg)));
        d.shift_change_dialog.as_mut().unwrap().target_shift="CA_2".into();
        g4b_frame(&ctx,&mut d);
        g4b_click(&ctx,&mut d,"shift:apply_change");
        match unwrap_cmd(rx.try_recv().expect("shift change B")){
            Cmd::ShiftChange{groups,..}=>{
                assert_eq!(groups.len(),1);
                assert_eq!(groups[0]["employee_code"],"002");
                assert_eq!(groups[0]["expected_shift_revision"],0);
                assert_eq!(groups[0]["expected_device_keys"],serde_json::json!([dk_b,dk_b_extra]));
                assert_eq!(groups[0]["expected_sessions"].as_object().unwrap().len(),2);
            }
            other=>panic!("expected ShiftChange"),
        }
    }

    #[test]
    fn pack6_g4b_02_unresolved_subset_date_retry_preserves_date_and_rejects_unmatched_skipped(){
        let dk_u1=format!("{:064x}",201);
        let dk_u2=format!("{:064x}",202);
        let row_u1=serde_json::json!({"device_key":dk_u1,"serial":"U1","session":"offline:1","employee":"010","shift_status":"PENDING_SHIFT_VERIFICATION"});
        let row_u2=serde_json::json!({"device_key":dk_u2,"serial":"U2","session":"offline:2","employee":"011","shift_status":"PENDING_SHIFT_VERIFICATION"});
        let (mut d,rx)=setup_g4b_dashboard(vec![row_u1.clone(),row_u2.clone()]);
        let ctx=egui::Context::default();configure(&ctx);
        let sg=d.cmd_queue.session_gen();

        // Unmatched skipped group must return Err instead of falling back to full selected_keys
        let bad_prev=serde_json::json!({"groups":[{"employee_code":"010","business_date":"2026-12-27","selected_device_keys":[dk_u1]}]});
        let bad_res=serde_json::json!({"skipped_groups":[{"employee_code":"999","business_date":"2026-12-27","reason":"NO_ACTIVE_SESSION"}]});
        assert!(extract_skipped_retry_keys(&bad_prev,&bad_res).is_err());

        assert!(d.open_shift_change_for_rows(&[&row_u1,&row_u2]));
        let req_init=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().unwrap();
        finish_in_flight(&mut d);
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req_init,resolve_business_date:None,result:Err("initial fail".into())},Some(sg)));

        // Narrow to subset [dk_u1] with explicit date 2026-12-27
        assert!(d.dispatch_shift_preview(vec![dk_u1.clone()],Some("2026-12-27".into())));
        let req_sub=d.shift_change_dialog.as_ref().unwrap().req_id;
        match unwrap_cmd(rx.try_recv().unwrap()){
            Cmd::ShiftPreview{device_keys,resolve_business_date,..}=>{
                assert_eq!(device_keys,vec![dk_u1.clone()]);
                assert_eq!(resolve_business_date.as_deref(),Some("2026-12-27"));
            }
            other=>panic!("expected subset preview"),
        }
        finish_in_flight(&mut d);

        // Fail subset preview -> retry via UI must keep EXACTLY [dk_u1] and Some("2026-12-27")
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req_sub,resolve_business_date:Some("2026-12-27".into()),result:Err("timeout".into())},Some(sg)));
        g4b_frame(&ctx,&mut d);
        g4b_click(&ctx,&mut d,"shift:retry_preview");
        match unwrap_cmd(rx.try_recv().unwrap()){
            Cmd::ShiftPreview{device_keys,resolve_business_date,..}=>{
                assert_eq!(device_keys,vec![dk_u1.clone()]);
                assert_eq!(resolve_business_date.as_deref(),Some("2026-12-27"));
            }
            other=>panic!("expected exact subset+date retry"),
        }
        finish_in_flight(&mut d);

        // Close & reopen -> stale callback with wrong date rejected
        let req_stale=d.shift_change_dialog.as_ref().unwrap().req_id;
        d.shift_change_dialog=None;
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req_stale,resolve_business_date:Some("2026-12-27".into()),result:Ok(serde_json::json!({"groups":[]}))},Some(sg)));
        assert!(d.shift_change_dialog.is_none());

        assert!(d.open_shift_change_for_rows(&[&row_u2]));
        let req_new=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().unwrap();
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req_new,resolve_business_date:Some("2026-12-27".into()),result:Ok(serde_json::json!({"groups":[]}))},Some(sg)));
        assert!(!d.shift_change_dialog.as_ref().unwrap().preview_matches_active);
    }

    #[test]
    fn pack6_g4b_03_enqueue_reject_sync_and_queued_drop_clear_busy_without_stuck_state(){
        let dk=format!("{:064x}",301);
        let row=serde_json::json!({"device_key":dk,"serial":"PDA-Q","session":"sess-q","employee":"020","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":1});
        let (mut d,rx)=setup_g4b_dashboard(vec![row.clone()]);
        let sg=d.cmd_queue.session_gen();

        // A. Enqueue rejected (service_unreachable=true) on re-preview -> clears loading + shows error
        assert!(d.open_shift_change_for_rows(&[&row]));
        let req_init=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().unwrap();
        finish_in_flight(&mut d);
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req_init,resolve_business_date:None,result:Err("init err".into())},Some(sg)));
        d.service_unreachable=true;
        assert!(!d.dispatch_shift_preview(vec![dk.clone()],Some("2026-12-28".into())));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.loading);
            assert!(!dlg.preview_error.is_empty());
            assert_eq!(dlg.active_preview_req.resolve_business_date.as_deref(),Some("2026-12-28"));
        }
        assert!(rx.try_recv().is_err());

        // Recover -> preview succeeds
        d.service_unreachable=false;
        assert!(d.dispatch_shift_preview(vec![dk.clone()],None));
        let req_ok=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().unwrap();
        finish_in_flight(&mut d);
        let ok_prev=serde_json::json!({"groups":[{"employee_code":"020","business_date":"2026-12-28","current_shift_revision":1,"selected_device_keys":[dk],"all_device_keys":[dk],"all_sessions":{dk.clone():"sess-q"},"unresolved_device_keys":[]}]});
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req_ok,resolve_business_date:None,result:Ok(ok_prev)},Some(sg)));

        // B. Delayed drop in pump_queue (unrelated mutation in-flight -> enqueue ShiftChange behind it -> flip unreachable -> finish blocker)
        let other_target:BTreeSet<String>=[format!("{:064x}",999)].into_iter().collect();
        let blocker=d.cmd_queue.enqueue(supra_pda_manager_core::command_queue::OpKind::TargetMutation(other_target),"other").unwrap();
        assert!(d.cmd_queue.start_next().is_some());
        let groups=model::build_shift_change_groups(d.shift_change_dialog.as_ref().unwrap().preview.as_ref().unwrap()["groups"].as_array().unwrap()).unwrap();
        assert!(d.dispatch_shift_change("CA_2".into(),groups.clone(),"".into(),"idem-q-drop".into(),false));
        assert!(d.shift_change_dialog.as_ref().unwrap().submitting);
        d.service_unreachable=true;
        d.cmd_queue.complete(blocker.id,blocker.session_gen,supra_pda_manager_core::command_queue::OpState::Succeeded,"done",false);
        d.pump_queue();
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.submitting,"queued drop must clear submitting");
            assert!(!dlg.submit_error.is_empty());
            assert!(!dlg.submit_uncertain,"local drop before dispatch must NOT mark uncertain");
        }
        assert!(rx.try_recv().is_err());

        // C. Synchronous drop in pump_queue (worker channel closed) -> clears loading immediately
        d.service_unreachable=false;
        drop(rx);
        assert!(!d.dispatch_shift_preview(vec![dk],None));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.loading,"sync tx failure must clear loading");
            assert!(!dlg.preview_error.is_empty());
        }
    }

    #[test]
    fn pack6_g4b_04_uncertain_mutation_local_retry_reject_preserves_exact_payload_and_key(){
        let dk=format!("{:064x}",401);
        let row=serde_json::json!({"device_key":dk,"serial":"PDA-U","session":"sess-u","employee":"030","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":2});
        let (mut d,rx)=setup_g4b_dashboard(vec![row.clone()]);
        let sg=d.cmd_queue.session_gen();

        assert!(d.open_shift_change_for_rows(&[&row]));
        let req=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().unwrap();
        finish_in_flight(&mut d);
        let prev=serde_json::json!({"groups":[{"employee_code":"030","business_date":"2026-12-28","current_shift_revision":2,"selected_device_keys":[dk],"all_device_keys":[dk],"all_sessions":{dk.clone():"sess-u"},"unresolved_device_keys":[]}]});
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req,resolve_business_date:None,result:Ok(prev)},Some(sg)));
        let groups=model::build_shift_change_groups(d.shift_change_dialog.as_ref().unwrap().preview.as_ref().unwrap()["groups"].as_array().unwrap()).unwrap();

        // First submit goes out and returns uncertain transport error
        let idem="shift-idem-exact-401".to_owned();
        assert!(d.dispatch_shift_change("CA_HC".into(),groups.clone(),"Dieu chuyen".into(),idem.clone(),false));
        let _=rx.try_recv().unwrap();
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Err("timeout".into()),uncertain:true},Some(sg)));

        // Retry blocked locally while service_unreachable -> MUST keep uncertain, key, and payload!
        d.service_unreachable=true;
        assert!(!d.dispatch_shift_change("CA_HC".into(),groups.clone(),"Dieu chuyen".into(),idem.clone(),true));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.submitting);
            assert!(dlg.submit_uncertain,"local retry reject must preserve submit_uncertain");
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),"Dieu chuyen".into(),idem.clone())));
            assert!(!dlg.submit_error.is_empty());
        }
        assert!(rx.try_recv().is_err());

        // Service recovers -> retry sends EXACT same payload and idempotency key
        d.service_unreachable=false;
        assert!(d.dispatch_shift_change("CA_HC".into(),groups.clone(),"Dieu chuyen".into(),idem.clone(),true));
        match unwrap_cmd(rx.try_recv().expect("retry sent")){
            Cmd::ShiftChange{shift_code,groups:sent_groups,reason,idempotency_key,..}=>{
                assert_eq!(shift_code,"CA_HC");
                assert_eq!(sent_groups,groups);
                assert_eq!(reason,"Dieu chuyen");
                assert_eq!(idempotency_key,idem);
            }
            other=>panic!("expected exact ShiftChange retry"),
        }
    }

    #[test]
    fn pack7_3a_shift_calendar_initial_preview_date_change_invalidation_and_retry(){
        let (tx,rx)=mpsc::channel();
        let (_tx_u,rx_u)=mpsc::channel();
        let mut d=Dashboard::empty();
        d.tx=Some(tx);
        d.rx=Some(rx_u);
        d.authenticated=true;
        d.online=true;
        d.stats=Some(serde_json::json!({"shift_v1":true}));
        let dk_a=format!("{:064x}",11);
        let dk_b=format!("{:064x}",12);
        let rows=vec![
            serde_json::json!({"device_key":dk_a,"serial":"PDA-A","session":"s1"}),
            serde_json::json!({"device_key":dk_b,"serial":"PDA-B","session":"s2"}),
        ];
        d.rows=rows.clone();
        let row_refs:Vec<&Value>=rows.iter().collect();
        assert!(d.open_shift_change_for_rows(&row_refs));
        let sg=d.cmd_queue.session_gen();
        let expected_today=model::format_iso_date(model::vn_today());
        let req1=d.shift_change_dialog.as_ref().unwrap().req_id;
        assert_eq!(d.shift_change_dialog.as_ref().unwrap().resolve_date_input,expected_today);
        assert_eq!(d.shift_change_dialog.as_ref().unwrap().active_resolve_date,None);
        // Initial preview wire sends None
        match unwrap_cmd(rx.try_recv().expect("initial preview")){
            Cmd::ShiftPreview{req_id,device_keys,resolve_business_date}=>{
                assert_eq!(req_id,req1);
                assert_eq!(device_keys,vec![dk_a.clone(),dk_b.clone()]);
                assert_eq!(resolve_business_date,None);
            }
            _=>panic!("expected initial ShiftPreview with None date"),
        }
        finish_in_flight(&mut d);
        let prev1=serde_json::json!({
            "summary":{"affected_employee_count":1,"total_affected_device_count":1,"extra_affected_device_count":0,"unresolved_time_count":1,"skipped_count":0},
            "groups":[{
                "employee_code":"NV1","full_name":"A","business_date":"2026-12-28",
                "current_shift_code":"CA_1","current_shift_label":"Ca 1","current_shift_revision":1,
                "all_device_keys":[dk_a],"all_sessions":{dk_a.clone():"s1"}
            }],
            "unresolved_time_devices":[{"device_key":dk_b,"serial":"PDA-B","employee_code":"NV2","shift_status_label":"Chờ xác minh"}],
            "skipped":[]
        });
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req1,resolve_business_date:None,result:Ok(prev1)},Some(sg)));
        assert!(d.shift_change_dialog.as_ref().unwrap().preview_matches_active);

        // Changing date via calendar invalidates old preview and blocks dispatch_shift_change
        let picked=chrono::NaiveDate::from_ymd_opt(2026,12,27).unwrap();
        assert!(d.shift_change_dialog.as_mut().unwrap().select_resolve_date(picked));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert_eq!(dlg.resolve_date_input,"2026-12-27");
            assert!(!dlg.preview_matches_active,"changing date must invalidate old preview");
            assert!(dlg.date_changed_needs_preview);
        }
        assert!(!d.dispatch_shift_change("CA_2".into(),vec![],String::new(),"idem-blocked".into(),false));

        // Dispatch subset preview with picked ISO date
        assert!(d.dispatch_shift_preview(vec![dk_b.clone()],Some("2026-12-27".into())));
        let req2=d.shift_change_dialog.as_ref().unwrap().req_id;
        assert_ne!(req2,req1);
        match unwrap_cmd(rx.try_recv().expect("subset preview")){
            Cmd::ShiftPreview{req_id,device_keys,resolve_business_date}=>{
                assert_eq!(req_id,req2);
                assert_eq!(device_keys,vec![dk_b.clone()]);
                assert_eq!(resolve_business_date,Some("2026-12-27".into()));
            }
            _=>panic!("expected subset ShiftPreview with ISO date"),
        }
        // Stale response for req1 or mismatched date is rejected
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req1,resolve_business_date:None,result:Ok(serde_json::json!({"groups":[]}))},Some(sg)));
        finish_in_flight(&mut d);
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req2,resolve_business_date:Some("2026-12-28".into()),result:Ok(serde_json::json!({"groups":[]}))},Some(sg)));
        // Selected date persists through error and retry
        assert_eq!(d.shift_change_dialog.as_ref().unwrap().resolve_date_input,"2026-12-27");
        let retry_ctx=d.shift_change_dialog.as_ref().unwrap().active_preview_req.clone();
        assert_eq!(retry_ctx,ShiftPreviewContext{device_keys:vec![dk_b.clone()],resolve_business_date:Some("2026-12-27".into())});
        assert!(d.dispatch_shift_preview(retry_ctx.device_keys,retry_ctx.resolve_business_date));
        match unwrap_cmd(rx.try_recv().expect("retry subset preview")){
            Cmd::ShiftPreview{device_keys,resolve_business_date,..}=>{
                assert_eq!(device_keys,vec![dk_b]);
                assert_eq!(resolve_business_date,Some("2026-12-27".into()));
            }
            _=>panic!("expected exact subset+date retry"),
        }
    }

    #[test]
    fn pack7_4a_uncertain_blocks_date_scope_preview_and_keeps_exact_retry(){
        let dk_a=format!("{:064x}",421);
        let dk_b=format!("{:064x}",422);
        let row_a=serde_json::json!({"device_key":dk_a,"serial":"PDA-UA","session":"sess-ua","employee":"040","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":2});
        let row_b=serde_json::json!({"device_key":dk_b,"serial":"PDA-UB","session":"sess-ub","employee":"041","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":2});
        let (mut d,rx)=setup_g4b_dashboard(vec![row_a.clone(),row_b.clone()]);
        let sg=d.cmd_queue.session_gen();
        assert!(d.open_shift_change_for_rows(&[&row_a,&row_b]));
        let req=d.shift_change_dialog.as_ref().unwrap().req_id;
        assert_eq!(d.shift_change_dialog.as_ref().unwrap().resolve_date_input,model::format_iso_date(model::vn_today()));
        match unwrap_cmd(rx.try_recv().expect("initial preview")){
            Cmd::ShiftPreview{req_id,device_keys,resolve_business_date:None}=>{
                assert_eq!(req_id,req);
                assert_eq!(device_keys,vec![dk_a.clone(),dk_b.clone()]);
            }
            _=>panic!("expected initial ShiftPreview with None date"),
        }
        finish_in_flight(&mut d);
        let prev=serde_json::json!({
            "summary":{"affected_employee_count":2,"total_affected_device_count":2,"extra_affected_device_count":0,"unresolved_time_count":0,"skipped_count":0},
            "groups":[
                {"employee_code":"040","business_date":"2026-12-28","current_shift_revision":2,"selected_device_keys":[dk_a],"all_device_keys":[dk_a],"all_sessions":{dk_a.clone():"sess-ua"},"unresolved_device_keys":[]},
                {"employee_code":"041","business_date":"2026-12-28","current_shift_revision":2,"selected_device_keys":[dk_b],"all_device_keys":[dk_b],"all_sessions":{dk_b.clone():"sess-ub"},"unresolved_device_keys":[]}
            ],
            "unresolved_time_devices":[],
            "skipped":[]
        });
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req,resolve_business_date:None,result:Ok(prev)},Some(sg)));
        let groups=model::build_shift_change_groups(d.shift_change_dialog.as_ref().unwrap().preview.as_ref().unwrap()["groups"].as_array().unwrap()).unwrap();
        let idem="shift-idem-4a-421".to_owned();
        assert!(d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),idem.clone(),false));
        let _=rx.try_recv().expect("change sent");
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Err("timeout".into()),uncertain:true},Some(sg)));
        let saved_ctrl=d.shift_change_dialog.as_ref().unwrap().resolve_date_input.clone();
        let saved_active=d.shift_change_dialog.as_ref().unwrap().active_resolve_date.clone();
        let saved_scope=d.shift_change_dialog.as_ref().unwrap().active_scope.clone();
        let saved_preview=d.shift_change_dialog.as_ref().unwrap().preview.clone();
        d.shift_change_dialog.as_mut().unwrap().resolve_cal_open=true;
        let picked=chrono::NaiveDate::from_ymd_opt(2026,12,27).unwrap();
        assert!(!d.shift_change_dialog.as_mut().unwrap().select_resolve_date(picked));
        assert!(!d.shift_change_dialog.as_mut().unwrap().select_resolve_date(model::vn_today()));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert_eq!(dlg.resolve_date_input,saved_ctrl);
            assert_eq!(dlg.active_resolve_date,saved_active);
            assert_eq!(dlg.active_scope,saved_scope);
            assert!(!dlg.resolve_cal_open,"uncertain must close the calendar popup");
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
            assert_eq!(dlg.preview,saved_preview);
        }
        assert!(!d.dispatch_shift_preview(vec![dk_a.clone()],Some("2026-12-27".into())));
        assert!(!d.dispatch_shift_preview(vec![dk_a.clone()],None));
        assert!(rx.try_recv().is_err());
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert_eq!(dlg.req_id,req);
            assert_eq!(dlg.active_preview_req,ShiftPreviewContext{device_keys:vec![dk_a.clone(),dk_b.clone()],resolve_business_date:None});
            assert!(dlg.submit_uncertain);
        }
        assert!(!d.dispatch_shift_change("CA_2".into(),groups.clone(),String::new(),idem.clone(),false));
        assert!(!d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),"other-key".into(),false));
        assert!(rx.try_recv().is_err());
        assert!(!d.dispatch_shift_change("CA_2".into(),groups.clone(),String::new(),idem.clone(),true));
        assert!(!d.dispatch_shift_change("CA_HC".into(),vec![],String::new(),idem.clone(),true));
        assert!(!d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),"wrong-key".into(),true));
        assert!(rx.try_recv().is_err());
        assert!(d.shift_change_dialog.as_ref().unwrap().submit_uncertain);
        assert_eq!(d.shift_change_dialog.as_ref().unwrap().idempotency_key,idem);
        assert!(d.shift_change_dialog.as_ref().unwrap().pending_retry_payload.is_some());
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req,resolve_business_date:None,result:Ok(serde_json::json!({"groups":[]}))},Some(sg)));
        assert!(!d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req,resolve_business_date:None,result:Err("late".into())},Some(sg)));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(dlg.submit_uncertain);
            assert!(dlg.preview_matches_active);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        assert!(!d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:"stale-key".into(),result:Ok(serde_json::json!({})),uncertain:false},Some(sg)));
        assert!(!d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Ok(serde_json::json!({})),uncertain:false},Some(sg+1)));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        let saved_tx=d.tx.take();
        assert!(!d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),idem.clone(),true));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.submitting);
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
            assert!(!dlg.submit_error.is_empty());
        }
        assert!(rx.try_recv().is_err());
        d.tx=saved_tx;
        assert!(d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),idem.clone(),true));
        match unwrap_cmd(rx.try_recv().expect("exact retry")){
            Cmd::ShiftChange{shift_code,groups:sent_groups,reason,idempotency_key,..}=>{
                assert_eq!(shift_code,"CA_HC");
                assert_eq!(sent_groups,groups);
                assert_eq!(reason,"");
                assert_eq!(idempotency_key,idem);
            }
            _=>panic!("expected exact ShiftChange retry"),
        }
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Err("timeout-2".into()),uncertain:true},Some(sg)));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(dlg.submit_uncertain);
            assert!(!dlg.submitting);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        assert!(d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),idem.clone(),true));
        let _=rx.try_recv().expect("second retry");
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Ok(serde_json::json!({"updated_groups":[],"noop_groups":[],"skipped_groups":[]})),uncertain:false},Some(sg)));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.submit_uncertain);
            assert!(dlg.pending_retry_payload.is_none());
            assert!(dlg.result.is_some());
        }
        assert!(!d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),idem.clone(),true));
        assert!(rx.try_recv().is_err());
        // Definite rejection keeps current semantics: clears retry payload/key and needs a new preview
        d.shift_change_dialog=None;
        assert!(d.open_shift_change_for_rows(&[&row_a]));
        let req2=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().expect("second dialog preview");
        finish_in_flight(&mut d);
        let prev2=serde_json::json!({"summary":{"affected_employee_count":1,"total_affected_device_count":1,"extra_affected_device_count":0,"unresolved_time_count":0,"skipped_count":0},"groups":[{"employee_code":"040","business_date":"2026-12-28","current_shift_revision":2,"selected_device_keys":[dk_a],"all_device_keys":[dk_a],"all_sessions":{dk_a.clone():"sess-ua"},"unresolved_device_keys":[]}],"unresolved_time_devices":[],"skipped":[]});
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req2,resolve_business_date:None,result:Ok(prev2)},Some(sg)));
        let groups2=model::build_shift_change_groups(d.shift_change_dialog.as_ref().unwrap().preview.as_ref().unwrap()["groups"].as_array().unwrap()).unwrap();
        let idem2="shift-idem-4a-422".to_owned();
        assert!(d.dispatch_shift_change("CA_2".into(),groups2.clone(),String::new(),idem2.clone(),false));
        let _=rx.try_recv().expect("second change");
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req2,idempotency_key:idem2.clone(),result:Err("timeout".into()),uncertain:true},Some(sg)));
        assert!(d.dispatch_shift_change("CA_2".into(),groups2.clone(),String::new(),idem2.clone(),true));
        let _=rx.try_recv().expect("retry before definite rejection");
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req2,idempotency_key:idem2.clone(),result:Err("server rejected".into()),uncertain:false},Some(sg)));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.submit_uncertain);
            assert!(dlg.idempotency_key.is_empty());
            assert!(dlg.pending_retry_payload.is_none());
        }
        assert!(!d.dispatch_shift_change("CA_2".into(),groups2.clone(),String::new(),idem2.clone(),true));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn pack7_4a_ui_uncertain_locks_calendar_and_retries_exact_payload(){
        let dk=format!("{:064x}",431);
        let row=serde_json::json!({"device_key":dk,"serial":"PDA-UI","session":"sess-ui","employee":"050","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":2});
        let (mut d,rx)=setup_g4b_dashboard(vec![row.clone()]);
        let sg=d.cmd_queue.session_gen();
        let ctx=egui::Context::default();configure(&ctx);
        assert!(d.open_shift_change_for_rows(&[&row]));
        let req=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().expect("initial preview");
        finish_in_flight(&mut d);
        let prev=serde_json::json!({"summary":{"affected_employee_count":1,"total_affected_device_count":1,"extra_affected_device_count":0,"unresolved_time_count":1,"skipped_count":0},"groups":[{"employee_code":"050","business_date":"2026-12-28","current_shift_revision":2,"selected_device_keys":[dk],"all_device_keys":[dk],"all_sessions":{dk.clone():"sess-ui"},"unresolved_device_keys":[]}],"unresolved_time_devices":[{"device_key":dk,"serial":"PDA-UI","employee_code":"050","shift_status_label":"Chờ xác minh"}],"skipped":[]});
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req,resolve_business_date:None,result:Ok(prev)},Some(sg)));
        let groups=model::build_shift_change_groups(d.shift_change_dialog.as_ref().unwrap().preview.as_ref().unwrap()["groups"].as_array().unwrap()).unwrap();
        let idem="shift-idem-4a-ui".to_owned();
        g4b_frame(&ctx,&mut d);
        let date_rect=d.test_rects.get("shift:resolve_date_btn").copied().expect("date button rect");
        g4b_click(&ctx,&mut d,"shift:resolve_date_btn");
        assert!(d.shift_change_dialog.as_ref().unwrap().resolve_cal_open,"calendar opens normally before uncertain");
        assert!(d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),idem.clone(),false));
        let _=rx.try_recv().expect("change sent");
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Err("timeout".into()),uncertain:true},Some(sg)));
        let _date_rect=date_rect;
        d.test_rects.clear();
        g4b_frame(&ctx,&mut d);
        assert!(d.test_rects.contains_key("shift:retry_change"),"retry button must render while uncertain");
        assert!(!d.test_rects.contains_key("shift:apply_change"),"fresh apply must not render while uncertain");
        assert_eq!(d.shift_change_dialog.as_ref().unwrap().resolve_date_input,model::format_iso_date(model::vn_today()));
        let date_before=d.shift_change_dialog.as_ref().unwrap().resolve_date_input.clone();
        g4b_click(&ctx,&mut d,"shift:resolve_date_btn");
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(!dlg.resolve_cal_open,"disabled date button must not open the calendar");
            assert_eq!(dlg.resolve_date_input,date_before);
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.idempotency_key,idem);
        }
        assert!(rx.try_recv().is_err(),"no command from locked date button");
        g4b_click(&ctx,&mut d,"shift:retry_change");
        match unwrap_cmd(rx.try_recv().expect("UI retry sent")){
            Cmd::ShiftChange{shift_code,groups:sent_groups,reason,idempotency_key,..}=>{
                assert_eq!(shift_code,"CA_HC");
                assert_eq!(sent_groups,groups);
                assert_eq!(reason,"");
                assert_eq!(idempotency_key,idem);
            }
            _=>panic!("expected exact ShiftChange retry from UI"),
        }
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(dlg.submitting);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups,String::new(),idem.clone())));
        }
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem,result:Ok(serde_json::json!({"updated_groups":[],"noop_groups":[],"skipped_groups":[]})),uncertain:false},Some(sg)));
        g4b_frame(&ctx,&mut d);
        assert!(!d.shift_change_dialog.as_ref().unwrap().submit_uncertain);
    }
    #[test]
    fn pack7_4b2b_ui_uncertain_close_requires_confirmation_and_keeps_retry(){
        let dk=format!("{:064x}",461);
        let row=serde_json::json!({"device_key":dk,"serial":"PDA-CLOSE","session":"sess-close","employee":"060","shift_status":"ASSIGNED","shift_code":"CA_1","shift_business_date":"2026-12-28","shift_revision":2});
        let (mut d,rx)=setup_g4b_dashboard(vec![row.clone()]);
        let sg=d.cmd_queue.session_gen();
        let ctx=egui::Context::default();configure(&ctx);
        assert!(d.open_shift_change_for_rows(&[&row]));
        let req=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().expect("initial preview");
        finish_in_flight(&mut d);
        let prev=serde_json::json!({"summary":{"affected_employee_count":1,"total_affected_device_count":1,"extra_affected_device_count":0,"unresolved_time_count":0,"skipped_count":0},"groups":[{"employee_code":"060","business_date":"2026-12-28","current_shift_revision":2,"selected_device_keys":[dk],"all_device_keys":[dk],"all_sessions":{dk.clone():"sess-close"},"unresolved_device_keys":[]}],"unresolved_time_devices":[],"skipped":[]});
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req,resolve_business_date:None,result:Ok(prev)},Some(sg)));
        let groups=model::build_shift_change_groups(d.shift_change_dialog.as_ref().unwrap().preview.as_ref().unwrap()["groups"].as_array().unwrap()).unwrap();
        let idem="shift-idem-4b2b-close".to_owned();
        assert!(d.dispatch_shift_change("CA_HC".into(),groups.clone(),String::new(),idem.clone(),false));
        let _=rx.try_recv().expect("change sent");
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Err("timeout".into()),uncertain:true},Some(sg)));
        // First Đóng click: keep the dialog, exact payload and key; no command is sent.
        d.test_rects.clear();
        g4b_frame(&ctx,&mut d);
        g4b_click(&ctx,&mut d,"shift:close");
        {
            let dlg=d.shift_change_dialog.as_ref().expect("uncertain close must keep the dialog");
            assert!(dlg.confirm_discard_retry);
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        assert!(rx.try_recv().is_err(),"Đóng while uncertain must not send a command");
        d.test_rects.clear();
        g4b_frame(&ctx,&mut d);
        assert!(d.test_rects.contains_key("shift:discard_back"));
        assert!(d.test_rects.contains_key("shift:discard_confirm"));
        assert!(!d.test_rects.contains_key("shift:retry_change"),"confirm mode must block retry/apply controls");
        assert!(!d.test_rects.contains_key("shift:resolve_date_btn"));
        // Quay lại: only clears the confirmation, keeps payload/key, retry sends the exact request.
        g4b_click(&ctx,&mut d,"shift:discard_back");
        {
            let dlg=d.shift_change_dialog.as_ref().expect("Quay lại must keep the dialog");
            assert!(!dlg.confirm_discard_retry);
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        assert!(rx.try_recv().is_err(),"Quay lại must not send a command");
        d.test_rects.clear();
        g4b_frame(&ctx,&mut d);
        assert!(d.test_rects.contains_key("shift:retry_change"));
        g4b_click(&ctx,&mut d,"shift:retry_change");
        match unwrap_cmd(rx.try_recv().expect("exact retry from UI")){
            Cmd::ShiftChange{shift_code,groups:sent_groups,reason,idempotency_key,..}=>{
                assert_eq!(shift_code,"CA_HC");
                assert_eq!(sent_groups,groups);
                assert_eq!(reason,"");
                assert_eq!(idempotency_key,idem);
            }
            _=>panic!("expected exact ShiftChange retry"),
        }
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(dlg.submitting);
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        // Retry in flight: close must be refused without losing the pending exact retry.
        d.test_rects.clear();
        g4b_frame(&ctx,&mut d);
        g4b_click(&ctx,&mut d,"shift:close");
        {
            let dlg=d.shift_change_dialog.as_ref().expect("in-flight retry must not be closed away");
            assert!(dlg.submitting);
            assert!(!dlg.confirm_discard_retry);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        assert!(rx.try_recv().is_err());
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req,idempotency_key:idem.clone(),result:Err("timeout-again".into()),uncertain:true},Some(sg)));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(dlg.submit_uncertain);
            assert!(!dlg.submitting);
            assert!(!dlg.confirm_discard_retry);
        }
        // Title-bar X maps to open=false and the same production close helper; the X widget itself is not clicked here.
        assert!(!d.shift_change_dialog.as_mut().unwrap().request_close(false));
        {
            let dlg=d.shift_change_dialog.as_ref().unwrap();
            assert!(dlg.confirm_discard_retry);
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        assert!(rx.try_recv().is_err());
        // Repeated title-bar X while confirmation is open must keep the warning and exact retry state.
        for _ in 0..2{
            assert!(!d.shift_change_dialog.as_mut().unwrap().request_close(false));
            let dlg=d.shift_change_dialog.as_ref().expect("repeated X must keep the dialog");
            assert!(dlg.confirm_discard_retry);
            assert!(dlg.submit_uncertain);
            assert_eq!(dlg.idempotency_key,idem);
            assert_eq!(dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
            assert!(rx.try_recv().is_err());
        }
        // In-flight retry cannot be discarded even if explicit_discard=true.
        {
            let mut in_flight_dlg=d.shift_change_dialog.as_ref().unwrap().clone();
            in_flight_dlg.submitting=true;
            assert!(!in_flight_dlg.request_close(false));
            assert!(!in_flight_dlg.request_close(true));
            assert!(in_flight_dlg.confirm_discard_retry);
            assert!(in_flight_dlg.submit_uncertain);
            assert_eq!(in_flight_dlg.idempotency_key,idem);
            assert_eq!(in_flight_dlg.pending_retry_payload,Some(("CA_HC".into(),groups.clone(),String::new(),idem.clone())));
        }
        d.test_rects.clear();
        g4b_frame(&ctx,&mut d);
        assert!(d.test_rects.contains_key("shift:discard_back"));
        assert!(d.test_rects.contains_key("shift:discard_confirm"));
        // Vẫn đóng: allowed to discard, sends no command.
        g4b_click(&ctx,&mut d,"shift:discard_confirm");
        assert!(d.shift_change_dialog.is_none());
        assert!(rx.try_recv().is_err(),"Vẫn đóng must not send a command");
        // Normal close still closes in one step without a confirmation step.
        assert!(d.open_shift_change_for_rows(&[&row]));
        let _req2=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().expect("normal preview");
        finish_in_flight(&mut d);
        d.test_rects.clear();
        g4b_frame(&ctx,&mut d);
        assert!(d.test_rects.contains_key("shift:close"));
        g4b_click(&ctx,&mut d,"shift:close");
        assert!(d.shift_change_dialog.is_none(),"normal close must not require confirmation");
        assert!(rx.try_recv().is_err());
        // Mandatory cleanup on losing online must still discard even mid-confirmation.
        assert!(d.open_shift_change_for_rows(&[&row]));
        let req3=d.shift_change_dialog.as_ref().unwrap().req_id;
        let _=rx.try_recv().expect("cleanup preview");
        finish_in_flight(&mut d);
        let prev3=serde_json::json!({"summary":{"affected_employee_count":1,"total_affected_device_count":1,"extra_affected_device_count":0,"unresolved_time_count":0,"skipped_count":0},"groups":[{"employee_code":"060","business_date":"2026-12-28","current_shift_revision":2,"selected_device_keys":[dk],"all_device_keys":[dk],"all_sessions":{dk.clone():"sess-close"},"unresolved_device_keys":[]}],"unresolved_time_devices":[],"skipped":[]});
        assert!(d.apply_shift_preview_update(ShiftPreviewUpdate{req_id:req3,resolve_business_date:None,result:Ok(prev3)},Some(sg)));
        let groups3=model::build_shift_change_groups(d.shift_change_dialog.as_ref().unwrap().preview.as_ref().unwrap()["groups"].as_array().unwrap()).unwrap();
        let idem3="shift-idem-4b2b-cleanup".to_owned();
        assert!(d.dispatch_shift_change("CA_2".into(),groups3,String::new(),idem3.clone(),false));
        let _=rx.try_recv().expect("cleanup change");
        finish_in_flight(&mut d);
        assert!(d.apply_shift_change_update(ShiftChangeUpdate{req_id:req3,idempotency_key:idem3,result:Err("timeout-cleanup".into()),uncertain:true},Some(sg)));
        assert!(!d.shift_change_dialog.as_mut().unwrap().request_close(false));
        assert!(d.shift_change_dialog.as_ref().unwrap().confirm_discard_retry);
        d.online=false;
        g4b_frame(&ctx,&mut d);
        assert!(d.shift_change_dialog.is_none(),"losing online must still force-close the dialog");
    }
    #[test]
    fn pack7_3b_multi_column_pda_sort_priority_toggle_reset_filter_and_target_identity(){
        let mut d=Dashboard::empty();
        d.stats=Some(serde_json::json!({"shift_v1":true}));
        let mk=|n:u8,serial:&str,shift:&str,ncc:&str,bat:u32,emp:&str|->Value{
            serde_json::json!({
                "device_key":format!("{:064x}",n),
                "serial":serial,
                "session":if shift.is_empty(){""}else{"s1"},
                "shift_status":if shift.is_empty(){"IDLE"}else{"ASSIGNED"},
                "shift_code":shift,
                "contractor":ncc,
                "battery":bat,
                "employee":emp,
                "full_name":emp,
            })
        };
        // Interleaved data + duplicate (Ca, NCC) with distinct device_keys & battery
        d.rows=vec![
            mk(5,"PDA-05","CA_2","Zeta",20,"NV5"),
            mk(2,"PDA-02","CA_1","Beta",80,"NV2"),
            mk(4,"PDA-04","CA_2","Alpha",95,"NV4"),
            mk(1,"PDA-01","CA_1","Alpha",40,"NV1"),
            mk(6,"PDA-06","CA_1","Alpha",10,"NV6"), // duplicate Ca=CA_1, NCC=Alpha
            mk(3,"PDA-03","CA_1","",50,"NV3"),       // empty NCC -> sorted last within CA_1
        ];
        for (n,pct) in [(5u8,20u8),(2,80),(4,95),(1,40),(6,10),(3,50)]{
            d.live_batteries.insert(format!("{:064x}",n),Battery{pct,charging:false,revision:1,generation:0});
        }
        // Default OFF: single sort (0, true)
        assert!(!d.multi_sort_enabled);
        assert_eq!(d.device_sort,(0,true));
        let vis_serials=|d:&Dashboard|->Vec<String>{
            d.visible().into_iter().map(|i|string(&d.rows[i],"serial").to_owned()).collect()
        };
        assert_eq!(vis_serials(&d),vec!["PDA-01","PDA-02","PDA-03","PDA-04","PDA-05","PDA-06"]);

        // Turn ON multi-sort from untouched default, click NCC (9) then Ca (7)
        d.set_multi_sort_enabled(true);
        assert!(d.device_sort_chain.is_empty());
        d.click_device_sort_column(9); // NCC 1↑
        d.click_device_sort_column(7); // Ca 1↑, NCC 2↑
        assert_eq!(d.device_sort_chain,vec![(7,true),(9,true)]);
        assert_eq!(d.device_sort_header_label("Ca",7),"Ca 1↑");
        assert_eq!(d.device_sort_header_label("NCC",9),"NCC 2↑");
        assert_eq!(d.device_sort_header_label("Nghiệp vụ",11),"Nghiệp vụ");
        // Groups by Ca first (CA_1 then CA_2), within CA_1 by NCC (Alpha, Alpha [tie-break device_key 1<6], Beta, empty), within CA_2 (Alpha, Zeta)
        assert_eq!(vis_serials(&d),vec!["PDA-01","PDA-06","PDA-02","PDA-03","PDA-04","PDA-05"]);

        // 3rd column: click Pin (6) -> Pin 1↑, Ca 2↑, NCC 3↑ (numeric 10 < 20 < 40 < 50 < 80 < 95)
        d.click_device_sort_column(6);
        assert_eq!(d.device_sort_chain,vec![(6,true),(7,true),(9,true)]);
        assert_eq!(vis_serials(&d),vec!["PDA-06","PDA-05","PDA-01","PDA-03","PDA-02","PDA-04"]);

        // Re-click NCC (9) -> flips NCC to desc and promotes to priority 1, no duplicate, keeps Pin 2↑, Ca 3↑
        d.click_device_sort_column(9);
        assert_eq!(d.device_sort_chain,vec![(9,false),(6,true),(7,true)]);
        assert_eq!(d.device_sort_header_label("NCC",9),"NCC 1↓");
        assert_eq!(d.device_sort_header_label("Pin",6),"Pin 2↑");
        assert_eq!(d.device_sort_header_label("Ca",7),"Ca 3↑");
        // NCC desc: Zeta -> Beta -> Alpha (within Alpha: Pin 10 < 40 < 95) -> empty last
        assert_eq!(vis_serials(&d),vec!["PDA-05","PDA-02","PDA-06","PDA-01","PDA-04","PDA-03"]);

        // Filter + selection target identity by device_key survives refresh/reorder
        let target_dk=format!("{:064x}",6);
        d.selected.insert(target_dk.clone());
        d.focused_device=Some(target_dk.clone());
        d.search="Alpha".into();
        assert_eq!(vis_serials(&d),vec!["PDA-06","PDA-01","PDA-04"]);
        d.rows.reverse(); // simulate sync reordering rows
        assert_eq!(vis_serials(&d),vec!["PDA-06","PDA-01","PDA-04"]);
        assert_eq!(d.selected_rows().len(),1);
        assert_eq!(string(d.selected_rows()[0],"device_key"),target_dk);
        d.search.clear();

        // Turn OFF multi-sort -> clears chain and resets to (0, true) once; turning ON again does NOT resurrect old chain
        d.set_multi_sort_enabled(false);
        assert!(d.device_sort_chain.is_empty());
        assert_eq!(d.device_sort,(0,true));
        d.set_multi_sort_enabled(true);
        assert!(d.device_sort_chain.is_empty(),"re-enabling must not resurrect old chain");

        // Single-sort pick preserved when turning multi-sort ON
        d.set_multi_sort_enabled(false);
        d.click_device_sort_column(9); // single sort NCC asc
        assert_eq!(d.device_sort,(9,true));
        d.set_multi_sort_enabled(true);
        assert_eq!(d.device_sort_chain,vec![(9,true)],"enabling multi-sort preserves user single-sort criterion");
        // app_sort remains untouched
        assert_eq!(d.app_sort,(0,true));
    }

    #[test]
    fn pack7_3c_confirm_without_reason_required_optional_cancel_and_guards(){
        // 1. All transparent auto-reason constants satisfy strict valid_reason validator (validators NOT relaxed!)
        for r in [
            AUTO_REASON_FORCE_RETURN,
            AUTO_REASON_FORCE_RECALL,
            AUTO_REASON_SOFT_DELETE,
            AUTO_REASON_LAUNCHER_HANDOVER,
            AUTO_REASON_LAUNCHER_REVOKE,
            AUTO_REASON_EMERGENCY_DELETE,
            AUTO_REASON_FORCE_RETURN_IMMEDIATE,
            AUTO_REASON_RECALL_BATCH,
            AUTO_REASON_REASSIGN,
            AUTO_REASON_NOTICE_REVOKE,
        ]{
            assert!(valid_reason(r).is_ok(),"auto reason must pass strict validator: {r}");
            assert!(r.starts_with("[Manager tự ghi]"));
        }
        assert!(valid_reason("").is_err(),"validator must still reject empty reason");
        assert!(valid_reason("   ").is_err(),"validator must still reject whitespace reason");
        assert!(valid_reason("bad\u{0007}").is_err(),"validator must still reject control chars");

        let ctx=egui::Context::default();
        configure(&ctx);
        apply_theme(&ctx,true);
        let (tx,rx)=mpsc::channel();
        let (_tx_u,rx_u)=mpsc::channel();
        let mut d=Dashboard::empty();
        d.tx=Some(tx);d.rx=Some(rx_u);
        d.authenticated=true;d.online=true;d.user="tamnv2".into();d.page=Page::Pda;
        d.server_supports_immediate_force_return=true;
        let dk1=format!("{:064x}",21);
        let dk2=format!("{:064x}",22);
        d.rows=vec![
            serde_json::json!({"device_key":dk1,"serial":"PDA-21","model":"MT90","state_rev":5,"loan_rev":2,"session":"sess-21","employee":"NV21"}),
            serde_json::json!({"device_key":dk2,"serial":"PDA-22","model":"MT90","state_rev":3,"loan_rev":1,"session":"sess-22","employee":"NV22"}),
        ];
        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1366.0,768.0));
        let frame=|d:&mut Dashboard,events:Vec<egui::Event>|{
            let _=ctx.run(egui::RawInput{screen_rect:Some(screen),events,..Default::default()},|ctx|{d.render(ctx);});
        };
        let settle=|d:&mut Dashboard|{
            frame(d,vec![]);
            frame(d,vec![]);
        };
        let click=|d:&mut Dashboard,key:&str|{
            settle(d);
            let pos=d.test_rects[key].center();
            frame(d,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}]);
            frame(d,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}]);
            frame(d,vec![]);
        };

        // 2. Force-return (required reason): Cancel does NOT send; Confirm sends fixed transparent reason without typing
        d.force_target=Some(ForceTarget{operation:"force-return",device_key:dk1.clone(),serial:"PDA-21".into(),model:"MT90".into(),revision:5,reason:"old stale draft".into(),to_actor:String::new()});
        click(&mut d,"force:cancel");
        assert!(d.force_target.is_none());
        assert!(rx.try_recv().is_err(),"Cancel must not send command");

        d.force_target=Some(ForceTarget{operation:"force-return",device_key:dk1.clone(),serial:"PDA-21".into(),model:"MT90".into(),revision:5,reason:"stale draft ignored".into(),to_actor:String::new()});
        click(&mut d,"force:confirm");
        match unwrap_cmd(rx.try_recv().expect("ForceReturn sent")){
            Cmd::ForceReturn(k,rev,reason)=>{
                assert_eq!(k,dk1);
                assert_eq!(rev,5);
                assert_eq!(reason,AUTO_REASON_FORCE_RETURN,"must use fixed transparent reason, not stale draft");
            }
            _=>panic!("expected Cmd::ForceReturn"),
        }
        finish_in_flight(&mut d);d.busy=false;

        // 3. Soft-delete (OWNER required): non-OWNER still blocked even without reason input
        d.user="normal_mgr".into();
        d.force_target=Some(ForceTarget{operation:"soft-delete",device_key:dk1.clone(),serial:"PDA-21".into(),model:"MT90".into(),revision:5,reason:String::new(),to_actor:String::new()});
        click(&mut d,"force:confirm");
        assert!(rx.try_recv().is_err(),"non-OWNER must stay blocked on soft-delete");
        d.force_target=None;
        d.user="tamnv2".into();

        // 4. Emergency delete (OWNER + proof + emergency ack): missing proof or missing ack STILL blocks!
        d.delete_target=Some((dk1.clone(),"PDA-21".into(),5));
        d.delete_proof.clear();
        d.delete_emergency_ack=true;
        click(&mut d,"delete:confirm");
        assert!(rx.try_recv().is_err(),"missing OTP proof must stay blocked");

        d.delete_proof="123456".into();
        d.delete_emergency_ack=false;
        click(&mut d,"delete:confirm");
        assert!(rx.try_recv().is_err(),"missing emergency ack must stay blocked");

        d.delete_emergency_ack=true;
        d.delete_idem_key="del-pack7-3c-fixed".into();
        click(&mut d,"delete:confirm");
        match unwrap_cmd(rx.try_recv().expect("Emergency DeleteDevice sent")){
            Cmd::DeleteDevice{device,mode,reason,idempotency_key,..}=>{
                assert_eq!(device,dk1);
                assert_eq!(mode,"emergency");
                assert_eq!(reason,AUTO_REASON_EMERGENCY_DELETE);
                assert_eq!(idempotency_key,"del-pack7-3c-fixed");
            }
            _=>panic!("expected Cmd::DeleteDevice"),
        }
        finish_in_flight(&mut d);d.busy=false;

        // 5. Recall batch (required reason) & single recall (optional -> empty) & server-immediate (requires ack)
        d.recall_session_gen=d.cmd_queue.session_gen();
        d.recall_preview_targets=vec![
            model::ForceReturnTarget{device_key:dk1.clone(),serial:"PDA-21".into(),employee:"NV21".into(),session:"sess-21".into(),loan_rev:2,state_rev:5,online:true,return_pending:false},
            model::ForceReturnTarget{device_key:dk2.clone(),serial:"PDA-22".into(),employee:"NV22".into(),session:"sess-22".into(),loan_rev:1,state_rev:3,online:true,return_pending:false},
        ];
        d.recall_targets=vec![
            (dk1.clone(),"sess-21".into(),2,5),
            (dk2.clone(),"sess-22".into(),1,3),
        ];
        d.recall_mode_immediate=false;
        click(&mut d,"recall:confirm");
        match unwrap_cmd(rx.try_recv().expect("Recall batch sent")){
            Cmd::V2Batch{op,keys,extra}=>{
                assert_eq!(op,"recall");
                assert_eq!(keys,vec![dk1.clone(),dk2.clone()]);
                assert_eq!(extra["reason"],AUTO_REASON_RECALL_BATCH);
            }
            _=>panic!("expected Cmd::V2Batch recall"),
        }
        finish_in_flight(&mut d);d.busy=false;

        // Immediate force-return: missing ack blocks; with ack sends fixed reason + keeps batch_id
        d.recall_session_gen=d.cmd_queue.session_gen();
        d.recall_preview_targets=vec![
            model::ForceReturnTarget{device_key:dk1.clone(),serial:"PDA-21".into(),employee:"NV21".into(),session:"sess-21".into(),loan_rev:2,state_rev:5,online:false,return_pending:false},
        ];
        d.recall_targets=vec![(dk1.clone(),"sess-21".into(),2,5)];
        d.recall_mode_immediate=true;
        d.recall_immediate_confirm=false;
        d.recall_batch_id="frb-pack7-3c-idem".into();
        click(&mut d,"recall:confirm");
        assert!(rx.try_recv().is_err(),"immediate force-return without ack must stay blocked");

        d.recall_immediate_confirm=true;
        click(&mut d,"recall:confirm");
        match unwrap_cmd(rx.try_recv().expect("ForceReturnImmediateBatch sent")){
            Cmd::ForceReturnImmediateBatch{batch_id,reason,items}=>{
                assert_eq!(batch_id,"frb-pack7-3c-idem");
                assert_eq!(reason,AUTO_REASON_FORCE_RETURN_IMMEDIATE);
                assert_eq!(items.len(),1);
            }
            _=>panic!("expected Cmd::ForceReturnImmediateBatch"),
        }
        finish_in_flight(&mut d);d.busy=false;

        // 6. Security lock (optional reason -> empty string)
        d.sec_lock_targets=vec![dk1.clone()];
        click(&mut d,"sec_lock:confirm");
        match unwrap_cmd(rx.try_recv().expect("V2SecurityLock sent")){
            Cmd::V2SecurityLock(k,reason)=>{
                assert_eq!(k,dk1);
                assert_eq!(reason,"");
            }
            _=>panic!("expected Cmd::V2SecurityLock"),
        }
    }

    #[test]
    fn g4_b2_defaults_server_immediate_when_supported_and_blocks_on_old_backend(){
        let dk1="a".repeat(64);
        let row=serde_json::json!({
            "device_key":dk1,"serial":"PDA-B2","employee":"NV101","session":"sess-b2",
            "loan_rev":2,"state_rev":5,"online":true,"return_pending":0
        });
        let mut d=Dashboard::fixture();
        d.review=false;d.online=true;d.authenticated=true;d.rows=vec![row.clone()];
        d.server_supports_immediate_force_return=true;
        assert!(d.open_exit_mnv_for_rows(&[&row],now()));
        assert!(d.recall_mode_immediate,"B2 must default to server_immediate when supported");

        // Confirmed old backend: must NOT default to server_immediate
        d.recall_preview_targets.clear();d.recall_targets.clear();
        d.server_supports_immediate_force_return=false;
        assert!(d.open_exit_mnv_for_rows(&[&row],now()));
        assert!(!d.recall_mode_immediate,"Old backend must never silently default to server_immediate");
    }

    #[test]
    fn g4_selection_only_view_preserves_filters_sort_and_handles_empty_toggle(){
        let dk1="1".repeat(64);
        let dk2="2".repeat(64);
        let dk3="3".repeat(64);
        let mut d=Dashboard::fixture();
        d.rows=vec![
            serde_json::json!({"device_key":dk1,"serial":"PDA-03","employee":"NV03","session":"s3","state_rev":1}),
            serde_json::json!({"device_key":dk2,"serial":"PDA-01","employee":"NV01","session":"s1","state_rev":1}),
            serde_json::json!({"device_key":dk3,"serial":"PDA-02","employee":"NV02","session":"","state_rev":1}),
        ];
        d.selected.clear();
        d.selected.insert(asset_selection_id(&d.rows[0]));
        d.selected.insert(asset_selection_id(&d.rows[1]));
        d.search="PDA-02".into(); // Hides both selected rows!
        d.device_sort=(0,true);   // Sort by serial ascending
        assert_eq!(d.visible().len(),1);

        // Turn ON selection-only view: shows BOTH selected rows sorted by serial, preserves search!
        d.selected_only_view=true;
        let vis=d.visible();
        assert_eq!(vis.len(),2);
        assert_eq!(string(&d.rows[vis[0]],"serial"),"PDA-01");
        assert_eq!(string(&d.rows[vis[1]],"serial"),"PDA-03");
        assert_eq!(d.search,"PDA-02");

        // Unchecking a row removes it from view immediately
        d.selected.remove(&asset_selection_id(&d.rows[1]));
        assert_eq!(d.visible().len(),1);

        // Zero selection -> empty visible list, still renders cleanly and allows turning off
        d.selected.clear();
        assert!(d.visible().is_empty());
        let ctx=egui::Context::default();configure(&ctx);
        let out=ctx.run(egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1600.0,900.0))),..Default::default()},|ctx|d.render(ctx));
        assert!(out.shapes.len()>20);

        // Turn OFF -> restores search filter without clearing selection
        d.selected.insert(asset_selection_id(&d.rows[0]));
        d.selected_only_view=false;
        assert_eq!(d.visible().len(),1);
        assert_eq!(string(&d.rows[d.visible()[0]],"serial"),"PDA-02");
        assert_eq!(d.selected.len(),1);
    }

    #[test]
    fn g4_notice_double_click_mutes_without_opening_and_version_cell_has_no_row_tip(){
        let dk1="a".repeat(64);
        let mut d=Dashboard::fixture();
        d.review=false;d.online=true;d.authenticated=true;d.user="tamnv2".into();
        d.stats=Some(serde_json::json!({"ota_target":{"status":"verified","version":"0.4.22","stale":false}}));
        d.rows=vec![serde_json::json!({
            "device_key":dk1,"serial":"PDA-N1","launcher_version":"0.4.22","launcher_mode":"DEVICE_OWNER",
            "online":true,"state_rev":2,
            "notice_summary":{
                "unread_count":1,"latest_unread_message_id":"m-1","latest_unread_created_at":1000,
                "latest_unread_expires_at":9_999_999_999_999i64,"latest_unread_status":"DISPLAYED",
                "unread_message_ids":["m-1"]
            }
        })];
        let ctx=egui::Context::default();configure(&ctx);
        let screen=egui::Rect::from_min_size(egui::Pos2::ZERO,egui::vec2(1600.0,900.0));
        let _=ctx.run(egui::RawInput{screen_rect:Some(screen),..Default::default()},|ctx|d.render(ctx));
        let act_rect=*d.test_rects.get("row_act:PDA-N1:notice").expect("notice action icon rect");
        let ver_rect=*d.test_rects.get("ver:PDA-N1").expect("version cell hover rect");
        assert!(ver_rect.width()>10.0);

        // Helper to click a rect
        let click_rect=|d:&mut Dashboard,r:egui::Rect|{
            let pos=r.center();
            for pressed in [true,false]{
                let mut input=egui::RawInput{screen_rect:Some(screen),..Default::default()};
                input.events.push(egui::Event::PointerMoved(pos));
                input.events.push(egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed,modifiers:egui::Modifiers::NONE});
                let _=ctx.run(input,|ctx|d.render(ctx));
            }
        };

        // First click on blinking icon schedules pending click (does NOT open dialog yet)
        click_rect(&mut d,act_rect);
        assert!(!d.notice_open,"first click on blinking icon must defer opening");
        assert!(d.pending_notice_click.is_some());

        // Second click within window mutes locally without opening dialog!
        click_rect(&mut d,act_rect);
        assert!(!d.notice_open,"double-click on blinking icon must NOT open send dialog");
        assert!(d.pending_notice_click.is_none());
        let sum=model::extract_notice_summary(&d.rows[0]);
        assert!(!d.notice_blink.is_blinking(&dk1,&sum,now()),"icon must be locally muted after double-click");

        // Subsequent single click on muted icon opens send dialog immediately
        click_rect(&mut d,act_rect);
        assert!(d.notice_open,"normal single click on muted icon must open send dialog");
    }
}
