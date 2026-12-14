// Shared pixel artwork: same shield in Explorer, taskbar and notification tray.
pub fn rgba(size:u32)->Vec<u8>{
    let mut out=vec![0; (size*size*4) as usize];
    for y in 0..size {for x in 0..size{
        let px=(x*32/size) as i32; let py=(y*32/size) as i32;
        let dx=(px-16).abs();
        let edge=if py<8{(py-2)*2}else if py<20{12}else{(30-py)*12/10};
        if py>=3&&py<30&&dx<=edge{
            let i=((y*size+x)*4) as usize;
            let color=if dx>=edge-1||py==3||py==29{[224,219,255,255]}else{[89,62,215,255]};
            out[i..i+4].copy_from_slice(&color);
        }
    }}
    out
}
