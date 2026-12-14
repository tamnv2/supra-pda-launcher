#[path="src/brand_icon.rs"]
mod brand_icon;

fn main(){
    println!("cargo:rerun-if-changed=src/brand_icon.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()!=Ok("windows"){return;}
    let out=std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let icon=out.join("supra-manager.ico");
    let sizes=[16u32,32,48,64,128];
    let mut images=Vec::new();
    for n in sizes{
        let rgba=brand_icon::rgba(n);
        let stride=((n+31)/32)*4;
        let mut dib=Vec::new();
        for value in [40,n,n*2]{dib.extend(value.to_le_bytes());}
        dib.extend(1u16.to_le_bytes());dib.extend(32u16.to_le_bytes());
        for value in [0,n*n*4,0,0,0,0]{dib.extend(value.to_le_bytes());}
        for y in (0..n).rev(){for x in 0..n{
            let i=((y*n+x)*4) as usize;
            dib.extend([rgba[i+2],rgba[i+1],rgba[i],rgba[i+3]]);
        }}
        for y in (0..n).rev(){
            let mut mask=vec![0u8;stride as usize];
            for x in 0..n{if rgba[((y*n+x)*4+3) as usize]==0{mask[(x/8) as usize]|=0x80>>(x%8);}}
            dib.extend(mask);
        }
        images.push(dib);
    }
    let mut ico=vec![0,0,1,0];ico.extend((sizes.len() as u16).to_le_bytes());
    let mut offset=6+16*sizes.len() as u32;
    for (n,image) in sizes.into_iter().zip(&images){
        ico.extend([n as u8,n as u8,0,0]);
        ico.extend(1u16.to_le_bytes());ico.extend(32u16.to_le_bytes());
        ico.extend((image.len() as u32).to_le_bytes());ico.extend(offset.to_le_bytes());
        offset+=image.len() as u32;
    }
    for image in images{ico.extend(image);}
    std::fs::write(&icon,ico).expect("write icon");
    let rc=out.join("supra-manager.rc");
    let path=icon.to_string_lossy().replace('\\',"/");
    std::fs::write(&rc,format!("1 ICON \"{path}\"\n")).expect("write resource");
    embed_resource::compile(&rc,embed_resource::NONE).manifest_required().expect("embed Manager icon");
}
