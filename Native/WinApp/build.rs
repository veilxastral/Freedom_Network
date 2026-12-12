use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/app.rc");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj_path = out_dir.join("app_icon.o");

    let windres_candidates = ["x86_64-w64-mingw32-windres", "windres"];
    for tool in windres_candidates {
        if let Ok(st) = Command::new(tool)
            .args(["assets/app.rc", "-O", "coff", "-o"])
            .arg(&obj_path)
            .status()
            && st.success()
        {
            println!("cargo:rustc-link-arg-bin=freedom-win={}", obj_path.display());
            break;
        }
    }
}
