use std::env;
use std::path::PathBuf;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let exports_map = manifest_dir.join("exports.map");
    println!("cargo:rerun-if-changed={}", exports_map.display());
    println!("cargo:rerun-if-changed=build.rs");

    match target_os.as_str() {
        "linux" => {
            println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libnddev_auth_verify.so.1");
            println!(
                "cargo:rustc-cdylib-link-arg=-Wl,--version-script={}",
                exports_map.display()
            );
        }
        "macos" => {
            println!(
                "cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libnddev_auth_verify.1.dylib"
            );
            for sym in [
                "_nddev_auth_v1_abi_version",
                "_nddev_auth_v1_open",
                "_nddev_auth_v1_refresh",
                "_nddev_auth_v1_verify",
                "_nddev_auth_v1_close",
            ] {
                println!("cargo:rustc-cdylib-link-arg=-Wl,-exported_symbol,{sym}");
            }
        }
        _ => {}
    }
}
