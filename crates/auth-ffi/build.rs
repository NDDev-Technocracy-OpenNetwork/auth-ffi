use std::env;

fn main() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    println!("cargo:rerun-if-changed=build.rs");

    match target_os.as_str() {
        "linux" => {
            // Rust's cdylib target emits its own anonymous --version-script exporting only
            // #[unsafe(no_mangle)] pub extern "C" symbols. Avoid passing a second
            // --version-script (which GNU ld.bfd rejects on aarch64/x86_64) and hide any
            // static archive symbols with --exclude-libs,ALL.
            println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,liboxi_auth_verify.so.1");
            println!("cargo:rustc-cdylib-link-arg=-Wl,--exclude-libs,ALL");
        }
        "macos" => {
            println!(
                "cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/liboxi_auth_verify.1.dylib"
            );
            for sym in [
                "_oxi_auth_verify_v1_abi_version",
                "_oxi_auth_verify_v1_open",
                "_oxi_auth_verify_v1_refresh",
                "_oxi_auth_verify_v1_verify",
                "_oxi_auth_verify_v1_verify_with_reason",
                "_oxi_auth_verify_v1_reason_name",
                "_oxi_auth_verify_v1_close",
                "_nddev_auth_v1_abi_version",
                "_nddev_auth_v1_open",
                "_nddev_auth_v1_refresh",
                "_nddev_auth_v1_verify",
                "_nddev_auth_v1_verify_with_reason",
                "_nddev_auth_v1_reason_name",
                "_nddev_auth_v1_close",
            ] {
                println!("cargo:rustc-cdylib-link-arg=-Wl,-exported_symbol,{sym}");
            }
        }
        _ => {}
    }
}
