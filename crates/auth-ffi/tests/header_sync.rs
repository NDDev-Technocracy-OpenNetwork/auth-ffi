use std::fs;
use std::path::{Path, PathBuf};

fn check_or_update_header(
    manifest_dir: &Path,
    config_file: &str,
    header_file: &str,
) {
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let config_path = manifest_dir.join(config_file);
    let header_path = workspace_root.join("include").join(header_file);

    let config = cbindgen::Config::from_file(&config_path)
        .unwrap_or_else(|e| panic!("load {config_file}: {e}"));
    let bindings = cbindgen::Builder::new()
        .with_crate(manifest_dir)
        .with_config(config)
        .generate()
        .unwrap_or_else(|e| panic!("generate C bindings with {config_file}: {e}"));

    let mut generated = Vec::new();
    bindings.write(&mut generated);
    let generated_str = String::from_utf8(generated)
        .expect("generated header is UTF-8")
        .replace("\r\n", "\n");

    if std::env::var_os("OXI_UPDATE_HEADER").is_some()
        || std::env::var_os("NDDEV_UPDATE_HEADER").is_some()
    {
        if let Some(parent) = header_path.parent() {
            fs::create_dir_all(parent).expect("create include/");
        }
        fs::write(&header_path, &generated_str)
            .unwrap_or_else(|e| panic!("write include/{header_file}: {e}"));
        return;
    }

    let committed = fs::read_to_string(&header_path)
        .unwrap_or_else(|e| {
            panic!(
                "failed to read committed header {}: {e}",
                header_path.display()
            )
        })
        .replace("\r\n", "\n");
    assert_eq!(
        committed, generated_str,
        "include/{header_file} is out of sync with crates/auth-ffi; regenerate with OXI_UPDATE_HEADER=1 cargo test -p oxi-auth-ffi --test header_sync"
    );
}

#[test]
fn cbindgen_headers_match_committed_include() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    check_or_update_header(&manifest_dir, "cbindgen.toml", "oxi_auth_verify.h");
    check_or_update_header(&manifest_dir, "cbindgen-compat.toml", "nddev_auth.h");
}
