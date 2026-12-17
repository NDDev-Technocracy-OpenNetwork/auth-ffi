use std::fs;
use std::path::PathBuf;

#[test]
fn cbindgen_header_matches_committed_include() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let config_path = manifest_dir.join("cbindgen.toml");
    let header_path = workspace_root.join("include").join("nddev_auth.h");

    let config = cbindgen::Config::from_file(&config_path).expect("load cbindgen.toml");
    let bindings = cbindgen::Builder::new()
        .with_crate(&manifest_dir)
        .with_config(config)
        .generate()
        .expect("generate C bindings with cbindgen");

    let mut generated = Vec::new();
    bindings.write(&mut generated);
    let generated_str = String::from_utf8(generated)
        .expect("generated header is UTF-8")
        .replace("\r\n", "\n");

    if std::env::var_os("NDDEV_UPDATE_HEADER").is_some() {
        if let Some(parent) = header_path.parent() {
            fs::create_dir_all(parent).expect("create include/");
        }
        fs::write(&header_path, &generated_str).expect("write include/nddev_auth.h");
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
        "include/nddev_auth.h is out of sync with crates/auth-ffi; regenerate with NDDEV_UPDATE_HEADER=1 cargo test -p nddev-auth-ffi --test header_sync"
    );
}
