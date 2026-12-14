use std::env;
use std::path::PathBuf;

fn main() {
    pkg_config::Config::new()
        .atleast_version("0.9")
        .probe("libvncclient")
        .expect("libvncclient not found via pkg-config");

    let mut cc = cc::Build::new();
    cc.file("shim/vnc_shim.c").flag("-std=gnu11");
    if cfg!(target_os = "linux") {
        if let Ok(include_dir) = pkg_config::get_variable("libvncclient", "includedir") {
            cc.flag("-idirafter").flag(&include_dir);
        }
    }
    cc.compile("vnc_shim");

    let bindings = bindgen::Builder::default()
        .header("shim/vnc_shim.h")
        .allowlist_function("vnc_shim_.*")
        .allowlist_type("vnc_shim_.*")
        .derive_debug(true)
        .generate()
        .expect("bindgen failed to generate shim bindings");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out.join("bindings.rs"))
        .expect("failed to write bindings.rs");

    println!("cargo:rerun-if-changed=shim/vnc_shim.c");
    println!("cargo:rerun-if-changed=shim/vnc_shim.h");
    println!("cargo:rerun-if-changed=build.rs");
}
