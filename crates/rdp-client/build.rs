use std::env;
use std::path::PathBuf;

fn main() {
    let freerdp = pkg_config::Config::new()
        .atleast_version("3.0")
        .probe("freerdp3")
        .expect("freerdp3 not found via pkg-config");
    let _client = pkg_config::Config::new()
        .atleast_version("3.0")
        .probe("freerdp-client3")
        .expect("freerdp-client3 not found via pkg-config");
    let winpr = pkg_config::Config::new()
        .atleast_version("3.0")
        .probe("winpr3")
        .expect("winpr3 not found via pkg-config");
    let ssl = pkg_config::Config::new()
        .probe("openssl")
        .expect("openssl not found via pkg-config");

    let mut include_paths: Vec<PathBuf> = Vec::new();
    for p in freerdp
        .include_paths
        .iter()
        .chain(winpr.include_paths.iter())
        .chain(ssl.include_paths.iter())
    {
        include_paths.push(p.clone());
    }


    let mut cc = cc::Build::new();
    cc.file("shim/freerdp_shim.c").flag("-std=gnu11");
    for p in &include_paths {
        cc.include(p);
    }
    cc.compile("freerdp_shim");


    let mut clang_args: Vec<String> = Vec::new();
    for p in &include_paths {
        clang_args.push(format!("-I{}", p.display()));
    }

    let bindings = bindgen::Builder::default()
        .header("shim/freerdp_shim.h")
        .clang_args(clang_args)
        .allowlist_function("rdp_shim_.*")
        .allowlist_type("rdp_shim_.*")
        .derive_debug(true)
        .generate()
        .expect("bindgen failed to generate shim bindings");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out.join("bindings.rs"))
        .expect("failed to write bindings.rs");

    println!("cargo:rerun-if-changed=shim/freerdp_shim.c");
    println!("cargo:rerun-if-changed=shim/freerdp_shim.h");
    println!("cargo:rerun-if-changed=build.rs");
}
