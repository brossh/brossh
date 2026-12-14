fn main() {
    println!("cargo:rerun-if-changed=../../vendor/libtelnet/libtelnet.c");
    println!("cargo:rerun-if-changed=../../vendor/libtelnet/libtelnet.h");
    cc::Build::new()
        .file("../../vendor/libtelnet/libtelnet.c")
        .compile("telnet");
}
