fn main() {
    // functions that came out the same are kept once
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") && std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-link-arg-bins=-Wl,--icf=all");
    }
    // the service's API, server and client (the engine module serves the same): proto/ is the core's copy
    // the engine's API: the Rust engine answers Jiyu's calls itself, the rest are unimplemented
    tonic_prost_build::configure()
        .generate_default_stubs(true)
        .compile_protos(&["../proto/v2/hcore/adminbgservice/admin_bg_service.proto", "../proto/v2/hcore/hcore_service.proto"], &["../proto"])
        .expect("compile the service's protos");
}
