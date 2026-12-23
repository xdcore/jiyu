fn main() {
    // functions that came out the same are kept once
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-link-arg-bins=-Wl,--icf=all");
    }
    // the VPN service's gRPC API, client side only
    tonic_prost_build::configure()
        .build_server(false)
        .compile_protos(&["proto/v2/hcore/hcore_service.proto", "proto/v2/hcore/adminbgservice/admin_bg_service.proto"], &["proto"])
        .expect("compile the protos");

    slint_build::compile_with_config(
        "ui/app.slint",
        slint_build::CompilerConfiguration::new().with_style("fluent".into()),
    )
    .expect("compile the UI");
}
