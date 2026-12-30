fn main() {
    // functions that came out the same are kept once
    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target != "windows" && std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo:rustc-link-arg-bins=-Wl,--icf=all");
    }
    // the program's icon, and what Windows shows of it
    if target == "windows" {
        let made = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("jiyu.o");
        let version = std::env::var("CARGO_PKG_VERSION").unwrap();
        let numbers = format!("-DNUMBERS={},0", version.replace('.', ","));
        let ran = std::process::Command::new("x86_64-w64-mingw32-windres").args([&numbers, "-Ipackaging/windows", "packaging/windows/jiyu.rc", "-O", "coff", "-o"]).arg(&made).status();
        assert!(ran.is_ok_and(|s| s.success()), "windres");
        println!("cargo:rustc-link-arg-bins={}", made.display());
        println!("cargo:rerun-if-changed=packaging/windows");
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
