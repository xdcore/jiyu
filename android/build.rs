fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        println!("cargo:rerun-if-env-changed=JIYU_ANDROID_GO_LIB_DIR");
        let dir = std::env::var("JIYU_ANDROID_GO_LIB_DIR").unwrap_or_else(|_| {
            format!("{}/../target/android-psiphon", env!("CARGO_MANIFEST_DIR"))
        });
        println!("cargo:rustc-link-search=native={dir}");
        // functions that came out the same are kept once, and the relocations packed (Android 6 and later)
        println!("cargo:rustc-link-arg-cdylib=-Wl,--icf=all,--pack-dyn-relocs=android");
        slint_build::compile_with_config(
            "ui/app.slint",
            slint_build::CompilerConfiguration::new().with_style("fluent".into()),
        )
        .expect("compile the UI");
    }
}
