fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        // functions that came out the same are kept once, and the relocations packed (Android 6 and later)
        println!("cargo:rustc-link-arg-cdylib=-Wl,--icf=all,--pack-dyn-relocs=android");
        slint_build::compile_with_config(
            "ui/app.slint",
            slint_build::CompilerConfiguration::new().with_style("fluent".into()),
        )
        .expect("compile the UI");
    }
}
