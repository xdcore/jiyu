fn main() {
    // the service's API, server and client (the engine module serves the same): proto/ is the core's copy
    tonic_prost_build::configure()
        // hcore's only for the probe (examples/probe.rs), which calls the engine through the service
        .compile_protos(&["../proto/v2/hcore/adminbgservice/admin_bg_service.proto", "../proto/v2/hcore/hcore_service.proto"], &["../proto"])
        .expect("compile the service's protos");
}
