//! VMess over gRPC in TLS.

fn main() -> std::process::ExitCode {
    jiyu_serverside::main(jiyu_serverside::vmess::kind(true))
}
