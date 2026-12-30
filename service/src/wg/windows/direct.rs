//! On Linux what the rules send direct goes past the engine, and the kernel is asked for its bytes. Here it goes through the engine, which
//! counts it itself (`Stats`).

use jiyu_net::packet::Flow;
use std::io;

pub struct Connection {
    pub flow: Flow,
    pub up: u64,
    pub down: u64,
    pub ended: bool,
}

pub fn start() -> Result<(), String> {
    Ok(())
}

pub fn bytes() -> io::Result<(u64, u64)> {
    Ok((0, 0))
}

pub fn connections() -> io::Result<Vec<Connection>> {
    Ok(vec![])
}
