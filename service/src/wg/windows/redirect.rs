//! Linux's way past the TUN for this host's own TCP, by an nftables rule. Windows has none: the TUN takes it all.

use super::tunnel::Stats;
use std::net::SocketAddr;
use std::sync::Arc;

pub type Taken = tokio::sync::mpsc::UnboundedReceiver<(tokio::net::TcpStream, SocketAddr, SocketAddr)>;

pub fn start(_: Arc<Stats>) -> Result<(tokio::task::JoinHandle<()>, Taken), String> {
    Err("Windows redirects no connections".into())
}
