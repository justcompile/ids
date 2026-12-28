//! Network sensor plumbing: turning raw frames into [`Packet`]s with parsed
//! DNS/HTTP/TLS/QUIC, tracking bidirectional flows, and reading packets from pcap
//! files or (with the `live` feature) a network interface.

pub mod capture;
pub mod decode;
pub mod dedup;
pub mod dns;
pub mod flow;
pub mod http;
pub mod names;
pub mod packet;
pub mod quic;
pub mod stream;
pub mod synth;
pub mod tls;

pub use decode::{decode, LinkType};
pub use flow::{FlowKey, FlowTable, FlowUpdate};
pub use packet::{AppLayer, Packet, TcpFlags, Transport};
