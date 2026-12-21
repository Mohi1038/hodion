//! Single-path QUIC adapter backed by mainline `quinn`.

mod config;
mod connection;
mod endpoint;
mod tls;

pub use config::QuicConfig;
pub use connection::{QuicConnection, QuicRecvStream, QuicSendStream};
pub use endpoint::QuicEndpoint;
