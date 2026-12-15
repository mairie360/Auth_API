//! Address of the client behind the reverse proxies (MAIR-390).
//!
//! `X-Forwarded-For` / `Forwarded` are only trusted when the TCP peer is itself a trusted proxy
//! (`TRUSTED_PROXIES`, comma-separated addresses or CIDR ranges; the loopback and private ranges
//! when absent, none when empty), and the client is the rightmost hop that is not a trusted proxy.
//! Read client addresses with [`client_ip`], never `realip_remote_addr()`. Served by
//! `mairie360_api_lib::security` since MAIR-1245.

pub use mairie360_api_lib::security::{client_ip, parse_trusted_proxies, resolve_client_ip};
