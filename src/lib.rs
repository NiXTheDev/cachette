//! Cachette — GitHub Actions cache server (v1 artifactcache + Twirp v2) on
//! one port.
//!
//! The library crate exists so integration tests can drive the router and the
//! shared types directly; the binary in `main.rs` wires them to a listener.

pub mod auth;
pub mod cli;
pub mod cluster;
pub mod config;
pub mod error;
pub mod identity;
pub mod logging;
pub mod metrics;
pub mod ops;
pub mod proxy;
pub mod ratelimit;
pub mod routes;
pub mod state;
pub mod storage;
pub mod table;
pub mod tls;
