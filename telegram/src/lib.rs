//! `pvault-tg`: a Telegram bridge for remote pvault approvals.
//!
//! The library holds the configuration, the Telegram Bot API client, the
//! card renderer and the bridge coordinator, shared by the `pvault-tg`
//! binary and its integration tests.
#![deny(unsafe_code)]

pub mod bridge;
pub mod config;
pub mod render;
pub mod telegram;
