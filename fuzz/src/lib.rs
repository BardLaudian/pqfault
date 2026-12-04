//! The parsers under test, included from the main crate (a binary, so there is no library to depend on).
#![allow(dead_code, unused_imports)]
#[path = "../../src/analyze.rs"]
pub mod analyze;
#[path = "../../src/hello.rs"]
pub mod hello;
#[path = "../../src/pcap.rs"]
pub mod pcap;
#[path = "../../src/quic.rs"]
pub mod quic;
