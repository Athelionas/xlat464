//! Shared core of the NAT64 translator.
//!
//! Everything in this crate is pure, allocation-free and `no_std`, so the same
//! code runs inside the eBPF programs and in host unit tests. The eBPF crate
//! only performs packet I/O; all protocol decisions (RFC 6052 address mapping,
//! RFC 7915 header and ICMP translation, checksum arithmetic) live here.
#![no_std]

#[cfg(test)]
extern crate std;

pub mod addr;
pub mod checksum;
pub mod header;
pub mod icmp;
pub mod maps;
pub mod proto;
