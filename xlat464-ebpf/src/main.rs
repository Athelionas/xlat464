//! NAT64 data path: TC programs attached to the LAN interfaces.
//!
//! * `xlat464_ingress` translates IPv6 packets addressed to a NAT64 prefix of
//!   the interface into IPv4 and lets them continue up the stack.
//! * `xlat464_egress` translates IPv4 packets routed to a pool of the
//!   interface back into IPv6 and delivers them to the client.
//! * `xlat464_inject` delivers what the daemon's slow path translated.
//!
//! Loaded as a CLAT (see [`addresses`]), the same programs sit on a host's
//! uplink: `xlat464_egress` translates the host's own IPv4 packets into IPv6,
//! and `xlat464_ingress` translates the replies back.
#![no_std]
#![no_main]

mod addresses;
mod config;
mod forward;
mod icmp_error;
mod inject;
mod mapping;
mod maps;
mod outcome;
mod packet;
mod quoted;
mod slow_path;
mod stats;
mod to_ipv4;
mod to_ipv6;

use aya_ebpf::{macros::classifier, programs::TcContext};

#[classifier]
pub fn xlat464_ingress(mut ctx: TcContext) -> i32 {
    to_ipv4::run(&mut ctx)
}

#[classifier]
pub fn xlat464_egress(mut ctx: TcContext) -> i32 {
    to_ipv6::run(&mut ctx)
}

#[classifier]
pub fn xlat464_inject(ctx: TcContext) -> i32 {
    inject::run(&ctx)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// GPL-only helpers (`bpf_fib_lookup`, `bpf_redirect_neigh`) require a
/// GPL-compatible license: this crate is GPL-2.0-or-later (see its `LICENSE`),
/// unlike the daemon, because the kernel is GPL-2.0.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
