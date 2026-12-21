//! Delivers packets the daemon translated, written to its TAP device with an
//! Ethernet header whose source address names the LAN interface they belong
//! to (`xlat464_common::maps::inject_source_mac`).
//!
//! * IPv4 enters the LAN interface its original arrived on, as if the client
//!   had sent it, so the IPv4 stack forwards it (conntrack, NAT, firewall)
//!   exactly like the fast path's output.
//! * IPv6 leaves through the LAN interface its original was routed to, like
//!   the egress program's output.
//!
//! Nothing written to the TAP device reaches its own stack.

use aya_ebpf::{bindings::BPF_F_INGRESS, programs::TcContext};
use xlat464_common::{
    maps::{Counter, inject_ifindex},
    proto::{ETH_HLEN, ETH_P_IP, ETH_P_IPV6},
};

use crate::{
    config, forward,
    outcome::{Action, Failure, Result, redirect},
    packet::Packet,
};

/// Offset of the source address in the Ethernet header.
const ETH_SRC_OFFSET: usize = 6;

pub fn run(ctx: &TcContext) -> Action {
    let pkt = Packet::with_link_header(ctx, ETH_HLEN);
    deliver(&pkt).unwrap_or_else(Failure::egress_action)
}

#[inline(always)]
fn deliver(pkt: &Packet) -> Result<Action> {
    let interface = inject_ifindex(pkt.header(ETH_SRC_OFFSET).ok_or(Failure::MALFORMED)?);
    // Only configured interfaces are accepted.
    let link_header_len = config::link_header_len_of(interface).ok_or(Failure::Drop(Counter::DroppedNoRoute))?;
    match pkt.protocol() {
        ETH_P_IP => Ok(redirect(interface, BPF_F_INGRESS as u64)),
        ETH_P_IPV6 => forward::to_client(pkt, interface, link_header_len),
        _ => Err(Failure::MALFORMED),
    }
}
