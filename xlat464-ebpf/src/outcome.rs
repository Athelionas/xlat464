//! How a packet leaves the translator.

use aya_ebpf::{
    bindings::{TC_ACT_OK, TC_ACT_SHOT},
    helpers::bpf_redirect,
};
use xlat464_common::maps::Counter;

use crate::stats;

/// A TC action returned to the kernel (`TC_ACT_*` or a redirect result).
pub type Action = i32;

pub const CONTINUE: Action = TC_ACT_OK as Action;
pub const SHOT: Action = TC_ACT_SHOT as Action;

/// Discards a packet on egress without the sender seeing an error, which
/// [`SHOT`] would report: the IPv4 stack would then abandon the remaining
/// fragments of a datagram it fragments once the first went to the slow
/// path. TCX knows no "stolen" verdict, but reports every redirect as
/// transmitted; one to ifindex 0 discards the packet.
#[inline(always)]
pub fn consumed_on_egress() -> Action {
    redirect(0, 0)
}

/// The verdict that sends the packet to interface `ifindex`: out of it, or
/// into its ingress with `BPF_F_INGRESS`.
#[inline(always)]
pub fn redirect(ifindex: u32, flags: u64) -> Action {
    // SAFETY: helper without preconditions.
    unsafe { bpf_redirect(ifindex, flags) as Action }
}

/// Why a packet was not translated.
#[derive(Clone, Copy)]
pub enum Failure {
    /// The packet is valid but cannot be translated. On ingress it is handed
    /// to the IPv6 stack untouched, whose unreachable route for the NAT64
    /// prefix answers with an ICMPv6 error (rate-limited by the kernel).
    /// Only raised before the packet is modified.
    Reject(Counter),
    /// The packet is discarded silently.
    Drop(Counter),
}

pub type Result<T> = core::result::Result<T, Failure>;

impl Failure {
    pub const MALFORMED: Self = Self::Drop(Counter::DroppedMalformed);
    pub const INTERNAL: Self = Self::Drop(Counter::DroppedInternal);
    pub const UNSUPPORTED: Self = Self::Reject(Counter::RejectedUnsupported);

    /// Action on the IPv6 ingress path.
    #[inline(always)]
    pub fn ingress_action(self) -> Action {
        match self {
            Self::Reject(counter) => {
                stats::count(counter);
                CONTINUE
            }
            Self::Drop(counter) => {
                stats::count(counter);
                SHOT
            }
        }
    }

    /// Action on the IPv4 egress path. A rejected IPv4 packet must not reach
    /// the wire: it is addressed to a placeholder link-layer address.
    ///
    /// A packet for a pool address without a binding disappears quietly,
    /// as it would on its way to a host that is gone, and as RFC 6146
    /// has it: the ICMP error is optional for UDP and ICMP (§3.5.1,
    /// §3.5.3), TCP is discarded silently, and so is a SYN under the
    /// policy that drops connections from the IPv4 side (§3.5.2.2). [`SHOT`] would tell
    /// a sender on this router that the transmission failed locally, and
    /// TCP then repeats a keep-alive probe twice a second without ever
    /// counting it as lost: a connection of a client whose binding is gone
    /// would never end.
    #[inline(always)]
    pub fn egress_action(self) -> Action {
        let (Self::Reject(counter) | Self::Drop(counter)) = self;
        stats::count(counter);
        if matches!(counter, Counter::DroppedNoBinding) { consumed_on_egress() } else { SHOT }
    }
}

/// Maps kernel helper errors to [`Failure::INTERNAL`].
pub trait OrInternal<T> {
    fn or_internal(self) -> Result<T>;
}

impl<T, E> OrInternal<T> for core::result::Result<T, E> {
    #[inline(always)]
    fn or_internal(self) -> Result<T> {
        self.map_err(|_| Failure::INTERNAL)
    }
}
