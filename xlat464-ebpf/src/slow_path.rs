//! Hands packets that need their whole datagram to the daemon.
//!
//! The data path translates packet by packet. ICMP checksums cover the whole
//! message, though, and so does the UDP checksum IPv6 requires: fragments
//! of such datagrams are copied to the daemon, which reassembles them,
//! translates the datagram and sends the result back through its TAP device
//! (see [`crate::inject`]). So are UDP datagrams without checksum too large
//! for [`crate::packet::Packet::sum`], and ICMP errors whose RFC 4884
//! extension must be moved behind a resized quoted packet.

use core::ptr::addr_of_mut;

use aya_ebpf::{EbpfContext as _, helpers::bpf_skb_load_bytes};
use xlat464_common::maps::{Counter, PUNT_MAX_LARGE_PACKET, PUNT_MAX_PACKET, PuntHeader, PuntRecord};

use crate::{
    maps::PUNT,
    outcome::{Failure, Result},
    packet::Packet,
    stats,
};

/// Copies the packet from its network header into the ring buffer, after
/// `header` (direction and addresses of the translation; the length and the
/// interface are filled in here). The caller then discards the packet.
#[inline(never)]
pub fn punt(pkt: &Packet, header: &PuntHeader) -> Result<()> {
    let len = pkt.len().checked_sub(pkt.l3).ok_or(Failure::MALFORMED)?;
    if len == 0 || len > PUNT_MAX_LARGE_PACKET {
        return Err(Failure::MALFORMED);
    }
    if len <= PUNT_MAX_PACKET {
        copy::<PUNT_MAX_PACKET>(pkt, header, len)
    } else {
        copy::<PUNT_MAX_LARGE_PACKET>(pkt, header, len)
    }?;
    stats::count(Counter::PuntedToSlowPath);
    Ok(())
}

/// Reserves a record with room for `N` packet bytes, the smallest that
/// fits: ring-buffer space is reserved at full record size.
#[inline(always)]
fn copy<const N: usize>(pkt: &Packet, header: &PuntHeader, len: usize) -> Result<()> {
    // Repeated next to the helper call for the verifier.
    if len == 0 || len > N {
        return Err(Failure::MALFORMED);
    }
    let mut entry = PUNT.reserve::<PuntRecord<N>>(0).ok_or(Failure::Drop(Counter::DroppedSlowPathBusy))?;
    let record = entry.as_mut_ptr();
    // SAFETY: the record is reserved and exclusively owned; its fields are
    // written through the pointer, and `len` fits its packet buffer
    // (checked above).
    let loaded = unsafe {
        addr_of_mut!((*record).header).write(PuntHeader { len: len as u32, ifindex: pkt.ifindex(), ..*header });
        bpf_skb_load_bytes(pkt.ctx().as_ptr(), pkt.l3 as u32, addr_of_mut!((*record).packet).cast(), len as u32)
    };
    if loaded != 0 {
        entry.discard(0);
        return Err(Failure::INTERNAL);
    }
    entry.submit(0);
    Ok(())
}
