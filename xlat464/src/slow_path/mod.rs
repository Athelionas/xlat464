//! The slow path: datagrams the data path cannot translate one fragment at
//! a time.
//!
//! The data path copies their fragments into a ring buffer, with the
//! addresses of the translation (bindings are resolved there). Here they
//! are reassembled, translated and fragmented to fit the MTU of the LAN
//! interface they were punted on, then written to a TAP device whose
//! ingress program delivers them: IPv4 as if received on that interface,
//! IPv6 out of it to the client.
//!
//! Fragments are held in memory for at most [`reassembly::TIMEOUT`]: a timer
//! is armed while any are held. They are never logged (data minimisation).

mod fragment;
mod icmp_error;
mod reassembly;
mod tap;
mod translate;

use std::{borrow::Cow, io, time::Instant};

use anyhow::{Context, Result};
use aya::maps::{MapData, RingBuf};
use log::{debug, info};
use tokio::io::{Interest, unix::AsyncFd};
use xlat464_common::{
    maps::{PUNT_TO_IPV4, PuntHeader, inject_source_mac},
    proto::{ETH_P_IP, ETH_P_IPV6, IPV4_HLEN},
};

pub use self::tap::Tap;
use self::{
    reassembly::{Discard, Outcome, Reassembler},
    translate::{Datagram, Rejection},
};
use crate::network::Lan;

/// Records handled per wake-up. A flood of punted packets then cannot keep
/// the daemon from its timers and signals.
const MAX_BATCH: usize = 256;

/// What the slow path knows about the LAN interfaces: the Ethernet addresses
/// of the frames it writes to the TAP device, and the MTU to fragment for.
#[derive(Clone, Debug)]
pub struct Frames {
    tap_mac: [u8; 6],
    lan: Vec<Link>,
}

#[derive(Clone, Copy, Debug)]
struct Link {
    index: u32,
    /// The interface's address, on Ethernet.
    mac: Option<[u8; 6]>,
    mtu: usize,
}

/// Destination and source address of a frame.
type Addresses = ([u8; 6], [u8; 6]);

impl Frames {
    pub fn new(lan: &Lan, tap_mac: [u8; 6]) -> Self {
        let mut frames = Self { tap_mac, lan: Vec::new() };
        frames.follow(lan);
        frames
    }

    /// Takes over the interfaces' current MTUs.
    fn follow(&mut self, lan: &Lan) {
        self.lan = lan
            .interfaces()
            .iter()
            .map(|interface| Link { index: interface.index, mac: interface.mac, mtu: interface.mtu as usize })
            .collect();
    }

    /// The LAN interface with index `ifindex`, if it is one.
    fn link(&self, ifindex: u32) -> Option<Link> {
        self.lan.iter().copied().find(|link| link.index == ifindex)
    }

    /// For a packet belonging to `link`, which the source address names to
    /// the injecting program. An IPv4 packet enters the stack through that
    /// interface: the destination must then be a unicast address of it, or
    /// the IPv4 stack would not forward the packet. An IPv6 packet is
    /// addressed by the injecting program itself.
    fn addresses(&self, link: Link, ether_type: u16) -> Addresses {
        let dst = if ether_type == ETH_P_IP { link.mac.unwrap_or(self.tap_mac) } else { self.tap_mac };
        (dst, inject_source_mac(link.index))
    }
}

/// What happened to punted fragments, logged when the daemon stops.
#[derive(Debug, Default)]
struct Counters {
    translated: u64,
    malformed: u64,
    bad_checksum: u64,
    untranslatable: u64,
    invalid_fragments: u64,
    busy: u64,
    unknown_interface: u64,
    send_failures: u64,
}

impl Counters {
    fn dropped(&self) -> u64 {
        self.malformed
            + self.bad_checksum
            + self.untranslatable
            + self.invalid_fragments
            + self.busy
            + self.unknown_interface
            + self.send_failures
    }
}

pub struct SlowPath {
    ring: AsyncFd<RingBuf<MapData>>,
    translator: Translator,
}

struct Translator {
    tap: Tap,
    frames: Frames,
    /// The frame being sent, kept to reuse its allocation.
    frame: Vec<u8>,
    reassembler: Reassembler<Datagram>,
    counters: Counters,
}

impl SlowPath {
    pub fn new(ring: RingBuf<MapData>, tap: Tap, frames: Frames) -> Result<Self> {
        Ok(Self {
            // SAFETY: the ring buffer owns its map's file descriptor, which
            // stays open and the same for as long as the ring buffer lives.
            ring: unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }
                .map_err(|error| anyhow::anyhow!("polling the slow-path ring buffer: {error}"))?,
            translator: Translator {
                tap,
                frames,
                frame: Vec::new(),
                reassembler: Reassembler::default(),
                counters: Counters::default(),
            },
        })
    }

    /// Waits for punted fragments and handles those available, up to
    /// [`MAX_BATCH`]: the rest is handled by the next call. Returns as well
    /// once incomplete datagrams have timed out and are forgotten.
    pub async fn process(&mut self) -> Result<()> {
        let reassembler = &mut self.translator.reassembler;
        let mut guard = tokio::select! {
            guard = self.ring.readable_mut() => guard.context("polling the slow-path ring buffer")?,
            () = sleep_until(reassembler.next_timeout()) => {
                reassembler.expire(Instant::now());
                return Ok(());
            }
        };
        let now = Instant::now();
        for _ in 0..MAX_BATCH {
            let Some(record) = guard.get_inner_mut().next() else {
                guard.clear_ready();
                return Ok(());
            };
            self.translator.handle(&record, now);
        }
        // The ring buffer stays ready. Yielding lets the runtime notice
        // timers and signals before the caller comes back for more.
        tokio::task::yield_now().await;
        Ok(())
    }

    /// Follows MTU changes of the LAN interfaces.
    pub fn follow(&mut self, lan: &Lan) {
        self.translator.frames.follow(lan);
    }
}

impl Drop for SlowPath {
    fn drop(&mut self) {
        let counters = &self.translator.counters;
        if counters.translated > 0 || counters.dropped() > 0 {
            info!("slow path: {counters:?}");
        }
    }
}

impl Translator {
    fn handle(&mut self, record: &[u8], now: Instant) {
        if let Err(rejection) = self.try_handle(record, now) {
            let counter = match rejection {
                Failure::Rejected(Rejection::Malformed) => &mut self.counters.malformed,
                Failure::Rejected(Rejection::BadChecksum) => &mut self.counters.bad_checksum,
                Failure::Rejected(Rejection::Untranslatable) => &mut self.counters.untranslatable,
                Failure::Discarded(Discard::Invalid) => &mut self.counters.invalid_fragments,
                Failure::Discarded(Discard::Busy) => &mut self.counters.busy,
                Failure::UnknownInterface => &mut self.counters.unknown_interface,
                Failure::Send(error) => {
                    debug!("slow path: sending a translated packet: {error}");
                    &mut self.counters.send_failures
                }
            };
            *counter += 1;
        }
    }

    fn try_handle(&mut self, record: &[u8], now: Instant) -> Result<(), Failure> {
        let (header, packet) = split_record(record).ok_or(Failure::Rejected(Rejection::Malformed))?;
        let (key, piece) = translate::parse(&header, packet).map_err(Failure::Rejected)?;
        let (datagram, payload) = if piece.offset == 0 && !piece.more {
            // Not fragmented: nothing to reassemble.
            (piece.meta, Cow::Borrowed(piece.data))
        } else {
            match self.reassembler.add(key, piece, now) {
                Outcome::Incomplete => return Ok(()),
                Outcome::Discarded(reason) => return Err(Failure::Discarded(reason)),
                Outcome::Complete(datagram, payload) => (datagram, Cow::Owned(payload)),
            }
        };
        let (protocol, payload) = translate::translate(&datagram, &payload).map_err(Failure::Rejected)?;
        let link = self.frames.link(datagram.ifindex).ok_or(Failure::UnknownInterface)?;
        let ether_type = if datagram.direction == PUNT_TO_IPV4 { ETH_P_IP } else { ETH_P_IPV6 };
        let addresses = self.frames.addresses(link, ether_type);
        let packets = if datagram.direction == PUNT_TO_IPV4 {
            if payload.len() > usize::from(u16::MAX) - IPV4_HLEN {
                return Err(Failure::Rejected(Rejection::Malformed));
            }
            let id = random::<2>().map(u16::from_be_bytes).map_err(Failure::Send)?;
            fragment::ipv4_packets(
                datagram.carried,
                datagram.src_ipv4(),
                datagram.dst_ipv4(),
                protocol,
                &payload,
                link.mtu,
                id,
            )
        } else {
            if payload.len() > usize::from(u16::MAX) {
                return Err(Failure::Rejected(Rejection::Malformed));
            }
            let id = random::<4>().map(u32::from_be_bytes).map_err(Failure::Send)?;
            fragment::ipv6_packets(datagram.carried, &datagram.src, &datagram.dst, protocol, &payload, link.mtu, id)
        };
        for packet in packets {
            self.send(addresses, ether_type, &packet).map_err(Failure::Send)?;
        }
        self.counters.translated += 1;
        Ok(())
    }

    fn send(&mut self, (dst, src): Addresses, ether_type: u16, packet: &[u8]) -> io::Result<()> {
        self.frame.clear();
        self.frame.extend_from_slice(&dst);
        self.frame.extend_from_slice(&src);
        self.frame.extend_from_slice(&ether_type.to_be_bytes());
        self.frame.extend_from_slice(packet);
        self.tap.send(&self.frame)
    }
}

/// Completes at `deadline`, or never without one.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline.into()).await,
        None => std::future::pending().await,
    }
}

enum Failure {
    Rejected(Rejection),
    Discarded(Discard),
    /// Punted on an interface that is not one of the LAN interfaces.
    UnknownInterface,
    Send(io::Error),
}

/// Splits a ring-buffer record into its header and packet.
fn split_record(record: &[u8]) -> Option<(PuntHeader, &[u8])> {
    let (header, packet) = record.split_first_chunk()?;
    let header = PuntHeader::from_bytes(header);
    let packet = packet.get(..header.len as usize)?;
    Some((header, packet))
}

/// Unpredictable fragment identifications (RFC 7739).
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_name_the_interface_a_packet_belongs_to() {
        let tap_mac = [2, 0, 0, 0, 0, 9];
        let lan_mac = [2, 0, 0, 0, 0, 1];
        let frames = Frames {
            tap_mac,
            lan: vec![Link { index: 3, mac: Some(lan_mac), mtu: 1500 }, Link { index: 7, mac: None, mtu: 1420 }],
        };
        let (ethernet, layer3) = (frames.link(3).unwrap(), frames.link(7).unwrap());
        assert!(frames.link(4).is_none(), "not a LAN interface");
        assert_eq!((ethernet.mtu, layer3.mtu), (1500, 1420));
        assert_eq!(frames.addresses(ethernet, ETH_P_IP), (lan_mac, inject_source_mac(3)));
        assert_eq!(frames.addresses(layer3, ETH_P_IP), (tap_mac, inject_source_mac(7)), "no address to match");
        assert_eq!(frames.addresses(ethernet, ETH_P_IPV6), (tap_mac, inject_source_mac(3)));
    }

    #[test]
    fn splits_records() {
        let mut record = vec![0u8; size_of::<PuntHeader>() + 10];
        record[..4].copy_from_slice(&PUNT_TO_IPV4.to_ne_bytes());
        record[4..8].copy_from_slice(&3u32.to_ne_bytes());
        record[8] = 0xaa;
        record[PuntHeader::LEN..PuntHeader::LEN + 3].copy_from_slice(&[1, 2, 3]);
        let (header, packet) = split_record(&record).unwrap();
        assert_eq!(header.direction, PUNT_TO_IPV4);
        assert_eq!(header.src[0], 0xaa);
        assert_eq!(packet, &[1, 2, 3]);
        record[4..8].copy_from_slice(&100u32.to_ne_bytes());
        assert!(split_record(&record).is_none());
    }
}
