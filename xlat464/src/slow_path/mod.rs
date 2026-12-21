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

    mod translator {
        use std::{
            fs::File,
            os::{fd::OwnedFd, unix::net::UnixDatagram},
        };

        use xlat464_common::{
            addr::{WELL_KNOWN_PREFIX, embed},
            checksum::{Sum, ipv6_pseudo_header},
            header::Ipv4Header,
            icmp,
            maps::PUNT_TO_IPV6,
            proto::{ETH_HLEN, IPPROTO_FRAGMENT, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPV6_HLEN},
        };

        use super::super::*;

        const CLIENT: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
        const POOL_ADDRESS: [u8; 4] = [10, 64, 0, 5];
        const SERVER: [u8; 4] = [192, 0, 2, 2];
        const TAP_MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];
        const LAN_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
        /// An Ethernet LAN interface, and a layer-3 one (a tunnel).
        const ETHERNET: u32 = 3;
        const TUNNEL: u32 = 7;

        /// A translator whose frames arrive at the returned socket instead
        /// of a TAP device.
        fn translator() -> (Translator, UnixDatagram) {
            let (ours, theirs) = UnixDatagram::pair().unwrap();
            theirs.set_nonblocking(true).unwrap();
            let frames = Frames {
                tap_mac: TAP_MAC,
                lan: vec![
                    Link { index: ETHERNET, mac: Some(LAN_MAC), mtu: 1500 },
                    Link { index: TUNNEL, mac: None, mtu: 1420 },
                ],
            };
            let translator = Translator {
                tap: Tap::to(File::from(OwnedFd::from(ours))),
                frames,
                frame: Vec::new(),
                reassembler: Reassembler::default(),
                counters: Counters::default(),
            };
            (translator, theirs)
        }

        /// The frames sent so far.
        fn sent(socket: &UnixDatagram) -> Vec<Vec<u8>> {
            let mut frames = Vec::new();
            let mut frame = vec![0; 65_536];
            while let Ok(len) = socket.recv(&mut frame) {
                frames.push(frame[..len].to_vec());
            }
            frames
        }

        fn nat64(ipv4: [u8; 4]) -> [u8; 16] {
            embed(&WELL_KNOWN_PREFIX, 96, ipv4)
        }

        fn padded(ipv4: [u8; 4]) -> [u8; 16] {
            let mut address = [0; 16];
            address[..4].copy_from_slice(&ipv4);
            address
        }

        /// A record as the data path writes it to the ring buffer.
        fn record(direction: u32, ifindex: u32, src: [u8; 16], dst: [u8; 16], packet: &[u8]) -> Vec<u8> {
            let mut record = Vec::with_capacity(PuntHeader::LEN + packet.len());
            record.extend(direction.to_ne_bytes());
            record.extend((packet.len() as u32).to_ne_bytes());
            record.extend(src);
            record.extend(dst);
            record.extend([0; 32]);
            record.extend(ifindex.to_ne_bytes());
            record.extend(packet);
            record
        }

        /// An IPv6 packet from the client to the server's NAT64 address.
        fn ipv6_packet(next_header: u8, payload: &[u8]) -> Vec<u8> {
            let mut packet = vec![0x60, 0, 0, 0];
            packet.extend((payload.len() as u16).to_be_bytes());
            packet.extend([next_header, 64]);
            packet.extend(CLIENT);
            packet.extend(nat64(SERVER));
            packet.extend(payload);
            packet
        }

        /// An IPv4 packet, or fragment, from the server to the pool address.
        fn ipv4_packet(protocol: u8, flags_offset: u16, payload: &[u8]) -> Vec<u8> {
            let mut header = Ipv4Header {
                version_ihl: 0x45,
                total_len: ((IPV4_HLEN + payload.len()) as u16).to_be_bytes(),
                id: [0x12, 0x34],
                flags_offset: flags_offset.to_be_bytes(),
                ttl: 63,
                protocol,
                src: SERVER,
                dst: POOL_ADDRESS,
                ..Ipv4Header::default()
            };
            header.fill_checksum();
            [header.to_bytes().as_slice(), payload].concat()
        }

        fn echo_request(len: usize) -> Vec<u8> {
            let mut message: Vec<u8> = (0..len).map(|i| (i * 13) as u8).collect();
            message[..8].copy_from_slice(&[icmp::ICMPV6_ECHO_REQUEST, 0, 0, 0, 0x12, 0x34, 0, 1]);
            let pseudo = ipv6_pseudo_header(&CLIENT, &nat64(SERVER), IPPROTO_ICMPV6, len as u32);
            let checksum = Sum::of(&message).add(pseudo).checksum();
            message[2..4].copy_from_slice(&checksum.to_be_bytes());
            message
        }

        fn to_ipv4(ifindex: u32, packet: &[u8]) -> Vec<u8> {
            record(PUNT_TO_IPV4, ifindex, padded(POOL_ADDRESS), padded(SERVER), packet)
        }

        fn to_ipv6(ifindex: u32, packet: &[u8]) -> Vec<u8> {
            record(PUNT_TO_IPV6, ifindex, nat64(SERVER), CLIENT, packet)
        }

        /// An echo request too long for one packet leaves as IPv4
        /// fragments of the LAN interface's MTU, addressed so that the
        /// injecting program finds the interface and the IPv4 stack
        /// accepts them.
        #[test]
        fn an_echo_request_leaves_as_ipv4_fragments() {
            let (mut translator, socket) = translator();
            let message = echo_request(3008);
            translator.handle(&to_ipv4(ETHERNET, &ipv6_packet(IPPROTO_ICMPV6, &message)), Instant::now());
            let frames = sent(&socket);
            assert_eq!(frames.len(), 3, "1480 + 1480 + 48 bytes");
            let mut reassembled = vec![0; message.len()];
            let mut identification = None;
            for (position, frame) in frames.iter().enumerate() {
                assert_eq!(frame[..6], LAN_MAC, "as if received by the LAN interface");
                assert_eq!(frame[6..12], inject_source_mac(ETHERNET));
                assert_eq!(frame[12..14], ETH_P_IP.to_be_bytes());
                let packet = &frame[ETH_HLEN..];
                assert!(packet.len() <= 1500);
                let header = Ipv4Header::from_bytes(packet.first_chunk().unwrap());
                assert_eq!(Sum::of(&packet[..IPV4_HLEN]).value(), 0xffff);
                assert_eq!((header.src, header.dst, header.protocol), (POOL_ADDRESS, SERVER, IPPROTO_ICMP));
                assert_eq!(header.total_len(), packet.len());
                assert_eq!(header.ttl, 64, "unchanged: the IPv4 stack decrements it when it forwards");
                let fragment = header.fragment().expect("a fragment");
                assert_eq!(fragment.more(), position < 2);
                assert_eq!(*identification.get_or_insert(fragment.id), fragment.id);
                let offset = usize::from(fragment.offset) * 8;
                reassembled[offset..offset + packet.len() - IPV4_HLEN].copy_from_slice(&packet[IPV4_HLEN..]);
            }
            assert_eq!(reassembled[0], icmp::ICMPV4_ECHO_REQUEST);
            assert_eq!(reassembled[4..], message[4..], "identifier, sequence number and data");
            assert_eq!(Sum::of(&reassembled).value(), 0xffff);
            assert_eq!((translator.counters.translated, translator.counters.dropped()), (1, 0));
        }

        /// Fragments of a UDP datagram without checksum are held until
        /// the datagram is whole, in whatever order they arrive, and leave
        /// as IPv6 with the checksum IPv6 requires.
        #[test]
        fn udp_fragments_without_checksum_leave_as_ipv6_with_one() {
            let (mut translator, socket) = translator();
            let mut datagram: Vec<u8> = (0..2000).map(|i| (i * 7) as u8).collect();
            datagram[..8].copy_from_slice(&[0x82, 0x9a, 0x9c, 0x40, 0x07, 0xd0, 0, 0]);
            let now = Instant::now();
            let last = ipv4_packet(IPPROTO_UDP, 185, &datagram[1480..]);
            translator.handle(&to_ipv6(TUNNEL, &last), now);
            assert!(sent(&socket).is_empty(), "nothing leaves before the datagram is whole");
            assert_eq!(translator.counters.translated, 0);
            let first = ipv4_packet(IPPROTO_UDP, 0x2000, &datagram[..1480]);
            translator.handle(&to_ipv6(TUNNEL, &first), now);

            let frames = sent(&socket);
            assert_eq!(frames.len(), 2, "2000 bytes do not fit an MTU of 1420");
            let mut reassembled = vec![0; datagram.len()];
            for frame in &frames {
                assert_eq!(frame[..6], TAP_MAC, "the injecting program addresses IPv6 itself");
                assert_eq!(frame[6..12], inject_source_mac(TUNNEL));
                assert_eq!(frame[12..14], ETH_P_IPV6.to_be_bytes());
                let packet = &frame[ETH_HLEN..];
                assert!(packet.len() <= 1420);
                assert_eq!((packet[0] >> 4, packet[6], packet[7]), (6, IPPROTO_FRAGMENT, 63));
                assert_eq!(usize::from(u16::from_be_bytes([packet[4], packet[5]])), packet.len() - IPV6_HLEN);
                assert_eq!((&packet[8..24], &packet[24..40]), (&nat64(SERVER)[..], &CLIENT[..]));
                assert_eq!(packet[IPV6_HLEN], IPPROTO_UDP);
                let offset = usize::from(u16::from_be_bytes([packet[IPV6_HLEN + 2], packet[IPV6_HLEN + 3]]) & !7);
                let data = &packet[IPV6_HLEN + 8..];
                reassembled[offset..offset + data.len()].copy_from_slice(data);
            }
            assert_ne!(reassembled[6..8], [0, 0]);
            let pseudo = ipv6_pseudo_header(&nat64(SERVER), &CLIENT, IPPROTO_UDP, 2000);
            assert_eq!(Sum::of(&reassembled).add(pseudo).value(), 0xffff);
            assert_eq!(reassembled[8..], datagram[8..]);
            assert_eq!((translator.counters.translated, translator.counters.dropped()), (1, 0));
        }

        /// Whatever cannot be translated is counted by its reason, sends
        /// nothing, and leaves the translator working.
        #[test]
        fn what_is_not_translated_is_counted_by_reason() {
            let (mut translator, socket) = translator();
            let now = Instant::now();
            let echo = ipv6_packet(IPPROTO_ICMPV6, &echo_request(64));

            translator.handle(&[0; PuntHeader::LEN - 1], now);
            let mut truncated = to_ipv4(ETHERNET, &echo);
            truncated.pop();
            translator.handle(&truncated, now);
            translator.handle(&record(5, ETHERNET, [0; 16], [0; 16], &echo), now);
            // An echo of 65 520 bytes fits IPv6 but no IPv4 packet.
            translator.handle(&to_ipv4(ETHERNET, &ipv6_packet(IPPROTO_ICMPV6, &echo_request(65_520))), now);
            assert_eq!(translator.counters.malformed, 4);

            let mut corrupted = echo.clone();
            corrupted[IPV6_HLEN + 20] ^= 1;
            translator.handle(&to_ipv4(ETHERNET, &corrupted), now);
            assert_eq!(translator.counters.bad_checksum, 1);

            translator.handle(&to_ipv4(ETHERNET, &ipv6_packet(IPPROTO_TCP, &[0; 20])), now);
            assert_eq!(translator.counters.untranslatable, 1);

            // A fragment that is not the last, and not a multiple of 8 bytes.
            translator.handle(&to_ipv6(ETHERNET, &ipv4_packet(IPPROTO_UDP, 0x2000, &[0; 12])), now);
            assert_eq!(translator.counters.invalid_fragments, 1);

            translator.handle(&to_ipv4(99, &echo), now);
            assert_eq!(translator.counters.unknown_interface, 1);

            assert!(sent(&socket).is_empty());
            assert_eq!((translator.counters.translated, translator.counters.dropped()), (0, 8));

            translator.handle(&to_ipv4(ETHERNET, &echo), now);
            assert_eq!(sent(&socket).len(), 1);
            drop(socket);
            translator.handle(&to_ipv4(ETHERNET, &echo), now);
            assert_eq!((translator.counters.translated, translator.counters.send_failures), (1, 1));
            assert_eq!(translator.counters.dropped(), 9);
        }

        /// Without a Fragment header a translated datagram that fits the
        /// MTU is one packet, to a layer-3 interface as well.
        #[test]
        fn a_small_datagram_is_one_packet() {
            let (mut translator, socket) = translator();
            let mut datagram = vec![0x82, 0x9a, 0x9c, 0x40, 0, 16, 0, 0];
            datagram.extend([0x55; 8]);
            translator.handle(&to_ipv6(TUNNEL, &ipv4_packet(IPPROTO_UDP, 0, &datagram)), Instant::now());
            let frames = sent(&socket);
            assert_eq!(frames.len(), 1);
            let packet = &frames[0][ETH_HLEN..];
            assert_eq!((packet[6], packet.len()), (IPPROTO_UDP, IPV6_HLEN + 16));
            let pseudo = ipv6_pseudo_header(&nat64(SERVER), &CLIENT, IPPROTO_UDP, 16);
            assert_eq!(Sum::of(&packet[IPV6_HLEN..]).add(pseudo).value(), 0xffff);
        }
    }

    #[test]
    fn identifications_are_not_predictable() {
        // RFC 7739. Two draws of 64 bits are equal once in 2^64 runs.
        assert_ne!(random::<8>().unwrap(), random::<8>().unwrap());
    }

    #[tokio::test]
    async fn waits_for_a_deadline_only_if_there_is_one() {
        sleep_until(Some(Instant::now())).await;
        let never = tokio::time::timeout(std::time::Duration::from_millis(10), sleep_until(None));
        assert!(never.await.is_err());
    }
}
