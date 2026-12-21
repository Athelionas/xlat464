//! Discovery of the network's NAT64 prefix, for a CLAT without a configured
//! one.
//!
//! * **PREF64** (RFC 8781): the prefix in an option of the uplink's router
//!   advertisements. The daemon listens for them itself, on a raw ICMPv6
//!   socket, so that it depends on no network manager, and solicits one when
//!   it starts looking.
//! * **DNS64** (RFC 7050): the prefix in which the network's resolver
//!   synthesises an address for the IPv4-only name `ipv4only.arpa`. Only
//!   used while no router advertises a prefix, and only if the configuration
//!   allows it: the answer cannot be authenticated (RFC 7050 §3.1), whereas
//!   a router advertisement is trusted as much as the routes it brings.
//!
//! Everything received is untrusted input: advertisements are validated as
//! RFC 4861 §6.1.2 requires, and the number of prefixes remembered is
//! bounded.

use std::{
    io,
    mem::{size_of, size_of_val, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use log::{debug, info};
use tokio::{
    io::{Interest, unix::AsyncFd},
    time::Instant,
};
use xlat464_common::addr;

use crate::config::{Ipv6Net, is_nat64_prefix};

/// ICMPv6 types (RFC 4861).
const ROUTER_SOLICITATION: u8 = 133;
const ROUTER_ADVERTISEMENT: u8 = 134;
/// Length of a router advertisement before its options.
const ADVERTISEMENT_HEADER_LEN: usize = 16;
/// The PREF64 option (RFC 8781 §4): 16 bytes.
const OPTION_PREF64: u8 = 38;
const PREF64_LEN: usize = 16;
/// Prefix lengths by the option's prefix length code.
const PREF64_LENGTHS: [u8; 6] = [96, 64, 56, 48, 40, 32];
/// Neighbour discovery packets are sent with this hop limit and are invalid
/// with any other: they have then crossed a router.
const ND_HOP_LIMIT: libc::c_int = 255;
/// `ICMP6_FILTER` of `<linux/icmpv6.h>`.
const ICMP6_FILTER: libc::c_int = 1;
/// The all-routers multicast address.
const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

/// Advertised prefixes remembered at most: more than any sane network has,
/// and a bound for a hostile one.
const MAX_ADVERTISED: usize = 16;
/// Solicitations sent while no prefix is known, and their interval
/// (RFC 4861 §10).
const SOLICITATIONS: u32 = 3;
const SOLICITATION_INTERVAL: Duration = Duration::from_secs(4);
/// How long routers get to advertise a prefix before DNS64 is asked.
const PREF64_HEAD_START: Duration = Duration::from_secs(3);
/// How long an advertised prefix stays in use after the link came back
/// without a router confirming it: time for three solicitations.
const RECONFIRMATION: Duration = Duration::from_secs(10);
/// The name with the well-known IPv4 addresses below, and no IPv6 address
/// other than a synthesised one (RFC 7050 §2).
const IPV4_ONLY_NAME: &str = "ipv4only.arpa";
const IPV4_ONLY_ADDRESSES: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 0, 170), Ipv4Addr::new(192, 0, 0, 171)];
/// How long a DNS64 answer is relied on, how soon a failed query is repeated
/// and how long a query may take.
const DNS64_REFRESH: Duration = Duration::from_secs(300);
const DNS64_RETRY: Duration = Duration::from_secs(30);
const DNS64_TIMEOUT: Duration = Duration::from_secs(5);

/// Where a prefix was learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    RouterAdvertisement,
    Dns64,
}

impl std::fmt::Display for Source {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::RouterAdvertisement => "a router advertisement (RFC 8781)",
            Self::Dns64 => "DNS64 (RFC 7050)",
        })
    }
}

/// A PREF64 option: a prefix and how long it may be used. A lifetime of
/// zero withdraws it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pref64 {
    pub prefix: Ipv6Net,
    pub lifetime: Duration,
}

/// The PREF64 options of a router advertisement, given from its ICMPv6
/// header on. `None` if it is not a well-formed advertisement.
pub fn parse_advertisement(packet: &[u8]) -> Option<Vec<Pref64>> {
    if packet.len() < ADVERTISEMENT_HEADER_LEN || packet[0] != ROUTER_ADVERTISEMENT || packet[1] != 0 {
        return None;
    }
    let mut found = Vec::new();
    let mut options = &packet[ADVERTISEMENT_HEADER_LEN..];
    while !options.is_empty() {
        // Type, length in units of 8 bytes. A zero length invalidates the
        // whole packet (RFC 4861 §6.1.2).
        let len = usize::from(*options.get(1)?) * 8;
        if len == 0 || len > options.len() {
            return None;
        }
        let (option, rest) = options.split_at(len);
        if option[0] == OPTION_PREF64 && len == PREF64_LEN && found.len() < MAX_ADVERTISED {
            found.extend(parse_pref64(option));
        }
        options = rest;
    }
    Some(found)
}

/// One PREF64 option; `None` if it carries no usable NAT64 prefix.
fn parse_pref64(option: &[u8]) -> Option<Pref64> {
    // 13 bits of lifetime in units of 8 seconds, 3 bits of length code.
    let field = u16::from_be_bytes([option[2], option[3]]);
    let len = *PREF64_LENGTHS.get(usize::from(field & 0b111))?;
    let mut address = [0; 16];
    address[..12].copy_from_slice(&option[4..16]);
    let prefix = Ipv6Net::containing(address.into(), len);
    is_nat64_prefix(&prefix).then_some(Pref64 { prefix, lifetime: Duration::from_secs(u64::from(field >> 3) * 8) })
}

/// The NAT64 prefix in which `address`, an answer for `ipv4only.arpa`, was
/// synthesised (RFC 7050 §3): the one that has a well-known address at the
/// position of its length and nothing else behind the prefix.
pub fn prefix_of_synthesised(address: Ipv6Addr) -> Option<Ipv6Net> {
    let octets = address.octets();
    addr::VALID_PREFIX_LENGTHS.iter().rev().find_map(|&len| {
        let ipv4 = addr::extract(&octets, len);
        let prefix = Ipv6Net::containing(address, len as u8);
        let is_synthesised =
            IPV4_ONLY_ADDRESSES.contains(&ipv4.into()) && addr::embed(&prefix.addr.octets(), len, ipv4) == octets;
        (is_synthesised && is_nat64_prefix(&prefix)).then_some(prefix)
    })
}

/// A prefix a router advertised.
struct Advertised {
    router: Ipv6Addr,
    prefix: Ipv6Net,
    expires: Instant,
}

/// The NAT64 prefixes known for an uplink.
pub struct Discovery {
    socket: AsyncFd<OwnedFd>,
    /// The uplink's index, as the scope of link-local addresses.
    scope: u32,
    advertised: Vec<Advertised>,
    solicitations_left: u32,
    next_solicitation: Instant,
    /// `None` unless the configuration allows DNS64.
    dns64: Option<Dns64>,
}

/// What DNS64 said last.
struct Dns64 {
    prefixes: Vec<Ipv6Net>,
    next_query: Instant,
}

impl Discovery {
    /// Starts listening for router advertisements on `uplink`.
    pub fn open(uplink: &str, use_dns64: bool) -> Result<Self> {
        let (socket, scope) =
            open_socket(uplink).with_context(|| format!("listening for router advertisements on {uplink}"))?;
        // SAFETY: the socket is owned by the `AsyncFd` and closed with it.
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }
            .context("registering the ICMPv6 socket")?;
        let now = Instant::now();
        let mut discovery = Self {
            socket,
            scope,
            advertised: Vec::new(),
            solicitations_left: 0,
            next_solicitation: now,
            dns64: use_dns64.then(|| Dns64 { prefixes: Vec::new(), next_query: now }),
        };
        discovery.restart();
        Ok(discovery)
    }

    /// Forgets everything and asks again: the host may be on another
    /// network.
    pub fn restart(&mut self) {
        let now = Instant::now();
        self.advertised.clear();
        self.solicitations_left = SOLICITATIONS;
        self.next_solicitation = now;
        if let Some(dns64) = &mut self.dns64 {
            dns64.prefixes.clear();
            dns64.next_query = now + PREF64_HEAD_START;
        }
    }

    /// The link was down and is up again, perhaps on another network: what
    /// is known holds only if the network confirms it soon. A prefix that
    /// routers advertise again, or DNS64 still answers with, stays in use
    /// without interruption.
    pub fn reconfirm(&mut self) {
        self.reconfirm_except(None);
    }

    /// As [`Self::reconfirm`], but what `trusted` advertised holds without
    /// confirmation.
    fn reconfirm_except(&mut self, trusted: Option<Ipv6Addr>) {
        let now = Instant::now();
        for advertised in self.advertised.iter_mut().filter(|advertised| Some(advertised.router) != trusted) {
            advertised.expires = advertised.expires.min(now + RECONFIRMATION);
        }
        self.solicitations_left = SOLICITATIONS;
        self.next_solicitation = now;
        if let Some(dns64) = &mut self.dns64 {
            // Not at once: the resolver may need the link for a moment.
            dns64.next_query = dns64.next_query.min(now + PREF64_HEAD_START);
        }
    }

    /// Whether a prefix is known without waiting for the network.
    pub fn knows_a_prefix(&self) -> bool {
        self.select(None).is_some()
    }

    /// Waits until the prefix to use is no longer `current`, and returns it
    /// with its source: `None` when there is none.
    pub async fn changed(&mut self, current: Option<Ipv6Net>) -> Result<Option<(Ipv6Net, Source)>> {
        loop {
            let now = Instant::now();
            self.advertised.retain(|advertised| advertised.expires > now);
            self.solicit(now);
            if self.advertised.is_empty() {
                self.query_dns64(now).await;
            }
            let selected = self.select(current);
            if selected.map(|(prefix, _)| prefix) != current {
                return Ok(selected);
            }
            let wake_up = self.next_event();
            tokio::select! {
                received = receive(&self.socket) => {
                    if let Some((router, options)) = received? {
                        self.note(router, &options, current);
                    }
                }
                () = sleep_until(wake_up) => {}
            }
        }
    }

    /// The prefix to use: `current` as long as it stays known, so that a
    /// second router or prefix does not interrupt anything; an advertised
    /// one before DNS64's (RFC 8781 §5).
    fn select(&self, current: Option<Ipv6Net>) -> Option<(Ipv6Net, Source)> {
        let advertised = || self.advertised.iter().map(|advertised| advertised.prefix);
        let from_dns64 = || self.dns64.iter().flat_map(|dns64| dns64.prefixes.iter().copied());
        let (mut candidates, source): (Vec<_>, _) = if advertised().next().is_some() {
            (advertised().collect(), Source::RouterAdvertisement)
        } else {
            (from_dns64().collect(), Source::Dns64)
        };
        if let Some(current) = current.filter(|current| candidates.contains(current)) {
            return Some((current, source));
        }
        // Any would do; the same one every time.
        candidates.sort_by_key(|prefix| (prefix.addr, prefix.len));
        candidates.first().map(|&prefix| (prefix, source))
    }

    /// Records the PREF64 options of one router's advertisement, while
    /// `current` is the prefix in use.
    ///
    /// A router not heard before that advertises other prefixes than the
    /// one in use may mean another network, reached without the link going
    /// down: the prefix in use then holds only if its routers confirm it,
    /// as after the link came back.
    fn note(&mut self, router: Ipv6Addr, options: &[Pref64], current: Option<Ipv6Net>) {
        let now = Instant::now();
        let is_new = !self.advertised.iter().any(|known| known.router == router);
        let mut recorded = false;
        for option in options {
            self.advertised.retain(|known| !(known.router == router && known.prefix == option.prefix));
            if !option.lifetime.is_zero() && self.advertised.len() < MAX_ADVERTISED {
                self.advertised.push(Advertised { router, prefix: option.prefix, expires: now + option.lifetime });
                recorded = true;
            }
        }
        let has_current = |discovery: &Self| {
            discovery.advertised.iter().any(|known| known.router == router && Some(known.prefix) == current)
        };
        if is_new && recorded && current.is_some() && !has_current(self) {
            self.reconfirm_except(Some(router));
        } else if recorded && self.advertised.iter().all(|known| known.expires > now + RECONFIRMATION) {
            // Answered, and nothing waits for a confirmation.
            self.solicitations_left = 0;
        }
    }

    /// When something is due without a packet arriving.
    fn next_event(&self) -> Option<Instant> {
        let expiry = self.advertised.iter().map(|advertised| advertised.expires).min();
        let solicitation = (self.solicitations_left > 0).then_some(self.next_solicitation);
        // DNS64 is asked only while no router advertises a prefix.
        let query = self.dns64.as_ref().filter(|_| expiry.is_none()).map(|dns64| dns64.next_query);
        [expiry, solicitation, query].into_iter().flatten().min()
    }

    /// Asks the routers for an advertisement, if one is due.
    fn solicit(&mut self, now: Instant) {
        if self.solicitations_left == 0 || now < self.next_solicitation {
            return;
        }
        self.solicitations_left -= 1;
        self.next_solicitation = now + SOLICITATION_INTERVAL;
        // Fails while the uplink is down or has no link-local address yet;
        // routers also advertise unasked.
        if let Err(error) = send_solicitation(&self.socket, self.scope) {
            debug!("soliciting a router advertisement: {error}");
        }
    }

    /// Asks the resolver for `ipv4only.arpa`, if that is due.
    async fn query_dns64(&mut self, now: Instant) {
        let Some(dns64) = &mut self.dns64 else { return };
        if now < dns64.next_query {
            return;
        }
        // The resolver blocks. A lookup that outlives the timeout finishes
        // on its thread and its answer is discarded.
        let lookup =
            tokio::task::spawn_blocking(|| (IPV4_ONLY_NAME, 0).to_socket_addrs().map(Iterator::collect::<Vec<_>>));
        let answers = match tokio::time::timeout(DNS64_TIMEOUT, lookup).await {
            Ok(Ok(Ok(answers))) => answers,
            _ => Vec::new(),
        };
        let mut prefixes: Vec<_> = answers
            .into_iter()
            .filter_map(|answer| match answer {
                SocketAddr::V6(answer) => prefix_of_synthesised(*answer.ip()),
                SocketAddr::V4(_) => None,
            })
            .collect();
        prefixes.sort_by_key(|prefix| (prefix.addr, prefix.len));
        prefixes.dedup();
        prefixes.truncate(MAX_ADVERTISED);
        if prefixes.is_empty() && !dns64.prefixes.is_empty() {
            info!("DNS64 no longer answers with a NAT64 prefix");
        }
        dns64.next_query = Instant::now() + if prefixes.is_empty() { DNS64_RETRY } else { DNS64_REFRESH };
        dns64.prefixes = prefixes;
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn set_option<T>(socket: &OwnedFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` is a live object of the size given.
    check(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (value as *const T).cast(),
            size_of_val(value) as libc::socklen_t,
        )
    })
}

/// A raw ICMPv6 socket on `uplink` that receives router advertisements only.
/// Returns it with the interface's index.
fn open_socket(uplink: &str) -> Result<(OwnedFd, u32)> {
    let name = std::ffi::CString::new(uplink)?;
    // SAFETY: `name` is a NUL-terminated string.
    let scope = unsafe { libc::if_nametoindex(name.as_ptr()) };
    ensure!(scope != 0, "no such interface");
    // SAFETY: creates a descriptor, owned from the next line on.
    let fd = unsafe {
        libc::socket(libc::AF_INET6, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, libc::IPPROTO_ICMPV6)
    };
    check(fd).context("opening a raw ICMPv6 socket (needs CAP_NET_RAW)")?;
    // SAFETY: `fd` is a descriptor nothing else owns.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };

    // First of all, before anything can be queued: block every ICMPv6 type
    // but one. A set bit blocks.
    let mut filter = [u32::MAX; 8];
    filter[usize::from(ROUTER_ADVERTISEMENT >> 5)] &= !(1 << (ROUTER_ADVERTISEMENT & 31));
    set_option(&socket, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &filter).context("setting the ICMPv6 filter")?;
    // SAFETY: the interface name with its length, NUL included.
    check(unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr().cast(),
            name.as_bytes_with_nul().len() as libc::socklen_t,
        )
    })
    .context("binding to the interface")?;
    let on: libc::c_int = 1;
    set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, &on).context("asking for the hop limit")?;
    set_option(&socket, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &ND_HOP_LIMIT)
        .context("setting the hop limit")?;
    Ok((socket, scope))
}

fn send_solicitation(socket: &AsyncFd<OwnedFd>, scope: u32) -> io::Result<()> {
    // Type, code, checksum (filled in by the kernel) and four reserved
    // bytes. No source link-layer option: the answer may go to all nodes.
    let packet = [ROUTER_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
    // SAFETY: plain C struct for which all-zero is a valid value.
    let mut target: libc::sockaddr_in6 = unsafe { zeroed() };
    target.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    target.sin6_addr.s6_addr = ALL_ROUTERS.octets();
    target.sin6_scope_id = scope;
    // SAFETY: `packet` and `target` are live for the call, with their sizes.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&raw const target).cast(),
            size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Waits for a packet. Returns the router and its PREF64 options if it is a
/// valid router advertisement (RFC 4861 §6.1.2): sent from a link-local
/// address and not forwarded by a router. The kernel has verified the
/// checksum.
async fn receive(socket: &AsyncFd<OwnedFd>) -> Result<Option<(Ipv6Addr, Vec<Pref64>)>> {
    let mut packet = [0u8; 1500];
    let (len, router, hop_limit) = socket
        .async_io(Interest::READABLE, |socket| receive_packet(socket, &mut packet))
        .await
        .context("receiving a router advertisement")?;
    if hop_limit != Some(ND_HOP_LIMIT) || !router.is_unicast_link_local() {
        return Ok(None);
    }
    Ok(parse_advertisement(&packet[..len]).map(|options| (router, options)))
}

/// One packet with its sender and hop limit.
fn receive_packet(socket: &OwnedFd, packet: &mut [u8]) -> io::Result<(usize, Ipv6Addr, Option<libc::c_int>)> {
    // SAFETY: plain C structs for which all-zero is a valid value.
    let mut sender: libc::sockaddr_in6 = unsafe { zeroed() };
    let mut message: libc::msghdr = unsafe { zeroed() };
    // Aligned for control message headers; room for the hop limit.
    let mut control = [0u64; 8];
    let mut buffer = libc::iovec { iov_base: packet.as_mut_ptr().cast(), iov_len: packet.len() };
    message.msg_name = (&raw mut sender).cast();
    message.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    message.msg_iov = &raw mut buffer;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = size_of_val(&control) as _;
    // SAFETY: every pointer in `message` refers to a live buffer of the
    // length given with it.
    let len = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
    if len < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut hop_limit = None;
    // SAFETY: the kernel filled `msg_control` with `msg_controllen` bytes of
    // well-formed control messages, which the CMSG functions walk.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::IPPROTO_IPV6 && (*header).cmsg_type == libc::IPV6_HOPLIMIT {
                hop_limit = Some(libc::CMSG_DATA(header).cast::<libc::c_int>().read_unaligned());
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    // A truncated packet is longer than any advertisement worth parsing.
    let len = if message.msg_flags & libc::MSG_TRUNC != 0 { 0 } else { len as usize };
    Ok((len, sender.sin6_addr.s6_addr.into(), hop_limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(text: &str) -> Ipv6Net {
        text.parse().unwrap()
    }

    /// A PREF64 option: lifetime in seconds, length code, prefix.
    fn pref64(lifetime: u16, code: u8, prefix: &str) -> Vec<u8> {
        let mut option = vec![OPTION_PREF64, 2];
        option.extend(((lifetime / 8) << 3 | u16::from(code)).to_be_bytes());
        option.extend(&prefix.parse::<Ipv6Addr>().unwrap().octets()[..12]);
        option
    }

    fn advertisement(options: &[Vec<u8>]) -> Vec<u8> {
        let mut packet = vec![ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        packet.extend(options.concat());
        packet
    }

    #[test]
    fn reads_pref64_options_of_every_length() {
        // A source link-layer address option in front.
        let other = vec![1, 1, 2, 0, 0, 0, 0, 1];
        let packet = advertisement(&[other, pref64(1800, 0, "64:ff9b::"), pref64(600, 3, "2001:db8:64::")]);
        assert_eq!(
            parse_advertisement(&packet).unwrap(),
            [
                Pref64 { prefix: net("64:ff9b::/96"), lifetime: Duration::from_secs(1800) },
                Pref64 { prefix: net("2001:db8:64::/48"), lifetime: Duration::from_secs(600) },
            ]
        );
        for (code, len) in [(0, 96), (1, 64), (2, 56), (3, 48), (4, 40), (5, 32)] {
            let options = parse_advertisement(&advertisement(&[pref64(8, code, "2001:db8::")])).unwrap();
            assert_eq!(options[0].prefix.len, len);
        }
        // A withdrawal, and an advertisement without the option.
        let withdrawn = parse_advertisement(&advertisement(&[pref64(0, 0, "64:ff9b::")])).unwrap();
        assert!(withdrawn[0].lifetime.is_zero());
        assert_eq!(parse_advertisement(&advertisement(&[])).unwrap(), []);
    }

    #[test]
    fn ignores_what_is_not_a_usable_prefix() {
        // Bits behind a shorter prefix are not part of it.
        let options = parse_advertisement(&advertisement(&[pref64(600, 5, "2001:db8:ffff:ffff::")])).unwrap();
        assert_eq!(options[0].prefix, net("2001:db8::/32"));
        // Reserved length codes, and a non-zero "u" octet (RFC 6052 §2.2).
        assert_eq!(parse_advertisement(&advertisement(&[pref64(600, 6, "64:ff9b::")])).unwrap(), []);
        assert_eq!(parse_advertisement(&advertisement(&[pref64(600, 0, "2001:db8:0:0:ff00::")])).unwrap(), []);
        // An option of the wrong size is skipped like an unknown one.
        let mut long = pref64(600, 0, "64:ff9b::");
        long[1] = 3;
        long.extend([0; 8]);
        assert_eq!(parse_advertisement(&advertisement(&[long])).unwrap(), []);
    }

    #[test]
    fn rejects_malformed_advertisements() {
        let valid = advertisement(&[pref64(600, 0, "64:ff9b::")]);
        assert!(parse_advertisement(&valid[..15]).is_none(), "shorter than the header");
        assert!(parse_advertisement(&valid[..valid.len() - 1]).is_none(), "truncated option");
        let mut solicitation = valid.clone();
        solicitation[0] = ROUTER_SOLICITATION;
        assert!(parse_advertisement(&solicitation).is_none());
        let mut coded = valid.clone();
        coded[1] = 1;
        assert!(parse_advertisement(&coded).is_none());
        let mut empty_option = valid.clone();
        empty_option.extend([1, 0, 0, 0, 0, 0, 0, 0]);
        assert!(parse_advertisement(&empty_option).is_none(), "an option of length zero");
        // Far more options than are remembered.
        let many = advertisement(&vec![pref64(600, 0, "64:ff9b::"); 80]);
        assert_eq!(parse_advertisement(&many).unwrap().len(), MAX_ADVERTISED);
    }

    #[test]
    fn finds_the_prefix_of_a_synthesised_address() {
        let prefix = |text: &str| prefix_of_synthesised(text.parse().unwrap());
        assert_eq!(prefix("64:ff9b::192.0.0.170"), Some(net("64:ff9b::/96")));
        assert_eq!(prefix("64:ff9b::192.0.0.171"), Some(net("64:ff9b::/96")));
        assert_eq!(prefix("2001:db8:64::192.0.0.170"), Some(net("2001:db8:64::/96")));
        // RFC 6052 §2.4: the address is split around the "u" octet.
        assert_eq!(prefix("2001:db8:c000:aa::"), Some(net("2001:db8::/32")));
        assert_eq!(prefix("2001:db8:1c0:0:aa::"), Some(net("2001:db8:100::/40")));
        assert_eq!(prefix("2001:db8:122:c000:0:aa00::"), Some(net("2001:db8:122::/48")));
        assert_eq!(prefix("2001:db8:122:3c0:0:ab::"), Some(net("2001:db8:122:300::/56")));
        assert_eq!(prefix("2001:db8:122:344:c0:0:aa00:0"), Some(net("2001:db8:122:344::/64")));
        // Not synthesised: a native address, another IPv4 address, or bits
        // behind the embedded address.
        assert_eq!(prefix("2001:db8::1"), None);
        assert_eq!(prefix("64:ff9b::192.0.2.1"), None);
        assert_eq!(prefix("2001:db8:c000:aa::1"), None);
        assert_eq!(prefix("::"), None);
    }

    /// Without a raw socket, which needs privileges: nothing is received.
    fn discovery(use_dns64: bool) -> Discovery {
        let socket = OwnedFd::from(std::os::unix::net::UnixDatagram::unbound().unwrap());
        Discovery {
            // SAFETY: as in `Discovery::open`.
            socket: unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE) }.unwrap(),
            scope: 1,
            advertised: Vec::new(),
            solicitations_left: 0,
            next_solicitation: Instant::now(),
            dns64: use_dns64.then(|| Dns64 { prefixes: Vec::new(), next_query: Instant::now() }),
        }
    }

    #[test]
    fn prefers_advertised_prefixes_and_keeps_the_current_one() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _guard = runtime.enter();
        let mut discovery = discovery(true);
        let (router, other) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        let option = |prefix: &str, secs| Pref64 { prefix: net(prefix), lifetime: Duration::from_secs(secs) };
        assert_eq!(discovery.select(None), None);

        discovery.dns64.as_mut().unwrap().prefixes = vec![net("2001:db8:64::/96")];
        assert_eq!(discovery.select(None), Some((net("2001:db8:64::/96"), Source::Dns64)));

        discovery.note(router, &[option("64:ff9b::/96", 600)], None);
        assert_eq!(discovery.select(None), Some((net("64:ff9b::/96"), Source::RouterAdvertisement)));
        // A second prefix does not displace the one in use, whichever it is.
        discovery.note(other, &[option("2001:db8:1::/96", 600)], None);
        assert_eq!(discovery.select(Some(net("64:ff9b::/96"))).unwrap().0, net("64:ff9b::/96"));
        assert_eq!(discovery.select(Some(net("2001:db8:1::/96"))).unwrap().0, net("2001:db8:1::/96"));
        assert_eq!(discovery.select(None).unwrap().0, net("64:ff9b::/96"));

        // One router's withdrawal leaves the other router's prefix.
        discovery.note(other, &[option("64:ff9b::/96", 0)], None);
        assert_eq!(discovery.advertised.len(), 2);
        discovery.note(router, &[option("64:ff9b::/96", 0)], None);
        assert_eq!(discovery.select(Some(net("64:ff9b::/96"))).unwrap().0, net("2001:db8:1::/96"));
        discovery.note(other, &[option("2001:db8:1::/96", 0)], None);
        assert_eq!(discovery.select(None), Some((net("2001:db8:64::/96"), Source::Dns64)));

        // After the link came back, a prefix holds only if confirmed.
        discovery.note(router, &[option("64:ff9b::/96", 600)], None);
        discovery.reconfirm();
        let soon = Instant::now() + RECONFIRMATION;
        assert!(discovery.advertised.iter().all(|advertised| advertised.expires <= soon));
        assert_eq!(discovery.solicitations_left, SOLICITATIONS);
        assert!(discovery.next_event().unwrap() <= Instant::now(), "a solicitation is due");
        discovery.note(router, &[option("64:ff9b::/96", 600)], None);
        assert!(discovery.advertised.iter().all(|advertised| advertised.expires > soon), "confirmed");
        assert_eq!(discovery.solicitations_left, 0);
        discovery.note(router, &[option("64:ff9b::/96", 0)], None);

        // The table is bounded.
        for index in 0..40u16 {
            discovery.note(router, &[option(&format!("2001:db8:{index:x}::/96"), 600)], None);
        }
        assert_eq!(discovery.advertised.len(), MAX_ADVERTISED);
    }

    #[test]
    fn a_new_router_with_another_prefix_asks_for_confirmation() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let _guard = runtime.enter();
        let mut discovery = discovery(false);
        let (router, other) = ("fe80::1".parse().unwrap(), "fe80::2".parse().unwrap());
        let option = |prefix: &str, secs| Pref64 { prefix: net(prefix), lifetime: Duration::from_secs(secs) };
        let current = Some(net("64:ff9b::/96"));
        let expiry_of = |discovery: &Discovery, router: Ipv6Addr| {
            discovery.advertised.iter().find(|known| known.router == router).unwrap().expires
        };
        discovery.note(router, &[option("64:ff9b::/96", 600)], None);
        assert_eq!(discovery.solicitations_left, 0);

        // Another router with the prefix in use changes nothing.
        discovery.note(other, &[option("64:ff9b::/96", 600)], current);
        let soon = Instant::now() + RECONFIRMATION;
        assert!(expiry_of(&discovery, router) > soon);
        discovery.note(other, &[option("64:ff9b::/96", 0)], current);

        // One with another prefix: the one in use needs its router again.
        discovery.note(other, &[option("2001:db8:1::/96", 600)], current);
        let soon = Instant::now() + RECONFIRMATION;
        assert!(expiry_of(&discovery, router) <= soon, "awaits confirmation");
        assert!(expiry_of(&discovery, other) > soon, "the new router's holds");
        assert_eq!(discovery.solicitations_left, SOLICITATIONS);
        assert_eq!(discovery.select(current).unwrap().0, net("64:ff9b::/96"));
        // The new router's answer does not end the solicitations.
        discovery.note(other, &[option("2001:db8:1::/96", 600)], current);
        assert_eq!(discovery.solicitations_left, SOLICITATIONS);
        // The old router's does: both stay, as on a network with two routers.
        discovery.note(router, &[option("64:ff9b::/96", 600)], current);
        assert!(expiry_of(&discovery, router) > soon);
        assert_eq!(discovery.solicitations_left, 0);
        // Known routers do not start it again.
        discovery.note(other, &[option("2001:db8:1::/96", 600)], current);
        assert!(expiry_of(&discovery, router) > soon);

        // Without a confirmation the old prefix goes, and the new one is used.
        let mut discovery = self::discovery(false);
        discovery.note(router, &[option("64:ff9b::/96", 600)], None);
        discovery.note(other, &[option("2001:db8:1::/96", 600)], current);
        let later = Instant::now() + RECONFIRMATION;
        discovery.advertised.retain(|known| known.expires > later);
        assert_eq!(discovery.select(current).unwrap().0, net("2001:db8:1::/96"));
    }

    /// The log names where a prefix came from, never the prefix.
    #[test]
    fn a_source_is_named_by_its_specification() {
        assert_eq!(Source::RouterAdvertisement.to_string(), "a router advertisement (RFC 8781)");
        assert_eq!(Source::Dns64.to_string(), "DNS64 (RFC 7050)");
    }

    #[test]
    fn a_failed_system_call_reports_its_error() {
        check(0).unwrap();
        check(3).unwrap();
        // SAFETY: closing a descriptor that is not open only fails.
        let error = check(unsafe { libc::close(-1) }).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EBADF));
    }

    #[tokio::test]
    async fn waits_for_a_deadline_only_if_there_is_one() {
        sleep_until(Some(Instant::now())).await;
        assert!(tokio::time::timeout(Duration::from_millis(10), sleep_until(None)).await.is_err());
    }
}
