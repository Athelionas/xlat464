//! Connection tracking entries that outlived their binding.
//!
//! The mapping timeout keeps a binding at least as long as any conntrack
//! entry of its pool address, but only while the bindings last: a stop, a
//! crash or a reload that drops a pool discards bindings, and the kernel
//! keeps the entries. The pool address is then given to another client,
//! and whatever the old entry still accepts from the Internet would be
//! delivered to it. Every start of the data path therefore removes the
//! entries of pool addresses that have no binding.
//!
//! Spoken directly over `NETLINK_NETFILTER` (ctnetlink): one dump of the
//! IPv4 table, and one deletion per stale entry. Entries are never logged,
//! only counted: they hold the addresses clients talk to.

use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
};

use anyhow::{Context, Result, bail};
use log::{info, warn};

use crate::{config::Config, datapath::BindingTable};

/// Exists while connection tracking is loaded. Asking ctnetlink without it
/// would make the kernel load it.
const CONNTRACK_SETTINGS: &str = "/proc/sys/net/netfilter/nf_conntrack_count";

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_HEADER_LEN: usize = 16;
/// `struct nfgenmsg`: family, version, resource identifier.
const NFGENMSG_LEN: usize = 4;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
/// Also what a dump answers with, once per entry.
const IPCTNL_MSG_CT_NEW: u16 = NFNL_SUBSYS_CTNETLINK << 8;
const IPCTNL_MSG_CT_GET: u16 = NFNL_SUBSYS_CTNETLINK << 8 | 1;
const IPCTNL_MSG_CT_DELETE: u16 = NFNL_SUBSYS_CTNETLINK << 8 | 2;

const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;
const NLA_HEADER_LEN: usize = 4;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_ID: u16 = 12;
const CTA_ZONE: u16 = 18;
const CTA_TUPLE_IP: u16 = 1;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;

/// The kernel fills at most 32 KiB per datagram of a dump.
const RECEIVE_BUFFER_LEN: usize = 64 * 1024;
/// A kernel that does not answer is not waited for.
const RECEIVE_TIMEOUT_SECS: libc::time_t = 5;
/// A dump the table changed under is repeated, this often at most.
const MAX_PASSES: usize = 4;

/// Removes the conntrack entries of pool addresses that have no binding in
/// `table`, and says how many. A failure is reported and not fatal: the
/// translator is no worse off than before it tried.
pub fn forget_unbound(config: &Config, table: &BindingTable) {
    // Looked up when the entry is read, not before: an entry a new binding
    // created in the meantime has its binding by then.
    let is_stale = |address: Ipv4Addr| {
        config
            .slot_of(address)
            .and_then(|slot| table.bindings.get(&slot.slot, 0).ok())
            .is_some_and(|binding| !binding.is_active())
    };
    match forget(Path::new(CONNTRACK_SETTINGS), is_stale) {
        Ok(0) => {}
        Ok(removed) => info!("removed {removed} conntrack entry(ies) of pool addresses without a binding"),
        Err(error) => warn!(
            "conntrack entries of pool addresses without a binding could not be removed: {error:#}; \
             a client could receive replies to an earlier client's connections"
        ),
    }
}

fn forget(loaded: &Path, is_stale: impl Fn(Ipv4Addr) -> bool) -> Result<usize> {
    if !loaded.exists() {
        return Ok(0);
    }
    // Two sockets: the answers to deletions do not mix with the dump.
    let dump = Socket::open().context("opening a netfilter netlink socket")?;
    let delete = Socket::open().context("opening a netfilter netlink socket")?;
    let mut buffer = vec![0; RECEIVE_BUFFER_LEN];
    let mut answer = [0; 4096];
    let mut removed = 0;
    let mut sequence = 0;
    for _ in 0..MAX_PASSES {
        sequence += 1;
        dump.send(&request(IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP, sequence, &[]))?;
        let mut interrupted = false;
        'dump: loop {
            let received = dump.receive(&mut buffer).context("reading the conntrack table")?;
            for message in messages(received) {
                interrupted |= message.flags & NLM_F_DUMP_INTR != 0;
                match message.kind {
                    NLMSG_DONE => break 'dump,
                    NLMSG_ERROR => bail!("reading the conntrack table: {}", error_of(message.payload)),
                    IPCTNL_MSG_CT_NEW => {
                        let Some(entry) = Entry::parse(message.payload) else { continue };
                        if entry.addresses().any(&is_stale) {
                            sequence += 1;
                            removed += usize::from(delete.remove(&entry, sequence, &mut answer)?);
                        }
                    }
                    _ => {}
                }
            }
        }
        if !interrupted {
            break;
        }
    }
    Ok(removed)
}

/// What is needed of one conntrack entry of a dump.
#[derive(Debug, PartialEq, Eq)]
struct Entry<'a> {
    /// The tuple of the original direction, as the kernel wrote it.
    original: &'a [u8],
    reply: &'a [u8],
    id: Option<&'a [u8]>,
    zone: Option<&'a [u8]>,
}

impl<'a> Entry<'a> {
    /// The entry of a dump message's payload. `None` without an original
    /// tuple: it identifies the entry, and a deletion that names no tuple
    /// empties the whole table.
    fn parse(payload: &'a [u8]) -> Option<Self> {
        let mut entry = Self { original: &[], reply: &[], id: None, zone: None };
        for (kind, value) in attributes(payload.get(NFGENMSG_LEN..)?) {
            match kind {
                CTA_TUPLE_ORIG => entry.original = value,
                CTA_TUPLE_REPLY => entry.reply = value,
                CTA_ID => entry.id = Some(value),
                CTA_ZONE => entry.zone = Some(value),
                _ => {}
            }
        }
        (!entry.original.is_empty()).then_some(entry)
    }

    /// The IPv4 addresses of both directions: a pool address is the source
    /// of a client's connection, the destination of one between clients,
    /// and behind a destination NAT only the reply names it.
    fn addresses(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        [self.original, self.reply]
            .into_iter()
            .flat_map(attributes)
            .filter(|(kind, _)| *kind == CTA_TUPLE_IP)
            .flat_map(|(_, addresses)| attributes(addresses))
            .filter(|(kind, _)| matches!(*kind, CTA_IP_V4_SRC | CTA_IP_V4_DST))
            .filter_map(|(_, address)| <[u8; 4]>::try_from(address).ok().map(Ipv4Addr::from))
    }

    /// The request that deletes this entry and no other: by its tuple and
    /// zone, and by its identifier, so that a connection made since with
    /// the same addresses and ports stays.
    fn deletion(&self, sequence: u32) -> Vec<u8> {
        let mut attributes = Vec::with_capacity(self.original.len() + 3 * NLA_HEADER_LEN + 8);
        push_attribute(&mut attributes, CTA_TUPLE_ORIG | NLA_F_NESTED, self.original);
        if let Some(zone) = self.zone {
            push_attribute(&mut attributes, CTA_ZONE, zone);
        }
        if let Some(id) = self.id {
            push_attribute(&mut attributes, CTA_ID, id);
        }
        request(IPCTNL_MSG_CT_DELETE, NLM_F_REQUEST | NLM_F_ACK, sequence, &attributes)
    }
}

/// A netlink message of a received datagram.
struct Message<'a> {
    kind: u16,
    flags: u16,
    sequence: u32,
    payload: &'a [u8],
}

/// The messages of a datagram, up to the first that is not whole.
fn messages(mut datagram: &[u8]) -> impl Iterator<Item = Message<'_>> {
    std::iter::from_fn(move || {
        let header = datagram.get(..NLMSG_HEADER_LEN)?;
        let len = u32::from_ne_bytes(header[..4].try_into().ok()?) as usize;
        let message = Message {
            kind: u16::from_ne_bytes(header[4..6].try_into().ok()?),
            flags: u16::from_ne_bytes(header[6..8].try_into().ok()?),
            sequence: u32::from_ne_bytes(header[8..12].try_into().ok()?),
            payload: datagram.get(NLMSG_HEADER_LEN..len)?,
        };
        datagram = datagram.get(aligned(len)..).unwrap_or(&[]);
        Some(message)
    })
}

/// The attributes of `bytes` as type, without its flags, and value; up to
/// the first that is not whole.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let header = bytes.get(..NLA_HEADER_LEN)?;
        let len = usize::from(u16::from_ne_bytes(header[..2].try_into().ok()?));
        let kind = u16::from_ne_bytes(header[2..4].try_into().ok()?) & NLA_TYPE_MASK;
        let value = bytes.get(NLA_HEADER_LEN..len)?;
        bytes = bytes.get(aligned(len)..).unwrap_or(&[]);
        Some((kind, value))
    })
}

const fn aligned(len: usize) -> usize {
    (len + 3) & !3
}

fn push_attribute(to: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = NLA_HEADER_LEN + value.len();
    to.extend_from_slice(&(len as u16).to_ne_bytes());
    to.extend_from_slice(&kind.to_ne_bytes());
    to.extend_from_slice(value);
    to.resize(aligned(to.len()), 0);
}

/// A ctnetlink request about the IPv4 table.
fn request(kind: u16, flags: u16, sequence: u32, attributes: &[u8]) -> Vec<u8> {
    let len = NLMSG_HEADER_LEN + NFGENMSG_LEN + attributes.len();
    let mut message = Vec::with_capacity(len);
    message.extend_from_slice(&(len as u32).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    // Port: the kernel's.
    message.extend_from_slice(&0u32.to_ne_bytes());
    // Family, NFNETLINK_V0, resource 0.
    message.extend_from_slice(&[libc::AF_INET as u8, 0, 0, 0]);
    message.extend_from_slice(attributes);
    message
}

/// The error code of an `NLMSG_ERROR` payload; 0 acknowledges.
fn code_of(payload: &[u8]) -> i32 {
    payload.get(..4).and_then(|code| code.try_into().ok()).map_or(-libc::EBADMSG, i32::from_ne_bytes)
}

fn error_of(payload: &[u8]) -> io::Error {
    io::Error::from_raw_os_error(-code_of(payload))
}

struct Socket(OwnedFd);

impl Socket {
    fn open() -> io::Result<Self> {
        // SAFETY: plain system calls; the descriptor is owned from here on.
        let socket = unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        let timeout = libc::timeval { tv_sec: RECEIVE_TIMEOUT_SECS, tv_usec: 0 };
        // SAFETY: the option's value is a `timeval` of the length given.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const timeout).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(socket))
    }

    /// Sends a request to the kernel: where an unconnected netlink socket
    /// sends.
    fn send(&self, message: &[u8]) -> io::Result<()> {
        // SAFETY: the buffer is valid for its length.
        let sent = unsafe { libc::send(self.0.as_raw_fd(), message.as_ptr().cast(), message.len(), 0) };
        if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn receive<'a>(&self, buffer: &'a mut [u8]) -> io::Result<&'a [u8]> {
        // SAFETY: the buffer is valid for its length.
        let received = unsafe { libc::recv(self.0.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
        if received < 0 { Err(io::Error::last_os_error()) } else { Ok(&buffer[..received as usize]) }
    }

    /// Deletes `entry`. `false` if it was gone already, which entries are
    /// at any time.
    fn remove(&self, entry: &Entry<'_>, sequence: u32, buffer: &mut [u8]) -> Result<bool> {
        self.send(&entry.deletion(sequence)).context("deleting a conntrack entry")?;
        loop {
            let received = self.receive(buffer).context("deleting a conntrack entry")?;
            let Some(answer) = messages(received).find(|message| message.sequence == sequence) else { continue };
            if answer.kind != NLMSG_ERROR {
                bail!("deleting a conntrack entry: unexpected answer");
            }
            return match code_of(answer.payload) {
                0 => Ok(true),
                code if code == -libc::ENOENT => Ok(false),
                _ => Err(error_of(answer.payload)).context("deleting a conntrack entry"),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        push_attribute(&mut bytes, kind, value);
        bytes
    }

    /// A tuple as the kernel dumps it: addresses, then protocol and ports.
    fn tuple(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let addresses = [attribute(CTA_IP_V4_SRC, &source), attribute(CTA_IP_V4_DST, &destination)].concat();
        // CTA_TUPLE_PROTO with CTA_PROTO_NUM (TCP), odd length: padded.
        let protocol = attribute(1, &[6]);
        [attribute(CTA_TUPLE_IP | NLA_F_NESTED, &addresses), attribute(2 | NLA_F_NESTED, &protocol)].concat()
    }

    /// The payload of a dump message: a masqueraded connection of the
    /// client at 10.64.0.7 to 192.0.2.1, seen from 198.51.100.1.
    fn dumped(with_original: bool) -> Vec<u8> {
        let mut payload = vec![libc::AF_INET as u8, 0, 0, 0];
        if with_original {
            push_attribute(&mut payload, CTA_TUPLE_ORIG | NLA_F_NESTED, &tuple([10, 64, 0, 7], [192, 0, 2, 1]));
        }
        push_attribute(&mut payload, CTA_TUPLE_REPLY | NLA_F_NESTED, &tuple([192, 0, 2, 1], [198, 51, 100, 1]));
        // CTA_STATUS and CTA_TIMEOUT, of no interest.
        push_attribute(&mut payload, 3, &[0, 0, 0, 14]);
        push_attribute(&mut payload, 7, &[0, 0, 1, 0]);
        push_attribute(&mut payload, CTA_ID, &[1, 2, 3, 4]);
        payload
    }

    #[test]
    fn an_entry_names_the_addresses_of_both_directions() {
        let payload = dumped(true);
        let entry = Entry::parse(&payload).unwrap();
        let addresses: Vec<_> = entry.addresses().collect();
        assert_eq!(
            addresses,
            [[10, 64, 0, 7], [192, 0, 2, 1], [192, 0, 2, 1], [198, 51, 100, 1]].map(Ipv4Addr::from).to_vec()
        );
        assert_eq!(entry.id, Some(&[1, 2, 3, 4][..]));
        assert_eq!(entry.zone, None);
    }

    /// A deletion without a tuple would empty the table.
    #[test]
    fn an_entry_without_an_original_tuple_is_no_entry() {
        assert_eq!(Entry::parse(&dumped(false)), None);
        assert_eq!(Entry::parse(&[]), None);
        assert_eq!(Entry::parse(&[libc::AF_INET as u8, 0, 0, 0]), None);
    }

    #[test]
    fn a_deletion_names_the_tuple_the_zone_and_the_identifier() {
        let mut payload = dumped(true);
        push_attribute(&mut payload, CTA_ZONE, &[0, 9]);
        let entry = Entry::parse(&payload).unwrap();
        let deletion = entry.deletion(7);

        let message = messages(&deletion).next().unwrap();
        assert_eq!(deletion.len() % 4, 0);
        assert_eq!((message.kind, message.flags, message.sequence), (0x102, NLM_F_REQUEST | NLM_F_ACK, 7));
        assert_eq!(message.payload[..NFGENMSG_LEN], [libc::AF_INET as u8, 0, 0, 0]);
        let sent: Vec<_> = attributes(&message.payload[NFGENMSG_LEN..]).collect();
        assert_eq!(
            sent,
            [
                (CTA_TUPLE_ORIG, &tuple([10, 64, 0, 7], [192, 0, 2, 1])[..]),
                (CTA_ZONE, &[0, 9][..]),
                (CTA_ID, &[1, 2, 3, 4][..])
            ]
        );
        // The kernel requires the flag on a nested attribute it validates.
        assert_eq!(u16::from_ne_bytes([deletion[22], deletion[23]]), CTA_TUPLE_ORIG | NLA_F_NESTED);
    }

    #[test]
    fn a_dump_request_asks_for_the_ipv4_table() {
        let request = request(IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP, 1, &[]);
        assert_eq!(request.len(), 20);
        assert_eq!(request[..8], [20, 0, 0, 0, 1, 1, 1, 3]);
        assert_eq!(request[16..], [2, 0, 0, 0]);
    }

    #[test]
    fn truncated_messages_and_attributes_end_the_parsing() {
        let whole = request(IPCTNL_MSG_CT_GET, 0, 1, &dumped(true)[NFGENMSG_LEN..]);
        let datagram = [whole.clone(), whole.clone()].concat();
        assert_eq!(messages(&datagram).count(), 2);
        assert_eq!(messages(&datagram[..datagram.len() - 1]).count(), 1);
        assert_eq!(messages(&datagram[..10]).count(), 0);
        // A length below the header's.
        assert_eq!(messages(&[8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).count(), 0);
        assert_eq!(attributes(&[3, 0, 1, 0]).count(), 0);
        // A value that is no address is none.
        let short = attribute(CTA_TUPLE_IP, &attribute(CTA_IP_V4_SRC, &[10, 64, 0]));
        let entry = Entry { original: &short, reply: &[], id: None, zone: None };
        assert_eq!(entry.addresses().count(), 0);
    }

    #[test]
    fn an_acknowledgement_is_code_zero() {
        assert_eq!(code_of(&0i32.to_ne_bytes()), 0);
        assert_eq!(error_of(&(-libc::EPERM).to_ne_bytes()).raw_os_error(), Some(libc::EPERM));
        assert_eq!(code_of(&[]), -libc::EBADMSG);
    }

    /// Without connection tracking there is nothing to remove, and nothing
    /// is asked of the kernel.
    #[test]
    fn nothing_is_asked_without_connection_tracking() {
        let removed = forget(Path::new("/nonexistent/nf_conntrack_count"), |_| panic!("asked")).unwrap();
        assert_eq!(removed, 0);
    }
}
