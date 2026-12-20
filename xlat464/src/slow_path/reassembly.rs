//! Bounded fragment reassembly (RFC 791, RFC 8200 §4.5, RFC 5722).
//!
//! Memory is bounded by the number of datagrams and bytes held at once, and
//! time by [`TIMEOUT`]. Overlapping fragments discard the whole datagram,
//! and later fragments of it until the timeout (RFC 5722); exact duplicates
//! are ignored.
//!
//! The timeout holds for every fragment that arrives, whenever
//! [`Reassembler::expire`] last ran: identifications repeat, and a fragment
//! must never complete a datagram that an earlier use of its identification
//! left behind. The data path forgets its own per-datagram state after the
//! same time (`DATAGRAM_TIMEOUT_NS`).

use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

/// How long fragments of an incomplete datagram are kept (RFC 791 suggests
/// at least 15 seconds).
pub const TIMEOUT: Duration = Duration::from_nanos(xlat464_common::maps::DATAGRAM_TIMEOUT_NS);
/// Most datagrams reassembled at once.
const MAX_DATAGRAMS: usize = 256;
/// Most fragment bytes held at once.
const MAX_BYTES: usize = 8 << 20;
/// Largest reassembled payload: what a 16-bit length field can describe.
const MAX_PAYLOAD: usize = 65_535;

/// Identifies a datagram: direction, original addresses, identification
/// and protocol. IPv4 addresses occupy the first four bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key {
    pub direction: u32,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub id: u32,
    pub protocol: u8,
}

/// One fragment's place in its datagram and its payload.
pub struct Piece<'a, M> {
    /// Offset in bytes.
    pub offset: usize,
    pub more: bool,
    pub data: &'a [u8],
    /// Header fields of the datagram; those of the first fragment are kept.
    pub meta: M,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<M> {
    Incomplete,
    Complete(M, Vec<u8>),
    Discarded(Discard),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discard {
    /// Overlapping or inconsistent fragments (RFC 5722), or fragments of a
    /// datagram discarded for that reason.
    Invalid,
    /// The reassembly limits are reached.
    Busy,
}

struct Datagram<M> {
    started: Instant,
    pieces: BTreeMap<usize, Vec<u8>>,
    received: usize,
    /// Known once the last fragment arrived.
    total: Option<usize>,
    /// From the first fragment, once it arrived.
    meta: Option<M>,
}

pub struct Reassembler<M> {
    pending: HashMap<Key, Datagram<M>>,
    /// Datagrams discarded as invalid, with the time they were discarded.
    discarded: HashMap<Key, Instant>,
    bytes: usize,
}

impl<M: Copy> Default for Reassembler<M> {
    fn default() -> Self {
        Self { pending: HashMap::new(), discarded: HashMap::new(), bytes: 0 }
    }
}

impl<M: Copy> Reassembler<M> {
    pub fn add(&mut self, key: Key, piece: Piece<M>, now: Instant) -> Outcome<M> {
        self.forget_if_timed_out(&key, now);
        if self.discarded.contains_key(&key) {
            return Outcome::Discarded(Discard::Invalid);
        }
        let len = piece.data.len();
        let end = piece.offset + len;
        if end > MAX_PAYLOAD || (piece.more && (len == 0 || !len.is_multiple_of(8))) {
            return self.discard(key, now);
        }
        let is_new = !self.pending.contains_key(&key);
        if self.is_full(is_new, len) {
            // The limits are for datagrams still within their time.
            self.expire(now);
            if self.is_full(is_new, len) {
                return Outcome::Discarded(Discard::Busy);
            }
        }
        let datagram = self.pending.entry(key).or_insert_with(|| Datagram {
            started: now,
            pieces: BTreeMap::new(),
            received: 0,
            total: None,
            meta: None,
        });
        match place(datagram, &piece) {
            Placement::Duplicate => Outcome::Incomplete,
            Placement::Invalid => self.discard(key, now),
            Placement::Added => {
                self.bytes += len;
                self.complete(key)
            }
        }
    }

    /// Forgets datagrams older than [`TIMEOUT`].
    pub fn expire(&mut self, now: Instant) {
        let mut freed = 0;
        self.pending.retain(|_, datagram| {
            let keep = !timed_out(datagram.started, now);
            if !keep {
                freed += datagram.received;
            }
            keep
        });
        self.bytes -= freed;
        self.discarded.retain(|_, since| !timed_out(*since, now));
    }

    /// When [`Reassembler::expire`] next has something to forget, if
    /// anything is held.
    pub fn next_timeout(&self) -> Option<Instant> {
        let pending = self.pending.values().map(|datagram| datagram.started);
        let discarded = self.discarded.values().copied();
        pending.chain(discarded).min().map(|since| since + TIMEOUT)
    }

    /// Forgets what is known about `key` if it concerns an earlier datagram.
    fn forget_if_timed_out(&mut self, key: &Key, now: Instant) {
        if self.discarded.get(key).is_some_and(|since| timed_out(*since, now)) {
            self.discarded.remove(key);
        }
        if self.pending.get(key).is_some_and(|datagram| timed_out(datagram.started, now))
            && let Some(datagram) = self.pending.remove(key)
        {
            self.bytes -= datagram.received;
        }
    }

    /// Whether `len` more bytes, in a new datagram or not, exceed the limits.
    fn is_full(&self, is_new: bool, len: usize) -> bool {
        (is_new && self.pending.len() >= MAX_DATAGRAMS) || self.bytes + len > MAX_BYTES
    }

    fn discard(&mut self, key: Key, now: Instant) -> Outcome<M> {
        if let Some(datagram) = self.pending.remove(&key) {
            self.bytes -= datagram.received;
        }
        if self.discarded.len() < MAX_DATAGRAMS {
            self.discarded.insert(key, now);
        }
        Outcome::Discarded(Discard::Invalid)
    }

    fn complete(&mut self, key: Key) -> Outcome<M> {
        let datagram = &self.pending[&key];
        let (Some(total), Some(meta)) = (datagram.total, datagram.meta) else {
            return Outcome::Incomplete;
        };
        if datagram.received != total {
            return Outcome::Incomplete;
        }
        let datagram = self.pending.remove(&key).expect("present");
        self.bytes -= datagram.received;
        // No overlaps and `received == total`: the pieces tile 0..total.
        let payload = datagram.pieces.into_values().flatten().collect();
        Outcome::Complete(meta, payload)
    }
}

fn timed_out(since: Instant, now: Instant) -> bool {
    now.duration_since(since) >= TIMEOUT
}

enum Placement {
    Added,
    Duplicate,
    Invalid,
}

fn place<M: Copy>(datagram: &mut Datagram<M>, piece: &Piece<M>) -> Placement {
    let start = piece.offset;
    let end = start + piece.data.len();
    if let Some(existing) = datagram.pieces.get(&start)
        && existing.as_slice() == piece.data
    {
        return Placement::Duplicate;
    }
    // Neighbours are enough to find an overlap: pieces do not overlap each
    // other.
    let before = datagram.pieces.range(..=start).next_back();
    let after = datagram.pieces.range(start..).next();
    let overlaps = before.is_some_and(|(&offset, data)| offset + data.len() > start)
        || after.is_some_and(|(&offset, _)| offset < end);
    if overlaps {
        return Placement::Invalid;
    }
    if piece.more {
        if datagram.total.is_some_and(|total| end > total) {
            return Placement::Invalid;
        }
    } else {
        let beyond = datagram.pieces.last_key_value().is_some_and(|(&offset, data)| offset + data.len() > end);
        if beyond || datagram.total.is_some_and(|total| total != end) {
            return Placement::Invalid;
        }
        datagram.total = Some(end);
    }
    if start == 0 {
        datagram.meta = Some(piece.meta);
    }
    datagram.pieces.insert(start, piece.data.to_vec());
    datagram.received += piece.data.len();
    Placement::Added
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Key = Key { direction: 4, src: [1; 16], dst: [2; 16], id: 7, protocol: 58 };

    fn piece(offset: usize, more: bool, data: &[u8]) -> Piece<'_, u8> {
        Piece { offset, more, data, meta: offset as u8 }
    }

    #[test]
    fn reassembles_out_of_order() {
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        let data: Vec<u8> = (0..20).collect();
        assert_eq!(reassembler.add(KEY, piece(16, false, &data[16..]), now), Outcome::Incomplete);
        assert_eq!(reassembler.add(KEY, piece(8, true, &data[8..16]), now), Outcome::Incomplete);
        assert_eq!(reassembler.add(KEY, piece(0, true, &data[..8]), now), Outcome::Complete(0, data));
        assert_eq!(reassembler.bytes, 0);
        assert!(reassembler.pending.is_empty());
    }

    #[test]
    fn ignores_exact_duplicates() {
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        let data = [9u8; 16];
        assert_eq!(reassembler.add(KEY, piece(0, true, &data[..8]), now), Outcome::Incomplete);
        assert_eq!(reassembler.add(KEY, piece(0, true, &data[..8]), now), Outcome::Incomplete);
        assert_eq!(reassembler.add(KEY, piece(8, false, &data[8..]), now), Outcome::Complete(0, data.to_vec()));
    }

    #[test]
    fn discards_overlaps_and_later_fragments() {
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        let data = [1u8; 24];
        assert_eq!(reassembler.add(KEY, piece(0, true, &data[..16]), now), Outcome::Incomplete);
        assert_eq!(reassembler.add(KEY, piece(8, true, &data[..16]), now), Outcome::Discarded(Discard::Invalid));
        assert_eq!(reassembler.add(KEY, piece(16, false, &data[..8]), now), Outcome::Discarded(Discard::Invalid));
        assert_eq!(reassembler.bytes, 0);
        reassembler.expire(now + TIMEOUT);
        assert_eq!(reassembler.add(KEY, piece(16, false, &data[..8]), now + TIMEOUT), Outcome::Incomplete);
    }

    #[test]
    fn rejects_inconsistent_lengths() {
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        let data = [1u8; 24];
        assert_eq!(reassembler.add(KEY, piece(0, true, &data[..12]), now), Outcome::Discarded(Discard::Invalid));
        let other = Key { id: 8, ..KEY };
        assert_eq!(reassembler.add(other, piece(16, false, &data[..8]), now), Outcome::Incomplete);
        assert_eq!(reassembler.add(other, piece(24, true, &data[..8]), now), Outcome::Discarded(Discard::Invalid));
        let other = Key { id: 9, ..KEY };
        assert_eq!(reassembler.add(other, piece(65_532, false, &data[..8]), now), Outcome::Discarded(Discard::Invalid));
    }

    #[test]
    fn expires_incomplete_datagrams() {
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        assert_eq!(reassembler.next_timeout(), None);
        assert_eq!(reassembler.add(KEY, piece(0, true, &[0; 8]), now), Outcome::Incomplete);
        assert_eq!(reassembler.next_timeout(), Some(now + TIMEOUT));
        reassembler.expire(now + TIMEOUT / 2);
        assert_eq!(reassembler.pending.len(), 1);
        reassembler.expire(now + TIMEOUT);
        assert!(reassembler.pending.is_empty());
        assert_eq!(reassembler.bytes, 0);
    }

    #[test]
    fn never_completes_a_timed_out_datagram() {
        // No `expire` in between: the daemon sweeps less often than
        // identifications may repeat.
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        assert_eq!(reassembler.add(KEY, piece(0, true, &[1; 8]), now), Outcome::Incomplete);
        let later = now + TIMEOUT;
        assert_eq!(reassembler.add(KEY, piece(8, false, &[2; 8]), later), Outcome::Incomplete);
        assert_eq!(reassembler.bytes, 8);
        assert_eq!(
            reassembler.add(KEY, piece(0, true, &[3; 8]), later),
            Outcome::Complete(0, [[3; 8], [2; 8]].concat())
        );

        let other = Key { id: 8, ..KEY };
        assert_eq!(reassembler.add(other, piece(0, true, &[1; 12]), now), Outcome::Discarded(Discard::Invalid));
        assert_eq!(reassembler.add(other, piece(0, true, &[1; 8]), later), Outcome::Incomplete);
    }

    #[test]
    fn limits_count_only_datagrams_within_their_time() {
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        for id in 0..MAX_DATAGRAMS as u32 {
            assert_eq!(reassembler.add(Key { id, ..KEY }, piece(0, true, &[0; 8]), now), Outcome::Incomplete);
        }
        let key = Key { id: u32::MAX, ..KEY };
        assert_eq!(reassembler.add(key, piece(0, true, &[0; 8]), now + TIMEOUT), Outcome::Incomplete);
        assert_eq!((reassembler.pending.len(), reassembler.bytes), (1, 8));
    }

    #[test]
    fn bounds_the_number_of_datagrams() {
        let mut reassembler = Reassembler::default();
        let now = Instant::now();
        for id in 0..MAX_DATAGRAMS as u32 {
            assert_eq!(reassembler.add(Key { id, ..KEY }, piece(0, true, &[0; 8]), now), Outcome::Incomplete);
        }
        let key = Key { id: u32::MAX, ..KEY };
        assert_eq!(reassembler.add(key, piece(0, true, &[0; 8]), now), Outcome::Discarded(Discard::Busy));
    }
}
