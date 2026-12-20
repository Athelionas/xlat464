//! Map definitions. Sizes depending on the pool are placeholders that the
//! loader overrides; see `xlat464_common::maps` for the binding model.

use core::marker::PhantomData;

use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, Queue, RingBuf},
    programs::TcContext,
};
use xlat464_common::{
    header::{Ipv4Header, Ipv6Header},
    maps::{
        ALLOWED_SOURCES_ENTRIES, Binding, ClientKey, Counter, DatagramKey, DatagramState, MAX_DOMAINS, PUNT_RING_SIZE,
        SourceKey,
    },
};

use crate::{
    config::DomainId,
    icmp_error::IcmpErrorRewrite,
    outcome::{Failure, Result},
    to_ipv4::Ipv6Packet,
    to_ipv6::Ipv4Packet,
};

const DEFAULT_POOL_SIZE: u32 = 256;
const _: () = assert!(MAX_DOMAINS == 16, "one FREE_SLOTS queue per domain");

#[map]
pub static FORWARD: HashMap<ClientKey, u32> = HashMap::with_max_entries(DEFAULT_POOL_SIZE, 0);

#[map]
pub static BINDINGS: Array<Binding> = Array::with_max_entries(DEFAULT_POOL_SIZE, 0);

/// Declares the free-slot queue of every domain, sized by the loader, and
/// [`free_slots`]. A map in a map would need the daemon to create the inner
/// maps; static queues keep the loader simple.
macro_rules! free_slot_queues {
    ($($index:literal => $name:ident,)+) => {
        $(
            #[map]
            pub static $name: Queue<u32> = Queue::with_max_entries(1, 0);
        )+

        /// The free-slot queue of a domain.
        #[inline(always)]
        pub fn free_slots(domain: DomainId) -> &'static Queue<u32> {
            match domain.index() {
                $($index => &$name,)+
                _ => &FREE_SLOTS_0,
            }
        }
    };
}

free_slot_queues! {
    0 => FREE_SLOTS_0, 1 => FREE_SLOTS_1, 2 => FREE_SLOTS_2, 3 => FREE_SLOTS_3,
    4 => FREE_SLOTS_4, 5 => FREE_SLOTS_5, 6 => FREE_SLOTS_6, 7 => FREE_SLOTS_7,
    8 => FREE_SLOTS_8, 9 => FREE_SLOTS_9, 10 => FREE_SLOTS_10, 11 => FREE_SLOTS_11,
    12 => FREE_SLOTS_12, 13 => FREE_SLOTS_13, 14 => FREE_SLOTS_14, 15 => FREE_SLOTS_15,
}

#[map]
pub static PUNT: RingBuf = RingBuf::with_byte_size(PUNT_RING_SIZE, 0);

/// How the fragments of each fragmented IPv4 UDP datagram are translated
/// (`xlat464_common::maps::datagram_state`). Least recently used entries make
/// room; an entry is only needed while a datagram's fragments are in flight.
#[map]
pub static PUNTED_DATAGRAMS: LruHashMap<DatagramKey, DatagramState> = LruHashMap::with_max_entries(16_384, 0);

/// Client prefixes that may be given a binding, per LAN interface
/// (`xlat464_common::maps::SourceKey`). The daemon keeps it up to date.
#[map]
pub static ALLOWED_SOURCES: LpmTrie<SourceKey, u8> = LpmTrie::with_max_entries(ALLOWED_SOURCES_ENTRIES, 0);

#[map]
pub static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(Counter::COUNT, 0);

/// Bytes of one per-CPU working-memory record.
const SCRATCH_SIZE: usize = 512;

/// Opaque per-CPU working memory. Map value types need valid BTF, which
/// Rust enums carrying data do not have, so records are stored as raw bytes
/// and typed by the [`Slot`]s of a [`Scratchpad`].
#[repr(C, align(8))]
pub struct Scratch([u8; SCRATCH_SIZE]);

/// One record per [`ScratchRecord`] type.
#[map]
pub static SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(4, 0);

/// A type kept in [`SCRATCH`].
///
/// # Safety
///
/// `SLOT` must be unique among implementors, and the all-zero bit pattern
/// (a fresh record) must be a valid value of the type.
pub unsafe trait ScratchRecord {
    const SLOT: u32;
}

// SAFETY: distinct slots; plain integers, arrays, and enums whose first
// variant is field-less or all-integer, so all-zero is valid.
unsafe impl ScratchRecord for Ipv6Packet {
    const SLOT: u32 = 0;
}
unsafe impl ScratchRecord for Ipv4Packet {
    const SLOT: u32 = 1;
}
unsafe impl ScratchRecord for IcmpErrorRewrite<Ipv4Header> {
    const SLOT: u32 = 2;
}
unsafe impl ScratchRecord for IcmpErrorRewrite<Ipv6Header> {
    const SLOT: u32 = 3;
}

/// The right to use this CPU's scratch records during one program run: one
/// [`Slot`] per record type.
///
/// A record is borrowed from its slot, and the slot from the scratchpad, so
/// the borrow checker rejects a second live reference to the same record.
/// Records of different types are separate fields and can be held together.
pub struct Scratchpad<'a> {
    pub ipv6_packet: Slot<'a, Ipv6Packet>,
    pub ipv4_packet: Slot<'a, Ipv4Packet>,
    pub ipv4_rewrite: Slot<'a, IcmpErrorRewrite<Ipv4Header>>,
    pub ipv6_rewrite: Slot<'a, IcmpErrorRewrite<Ipv6Header>>,
}

impl<'a> Scratchpad<'a> {
    /// Trades exclusive access to the program's context for shared access
    /// and the scratchpad. A program run has one context, handed to its
    /// entry point by value, so it obtains one scratchpad; and programs do
    /// not nest on a CPU while they run, so no other run uses the records.
    #[inline(always)]
    pub fn of(ctx: &'a mut TcContext) -> (&'a TcContext, Self) {
        let scratchpad = Self {
            ipv6_packet: Slot::new(),
            ipv4_packet: Slot::new(),
            ipv4_rewrite: Slot::new(),
            ipv6_rewrite: Slot::new(),
        };
        (ctx, scratchpad)
    }
}

/// Access to this CPU's record of type `T`; see [`Scratchpad`].
pub struct Slot<'a, T>(PhantomData<&'a mut T>);

impl<T: ScratchRecord> Slot<'_, T> {
    /// Only [`Scratchpad::of`] creates slots: one per type and program run.
    #[inline(always)]
    fn new() -> Self {
        Self(PhantomData)
    }

    /// The record, which keeps what the previous use left in it.
    #[inline(always)]
    pub fn get(&mut self) -> Result<&mut T> {
        const { assert!(size_of::<T>() <= SCRATCH_SIZE && align_of::<T>() <= align_of::<Scratch>()) };
        let record = SCRATCH.get_ptr_mut(T::SLOT).ok_or(Failure::INTERNAL)?;
        // SAFETY: per-CPU map value valid for the program's run, large and
        // aligned enough (asserted above), holding a valid `T` (trait
        // contract). The reference borrows this slot exclusively, which is
        // the only one for `T` in the run (see `Scratchpad::of`).
        Ok(unsafe { &mut *record.cast::<T>() })
    }
}
