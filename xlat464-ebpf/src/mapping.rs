//! IPv6 client ⇄ pool address bindings (see `xlat464_common::maps`).

use aya_ebpf::{bindings::BPF_NOEXIST, btf_maps, helpers::bpf_ktime_get_coarse_ns, maps::lpm_trie::Key};
use xlat464_common::{
    addr::DUMMY_IPV4_SOURCE,
    maps::{Binding, ClientKey, Counter, Domain, REFRESH_INTERVAL_NS, SOURCE_KEY_IFINDEX_BITS, source_key},
};

use crate::{
    maps::{ALLOWED_SOURCES, BINDINGS, FORWARD, free_slots},
    outcome::{Failure, Result},
    stats,
};

/// Pool address of an IPv6 client in `domain`, creating a binding on first
/// contact.
#[inline(always)]
pub fn ipv4_for_client(client: &[u8; 16], domain: &Domain) -> Result<[u8; 4]> {
    let key = ClientKey { ipv6: *client, domain: domain.index };
    let now = now_ns();
    if let Some(slot) = lookup(&key) {
        touch(slot, now);
        return Ok(domain.pool_address(slot));
    }
    if !is_allowed(client, domain) {
        return Err(Failure::Reject(Counter::RejectedSource));
    }
    create(&key, domain, now).map(|slot| domain.pool_address(slot))
}

/// Pool address of an IPv6 client that already has a binding in `domain`.
#[inline(always)]
pub fn existing_ipv4_for_client(client: &[u8; 16], domain: &Domain) -> Option<[u8; 4]> {
    lookup(&ClientKey { ipv6: *client, domain: domain.index }).map(|slot| domain.pool_address(slot))
}

/// IPv4 source for a translated ICMPv6 error. Errors may come from IPv6
/// routers that are not clients; those use the RFC 7600 dummy address
/// rather than consuming a pool address.
#[inline(always)]
pub fn ipv4_for_error_source(source: &[u8; 16], domain: &Domain) -> [u8; 4] {
    existing_ipv4_for_client(source, domain).unwrap_or(DUMMY_IPV4_SOURCE)
}

/// IPv6 client owning a pool slot of `domain`, if the slot is bound.
#[inline(always)]
pub fn client_for_slot(slot: u32, domain: &Domain) -> Option<[u8; 16]> {
    if !domain.owns_slot(slot) {
        return None;
    }
    let binding = BINDINGS.get_ptr_mut(slot)?;
    // SAFETY: array values stay valid for the program's lifetime.
    let (is_active, client) = unsafe { ((*binding).is_active(), (*binding).ipv6) };
    if !is_active {
        return None;
    }
    refresh(binding, now_ns());
    Some(client)
}

#[inline(always)]
fn lookup(key: &ClientKey) -> Option<u32> {
    // SAFETY: the value is copied out immediately.
    unsafe { FORWARD.get(key) }.copied()
}

#[inline(always)]
fn is_allowed(client: &[u8; 16], domain: &Domain) -> bool {
    let key = Key::new(SOURCE_KEY_IFINDEX_BITS + 128, source_key(domain.ifindex, client));
    ALLOWED_SOURCES.get(&key).is_some()
}

/// Takes a free slot and publishes the binding. Two CPUs may race to bind
/// the same client: the loser returns its slot and adopts the winner's.
/// Kept out of line: it runs once per client, not per packet.
#[inline(never)]
fn create(key: &ClientKey, domain: &Domain, now: u64) -> Result<u32> {
    let free = free_slots(domain).ok_or(Failure::INTERNAL)?;
    let slot = match free.pop() {
        Ok(Some(slot)) if domain.owns_slot(slot) => slot,
        Ok(Some(_)) | Err(_) => return Err(Failure::INTERNAL),
        Ok(None) => return Err(Failure::Reject(Counter::RejectedPoolExhausted)),
    };
    if BINDINGS.set(slot, &Binding::new(key.ipv6, key.domain, now, 0), 0).is_err() {
        release(slot, free);
        return Err(Failure::INTERNAL);
    }
    if FORWARD.insert(key, &slot, BPF_NOEXIST as u64).is_ok() {
        stats::count(Counter::BindingsCreated);
        return Ok(slot);
    }
    release(slot, free);
    lookup(key).ok_or(Failure::INTERNAL)
}

#[inline(always)]
fn release(slot: u32, free: &btf_maps::Queue<u32, 1>) {
    let _ = BINDINGS.set(slot, &Binding::EMPTY, 0);
    let _ = free.push(&slot, 0);
}

#[inline(always)]
fn touch(slot: u32, now: u64) {
    if let Some(binding) = BINDINGS.get_ptr_mut(slot) {
        refresh(binding, now);
    }
}

/// Records activity, at most once per [`REFRESH_INTERVAL_NS`]. The value is
/// shared with other CPUs and the daemon, so it is accessed through the
/// map's pointer and never borrowed exclusively. Concurrent stamps differ
/// by less than the interval; whichever lands is right.
#[inline(always)]
fn refresh(binding: *mut Binding, now: u64) {
    // SAFETY: `binding` comes from a lookup in `BINDINGS`, whose values stay
    // valid for the program's lifetime.
    unsafe {
        if now.wrapping_sub((*binding).last_seen_ns) > REFRESH_INTERVAL_NS {
            (*binding).last_seen_ns = now;
        }
    }
}

#[inline(always)]
pub fn now_ns() -> u64 {
    // SAFETY: helper without preconditions.
    unsafe { bpf_ktime_get_coarse_ns() }
}
