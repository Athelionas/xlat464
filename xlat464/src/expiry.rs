//! Expiry of idle dynamic bindings.
//!
//! The data path only creates bindings and stamps them with
//! `last_seen_ns`; returning idle pool addresses to the free queue happens
//! here, off the fast path, in a single sweep.

use std::time::Duration;

use anyhow::Result;
use aya::maps::MapError;
use log::{debug, warn};
use xlat464_common::maps::Binding;

use crate::{clock, datapath::BindingTable};

/// `BPF_NOEXIST`: insert only if the key is absent.
const BPF_NOEXIST: u64 = 1;

/// Fails only if the map is unusable; per-slot errors are logged.
pub fn sweep(table: &mut BindingTable, timeout: Duration) -> Result<usize> {
    let timeout_ns = timeout.as_nanos() as u64;
    let mut expired = 0;
    // A binding stamped after this instant is not idle, which
    // `is_expired` tolerates.
    let now_ns = clock::monotonic_coarse_ns();
    for slot in 0..table.bindings.len() {
        let binding = table.bindings.get(&slot, 0)?;
        if !is_expired(&binding, now_ns, timeout_ns) {
            continue;
        }
        match release(table, slot, &binding, timeout_ns) {
            Ok(true) => expired += 1,
            Ok(false) => debug!("binding of slot {slot} became active again"),
            Err(error) => warn!("expiring slot {slot}: {error}"),
        }
    }
    Ok(expired)
}

/// Whether a binding may be expired at `now_ns`. Static bindings never are.
pub fn is_expired(binding: &Binding, now_ns: u64, timeout_ns: u64) -> bool {
    binding.is_active() && !binding.is_static() && now_ns.saturating_sub(binding.last_seen_ns) > timeout_ns
}

/// Unbinds a slot and queues it for reuse. Returns `false` if a packet
/// revived the binding while it was being expired.
///
/// The forward entry goes first, so no new packet can find the slot; a
/// packet that already found it may still refresh `last_seen_ns`, which is
/// checked afterwards.
fn release(table: &mut BindingTable, slot: u32, binding: &Binding, timeout_ns: u64) -> Result<bool, MapError> {
    let key = binding.key();
    match table.forward.remove(&key) {
        Ok(()) | Err(MapError::KeyNotFound) => {}
        Err(error) => return Err(error),
    }
    let current = table.bindings.get(&slot, 0)?;
    if !is_expired(&current, clock::monotonic_coarse_ns(), timeout_ns)
        && table.forward.insert(&key, &slot, BPF_NOEXIST).is_ok()
    {
        return Ok(false);
    }
    // Either still idle, or the client was given a new slot meanwhile.
    table.bindings.set(slot, &Binding::EMPTY, 0)?;
    table.free(binding.domain, slot)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use xlat464_common::maps::BINDING_STATIC;

    use super::*;

    const CLIENT: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];

    #[test]
    fn expires_only_idle_dynamic_bindings() {
        let dynamic = Binding::new(CLIENT, 0, 1_000, 0);
        assert!(!is_expired(&dynamic, 1_500, 1_000));
        assert!(!is_expired(&dynamic, 2_000, 1_000));
        assert!(is_expired(&dynamic, 2_001, 1_000));
        assert!(!is_expired(&Binding::new(CLIENT, 0, 1_000, BINDING_STATIC), u64::MAX, 1_000));
        assert!(!is_expired(&Binding::EMPTY, u64::MAX, 1_000));
    }

    #[test]
    fn tolerates_stamps_from_the_future() {
        // A CPU may stamp a binding after the sweep read the clock.
        assert!(!is_expired(&Binding::new(CLIENT, 0, 5_000, 0), 4_000, 1_000));
    }
}
