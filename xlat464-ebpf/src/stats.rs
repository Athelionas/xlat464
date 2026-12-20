//! Per-CPU statistics counters.

use xlat464_common::maps::Counter;

use crate::maps::STATS;

#[inline(always)]
pub fn count(counter: Counter) {
    if let Some(value) = STATS.get_ptr_mut(counter as u32) {
        // SAFETY: per-CPU slot, not shared with other CPUs.
        unsafe { *value += 1 };
    }
}
