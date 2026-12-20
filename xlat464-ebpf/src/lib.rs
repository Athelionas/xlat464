//! Placeholder library target: lets the userspace crate list this package as
//! a build dependency so that edits here trigger an eBPF rebuild. The real
//! program is the `xlat464` binary, built for the BPF target by `aya-build`.
#![no_std]
