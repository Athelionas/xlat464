//! Internet checksum arithmetic (RFC 1071) and incremental updates (RFC 1624).
//!
//! [`Sum`] holds a folded one's-complement sum whose 16-bit words are read in
//! network byte order. The kernel represents the same quantity (`__wsum`,
//! `__sum16`) in native byte order; [`Sum::from_kernel`] and
//! [`Sum::to_kernel`] convert between the two.

/// A folded one's-complement sum of 16-bit network-order words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sum(u16);

impl Sum {
    pub const ZERO: Self = Self(0);

    #[inline(always)]
    pub const fn from_word(word: u16) -> Self {
        Self(word)
    }

    /// Converts a kernel `__wsum` (native byte order, unfolded) into a [`Sum`].
    #[inline(always)]
    pub const fn from_kernel(wsum: u32) -> Self {
        Self(u16::from_be(fold(wsum)))
    }

    /// The kernel `__wsum` representation, as expected by `bpf_l4_csum_replace`
    /// when it is given a precomputed difference.
    #[inline(always)]
    pub const fn to_kernel(self) -> u32 {
        self.0.to_be() as u32
    }

    #[inline(always)]
    pub const fn add_word(self, word: u16) -> Self {
        Self(fold(self.0 as u32 + word as u32))
    }

    #[inline(always)]
    pub const fn add(self, other: Self) -> Self {
        self.add_word(other.0)
    }

    /// One's-complement subtraction: adds the negation of `other`.
    #[inline(always)]
    pub const fn sub(self, other: Self) -> Self {
        self.add_word(!other.0)
    }

    /// Adds `bytes` as consecutive network-order words. An odd trailing byte
    /// is padded with zero, as in RFC 1071. The words are accumulated and
    /// folded once, which is what makes long slices cheap.
    #[inline(always)]
    pub fn add_bytes(self, bytes: &[u8]) -> Self {
        let (words, remainder) = bytes.as_chunks::<2>();
        let mut sum = self.0 as u64;
        for word in words {
            sum += u16::from_be_bytes(*word) as u64;
        }
        if let [last] = remainder {
            sum += u16::from_be_bytes([*last, 0]) as u64;
        }
        Self(fold_wide(sum))
    }

    #[inline(always)]
    pub fn of(bytes: &[u8]) -> Self {
        Self::ZERO.add_bytes(bytes)
    }

    #[inline(always)]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// The checksum field value for data that sums to `self`.
    #[inline(always)]
    pub const fn checksum(self) -> u16 {
        !self.0
    }

    /// The UDP checksum field value: a computed zero is sent as all ones
    /// (RFC 768), because zero means "no checksum".
    #[inline(always)]
    pub const fn udp_checksum(self) -> u16 {
        match self.checksum() {
            0 => 0xffff,
            sum => sum,
        }
    }
}

#[inline(always)]
const fn fold(sum: u32) -> u16 {
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = (sum & 0xffff) + (sum >> 16);
    sum as u16
}

/// Folds a sum of up to 2^48 words, far more than any slice holds.
#[inline(always)]
const fn fold_wide(sum: u64) -> u16 {
    let sum = (sum & 0xffff_ffff) + (sum >> 32);
    let sum = (sum & 0xffff) + (sum >> 16);
    fold(sum as u32)
}

/// RFC 1624 eq. 3: updates `check` after the covered data lost the words
/// summing to `removed` and gained the words summing to `added`.
#[inline(always)]
pub const fn update(check: u16, removed: Sum, added: Sum) -> u16 {
    Sum::from_word(!check).sub(removed).add(added).checksum()
}

/// Sum of the IPv4 pseudo-header (RFC 793/768).
#[inline(always)]
pub fn ipv4_pseudo_header(src: &[u8; 4], dst: &[u8; 4], protocol: u8, length: u16) -> Sum {
    Sum::of(src).add_bytes(dst).add_word(protocol as u16).add_word(length)
}

/// Sum of the IPv6 pseudo-header (RFC 8200 §8.1).
#[inline(always)]
pub fn ipv6_pseudo_header(src: &[u8; 16], dst: &[u8; 16], next_header: u8, length: u32) -> Sum {
    Sum::of(src).add_bytes(dst).add_word((length >> 16) as u16).add_word(length as u16).add_word(next_header as u16)
}

/// The change a TCP or UDP checksum needs when only the pseudo-header
/// addresses change. Protocol and length contribute identically to both
/// pseudo-header formats, so they cancel out.
#[inline(always)]
pub fn address_delta<const OLD: usize, const NEW: usize>(
    old_src: &[u8; OLD],
    old_dst: &[u8; OLD],
    new_src: &[u8; NEW],
    new_dst: &[u8; NEW],
) -> Sum {
    Sum::of(new_src).add_bytes(new_dst).sub(Sum::of(old_src).add_bytes(old_dst))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applies a difference exactly as the kernel's
    /// `inet_proto_csum_replace_by_diff` does for a non-partial checksum.
    fn kernel_apply_diff(field: [u8; 2], diff: u32) -> [u8; 2] {
        let old = u16::from_ne_bytes(field);
        let (sum, carry) = diff.overflowing_add(!(old as u32));
        let folded = fold(sum.wrapping_add(carry as u32));
        (!folded).to_ne_bytes()
    }

    #[test]
    fn rfc1071_example() {
        // RFC 1071 §3: 00 01 f2 03 f4 f5 f6 f7 sums to ddf2.
        let sum = Sum::of(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]);
        assert_eq!(sum.value(), 0xddf2);
    }

    #[test]
    fn odd_length_is_zero_padded() {
        assert_eq!(Sum::of(&[0x12, 0x34, 0x56]).value(), 0x1234 + 0x5600);
    }

    #[test]
    fn long_slices_fold_like_word_by_word_addition() {
        let bytes: [u8; 4097] = core::array::from_fn(|i| (i * 251 + 0xf0) as u8);
        let mut expected = Sum::from_word(0xfffe);
        for word in bytes.chunks(2) {
            expected = expected.add_word(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
        }
        assert_eq!(Sum::from_word(0xfffe).add_bytes(&bytes), expected);
        assert_eq!(Sum::of(&[0xff; 131_072]).value(), 0xffff);
        assert_eq!(Sum::of(&[0; 64]).value(), 0);
        assert_eq!(fold_wide(u64::MAX), 0xffff);
    }

    #[test]
    fn sub_reverses_add() {
        let base = Sum::of(&[0xde, 0xad, 0xbe, 0xef]);
        let extra = Sum::of(&[0x12, 0x34]);
        assert_eq!(base.add(extra).sub(extra), base);
    }

    #[test]
    fn incremental_update_matches_full_recompute() {
        let mut data = [0x45u8, 0x00, 0x00, 0x54, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06];
        let check = Sum::of(&data).checksum();
        let removed = Sum::of(&data[8..10]);
        data[8] = 0x3f;
        let added = Sum::of(&data[8..10]);
        assert_eq!(update(check, removed, added), Sum::of(&data).checksum());
    }

    #[test]
    fn kernel_round_trip() {
        let sum = Sum::from_word(0x1234);
        assert_eq!(Sum::from_kernel(sum.to_kernel()), sum);
    }

    #[test]
    fn kernel_diff_matches_rfc1624() {
        let field = 0xbeefu16;
        let delta = Sum::from_word(0x0102);
        let expected = update(field, Sum::ZERO, delta);
        let got = kernel_apply_diff(field.to_be_bytes(), delta.to_kernel());
        assert_eq!(u16::from_be_bytes(got), expected);
    }

    /// RFC 768: a computed checksum of zero is transmitted as all ones,
    /// because a zero field says that there is none.
    #[test]
    fn a_udp_checksum_is_never_zero() {
        let sums_to_all_ones = Sum::of(&[0xff, 0xff]);
        assert_eq!(sums_to_all_ones.checksum(), 0);
        assert_eq!(sums_to_all_ones.udp_checksum(), 0xffff);
        let other = Sum::of(&[0x12, 0x34]);
        assert_eq!(other.udp_checksum(), other.checksum());
        assert_eq!(other.udp_checksum(), 0xedcb);
    }
}
