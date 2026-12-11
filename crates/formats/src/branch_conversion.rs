const ARM_POSITION_AHEAD: u32 = 8;
const ARM_BRANCH_WITH_LINK: u8 = 0xEB;
const POWER_PC_BRANCH_OPCODE: u8 = 0x48;
const POWER_PC_OPCODE_MASK: u8 = 0xFC;
const POWER_PC_ABSOLUTE_AND_LINK: u8 = 0x01;
const SPARC_CALL_FORWARD: u8 = 0x40;
const SPARC_CALL_BACKWARD: u8 = 0x7F;
const SPARC_SIGN_MASK: u8 = 0xC0;
const IA64_TEMPLATE_MASK: u8 = 0x1F;
const IA64_BRANCH_SLOTS: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0,
];
const IA64_SLOTS: usize = 3;
const IA64_FIRST_SLOT_BIT: usize = 5;
const IA64_SLOT_BITS: usize = 41;
const IA64_INSTRUCTION_BYTES: usize = 6;
const IA64_ADDRESS_LOW_MASK: u64 = 0x0F_FFFF;
const IA64_ADDRESS_HIGH_BIT: u32 = 0x10_0000;
const IA64_ADDRESS_FIELD_MASK: u64 = 0x8F_FFFF;
const WORD_BYTES: usize = 4;
pub const BUNDLE_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalBranches {
    Arm,
    PowerPc,
    Sparc,
    Ia64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BranchesConverted {
    pub branches: LocalBranches,
    pub start: u32,
}

impl LocalBranches {
    pub const fn unit_bytes(self) -> usize {
        match self {
            Self::Arm | Self::PowerPc | Self::Sparc => WORD_BYTES,
            Self::Ia64 => BUNDLE_BYTES,
        }
    }
}

impl BranchesConverted {
    pub fn convert_back(self, first_unit_at: u64, bytes: &mut [u8]) {
        let unit = self.branches.unit_bytes();
        let mut at = first_unit_at;
        for unit_bytes in bytes.chunks_exact_mut(unit) {
            let position = self
                .start
                .wrapping_add(u32::try_from(at & u64::from(u32::MAX)).unwrap_or(0));
            match self.branches {
                LocalBranches::Arm => arm(position, unit_bytes),
                LocalBranches::PowerPc => power_pc(position, unit_bytes),
                LocalBranches::Sparc => sparc(position, unit_bytes),
                LocalBranches::Ia64 => ia64(position, unit_bytes),
            }
            at = at.wrapping_add(u64::try_from(unit).unwrap_or(0));
        }
    }
}

fn arm(position: u32, word: &mut [u8]) {
    let Some([b0, b1, b2, b3]) = word.first_chunk_mut::<4>() else {
        return;
    };
    if *b3 != ARM_BRANCH_WITH_LINK {
        return;
    }
    let target = u32::from_le_bytes([*b0, *b1, *b2, 0]);
    let moved = target.wrapping_add(position.wrapping_add(ARM_POSITION_AHEAD) >> 2);
    let [m0, m1, m2, _] = moved.to_le_bytes();
    (*b0, *b1, *b2) = (m0, m1, m2);
}

fn power_pc(position: u32, word: &mut [u8]) {
    let Some([b0, b1, b2, b3]) = word.first_chunk_mut::<4>() else {
        return;
    };
    if *b0 & POWER_PC_OPCODE_MASK != POWER_PC_BRANCH_OPCODE
        || *b3 & 0x03 != POWER_PC_ABSOLUTE_AND_LINK
    {
        return;
    }
    let target = u32::from_be_bytes([*b0 & 0x03, *b1, *b2, *b3 & 0xFC]);
    let moved = target.wrapping_add(position);
    let [m0, m1, m2, m3] = moved.to_be_bytes();
    *b0 = POWER_PC_BRANCH_OPCODE | (m0 & 0x03);
    *b1 = m1;
    *b2 = m2;
    *b3 = (*b3 & 0x03) | m3;
}

fn sparc(position: u32, word: &mut [u8]) {
    let Some([b0, b1, b2, b3]) = word.first_chunk_mut::<4>() else {
        return;
    };
    let a_call = (*b0 == SPARC_CALL_FORWARD && *b1 & SPARC_SIGN_MASK == 0)
        || (*b0 == SPARC_CALL_BACKWARD && *b1 & SPARC_SIGN_MASK == SPARC_SIGN_MASK);
    if !a_call {
        return;
    }
    let target = i32::from_be_bytes([*b0, *b1, *b2, *b3]).wrapping_shl(2);
    let moved = target.wrapping_add(i32::from_ne_bytes(position.to_ne_bytes())) >> 2;
    let sign = 0i32.wrapping_sub((moved >> 22) & 1);
    let normalised = (sign.wrapping_shl(22) & 0x3FFF_FFFF) | (moved & 0x3F_FFFF) | 0x4000_0000;
    let [m0, m1, m2, m3] = normalised.to_be_bytes();
    (*b0, *b1, *b2, *b3) = (m0, m1, m2, m3);
}

fn ia64(position: u32, bundle: &mut [u8]) {
    let Some(template) = bundle.first().map(|first| first & IA64_TEMPLATE_MASK) else {
        return;
    };
    let branch_slots = IA64_BRANCH_SLOTS
        .get(usize::from(template))
        .copied()
        .unwrap_or(0);
    for slot in 0..IA64_SLOTS {
        if (branch_slots >> slot) & 1 == 0 {
            continue;
        }
        let bit_at = IA64_FIRST_SLOT_BIT.saturating_add(slot.saturating_mul(IA64_SLOT_BITS));
        let byte_at = bit_at / 8;
        let bit_within = bit_at % 8;
        let Some(bytes) = byte_at
            .checked_add(IA64_INSTRUCTION_BYTES)
            .and_then(|end| bundle.get_mut(byte_at..end))
        else {
            continue;
        };
        convert_an_ia64_slot(position, bytes, bit_within);
    }
}

fn convert_an_ia64_slot(position: u32, bytes: &mut [u8], bit_within: usize) {
    let mut wide = [0u8; 8];
    if let Some(low) = wide.get_mut(..bytes.len()) {
        low.copy_from_slice(bytes);
    }
    let instruction = u64::from_le_bytes(wide);
    let normalised = instruction >> bit_within;
    if (normalised >> 37) & 0x0F != 0x05 || (normalised >> 9) & 0x07 != 0x00 {
        return;
    }
    let low = u32::try_from((normalised >> 13) & IA64_ADDRESS_LOW_MASK).unwrap_or(0);
    let high = u32::try_from((normalised >> 36) & 1).unwrap_or(0);
    let target = (low | (high << 20)) << 4;
    let moved = target.wrapping_add(position) >> 4;
    let mut rewritten = normalised & !(IA64_ADDRESS_FIELD_MASK << 13);
    rewritten |= (u64::from(moved) & IA64_ADDRESS_LOW_MASK) << 13;
    rewritten |= u64::from(moved & IA64_ADDRESS_HIGH_BIT) << (36 - 20);
    let kept_below = instruction & (1u64 << bit_within).wrapping_sub(1);
    let whole = kept_below | (rewritten << bit_within);
    let whole = whole.to_le_bytes();
    if let Some(written) = whole.get(..bytes.len()) {
        bytes.copy_from_slice(written);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use lzma_rust2::FilterConfig;
    use lzma_rust2::filter::StreamFilter;

    use super::{BranchesConverted, LocalBranches};

    const CASES: usize = 200;
    const STREAM_BYTES: usize = 4096;

    struct Picks(u64);

    impl Picks {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn byte(&mut self) -> u8 {
            self.next().to_le_bytes()[0]
        }
    }

    fn content_rich_in_branches(branches: LocalBranches, picks: &mut Picks) -> Vec<u8> {
        let mut content = Vec::with_capacity(STREAM_BYTES + 3);
        let unit = branches.unit_bytes();
        while content.len() < STREAM_BYTES {
            let mut piece: Vec<u8> = (0..unit).map(|_| picks.byte()).collect();
            if !picks.next().is_multiple_of(3) {
                match branches {
                    LocalBranches::Arm => piece[3] = 0xEB,
                    LocalBranches::PowerPc => {
                        piece[0] = 0x48 | (piece[0] & 0x03);
                        piece[3] = (piece[3] & 0xFC) | 0x01;
                    }
                    LocalBranches::Sparc => {
                        if picks.next().is_multiple_of(2) {
                            piece[0] = 0x40;
                            piece[1] &= 0x3F;
                        } else {
                            piece[0] = 0x7F;
                            piece[1] |= 0xC0;
                        }
                    }
                    LocalBranches::Ia64 => {
                        piece[0] =
                            (piece[0] & 0xE0) | [0x10, 0x12, 0x16, 0x18][usize::from(piece[1] % 4)];
                        for slot in 0..3 {
                            let bit = 5 + slot * 41;
                            let mut whole = u128::from_le_bytes(piece.clone().try_into().unwrap());
                            whole &= !(0x0Fu128 << (bit + 37));
                            whole |= 0x05u128 << (bit + 37);
                            whole &= !(0x07u128 << (bit + 9));
                            piece = whole.to_le_bytes().to_vec();
                        }
                    }
                }
            }
            content.extend_from_slice(&piece);
        }
        content.extend((0..picks.next() % 4).map(|_| picks.byte()));
        content
    }

    fn decoded(branches: LocalBranches, start: u32, encoded: &[u8]) -> Vec<u8> {
        let config = match branches {
            LocalBranches::Arm => FilterConfig::new_bcj_arm(start),
            LocalBranches::PowerPc => FilterConfig::new_bcj_ppc(start),
            LocalBranches::Sparc => FilterConfig::new_bcj_sparc(start),
            LocalBranches::Ia64 => FilterConfig::new_bcj_ia64(start),
        };
        let mut filter = StreamFilter::new(&config).unwrap();
        let mut bytes = encoded.to_vec();
        filter.decode(&mut bytes);
        filter.finish();
        bytes
    }

    #[test]
    fn any_window_of_converted_content_converts_back_to_the_bytes_it_was_decoded_from() {
        for branches in [
            LocalBranches::Arm,
            LocalBranches::PowerPc,
            LocalBranches::Sparc,
            LocalBranches::Ia64,
        ] {
            let mut picks =
                Picks(0x9E37_79B9_7F4A_7C15 ^ u64::try_from(branches.unit_bytes()).unwrap());
            let unit = branches.unit_bytes();
            for case in 0..CASES {
                let start = u32::try_from(picks.next() % 0x1_0000_0000).unwrap()
                    / u32::try_from(unit).unwrap()
                    * u32::try_from(unit).unwrap();
                let start = if case % 4 == 0 { 0 } else { start };
                let encoded = content_rich_in_branches(branches, &mut picks);
                let content = decoded(branches, start, &encoded);
                assert_ne!(content, encoded, "{branches:?} start {start} case {case}");
                let whole_units = content.len() / unit * unit;
                for _ in 0..20 {
                    let from = usize::try_from(picks.next()).unwrap() % whole_units;
                    let length = 1 + usize::try_from(picks.next()).unwrap() % 300;
                    let to = (from + length).min(whole_units);
                    let aligned_from = from / unit * unit;
                    let aligned_to = to.div_ceil(unit) * unit;
                    let mut window = content[aligned_from..aligned_to].to_vec();
                    BranchesConverted { branches, start }
                        .convert_back(u64::try_from(aligned_from).unwrap(), &mut window);
                    assert_eq!(
                        window[from - aligned_from..to - aligned_from],
                        encoded[from..to],
                        "{branches:?} start {start} case {case} window {from}..{to}"
                    );
                }
            }
        }
    }
}
