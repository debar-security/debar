pub const LONGEST_CODE_BITS: u32 = 15;
const LONGEST_CODE: usize = 15;
const FIRST_LOOKUP_BITS: u32 = 9;
const FIRST_LOOKUP_ENTRIES: usize = 1 << FIRST_LOOKUP_BITS;
const SHORTEST_CODE_PAST_THE_FIRST_LOOKUP: usize = 10;
const ENTRY_IS_A_SYMBOL: u32 = 1;
const NO_CODE: u32 = 0;
const ENTRY_BITS_SHIFT: u32 = 1;
const ENTRY_BITS_MASK: u32 = 0xf;
const ENTRY_VALUE_SHIFT: u32 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeKind {
    CodeLengths,
    LiteralsAndLengths,
    Distances,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoneCode {
    MustBeOneBitLong,
    MayBeAnyLength,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Looked {
    pub symbol: u16,
    pub bits: u32,
}

pub struct LookupTable {
    first: Box<[u32; FIRST_LOOKUP_ENTRIES]>,
    second: Vec<u32>,
}

impl LookupTable {
    pub fn built(lengths: &[u8], kind: CodeKind, lone_code: LoneCode) -> Option<Self> {
        let counts = usable_code_counts(lengths, kind, lone_code)?;
        let mut first: Box<[u32; FIRST_LOOKUP_ENTRIES]> = vec![NO_CODE; FIRST_LOOKUP_ENTRIES]
            .into_boxed_slice()
            .try_into()
            .ok()?;
        let mut second = Vec::new();
        let first_codes = first_codes_of_each_length(&counts);
        if counts
            .iter()
            .skip(SHORTEST_CODE_PAST_THE_FIRST_LOOKUP)
            .any(|count| *count > 0)
        {
            second_tables_linked(lengths, first_codes, &mut first, &mut second)?;
        }
        let mut next_codes = first_codes;
        for (symbol, length) in lengths.iter().enumerate() {
            if *length == 0 {
                continue;
            }
            let reversed = next_reversed_code(&mut next_codes, *length)?;
            let entry = symbol_entry(u16::try_from(symbol).ok()?, *length);
            let length = u32::from(*length);
            if length <= FIRST_LOOKUP_BITS {
                fill_every(&mut first[..], usize::from(reversed), length, entry)?;
                continue;
            }
            let link = *first.get(first_lookup_index(reversed))?;
            let start = usize::try_from(link >> ENTRY_VALUE_SHIFT).ok()?;
            let span = 1usize.checked_shl((link >> ENTRY_BITS_SHIFT) & ENTRY_BITS_MASK)?;
            let table = second.get_mut(start..start.checked_add(span)?)?;
            let rest = usize::from(reversed >> FIRST_LOOKUP_BITS);
            fill_every(table, rest, length.checked_sub(FIRST_LOOKUP_BITS)?, entry)?;
        }
        Some(Self { first, second })
    }

    pub fn looked_up(&self, bits: u64) -> Option<Looked> {
        let first = *self.first.get(low_bits(bits, FIRST_LOOKUP_BITS))?;
        let entry = if first & ENTRY_IS_A_SYMBOL != 0 {
            first
        } else if first == NO_CODE {
            return None;
        } else {
            let second_bits = (first >> ENTRY_BITS_SHIFT) & ENTRY_BITS_MASK;
            let at = usize::try_from(first >> ENTRY_VALUE_SHIFT)
                .ok()?
                .wrapping_add(low_bits(bits >> FIRST_LOOKUP_BITS, second_bits));
            *self.second.get(at)?
        };
        (entry & ENTRY_IS_A_SYMBOL != 0).then_some(Looked {
            symbol: u16::try_from((entry >> ENTRY_VALUE_SHIFT) & 0xffff).unwrap_or(u16::MAX),
            bits: (entry >> ENTRY_BITS_SHIFT) & ENTRY_BITS_MASK,
        })
    }
}

pub fn low_bits(bits: u64, count: u32) -> usize {
    let mask = 1u64.wrapping_shl(count).wrapping_sub(1);
    usize::try_from(bits & mask & 0xffff_ffff).unwrap_or(0)
}

fn usable_code_counts(
    lengths: &[u8],
    kind: CodeKind,
    lone_code: LoneCode,
) -> Option<[u16; LONGEST_CODE + 1]> {
    let mut counts = [0u16; LONGEST_CODE + 1];
    for length in lengths {
        let count = counts.get_mut(usize::from(*length))?;
        *count = count.checked_add(1)?;
    }
    counts[0] = 0;
    let longest = counts.iter().rposition(|count| *count > 0).unwrap_or(0);
    let mut left = 1i32;
    for count in counts.iter().skip(1) {
        left = left.checked_mul(2)?.checked_sub(i32::from(*count))?;
        if left < 0 {
            return None;
        }
    }
    let incomplete = left > 0 && longest > 0;
    if longest == 0 && kind == CodeKind::CodeLengths && lone_code == LoneCode::MayBeAnyLength {
        return None;
    }
    let codes = counts
        .iter()
        .fold(0u16, |codes, count| codes.saturating_add(*count));
    let may_be_incomplete = kind != CodeKind::CodeLengths
        && match lone_code {
            LoneCode::MustBeOneBitLong => longest == 1,
            LoneCode::MayBeAnyLength => codes == 1,
        };
    if incomplete && !may_be_incomplete {
        return None;
    }
    Some(counts)
}

fn first_codes_of_each_length(counts: &[u16; LONGEST_CODE + 1]) -> [u16; LONGEST_CODE + 1] {
    let mut first_codes = [0u16; LONGEST_CODE + 1];
    let mut code = 0u16;
    for (length, first_code) in first_codes.iter_mut().enumerate().skip(1) {
        let shorter = counts.get(length.wrapping_sub(1)).copied().unwrap_or(0);
        code = code.wrapping_add(shorter).wrapping_shl(1);
        *first_code = code;
    }
    first_codes
}

fn next_reversed_code(next_codes: &mut [u16; LONGEST_CODE + 1], length: u8) -> Option<u16> {
    let slot = next_codes.get_mut(usize::from(length))?;
    let code = *slot;
    *slot = slot.wrapping_add(1);
    Some(code.reverse_bits() >> 16u8.checked_sub(length)?)
}

fn second_tables_linked(
    lengths: &[u8],
    first_codes: [u16; LONGEST_CODE + 1],
    first: &mut [u32; FIRST_LOOKUP_ENTRIES],
    second: &mut Vec<u32>,
) -> Option<()> {
    let mut longest_after_a_prefix = [0u8; FIRST_LOOKUP_ENTRIES];
    let mut next_codes = first_codes;
    for length in lengths.iter().filter(|length| **length > 0) {
        let reversed = next_reversed_code(&mut next_codes, *length)?;
        if u32::from(*length) > FIRST_LOOKUP_BITS {
            let longest = longest_after_a_prefix.get_mut(first_lookup_index(reversed))?;
            *longest = (*longest).max(*length);
        }
    }
    for (prefix, longest) in longest_after_a_prefix.iter().enumerate() {
        if *longest == 0 {
            continue;
        }
        let second_bits = u32::from(*longest).checked_sub(FIRST_LOOKUP_BITS)?;
        let at = u32::try_from(second.len()).ok()?;
        *first.get_mut(prefix)? = (at << ENTRY_VALUE_SHIFT) | (second_bits << ENTRY_BITS_SHIFT);
        second.resize(
            second.len().checked_add(1usize.checked_shl(second_bits)?)?,
            NO_CODE,
        );
    }
    Some(())
}

fn symbol_entry(symbol: u16, length: u8) -> u32 {
    (u32::from(symbol) << ENTRY_VALUE_SHIFT)
        | (u32::from(length) << ENTRY_BITS_SHIFT)
        | ENTRY_IS_A_SYMBOL
}

fn fill_every(table: &mut [u32], start: usize, code_bits: u32, entry: u32) -> Option<()> {
    let step = 1usize.checked_shl(code_bits)?;
    let mut index = start;
    while let Some(slot) = table.get_mut(index) {
        *slot = entry;
        index = index.checked_add(step)?;
    }
    Some(())
}

fn first_lookup_index(reversed: u16) -> usize {
    usize::from(reversed) & (FIRST_LOOKUP_ENTRIES - 1)
}
