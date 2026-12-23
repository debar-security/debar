use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::headers::{LEVEL_3_WORD, METHOD_BYTES, extensions_end_at};
use crate::little_endian::Fields;
use crate::module::ObjectWindow;
use crate::object::Object;

const END_MARK: u8 = 0;
const LINE_ENDS_BEFORE_AN_END_MARK: u64 = 2;
const BYTES_LOOKED_AT_ONCE: usize = 4096;
const BYTES_BEHIND_FOR_A_UNIT: u64 = 8;
const PLACES_JUDGED_FOR_A_UNIT: u64 = 2;
const UNITS_FOR_A_LIKELY_PLACE: u64 = 10;
const UNITS_TO_JUDGE_A_MARK: u64 = 10;
const HIGHEST_LEVEL: u8 = 3;
const PLACES_THE_FIRST_BYTES_MAY_HAVE_MOVED: usize = 5;
const FROM_SIZE_TO_LEVEL: usize = 20;
const FROM_PACKED_SIZE_TO_LEVEL: usize = 13;
const FROM_ORIGINAL_SIZE_TO_LEVEL: usize = 9;
const BYTES_BEFORE_THE_LEVEL: usize = FROM_SIZE_TO_LEVEL + PLACES_THE_FIRST_BYTES_MAY_HAVE_MOVED;
const BYTES_FROM_THE_LEVEL_ON: usize = 16;
const PLACES_THE_SIZES_MAY_HAVE_MOVED: usize = 2;
const BYTES_UP_TO_THE_LEVEL: u64 = 21;
const LEVEL_0_WITH_NO_NAME: u8 = 22;
const LEVEL_1_WITH_NO_NAME: u8 = 25;
const SYSTEM_BYTE: u8 = 1;
const ORDINARY_BYTES_DATA_MAY_END_WITH: u64 = 4;

pub fn holds_a_damaged_header(
    archive: &Object<'_>,
    passed_over: ObjectWindow,
    another_follows: bool,
) -> Result<bool, InputError> {
    let Some(from) = behind_the_end_mark(archive, passed_over)? else {
        return Ok(true);
    };
    let Some(unknown) = bytes_no_archiver_pads_with(archive, from, passed_over.end())? else {
        return Ok(false);
    };
    if another_follows {
        return Ok(true);
    }
    Judge {
        archive,
        passed_over,
        unknown,
    }
    .finds_one()
}

fn behind_the_end_mark(
    archive: &Object<'_>,
    passed_over: ObjectWindow,
) -> Result<Option<u64>, InputError> {
    let mut start = [u8::MAX; 3];
    let present = usize::try_from(passed_over.length).unwrap_or(usize::MAX);
    let present = start.len().min(present);
    if let Some(present) = start.get_mut(..present) {
        archive.read_at(passed_over.offset, present)?;
    }
    let before_the_mark = match start {
        [END_MARK, ..] => 0,
        [b'\r', b'\n', END_MARK] => LINE_ENDS_BEFORE_AN_END_MARK,
        _ => return Ok(None),
    };
    Ok(Some(
        passed_over
            .offset
            .saturating_add(before_the_mark)
            .saturating_add(1),
    ))
}

fn bytes_no_archiver_pads_with(
    archive: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<Option<ObjectWindow>, InputError> {
    let mut found: Option<ObjectWindow> = None;
    let mut piece = Vec::new();
    let mut at = from;
    while at < to {
        let length = usize::try_from(to.saturating_sub(at))
            .unwrap_or(usize::MAX)
            .min(BYTES_LOOKED_AT_ONCE);
        let read = u64::try_from(length).unwrap_or(0);
        archive
            .work()
            .charge_within_the_budget(read.div_ceil(BYTES_BEHIND_FOR_A_UNIT))?;
        piece.resize(length, 0);
        archive.read_at(at, &mut piece)?;
        let place = |index: usize| at.saturating_add(u64::try_from(index).unwrap_or(0));
        let is_unknown = |byte: &u8| !matches!(byte, 0 | 0x1a | b'\r' | b'\n');
        if let Some(first) = piece.iter().position(is_unknown) {
            let last = piece.iter().rposition(is_unknown).unwrap_or(first);
            let offset = found.map_or(place(first), |found| found.offset);
            found = Some(ObjectWindow {
                offset,
                length: place(last).saturating_add(1).saturating_sub(offset),
            });
        }
        at = at.saturating_add(read);
    }
    Ok(found)
}

struct Judge<'a, 'o> {
    archive: &'a Object<'o>,
    passed_over: ObjectWindow,
    unknown: ObjectWindow,
}

impl Judge<'_, '_> {
    fn finds_one(&self) -> Result<bool, InputError> {
        let mut piece = Vec::new();
        let mut at = self.unknown.offset;
        while at < self.unknown.end() {
            let before = at
                .saturating_sub(self.passed_over.offset)
                .min(u64::try_from(BYTES_BEFORE_THE_LEVEL).unwrap_or(0));
            let from = at.saturating_sub(before);
            let levels = self
                .unknown
                .end()
                .saturating_sub(at)
                .min(u64::try_from(BYTES_LOOKED_AT_ONCE).unwrap_or(0));
            let wanted = before
                .saturating_add(levels)
                .saturating_add(u64::try_from(BYTES_FROM_THE_LEVEL_ON).unwrap_or(0))
                .min(self.archive.length().saturating_sub(from));
            self.archive
                .work()
                .charge_within_the_budget(levels.div_ceil(PLACES_JUDGED_FOR_A_UNIT))?;
            piece.resize(usize::try_from(wanted).unwrap_or(0), 0);
            self.archive.read_at(from, &mut piece)?;
            let first = usize::try_from(before).unwrap_or(0);
            let levels = usize::try_from(levels).unwrap_or(0);
            for (place, byte) in piece.iter().enumerate().skip(first).take(levels) {
                if (*byte <= HIGHEST_LEVEL && self.leads_to_an_end(&piece, place, from)?)
                    || (may_end_a_damaged_mark(*byte, &piece, place)
                        && self.ends_a_damaged_mark(&piece, place)?)
                {
                    return Ok(true);
                }
            }
            at = at.saturating_add(u64::try_from(levels).unwrap_or(1));
        }
        Ok(false)
    }

    fn leads_to_an_end(
        &self,
        piece: &[u8],
        level_at: usize,
        piece_at: u64,
    ) -> Result<bool, InputError> {
        let Some(packed_size_at) = level_at.checked_sub(FROM_PACKED_SIZE_TO_LEVEL) else {
            return Ok(false);
        };
        let fields = Fields::of(piece);
        let packed_size = u64::from(fields.u32_at(packed_size_at));
        let original_size = fields.u32_at(level_at.saturating_sub(FROM_ORIGINAL_SIZE_TO_LEVEL));
        let behind_the_level = piece_at
            .saturating_add(u64::try_from(level_at).unwrap_or(0))
            .saturating_add(1);
        if packed_size == 0
            || original_size == 0
            || packed_size > self.archive.length().saturating_sub(behind_the_level)
        {
            return Ok(false);
        }
        self.archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_LIKELY_PLACE)?;
        let from_the_level = piece.get(level_at..).unwrap_or_default();
        for moved in 0..=PLACES_THE_FIRST_BYTES_MAY_HAVE_MOVED * 2 {
            let size_at = level_at
                .saturating_add(PLACES_THE_FIRST_BYTES_MAY_HAVE_MOVED)
                .checked_sub(FROM_SIZE_TO_LEVEL.saturating_add(moved));
            let first_two = size_at.and_then(|at| piece.get(at..)?.first_chunk::<2>());
            let Some(base) = first_two.and_then(|first_two| Base::read(from_the_level, *first_two))
            else {
                continue;
            };
            if self.is_an_end(base.data_at(behind_the_level).saturating_add(packed_size))
                && base.is_named_in_print(from_the_level)
                && base.extensions_end_well(self.archive, behind_the_level, packed_size)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn ends_a_damaged_mark(&self, piece: &[u8], place: usize) -> Result<bool, InputError> {
        self.archive
            .work()
            .charge_within_the_budget(UNITS_TO_JUDGE_A_MARK)?;
        let end = place.saturating_add(1);
        let nearest =
            end.saturating_add(FROM_PACKED_SIZE_TO_LEVEL - PLACES_THE_SIZES_MAY_HAVE_MOVED);
        let furthest =
            end.saturating_add(FROM_PACKED_SIZE_TO_LEVEL + PLACES_THE_SIZES_MAY_HAVE_MOVED);
        let mut levels = piece.get(nearest..).unwrap_or_default().iter();
        Ok(levels
            .by_ref()
            .take(furthest.saturating_sub(nearest).saturating_add(1))
            .any(|level| *level <= HIGHEST_LEVEL)
            && is_one_edit_from_a_mark(piece.get(..end).unwrap_or_default()))
    }

    fn is_an_end(&self, at: u64) -> bool {
        at == self.archive.length()
            || at
                .checked_sub(self.unknown.end())
                .is_some_and(|ordinary| ordinary <= ORDINARY_BYTES_DATA_MAY_END_WITH)
    }
}

struct Base {
    level: u8,
    whole: u64,
}

impl Base {
    fn read(from_the_level: &[u8], first_two: [u8; 2]) -> Option<Self> {
        let [level, name_length, ..] = *from_the_level else {
            return None;
        };
        let whole = match level {
            0 | 1 => {
                let [size, _] = first_two;
                let fewest = if level == 0 {
                    LEVEL_0_WITH_NO_NAME
                } else {
                    LEVEL_1_WITH_NO_NAME
                };
                let beside_the_name = size.checked_sub(name_length.checked_add(fewest)?)?;
                if name_length == 0 && beside_the_name > SYSTEM_BYTE {
                    return None;
                }
                u64::from(size).saturating_add(2)
            }
            2 => u64::from(u16::from_le_bytes(first_two)),
            _ if first_two == LEVEL_3_WORD => u64::from(Fields::of(from_the_level).u32_at(4)),
            _ => return None,
        };
        (whole > BYTES_UP_TO_THE_LEVEL).then_some(Self { level, whole })
    }

    fn is_named_in_print(&self, from_the_level: &[u8]) -> bool {
        let [_, name_length, name @ ..] = from_the_level else {
            return false;
        };
        let mut name = name.iter().take((*name_length).into());
        self.level > 1 || !name.any(u8::is_ascii_control)
    }

    const fn data_at(&self, behind_the_level: u64) -> u64 {
        behind_the_level
            .saturating_add(self.whole)
            .saturating_sub(BYTES_UP_TO_THE_LEVEL)
    }

    fn extensions_end_well(
        &self,
        archive: &Object<'_>,
        behind_the_level: u64,
        packed_size: u64,
    ) -> Result<bool, InputError> {
        let data_at = self.data_at(behind_the_level);
        let (chain_at, size_bytes) = match self.level {
            0 => return Ok(true),
            1 => (data_at, 2),
            2 => (behind_the_level.saturating_add(5), 2),
            _ => (behind_the_level.saturating_add(11), 4),
        };
        let Some(ends_at) = extensions_end_at(archive, chain_at, size_bytes)? else {
            return Ok(false);
        };
        Ok(if self.level == 1 {
            ends_at <= data_at.saturating_add(packed_size)
        } else {
            data_at == ends_at || data_at == ends_at.saturating_add(1)
        })
    }
}

fn may_end_a_damaged_mark(byte: u8, piece: &[u8], place: usize) -> bool {
    let starts_a_mark = |from: Option<usize>| {
        let start = from.and_then(|from| piece.get(from..)?.first_chunk::<3>());
        matches!(start, Some(b"-lh" | b"-lz" | b"-pm"))
    };
    byte == b'-'
        || starts_a_mark(place.checked_sub(METHOD_BYTES - 1))
        || starts_a_mark(place.checked_sub(METHOD_BYTES - 2))
}

fn is_one_edit_from_a_mark(up_to_its_end: &[u8]) -> bool {
    let changed = up_to_its_end.last_chunk::<METHOD_BYTES>();
    let inserted = up_to_its_end.last_chunk::<{ METHOD_BYTES + 1 }>();
    let deleted = up_to_its_end.last_chunk::<{ METHOD_BYTES - 1 }>();
    [*b"-lh?-", *b"-lz?-", *b"-pm?-"].into_iter().any(|mark| {
        changed.is_some_and(|bytes| letters_agreed(bytes, mark) >= METHOD_BYTES - 1)
            || inserted.is_some_and(|bytes| letters_agreed(bytes, mark) >= METHOD_BYTES)
            || deleted.is_some_and(|bytes| letters_agreed(bytes, mark) >= METHOD_BYTES - 1)
    })
}

fn letters_agreed(bytes: &[u8], mark: [u8; METHOD_BYTES]) -> usize {
    let agree = |(byte, letter): &(&u8, &u8)| {
        byte == letter || (**letter == b'?' && byte.is_ascii_alphanumeric())
    };
    let from_the_start = bytes.iter().zip(&mark).take_while(agree).count();
    let to_the_end = bytes
        .iter()
        .rev()
        .zip(mark.iter().rev())
        .take_while(agree)
        .count();
    from_the_start.saturating_add(to_the_end)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::unwrap_used
    )]

    use debar_matching::WorkMeter;

    use super::*;

    const DATA: usize = 150;

    fn member(level: u8) -> Vec<u8> {
        member_with_a_name(level, true)
    }

    fn member_with_a_name(level: u8, is_named: bool) -> Vec<u8> {
        let data = u32::try_from(DATA).unwrap().to_le_bytes();
        let mut header = b"\0\0-lh5-".to_vec();
        header.extend_from_slice(&data);
        header.extend_from_slice(&[0x2c, 1, 0, 0, 1, 2, 3, 4, 0x20, level]);
        let behind_the_level: &[u8] = match (level, is_named) {
            (0, true) => b"\x05b.txt\x77\x88M",
            (0, false) => b"\0\x77\x88M",
            (1, true) => b"\x05b.txt\x77\x88M\0\0",
            (1, false) => b"\0\x77\x88M\0\0",
            (2, true) => b"\x77\x88M\x08\0\x01b.txt\0\0",
            (2, false) => b"\x77\x88M\0\0",
            (_, true) => b"\x77\x88M\0\0\0\0\x0a\0\0\0\x01b.txt\0\0\0\0",
            (_, false) => b"\x77\x88M\0\0\0\0\0\0\0\0",
        };
        header.extend_from_slice(behind_the_level);
        let whole = header.len();
        match level {
            0 | 1 => {
                header[0] = u8::try_from(whole - 2).unwrap();
                header[1] = header[2..].iter().fold(0, |sum, b| sum.wrapping_add(*b));
            }
            2 => header[0] = u8::try_from(whole).unwrap(),
            _ => {
                header[0] = 4;
                header[24] = u8::try_from(whole).unwrap();
            }
        }
        header.extend(noise(DATA, 9).iter().map(|byte| byte | 0x40));
        header
    }

    fn noise(length: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        (0..length)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                state.to_be_bytes()[1]
            })
            .collect()
    }

    fn is_judged_damaged(bytes: &[u8], another_follows: bool) -> bool {
        let archive = Object::held(bytes.to_vec(), WorkMeter::unlimited());
        let all = ObjectWindow {
            offset: 0,
            length: archive.length(),
        };
        holds_a_damaged_header(&archive, all, another_follows).unwrap()
    }

    fn with_a_damaged_mark(level: u8, is_named: bool) -> Vec<(String, Vec<u8>)> {
        let whole = member_with_a_name(level, is_named);
        let mut all = Vec::new();
        for at in 2..7 {
            for more in 1..=7 - at {
                let mut changed = whole.clone();
                for byte in &mut changed[at..at + more] {
                    *byte ^= 0x11;
                }
                all.push((format!("{more} changed at {at}"), changed));
                let deleted = [&whole[..at], &whole[at + more..]].concat();
                all.push((format!("{more} deleted at {at}"), deleted));
                let inserted = [&whole[..at], &b"xxxxx"[..more], &whole[at..]].concat();
                all.push((format!("{more} inserted at {at}"), inserted));
            }
        }
        all
    }

    #[test]
    fn a_header_whose_mark_is_damaged_is_seen_wherever_it_stands_behind_the_end_mark() {
        for level in 0..=3 {
            let named = with_a_damaged_mark(level, true);
            let nameless = with_a_damaged_mark(level, false);
            for (how, damaged) in named.into_iter().chain(nameless) {
                for before in [0, 1, 7, 60, 4_060, 4_075, 4_090, 4_099, 9_000] {
                    for behind in [&b""[..], b"\0", b"\0\x1a\x1a\x1a\x1a", b"\r\n\0"] {
                        let bytes = [b"\0", &noise(before, 5)[..], &damaged, behind].concat();
                        assert!(
                            is_judged_damaged(&bytes, false),
                            "level {level}, {how}, behind {before} bytes, before {behind:?}"
                        );
                    }
                }
            }
        }
    }

    fn with_no_mark(level: u8) -> Vec<u8> {
        let mut member = member(level);
        member[2..7].copy_from_slice(b"\x81\x82\x83\x84\x85");
        member
    }

    #[test]
    fn a_header_with_no_mark_left_is_judged_by_its_name_its_extensions_and_its_end() {
        for level in 0..=3 {
            let whole = with_no_mark(level);
            let behind = |member: &[u8], more: &[u8]| {
                is_judged_damaged(&[b"\0", member, more].concat(), false)
            };
            assert!(behind(&whole, b"\0"), "level {level}");
            assert!(!behind(&whole, b"x"), "level {level}");
            assert!(!behind(&whole, b"\0x"), "level {level}");

            let mut ends_in_zeros = whole.clone();
            let length = ends_in_zeros.len();
            ends_in_zeros[length - 3..].fill(0);
            assert!(behind(&ends_in_zeros, b"\0\x1a"), "level {level}");
            ends_in_zeros[length - 60..].fill(0);
            assert!(behind(&ends_in_zeros, b""), "level {level}");
            assert!(!behind(&ends_in_zeros, b"\0"), "level {level}");

            let mut breaks = whole.clone();
            let at = [24, 24, 24, 28][usize::from(level)];
            breaks[at] = [7, 7, 7, 9][usize::from(level)];
            assert!(!behind(&breaks, b"\0"), "level {level}");
        }
    }

    #[test]
    fn bytes_that_are_no_header_are_not_judged_one() {
        let text =
            b"--help -l -h a-list, -lh and -pm; \0-l\0-h\0-p\0-m\0\0\0\0\0\x01\0".repeat(900);
        let numbers: Vec<u8> = (0..20_000u32).flat_map(u32::to_le_bytes).collect();
        for bytes in [
            Vec::new(),
            vec![0x1a; 9_000],
            b"-lh- is a mark with a byte less, as is -lh5 and -l5-".to_vec(),
            b"\r\n\x1a\x1a\0\0\0".to_vec(),
            text,
            numbers,
            noise(300_000, 1),
            [noise(107, 3), vec![0; 5_000]].concat(),
        ] {
            assert!(!is_judged_damaged(&[&b"\0"[..], &bytes].concat(), false));
            assert!(!is_judged_damaged(
                &[&b"\r\n\0"[..], &bytes].concat(),
                false
            ));
        }
    }

    #[test]
    fn bytes_before_an_end_mark_or_another_header_are_damage_unless_an_archiver_pads_with_them() {
        for (bytes, another_follows, is_damage) in [
            (&b"\0"[..], true, false),
            (b"\0\x1a\x1a\0\r\n", true, false),
            (b"\0\x1a\x1ax", true, true),
            (b"\0\x1a\x1ax", false, false),
            (b"\r\n\0", false, false),
            (b"\r\n", false, true),
            (b"\r", false, true),
            (b"\x1a", false, true),
            (b"\x19", false, true),
            (b"\x19\x8a", false, true),
            (b"\x19\x8a-", false, true),
            (b"x\0", false, true),
        ] {
            assert_eq!(
                is_judged_damaged(bytes, another_follows),
                is_damage,
                "{bytes:?}, {another_follows}"
            );
        }
    }
}
