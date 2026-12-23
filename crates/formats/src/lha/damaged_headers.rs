use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::headers::{METHOD_AT, a_header_was_at};
use crate::lha::search::Search;
use crate::module::ObjectWindow;
use crate::object::Object;

const END_MARK: u8 = 0;
const LINE_ENDS_BEFORE_AN_END_MARK: u64 = 2;
const BYTES_LOOKED_AT_ONCE: usize = 4096;
const BYTES_BEHIND_FOR_A_UNIT: u64 = 8;
const BYTES_SEARCHED_FOR_A_UNIT: u64 = 1;
const HIGHEST_LEVEL: u8 = 3;
const FROM_MARK_TO_LEVEL: usize = 18;
const FROM_MARK_PAST_LEVEL: usize = FROM_MARK_TO_LEVEL + 2;

pub fn holds_a_damaged_header(
    archive: &Object<'_>,
    passed_over: ObjectWindow,
    another_follows: bool,
) -> Result<bool, InputError> {
    let Some(from) = behind_the_end_mark(archive, passed_over)? else {
        return Ok(true);
    };
    if another_follows {
        return holds_what_no_archiver_pads_with(archive, from, passed_over.end());
    }
    holds_a_damaged_mark(archive, passed_over.offset)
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

fn holds_what_no_archiver_pads_with(
    archive: &Object<'_>,
    from: u64,
    to: u64,
) -> Result<bool, InputError> {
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
        if !piece
            .iter()
            .all(|byte| matches!(byte, 0 | 0x1a | b'\r' | b'\n'))
        {
            return Ok(true);
        }
        at = at.saturating_add(read);
    }
    Ok(false)
}

fn holds_a_damaged_mark(archive: &Object<'_>, from: u64) -> Result<bool, InputError> {
    let mut search = Search::of(
        FROM_MARK_PAST_LEVEL,
        |bytes| left_of_a_mark(bytes).is_some(),
        BYTES_SEARCHED_FOR_A_UNIT,
    );
    search.go_on_from(from.saturating_add(METHOD_AT));
    while let Some(mark_at) = search.next_in(archive)? {
        let mut bytes = [0; FROM_MARK_PAST_LEVEL];
        archive.read_at(mark_at, &mut bytes)?;
        let is_a_header = match left_of_a_mark(&bytes) {
            Some(LeftOfAMark::OneEditAway) => true,
            Some(LeftOfAMark::WithoutTwoBytes { first_at }) => {
                a_header_was_at(archive, mark_at.saturating_sub(METHOD_AT), first_at)?
            }
            None => false,
        };
        if is_a_header {
            return Ok(true);
        }
    }
    Ok(false)
}

enum LeftOfAMark {
    OneEditAway,
    WithoutTwoBytes { first_at: usize },
}

fn left_of_a_mark(bytes: &[u8]) -> Option<LeftOfAMark> {
    let [mark @ .., after_one_less, in_place, after_one_more] = bytes else {
        return None;
    };
    if (*in_place <= HIGHEST_LEVEL && has_a_later_byte_changed(mark))
        || (*after_one_less <= HIGHEST_LEVEL
            && (is_whole_but_for_its_first_byte(mark) || lacks_a_later_byte(mark)))
        || (*after_one_more <= HIGHEST_LEVEL && has_a_byte_too_many(mark))
    {
        return Some(LeftOfAMark::OneEditAway);
    }
    match mark {
        _ if *in_place > HIGHEST_LEVEL => None,
        [b'-', _, _, _, b'-', ..] => Some(LeftOfAMark::WithoutTwoBytes { first_at: 3 }),
        [_, _, b'h' | b'z' | b'm', _, b'-', ..] => {
            Some(LeftOfAMark::WithoutTwoBytes { first_at: 2 })
        }
        _ => None,
    }
}

const fn is_whole_but_for_its_first_byte(mark: &[u8]) -> bool {
    matches!(
        mark,
        [b'l', b'h' | b'z', _, b'-', ..] | [b'p', b'm', _, b'-', ..]
    )
}

const fn has_a_later_byte_changed(mark: &[u8]) -> bool {
    matches!(
        mark,
        [b'-', b'l' | b'p', _, _, b'-', ..]
            | [b'-', b'l', b'h' | b'z', ..]
            | [b'-', b'p', b'm', ..]
    )
}

const fn lacks_a_later_byte(mark: &[u8]) -> bool {
    matches!(
        mark,
        [b'-', b'l' | b'p' | b'h' | b'z' | b'm', _, b'-', ..]
            | [b'-', b'l', b'h' | b'z', ..]
            | [b'-', b'p', b'm', ..]
    )
}

const fn has_a_byte_too_many(mark: &[u8]) -> bool {
    matches!(
        mark,
        [b'-', b'l', _, b'h' | b'z', _, b'-', ..]
            | [b'-', b'l', b'h' | b'z', _, _, b'-', ..]
            | [b'-', b'p', _, b'm', _, b'-', ..]
            | [b'-', b'p', b'm', _, _, b'-', ..]
    )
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
    const BEFORE_THE_NAME: usize = 21;

    fn with_a_level_0_or_1_header(level: u8, name: &[u8], behind_the_name: &[u8]) -> Vec<u8> {
        let mut header = b"\0\0-lh5-".to_vec();
        header.extend_from_slice(&u32::try_from(DATA).unwrap().to_le_bytes());
        header.extend_from_slice(&[0x2c, 1, 0, 0, 1, 2, 3, 4, 0x20, level]);
        assert_eq!(header.len(), BEFORE_THE_NAME);
        header.push(u8::try_from(name.len()).unwrap());
        header.extend_from_slice(name);
        header.extend_from_slice(behind_the_name);
        header[0] = u8::try_from(header.len() - 2).unwrap();
        header[1] = header[2..].iter().fold(0, |sum, b| sum.wrapping_add(*b));
        header
    }

    fn with_a_level_2_or_3_header(level: u8, extensions: &[u8], states_less: u16) -> Vec<u8> {
        let mut header = with_a_level_0_or_1_header(level, b"", &[]);
        header.truncate(BEFORE_THE_NAME);
        header.extend_from_slice(b"\x77\x88M");
        if level == 3 {
            header.extend_from_slice(&[0; 4]);
        }
        header.extend_from_slice(extensions);
        let whole = u16::try_from(header.len()).unwrap() - states_less;
        if level == 3 {
            header[..2].copy_from_slice(&[4, 0]);
            header[24..26].copy_from_slice(&whole.to_le_bytes());
        } else {
            header[..2].copy_from_slice(&whole.to_le_bytes());
        }
        header
    }

    fn headers() -> Vec<(&'static str, Vec<u8>)> {
        let unix_fields = [&b"\x77\x88U"[..], &[9; 11]].concat();
        let thirty_three = [
            &b"\x77\x88M\x03\0"[..],
            &b"\x3f\x03\0".repeat(32),
            b"\x3f\0\0",
        ]
        .concat();
        let mut much_extended = with_a_level_0_or_1_header(1, b"b.txt", &thirty_three[..5]);
        much_extended.extend_from_slice(&thirty_three[5..]);
        vec![
            (
                "level 0",
                with_a_level_0_or_1_header(0, b"b.txt", b"\x77\x88M"),
            ),
            ("no name", with_a_level_0_or_1_header(0, b"", b"\x77\x88")),
            (
                "no name and Unix fields",
                with_a_level_0_or_1_header(0, b"", &unix_fields),
            ),
            (
                "a comment",
                with_a_level_0_or_1_header(0, b"b.txt\0more", b"\x77\x88A"),
            ),
            (
                "level 1",
                with_a_level_0_or_1_header(1, b"b.txt", b"\x77\x88M\0\0"),
            ),
            ("33 extensions", much_extended),
            (
                "level 2",
                with_a_level_2_or_3_header(2, b"\x08\0\x01b.txt\0\0", 0),
            ),
            (
                "a header check",
                with_a_level_2_or_3_header(2, b"\x05\0\0\x12\x34\0\0", 0),
            ),
            ("level 2 alone", with_a_level_2_or_3_header(2, b"\0\0", 0)),
            (
                "two bytes less",
                with_a_level_2_or_3_header(2, b"\x04\0\x01b\x05\0\x50\xa4\x81\0\0", 2),
            ),
            (
                "level 3",
                with_a_level_2_or_3_header(3, b"\x0a\0\0\0\x01b.txt\0\0\0\0", 0),
            ),
        ]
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

    fn with_one_edit(whole: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut all = Vec::new();
        for flipped in [0x01, 0x11, 0x50, 0x80] {
            for at in 2..7 {
                let mut changed = whole.to_vec();
                changed[at] ^= flipped;
                all.push((format!("{at} changed by {flipped}"), changed));
            }
            for at in 1..7 {
                let mut changed = whole.to_vec();
                changed[at] ^= flipped;
                changed[at + 1] ^= flipped;
                all.push((format!("{at} and the next changed by {flipped}"), changed));
            }
        }
        for at in 2..7 {
            let deleted = [&whole[..at], &whole[at + 1..]].concat();
            all.push((format!("{at} deleted"), deleted));
        }
        for at in 3..7 {
            for more in [b"x", b"-", b"\0", b"l", b"\xff"] {
                let inserted = [&whole[..at], more, &whole[at..]].concat();
                all.push((format!("{more:?} inserted at {at}"), inserted));
            }
        }
        all
    }

    #[test]
    fn a_header_one_edit_from_whole_in_its_mark_is_seen_whatever_it_holds_and_wherever_it_stands() {
        let data: Vec<u8> = noise(DATA, 9).iter().map(|byte| byte | 0x40).collect();
        for (header_of, header) in headers() {
            for mark in [b"-lh5-", b"-lzs-", b"-pm2-"] {
                let mut whole = header.clone();
                whole[2..7].copy_from_slice(mark);
                if whole[20] < 2 {
                    let size = usize::from(whole[0]) + 2;
                    whole[1] = whole[2..size].iter().fold(0, |sum, b| sum.wrapping_add(*b));
                }
                for (how, damaged) in with_one_edit(&whole) {
                    for before in [0, 1, 43, 44, 45, 61, 62, 63, 190, 4_100] {
                        for behind in [&b""[..], &[0; 40], b"\0a line of text"] {
                            let member = [&damaged, &data[..], behind].concat();
                            let bytes = [b"\0", &vec![b'.'; before][..], &member].concat();
                            assert!(
                                is_judged_damaged(&bytes, false),
                                "{header_of}, {mark:?}, {how}, behind {before}, before {behind:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_header_whose_size_starts_with_the_byte_of_an_end_mark_is_seen_where_it_stands() {
        let extension = [&[230, 0, 0x3f][..], &[b'c'; 227], &[0, 0]].concat();
        let whole = with_a_level_2_or_3_header(2, &extension, 0);
        assert_eq!(whole[..2], [0, 1]);
        for (how, damaged) in with_one_edit(&whole) {
            let bytes = [&damaged[..], &[b'd'; DATA]].concat();
            assert!(is_judged_damaged(&bytes, false), "{how}");
        }
    }

    #[test]
    fn few_of_the_extensions_behind_a_lost_mark_are_followed() {
        let extensions = [&[3, 0][..], &b"\x3f\x03\0".repeat(5_000), b"\x3f\0\0"].concat();
        let mut header = with_a_level_2_or_3_header(2, &extensions, 0);
        header[3..5].copy_from_slice(b"##");
        let archive = Object::held(header, WorkMeter::unlimited());
        let before = archive.work().spent();
        assert!(a_header_was_at(&archive, 0, 3).unwrap());
        let charged = archive.work().spent() - before;
        assert!(charged <= 200, "{charged} units for one header");
    }

    #[test]
    fn two_bytes_lost_of_a_mark_are_damage_only_where_the_rest_reads_as_a_header() {
        for (header_of, whole) in headers() {
            let mut damaged = whole.clone();
            damaged[3..5].copy_from_slice(b"##");
            let level = damaged[20];
            let judged = |header: &[u8]| {
                is_judged_damaged(&[b"\0", header, &[b'd'; DATA][..]].concat(), false)
            };
            assert!(judged(&damaged), "{header_of}");
            let mut broken = damaged.clone();
            if level < 2 {
                broken[15] ^= 1;
            } else {
                broken[0] = 3;
            }
            assert!(!judged(&broken), "{header_of}");
            damaged[2] = b'#';
            assert!(!judged(&damaged), "{header_of}");
        }
    }

    #[test]
    fn bytes_that_are_no_header_are_not_judged_one() {
        let text = b"--help -l -h a-list, -lh and -pm;\0\0\x01\0".repeat(900);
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
