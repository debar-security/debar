use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::BoundedMemory;
use crate::object::Object;

const SEARCHED_AT_ONCE: u64 = 16 * 1024;
const BINARY_DATA: &[u8] = b"bin";
const MOST_DIGITS_OF_A_LENGTH: usize = 10;

pub fn end_of_a_document(document: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    let mut groups_open = 0u64;
    let mut at = 0u64;
    let mut piece = Vec::new();
    while at < document.length() {
        let taken = document.length().saturating_sub(at).min(SEARCHED_AT_ONCE);
        piece.resize(usize::try_from(taken).unwrap_or(0), 0);
        document
            .work()
            .charge_bytes_within_the_budget(ByteWork::Decoded, taken)?;
        document.read_at(at, &mut piece)?;
        let mut passed_up_to = 0usize;
        let mut goes_on_at = at.saturating_add(taken);
        for found in memchr::memchr3_iter(b'{', b'}', b'\\', &piece) {
            if found < passed_up_to {
                continue;
            }
            let place = at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX));
            match piece.get(found) {
                Some(b'{') => groups_open = groups_open.saturating_add(1),
                Some(b'}') => {
                    groups_open = groups_open.saturating_sub(1);
                    if groups_open == 0 {
                        return Ok(vec![place.saturating_add(1)]);
                    }
                }
                _ => {
                    let word = piece.get(found..).unwrap_or_default();
                    let is_cut = word.len() < LONGEST_WORD_READ
                        && place > at
                        && goes_on_beyond(document, at, taken);
                    if is_cut {
                        goes_on_at = place;
                        break;
                    }
                    let length = length_passed_over_by(word);
                    let behind = place.saturating_add(length);
                    if behind > goes_on_at {
                        goes_on_at = behind;
                        break;
                    }
                    passed_up_to =
                        found.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
                }
            }
        }
        at = goes_on_at;
    }
    Ok(Vec::new())
}

const LONGEST_WORD_READ: usize = 1 + BINARY_DATA.len() + MOST_DIGITS_OF_A_LENGTH + 1;

fn goes_on_beyond(document: &Object<'_>, at: u64, taken: u64) -> bool {
    at.saturating_add(taken) < document.length()
}

fn length_passed_over_by(word: &[u8]) -> u64 {
    let control = word.get(1..).unwrap_or_default();
    let Some(behind) = control.strip_prefix(BINARY_DATA) else {
        return 2;
    };
    let digits = behind
        .iter()
        .take(MOST_DIGITS_OF_A_LENGTH)
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let length = behind
        .get(..digits)
        .and_then(|digits| std::str::from_utf8(digits).ok())
        .and_then(|digits| digits.parse::<u64>().ok());
    let Some(length) = length else {
        return 2;
    };
    let a_space_ends_it = behind.get(digits) == Some(&b' ');
    [1, BINARY_DATA.len(), digits, usize::from(a_space_ends_it)]
        .into_iter()
        .filter_map(|bytes| u64::try_from(bytes).ok())
        .fold(length, u64::saturating_add)
}
