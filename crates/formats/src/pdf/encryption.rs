use crate::pdf::searchable::Searchable;

const ENCRYPT_KEY: &[u8] = b"/Encrypt";
const START_OF_THE_CROSS_REFERENCE: &[u8] = b"startxref";
const TRAILER_SEARCHED_WITHIN: u64 = 2048;
const CROSS_REFERENCE_DICTIONARY_SEARCHED_WITHIN: u64 = 4096;
const END_OF_A_DICTIONARY: &[u8] = b"stream";
const LONGEST_OFFSET_DIGITS: u64 = 20;

pub fn declares_encryption(document: &(impl Searchable + ?Sized)) -> bool {
    let length = document.length();
    let tail = length.saturating_sub(TRAILER_SEARCHED_WITHIN);
    if holds_the_encrypt_key(document, tail, length) {
        return true;
    }
    cross_reference_at(document, tail, length).is_some_and(|start| {
        let searched_to = start
            .saturating_add(CROSS_REFERENCE_DICTIONARY_SEARCHED_WITHIN)
            .min(length);
        let end = document
            .find(END_OF_A_DICTIONARY, start, searched_to)
            .unwrap_or(searched_to);
        holds_the_encrypt_key(document, start, end)
    })
}

fn holds_the_encrypt_key(document: &(impl Searchable + ?Sized), from: u64, end: u64) -> bool {
    let mut at = from;
    while let Some(found) = document.find(ENCRYPT_KEY, at, end) {
        let after = found.saturating_add(Searchable::length(ENCRYPT_KEY));
        if document.byte(after).is_none_or(ends_a_name) {
            return true;
        }
        at = found.saturating_add(1);
    }
    false
}

fn cross_reference_at(document: &(impl Searchable + ?Sized), from: u64, end: u64) -> Option<u64> {
    let mut last = None;
    let mut at = from;
    while let Some(found) = document.find(START_OF_THE_CROSS_REFERENCE, at, end) {
        last = Some(found);
        at = found.saturating_add(1);
    }
    let mut digit_at = last?.checked_add(Searchable::length(START_OF_THE_CROSS_REFERENCE))?;
    while document.byte(digit_at).is_some_and(is_white_space) {
        digit_at = digit_at.checked_add(1)?;
    }
    let digits_end = digit_at.saturating_add(LONGEST_OFFSET_DIGITS);
    let mut offset: u64 = 0;
    let mut read_a_digit = false;
    while digit_at < digits_end {
        let Some(digit) = document.byte(digit_at).filter(u8::is_ascii_digit) else {
            break;
        };
        offset = offset
            .checked_mul(10)?
            .checked_add(u64::from(digit.checked_sub(b'0')?))?;
        read_a_digit = true;
        digit_at = digit_at.checked_add(1)?;
    }
    (read_a_digit && offset < document.length()).then_some(offset)
}

const fn is_white_space(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

const fn ends_a_name(byte: u8) -> bool {
    is_white_space(byte)
        || matches!(
            byte,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}
