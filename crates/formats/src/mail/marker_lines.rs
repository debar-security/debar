use debar_platform::input::InputError;

use crate::mail::header_text::{contains, starts_with_ignoring_case};
use crate::mail::lines::charge_work_on;
use crate::mail::similarity::{LONGEST_COMPARED, similarity};
use crate::object::Object;

const YENC_BEGIN: &[u8] = b"=ybegin line=";
const ENCODING_HEADER: &[u8] = b"Content-Transfer-Encoding";
const BINHEX_NAME: &[u8] = b"BinHex";
const BINHEX_NOTICE: &[u8] = b"(This file must be converted with BinHex 4.0)";
const BINHEX_SIMILARITY: i32 = 90;
const WORK_OF_COMPARING_A_BYTE_WITH_THE_NOTICE_IN_BYTES: usize = 128;

pub fn may_be_a_marker(text: &[u8]) -> bool {
    names_an_encoding(text) || contains(text, BINHEX_NAME) || starts_yenc_data(text)
}

pub fn names_an_encoding(text: &[u8]) -> bool {
    starts_with_ignoring_case(text, ENCODING_HEADER)
}

pub fn encoding_named_by(text: &[u8]) -> &[u8] {
    text.get(ENCODING_HEADER.len()..)
        .unwrap_or_default()
        .trim_ascii_start()
        .trim_prefix(b":")
}

pub fn starts_yenc_data(text: &[u8]) -> bool {
    text.starts_with(YENC_BEGIN)
}

pub fn is_a_binhex_notice(object: &Object<'_>, text: &[u8]) -> Result<bool, InputError> {
    if !contains(text, BINHEX_NAME) {
        return Ok(false);
    }
    let work = text
        .len()
        .min(LONGEST_COMPARED)
        .saturating_mul(WORK_OF_COMPARING_A_BYTE_WITH_THE_NOTICE_IN_BYTES);
    charge_work_on(object, work)?;
    Ok(similarity(text, BINHEX_NOTICE) > BINHEX_SIMILARITY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_encoding_header_a_binhex_notice_and_the_start_of_yenc_data_may_each_be_a_marker() {
        assert!(may_be_a_marker(b"content-transfer-encoding: base64"));
        assert!(may_be_a_marker(BINHEX_NOTICE));
        assert!(may_be_a_marker(b"=ybegin line=128 size=3 name=a"));
        assert!(!may_be_a_marker(b"plain words"));
    }
}
