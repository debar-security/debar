use debar_matching::ByteWork;
use debar_platform::input::InputError;

use crate::mail::header_text::{contains, starts_with_ignoring_case};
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
    object.work().charge_bytes_within_the_budget(
        ByteWork::ConvertedAgain,
        u64::try_from(work).unwrap_or(u64::MAX),
    )?;
    Ok(similarity(text, BINHEX_NOTICE) > BINHEX_SIMILARITY)
}
