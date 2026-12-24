use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const MARK: [u8; 8] = *b"SZDD\x88\xf0\x27\x33";
const COMMON_METHOD: u8 = b'A';
const EARLY_METHOD: u8 = b'B';
const CONTENT_STARTS_AT_IN_THE_COMMON_METHOD: u64 = 4080;
const CONTENT_STARTS_AT_IN_THE_EARLY_METHOD: u64 = 4078;
const HEADER_BYTES: usize = 14;

pub enum Header<'o> {
    NotOfThisFormat,
    CutShort,
    UnknownMethod,
    Whole(PackedFile<'o>),
}

pub struct PackedFile<'o> {
    pub opened_by_the_reference: bool,
    pub content_starts_at_in_the_history: u64,
    pub declared_length: u64,
    pub data_at: u64,
    pub data: Object<'o>,
}

pub fn header_of<'o>(object: &Object<'o>) -> Result<Header<'o>, InputError> {
    let mut header = [0; HEADER_BYTES];
    let present = usize::try_from(object.length())
        .unwrap_or(HEADER_BYTES)
        .min(HEADER_BYTES);
    object.read_at(0, header.get_mut(..present).unwrap_or_default())?;
    if !header.starts_with(&MARK) {
        return Ok(Header::NotOfThisFormat);
    }
    let data_at = header.length();
    let Some(data) = object.onward_from(data_at) else {
        return Ok(Header::CutShort);
    };
    let [.., method, letter, a, b, c, d] = header;
    let content_starts_at_in_the_history = match method {
        COMMON_METHOD => CONTENT_STARTS_AT_IN_THE_COMMON_METHOD,
        EARLY_METHOD => CONTENT_STARTS_AT_IN_THE_EARLY_METHOD,
        _ => return Ok(Header::UnknownMethod),
    };
    Ok(Header::Whole(PackedFile {
        opened_by_the_reference: method == COMMON_METHOD && letter == 0,
        content_starts_at_in_the_history,
        declared_length: u64::from(u32::from_le_bytes([a, b, c, d])),
        data_at,
        data,
    }))
}
