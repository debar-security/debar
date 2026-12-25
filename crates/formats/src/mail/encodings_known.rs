use crate::mail::header_text::{with_encoded_words_decoded, without_comments_or_as_is};

pub const SEPARATORS_AFTER_A_NAME: &[u8] = b"()<>@,;:\\\"/[]?=";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownEncoding {
    ChangesNothing,
    Base64,
    QuotedPrintable,
    BegunByAMark,
}

const NAMES_MAIL_READERS_KNOW: [(&[u8], KnownEncoding); 11] = [
    (b"7bit", KnownEncoding::ChangesNothing),
    (b"8bit", KnownEncoding::ChangesNothing),
    (b"binary", KnownEncoding::ChangesNothing),
    (b"base64", KnownEncoding::Base64),
    (b"quoted-printable", KnownEncoding::QuotedPrintable),
    (b"uuencode", KnownEncoding::BegunByAMark),
    (b"x-uuencode", KnownEncoding::BegunByAMark),
    (b"uue", KnownEncoding::BegunByAMark),
    (b"x-uue", KnownEncoding::BegunByAMark),
    (b"x-yencode", KnownEncoding::BegunByAMark),
    (b"x-binhex", KnownEncoding::BegunByAMark),
];

impl KnownEncoding {
    pub const fn changes_what_is_written(self) -> bool {
        !matches!(self, Self::ChangesNothing)
    }
}

pub fn encoding_a_mail_reader_knows(value: &[u8]) -> Option<KnownEncoding> {
    let decoded = with_encoded_words_decoded(value);
    let value = without_comments_or_as_is(decoded.as_deref().unwrap_or(value));
    let name = from_what_is_seen(from_what_is_seen(&value).trim_prefix(b"\""))
        .split(|byte| !byte.is_ascii_graphic() || SEPARATORS_AFTER_A_NAME.contains(byte))
        .next()?;
    NAMES_MAIL_READERS_KNOW
        .into_iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, encoding)| encoding)
}

fn from_what_is_seen(text: &[u8]) -> &[u8] {
    let seen = text.iter().position(u8::is_ascii_graphic);
    seen.and_then(|from| text.get(from..)).unwrap_or_default()
}
