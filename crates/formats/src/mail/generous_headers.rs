use crate::facts::{EncryptedContent, Fact, Unsupported};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::mail::encodings_known::{KnownEncoding, encoding_a_mail_reader_knows};
use crate::mail::header_text::{
    starts_with_ignoring_case, with_encoded_words_decoded, without_comments_or_as_is,
};
use crate::mail::message::{MOST_HEADER_BYTES, MOST_HEADERS};
use crate::mail::stated_boundaries::Boundaries;

pub const BINHEX_FILE: Fact = Fact::Unsupported(Unsupported::BinhexFile);
const SMIME_MESSAGE: Fact = Fact::Unsupported(Unsupported::SmimeMessage);
const MESSAGE_FRAGMENT: Fact = Fact::Unsupported(Unsupported::MailMessageFragment);
pub const ENCRYPTED_PART: Fact = Fact::Encrypted {
    content: EncryptedContent::MailPart,
    decryptable: false,
};
const MESSAGE_SUBTYPES_THAT_CARRY_NO_MESSAGE: [&[u8]; 4] = [
    b"delivery-status",
    b"disposition-notification",
    b"feedback-report",
    b"rfc822-headers",
];
const CONTENT_TYPE: &[u8] = b"content-type";
const PLAIN_TEXT: &[u8] = b"text/plain";
const CONTENT_ENCODING: &[u8] = b"content-transfer-encoding";
const CONTENT_HEADER_START: &[u8] = b"content-";
const BOUNDARY: &[u8] = b"boundary";
const HEADERS_OF_MAIL: [&[u8]; 8] = [
    b"date",
    b"from",
    b"message-id",
    b"mime-version",
    b"received",
    b"return-path",
    b"subject",
    b"to",
];
const PARAMETERS_OF_CONTENT: [&[u8]; 17] = [
    b"access-type",
    b"boundary",
    b"charset",
    b"creation-date",
    b"delsp",
    b"filename",
    b"format",
    b"method",
    b"micalg",
    b"modification-date",
    b"name",
    b"protocol",
    b"report-type",
    b"size",
    b"start",
    b"start-info",
    b"type",
];
const START_OF_A_PRIVATE_NAME: &[u8] = b"x-";
const BINHEX: &[u8] = b"binhex";
const BITS_COUNTED: [&[u8]; 2] = [b"bit", b"bits"];
const ENCODINGS_THAT_CHANGE_NOTHING_TO_ANY_READER: [&[u8]; 3] = [b"8bit", b"8bits", b"binary"];
const KNOWN_PLAIN_ENCODINGS: [&[u8]; 6] = [b"7bit", b"8bit", b"binary", b"uu", b"yenc", BINHEX];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Encodings {
    pub as_written: bool,
    pub base64: bool,
    pub quoted_printable: bool,
}

pub const AS_WRITTEN: Encodings = Encodings {
    as_written: true,
    base64: false,
    quoted_printable: false,
};

impl Encodings {
    pub const fn is_encoded(self) -> bool {
        self.base64 || self.quoted_printable
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedType {
    Multipart,
    MultipartOfMessages,
    Message,
    Report,
    File,
}

#[derive(Debug)]
pub struct Stated {
    types: Vec<StatedType>,
    encodings: Option<Encodings>,
    any_encoding_is_more_than_a_number_of_bits: bool,
    any_encoding_is_decoded_by_some_readers: bool,
    pub boundaries: Boundaries,
    pub facts: Vec<Fact>,
    pub limits: Vec<Limit>,
    pub is_a_binhex_file: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingNames {
    WhereverTheyStand,
    OnlyAsMailReadersKnowThem,
}

pub struct HeadersRead {
    stated: Stated,
    names: EncodingNames,
    pending: Vec<u8>,
    pending_cut: bool,
    pending_leaves_bytes_out: bool,
    content_headers: usize,
    headers: usize,
    any_header_of_mail: bool,
}

impl HeadersRead {
    pub fn within(memory: &BoundedMemory, names: EncodingNames) -> Self {
        Self {
            names,
            stated: Stated {
                types: Vec::new(),
                encodings: None,
                any_encoding_is_more_than_a_number_of_bits: false,
                any_encoding_is_decoded_by_some_readers: false,
                boundaries: Boundaries::within(memory),
                facts: Vec::new(),
                limits: Vec::new(),
                is_a_binhex_file: false,
            },
            pending: Vec::new(),
            pending_cut: false,
            pending_leaves_bytes_out: false,
            content_headers: 0,
            headers: 0,
            any_header_of_mail: false,
        }
    }

    pub const fn any_line(&self) -> bool {
        self.headers > 0
    }

    pub const fn any_header_of_mail(&self) -> bool {
        self.any_header_of_mail
    }

    pub fn starts(&mut self, line: &[u8]) {
        self.finish_the_header();
        self.headers = self.headers.saturating_add(1);
        self.any_header_of_mail |= names_a_header_of_mail(line);
        self.goes_on(line);
    }

    pub fn goes_on(&mut self, line: &[u8]) {
        self.pending_cut |= self.pending.len().saturating_add(line.len()) > MOST_HEADER_BYTES;
        if !self.pending_cut {
            self.pending.extend_from_slice(line);
        }
    }

    pub fn goes_on_with_a_parameter(&self, line: &[u8]) -> bool {
        self.pending.trim_ascii_end().ends_with(b";")
            && is_a_parameter(line)
            && !states_an_encoding(&self.pending)
    }

    pub fn stated_an_encoding_above(&self) -> bool {
        self.stated.readings().is_encoded()
    }

    pub const fn leaves_out_bytes_of_its_last_line(&mut self) {
        self.pending_leaves_bytes_out = true;
    }

    pub const fn boundaries(&self) -> &Boundaries {
        &self.stated.boundaries
    }

    pub fn states_nothing_yet(&mut self) -> bool {
        self.finish_the_header();
        self.stated.says_nothing()
    }

    pub fn states_an_encoding(&mut self) -> bool {
        self.finish_the_header();
        let readings = self.stated.readings();
        readings.base64 || readings.quoted_printable
    }

    pub fn pass_over_the_limits_reached(&mut self) {
        self.finish_the_header();
        self.stated
            .limits
            .retain(|limit| *limit == Limit::DamagedStructure);
    }

    pub fn finished(mut self) -> Stated {
        self.finish_the_header();
        self.stated
    }

    fn reached(&mut self, limit: Limit) {
        if !self.stated.limits.contains(&limit) {
            self.stated.limits.push(limit);
        }
    }

    pub fn finish_the_header(&mut self) {
        let header = std::mem::take(&mut self.pending);
        let cut = std::mem::take(&mut self.pending_cut);
        let leaves_bytes_out = std::mem::take(&mut self.pending_leaves_bytes_out);
        let Some((name, value)) = name_and_value(&header) else {
            return;
        };
        let of_type = name.eq_ignore_ascii_case(CONTENT_TYPE);
        if !of_type && !name.eq_ignore_ascii_case(CONTENT_ENCODING) {
            return;
        }
        if cut {
            self.reached(Limit::EmailHeaderBytes);
        }
        self.content_headers = self.content_headers.saturating_add(1);
        if self.content_headers > MOST_HEADERS {
            self.reached(Limit::EmailHeaders);
            return;
        }
        let decoded = with_encoded_words_decoded(value).unwrap_or_else(|| value.to_vec());
        let cleaned = without_comments_or_as_is(&decoded).to_ascii_lowercase();
        if of_type {
            self.stated.read_type(&cleaned);
            if self.stated.holds_other_parts() && !states_its_type_plainly(value) {
                self.reached(Limit::DamagedStructure);
            }
            add_boundaries_in(value, &mut self.stated.boundaries);
            if decoded != value {
                add_boundaries_in(&decoded, &mut self.stated.boundaries);
            }
            if value.contains(&b'(') {
                add_boundaries_in(
                    &without_comments_or_as_is(value),
                    &mut self.stated.boundaries,
                );
            }
            if self.stated.boundaries.hold_an_empty_one() {
                self.reached(Limit::DamagedStructure);
            }
            if self.stated.boundaries.any_did_not_fit() {
                self.reached(Limit::ExtraSize);
            }
        } else {
            match self.names {
                EncodingNames::WhereverTheyStand => self.stated.read_encoding(&cleaned),
                EncodingNames::OnlyAsMailReadersKnowThem => {
                    self.stated.read_known_encoding(value);
                }
            }
        }
        if leaves_bytes_out && decides_how_what_follows_is_read(of_type, &cleaned) {
            self.reached(Limit::DamagedStructure);
        }
    }
}

fn decides_how_what_follows_is_read(of_type: bool, cleaned: &[u8]) -> bool {
    if of_type {
        let media = without_controls_before_it(cleaned).trim_matches_quotes();
        [b"multi".as_slice(), b"message"]
            .into_iter()
            .any(|holding_others| media.starts_with(holding_others))
    } else {
        encodings_named_in(cleaned).is_encoded()
    }
}

impl Stated {
    fn read_type(&mut self, cleaned: &[u8]) {
        let named = cleaned
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or_default();
        let mut words = named
            .split(|byte| *byte == b'/')
            .map(|word| without_controls_before_it(word).trim_matches_quotes());
        let media = words.next().unwrap_or_default();
        let subtype = words.next().unwrap_or_default();
        if media.is_empty() {
            return;
        }
        if media.starts_with(b"multi") {
            self.is(if subtype == b"digest" {
                StatedType::MultipartOfMessages
            } else {
                StatedType::Multipart
            });
            if subtype == b"encrypted" {
                self.facts.push(ENCRYPTED_PART);
            }
        } else if media == b"message" {
            if subtype == b"partial" {
                self.facts.push(MESSAGE_FRAGMENT);
            }
            if MESSAGE_SUBTYPES_THAT_CARRY_NO_MESSAGE.contains(&subtype) {
                self.is(StatedType::Report);
            } else {
                self.is(StatedType::Message);
            }
        } else {
            self.is(StatedType::File);
            match subtype {
                b"pkcs7-mime" | b"x-pkcs7-mime" => self.facts.push(SMIME_MESSAGE),
                b"mac-binhex40" | b"mac-binhex" => self.is_a_binhex_file = true,
                _ => {}
            }
        }
    }

    fn read_encoding(&mut self, cleaned: &[u8]) {
        self.is_a_binhex_file |= names(cleaned, BINHEX);
        let named = encodings_named_in(cleaned);
        self.any_encoding_is_more_than_a_number_of_bits |=
            named.is_encoded() && !counts_bits(cleaned);
        self.any_encoding_is_decoded_by_some_readers |= !changes_nothing_to_any_reader(cleaned);
        let encodings = self.encodings.get_or_insert_default();
        encodings.base64 |= named.base64;
        encodings.quoted_printable |= named.quoted_printable;
        encodings.as_written |= named.as_written;
    }

    fn read_known_encoding(&mut self, value: &[u8]) {
        let Some(known) = encoding_a_mail_reader_knows(value) else {
            return;
        };
        self.any_encoding_is_more_than_a_number_of_bits |= known.changes_what_is_written();
        self.any_encoding_is_decoded_by_some_readers |= !changes_nothing_to_any_reader(value);
        let encodings = self.encodings.get_or_insert_default();
        match known {
            KnownEncoding::Base64 => encodings.base64 = true,
            KnownEncoding::QuotedPrintable => encodings.quoted_printable = true,
            KnownEncoding::ChangesNothing | KnownEncoding::BegunByAMark => {
                encodings.as_written = true;
            }
        }
    }

    fn is(&mut self, stated: StatedType) {
        if !self.types.contains(&stated) {
            self.types.push(stated);
        }
    }

    pub fn says_it_is(&self, stated: StatedType) -> bool {
        self.types.contains(&stated)
    }

    fn holds_other_parts(&self) -> bool {
        self.types
            .iter()
            .any(|stated| !matches!(stated, StatedType::File | StatedType::Report))
    }

    pub const fn says_nothing(&self) -> bool {
        self.types.is_empty() && self.encodings.is_none()
    }

    pub const fn says_no_type(&self) -> bool {
        self.types.is_empty()
    }

    pub fn is_only_a_section(&self) -> bool {
        !self.types.is_empty()
            && self.types.iter().all(|stated| match stated {
                StatedType::Multipart | StatedType::MultipartOfMessages => true,
                StatedType::Message | StatedType::Report | StatedType::File => false,
            })
    }

    pub const fn states_an_encoding_some_readers_decode(&self) -> bool {
        self.any_encoding_is_decoded_by_some_readers
    }

    pub fn states_only_a_number_of_bits(&self) -> bool {
        self.readings().is_encoded() && !self.any_encoding_is_more_than_a_number_of_bits
    }

    pub fn readings_within(&self, section: Encodings) -> Encodings {
        let stated = self.readings();
        if stated.is_encoded() {
            stated
        } else {
            Encodings {
                as_written: true,
                ..section
            }
        }
    }

    pub fn readings(&self) -> Encodings {
        self.encodings.unwrap_or(Encodings {
            as_written: true,
            base64: false,
            quoted_printable: false,
        })
    }
}

fn names(cleaned: &[u8], name: &[u8]) -> bool {
    cleaned.windows(name.len()).any(|window| window == name)
}

fn changes_nothing_to_any_reader(encoding: &[u8]) -> bool {
    ENCODINGS_THAT_CHANGE_NOTHING_TO_ANY_READER
        .iter()
        .any(|known| encoding.trim_ascii().eq_ignore_ascii_case(known))
}

fn counts_bits(cleaned: &[u8]) -> bool {
    let named = cleaned.trim_ascii();
    let named = named
        .strip_prefix(b"\"")
        .and_then(|quoted| quoted.strip_suffix(b"\""))
        .unwrap_or(named);
    let digits = named
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let counted = named.get(digits..).unwrap_or_default();
    let counted = counted
        .split_first()
        .filter(|(between, _)| matches!(between, b'-' | b'_' | b' '))
        .map_or(counted, |(_, after)| after);
    digits > 0 && BITS_COUNTED.contains(&counted)
}

fn encodings_named_in(cleaned: &[u8]) -> Encodings {
    let base64 = names(cleaned, b"base64");
    let quoted_printable = names(cleaned, b"quoted");
    let plain = KNOWN_PLAIN_ENCODINGS
        .into_iter()
        .any(|name| names(cleaned, name));
    let unknown = !(base64 || quoted_printable || plain);
    Encodings {
        as_written: plain || unknown,
        base64: base64 || unknown,
        quoted_printable,
    }
}

fn without_controls_before_it(word: &[u8]) -> &[u8] {
    let start = word
        .iter()
        .position(|byte| !byte.is_ascii_control() && *byte != b' ')
        .unwrap_or(word.len());
    word.get(start..).unwrap_or_default()
}

fn states_its_type_plainly(value: &[u8]) -> bool {
    let named = value
        .split(|byte| *byte == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    let of_a_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"-._+*".contains(byte);
    let (media, subtype) = match named.iter().position(|byte| *byte == b'/') {
        Some(slash) => (
            named.get(..slash).unwrap_or_default(),
            named.get(slash.saturating_add(1)..).unwrap_or_default(),
        ),
        None => return named.eq_ignore_ascii_case(b"multipart"),
    };
    let known = [
        b"multipart".as_slice(),
        b"message",
        b"text",
        b"image",
        b"audio",
        b"video",
    ]
    .into_iter()
    .chain([b"application".as_slice()])
    .any(|known| known.eq_ignore_ascii_case(media));
    known && !subtype.is_empty() && subtype.iter().all(of_a_name)
}

trait WithoutQuotes {
    fn trim_matches_quotes(&self) -> &[u8];
}

impl WithoutQuotes for [u8] {
    fn trim_matches_quotes(&self) -> &[u8] {
        let from = self.strip_prefix(b"\"").unwrap_or(self);
        let length = from
            .iter()
            .position(|byte| byte.is_ascii_whitespace() || *byte == b'"')
            .unwrap_or(from.len());
        from.get(..length).unwrap_or_default()
    }
}

pub fn is_a_header(line: &[u8]) -> bool {
    line.starts_with(b"From ")
        || line.starts_with(b">From ")
        || line.starts_with(b":")
        || name_and_value(line).is_some()
}

fn is_a_parameter(line: &[u8]) -> bool {
    let Some(equals_sign) = line.iter().position(|byte| *byte == b'=') else {
        return false;
    };
    let named = line.get(..equals_sign).unwrap_or_default();
    let name = named.split(|byte| *byte == b'*').next().unwrap_or_default();
    PARAMETERS_OF_CONTENT
        .into_iter()
        .any(|known| known.eq_ignore_ascii_case(name))
        || starts_with_ignoring_case(name, START_OF_A_PRIVATE_NAME)
            && name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn names_a_header_of_mail(line: &[u8]) -> bool {
    name_and_value(line).is_some_and(|(name, _)| {
        HEADERS_OF_MAIL
            .into_iter()
            .any(|known| known.eq_ignore_ascii_case(name))
            || starts_with_ignoring_case(name, CONTENT_HEADER_START)
    })
}

pub fn is_a_content_header(line: &[u8]) -> bool {
    starts_with_ignoring_case(line, CONTENT_HEADER_START) && name_and_value(line).is_some()
}

pub fn changes_how_what_follows_is_read(line: &[u8], memory: &BoundedMemory) -> bool {
    if !is_a_content_header(line) {
        return false;
    }
    let mut read = HeadersRead::within(memory, EncodingNames::WhereverTheyStand);
    read.starts(line);
    let stated = read.finished();
    let folds_before_its_type =
        starts_with_ignoring_case(line, CONTENT_TYPE) && stated.says_no_type();
    stated.holds_other_parts() || stated.readings().is_encoded() || folds_before_its_type
}

pub fn states_a_number_of_bits(line: &[u8], memory: &BoundedMemory) -> bool {
    if !states_an_encoding(line) {
        return false;
    }
    let mut read = HeadersRead::within(memory, EncodingNames::WhereverTheyStand);
    read.starts(line);
    read.finished().states_only_a_number_of_bits()
}

pub fn states_plain_text(line: &[u8]) -> bool {
    name_and_value(line).is_some_and(|(name, value)| {
        let media = value.split(|byte| *byte == b';').next().unwrap_or_default();
        name.eq_ignore_ascii_case(CONTENT_TYPE)
            && media.trim_ascii().eq_ignore_ascii_case(PLAIN_TEXT)
    })
}

pub fn states_a_type_or_an_encoding(line: &[u8]) -> bool {
    [CONTENT_TYPE, CONTENT_ENCODING]
        .into_iter()
        .any(|name| starts_with_ignoring_case(line, name))
        && name_and_value(line).is_some_and(|(name, _)| {
            name.eq_ignore_ascii_case(CONTENT_TYPE) || name.eq_ignore_ascii_case(CONTENT_ENCODING)
        })
}

pub fn states_an_encoding(line: &[u8]) -> bool {
    starts_with_ignoring_case(line, CONTENT_ENCODING) && is_a_content_header(line)
}

pub fn has_blanks_before_its_colon(line: &[u8]) -> bool {
    line.split(|byte| *byte == b':')
        .next()
        .and_then(<[u8]>::last)
        .is_some_and(|last| last.is_ascii_whitespace() || last.is_ascii_control())
}

fn name_and_value(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    let name = line.get(..colon)?.trim_ascii_end();
    let named = !name.is_empty()
        && name
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte >= 0x80);
    named.then(|| {
        (
            name,
            line.get(colon.saturating_add(1)..).unwrap_or_default(),
        )
    })
}

fn add_boundaries_in(value: &[u8], boundaries: &mut Boundaries) {
    let mut segments: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut rest = value;
    while let Some(at) = rest
        .windows(BOUNDARY.len())
        .position(|window| window.eq_ignore_ascii_case(BOUNDARY))
    {
        rest = rest
            .get(at.saturating_add(BOUNDARY.len())..)
            .unwrap_or_default();
        let marker_length = rest
            .iter()
            .position(|byte| !matches!(byte, b'*' | b'0'..=b'9'))
            .unwrap_or(rest.len());
        let (marker, after_marker) = rest.split_at_checked(marker_length).unwrap_or_default();
        let Some(stated) = after_marker
            .trim_ascii_start()
            .strip_prefix(b"=")
            .map(<[u8]>::trim_ascii_start)
        else {
            continue;
        };
        let (value, after) = parameter_value(stated);
        rest = after;
        let extended = marker.last() == Some(&b'*');
        let written = as_written_up_to_the_next(stated, after);
        if extended {
            boundaries
                .add_as_the_header_writes_it(&without_percent_signs(&without_its_charset(written)));
        } else {
            boundaries.add_as_the_header_writes_it(written);
        }
        if marker.is_empty() {
            add_values(value, boundaries);
            continue;
        }
        let segment = match value {
            Value::Quoted(text) => text,
            Value::Bare(text) => text.trim_ascii_end().to_vec(),
        };
        let number = number_of_a_segment(marker);
        let begins = segments.is_empty() || number == 0;
        let segment = match (extended, begins) {
            (true, true) => without_percent_signs(&without_its_charset(&segment)),
            (true, false) => without_percent_signs(&segment),
            (false, _) => segment,
        };
        segments.push((number, segment));
    }
    if segments.is_empty() {
        return;
    }
    let as_written = joined(&segments);
    segments.sort_by_key(|(number, _)| *number);
    for joined in [as_written, joined(&segments)] {
        boundaries.add_as_the_header_writes_it(&joined);
        boundaries.add(joined);
    }
}

fn joined(segments: &[(usize, Vec<u8>)]) -> Vec<u8> {
    segments
        .iter()
        .flat_map(|(_, segment)| segment.iter().copied())
        .collect()
}

fn number_of_a_segment(marker: &[u8]) -> usize {
    marker
        .iter()
        .filter(|byte| byte.is_ascii_digit())
        .fold(0_usize, |number, digit| {
            number
                .saturating_mul(10)
                .saturating_add(usize::from(digit.saturating_sub(b'0')))
        })
}

fn as_written_up_to_the_next<'h>(stated: &'h [u8], after: &[u8]) -> &'h [u8] {
    let next = after
        .windows(BOUNDARY.len())
        .position(|window| window.eq_ignore_ascii_case(BOUNDARY))
        .unwrap_or(after.len());
    let goes_on = after
        .iter()
        .take(next)
        .position(|byte| *byte == b';')
        .unwrap_or(next);
    let length = stated
        .len()
        .saturating_sub(after.len())
        .saturating_add(goes_on);
    stated.get(..length).unwrap_or(stated)
}

enum Value {
    Quoted(Vec<u8>),
    Bare(Vec<u8>),
}

fn add_values(value: Value, boundaries: &mut Boundaries) {
    match value {
        Value::Quoted(text) => {
            boundaries.add(text.trim_ascii_end().to_vec());
        }
        Value::Bare(text) => {
            let first_word = text
                .split(u8::is_ascii_whitespace)
                .next()
                .unwrap_or_default();
            boundaries.add(first_word.to_vec());
            boundaries.add(text.trim_ascii_end().to_vec());
        }
    }
}

fn parameter_value(stated: &[u8]) -> (Value, &[u8]) {
    let Some(quoted) = stated.strip_prefix(b"\"") else {
        let length = stated
            .iter()
            .position(|byte| *byte == b';')
            .unwrap_or(stated.len());
        let (text, after) = stated.split_at_checked(length).unwrap_or_default();
        return (Value::Bare(text.to_vec()), after);
    };
    let mut text = Vec::new();
    let mut bytes = quoted.iter();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'"' => break,
            b'\\' => text.extend(bytes.next()),
            other => text.push(other),
        }
    }
    (Value::Quoted(text), bytes.as_slice())
}

fn without_its_charset(segment: &[u8]) -> Vec<u8> {
    let mut parts = segment.splitn(3, |byte| *byte == b'\'');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(_), Some(_), Some(text)) => text.to_vec(),
        _ => segment.to_vec(),
    }
}

fn without_percent_signs(text: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        let escaped = (byte == b'%')
            .then(|| after.split_at_checked(2))
            .flatten()
            .and_then(|(digits, following)| {
                let digits = std::str::from_utf8(digits).ok()?;
                Some((u8::from_str_radix(digits, 16).ok()?, following))
            });
        match escaped {
            Some((value, following)) => {
                decoded.push(value);
                rest = following;
            }
            None => decoded.push(byte),
        }
    }
    decoded
}

#[cfg(test)]
mod tests {
    use super::EncodingNames;
    use super::{HeadersRead, Stated, StatedType, add_boundaries_in};
    use crate::held_bytes::BoundedMemory;
    use crate::mail::stated_boundaries::Boundaries;

    fn boundaries_in(value: &str) -> Vec<String> {
        let mut boundaries = Boundaries::within(&BoundedMemory::bounded_by(None));
        add_boundaries_in(value.as_bytes(), &mut boundaries);
        boundaries
            .all()
            .iter()
            .map(|boundary| String::from_utf8_lossy(boundary).into_owned())
            .collect()
    }

    fn stated(lines: &[&str]) -> Stated {
        let mut read = HeadersRead::within(
            &BoundedMemory::bounded_by(None),
            EncodingNames::WhereverTheyStand,
        );
        for line in lines {
            read.starts(line.as_bytes());
        }
        read.finished()
    }

    #[test]
    fn every_boundary_a_header_states_is_taken() {
        assert_eq!(boundaries_in(" multipart/mixed; boundary=q"), ["q"]);
        assert_eq!(boundaries_in("x; boundary=\"a(b\"; y=z"), ["a(b"]);
        assert_eq!(boundaries_in("x; boundary=zz; BOUNDARY = q"), ["zz", "q"]);
        assert_eq!(
            boundaries_in("x; boundary*0=\"ab\"; boundary*1=cd"),
            ["abcd"]
        );
        assert_eq!(boundaries_in("x; boundary*=us-ascii''a%62"), ["ab"]);
        assert_eq!(boundaries_in("x; boundary=\"q"), ["q"]);
        assert_eq!(boundaries_in("x; boundary=a b; c=d"), ["a", "a b"]);
    }

    #[test]
    fn only_a_parameter_of_content_goes_on_with_a_field_left_open() {
        let goes_on = |field: &str, line: &str| {
            let mut read = HeadersRead::within(
                &BoundedMemory::bounded_by(None),
                EncodingNames::WhereverTheyStand,
            );
            read.starts(field.as_bytes());
            read.goes_on_with_a_parameter(line.as_bytes())
        };
        for line in [
            "name=a",
            "BOUNDARY*0=a",
            "x-unix-mode=0644",
            "charset=\"a\"",
        ] {
            assert!(goes_on("Content-Type: a/b;", line), "{line}");
            assert!(!goes_on("Content-Type: a/b", line), "{line}");
            assert!(
                !goes_on("Content-Transfer-Encoding: base64;", line),
                "{line}"
            );
        }
        for line in [
            "IyEvYmluL3No=",
            "IyEvYmluL3NoCg==",
            "PL=41",
            "x-a b=c",
            "name",
        ] {
            assert!(!goes_on("Content-Type: a/b;", line), "{line}");
        }
    }

    #[test]
    fn headers_that_disagree_are_all_believed() {
        let read = stated(&[
            "Content-Type: multipart/mixed; boundary=q",
            "Content-Type: text/plain",
            "Content-Transfer-Encoding: 7bit",
            "Content-Transfer-Encoding : BASE64",
        ]);
        assert!(read.says_it_is(StatedType::Multipart) && read.says_it_is(StatedType::File));
        assert_eq!(read.boundaries.all(), [b"q".to_vec()]);
        assert!(read.readings().as_written && read.readings().base64);
    }

    #[test]
    fn a_type_behind_a_control_byte_is_read_and_the_header_is_named_as_damaged() {
        let read = stated(&["Content-Type:\x0b message/rfc822"]);
        assert!(read.says_it_is(StatedType::Message));
        assert_eq!(read.limits, [crate::limits::Limit::DamagedStructure]);
    }

    #[test]
    fn bytes_left_out_of_a_header_are_damage_only_where_what_follows_is_read_by_it() {
        for (line, damaged) in [
            ("Project-Id-Version: x", false),
            ("Content-Type: text/plain", false),
            ("Content-Transfer-Encoding: 8bit", false),
            ("Content-Type: multipart/mixed; boundary=q", true),
            ("Content-Type: messagex/rfc822", true),
            ("Content-Transfer-Encoding: base64", true),
            ("Content-Transfer-Encoding: quoted-printable", true),
            ("Content-Transfer-Encoding: x", true),
        ] {
            let mut read = HeadersRead::within(
                &BoundedMemory::bounded_by(None),
                EncodingNames::WhereverTheyStand,
            );
            read.starts(line.as_bytes());
            read.leaves_out_bytes_of_its_last_line();
            read.starts(b"Content-Transfer-Encoding: 7bit");
            let named = read.finished().limits == [crate::limits::Limit::DamagedStructure];
            assert_eq!(named, damaged, "{line}");
        }
    }

    #[test]
    fn boundaries_are_held_within_the_memory_given_and_the_limit_is_named_when_they_do_not_fit() {
        let memory = BoundedMemory::bounded_by(Some(1000));
        let mut read = HeadersRead::within(&memory, EncodingNames::WhereverTheyStand);
        read.starts(
            format!(
                "Content-Type: x{}",
                (0..100).fold(String::new(), |all, number| all
                    + &format!(";boundary=a{number}"))
            )
            .as_bytes(),
        );
        let stated = read.finished();
        assert_eq!(stated.limits, [crate::limits::Limit::ExtraSize]);
        assert!(memory.held() > 0 && memory.held() <= 1000);
        drop(stated);
        assert_eq!(memory.held(), 0);
    }
}
