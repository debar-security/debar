use std::collections::BTreeSet;

use crate::limits::Limit;
use crate::mail::header_text::{
    first_token_and_rest, parameter_value, with_encoded_words_decoded, without_comments_or_as_is,
    without_trailing_unprintables,
};
use crate::mail::similarity::{IDENTICAL, similarity};
use crate::mail::stored::{is_c_blank, is_c_space};
use crate::text_search::{field, starts_with_ignoring_case};

const MOST_PARAMETERS_READ: usize = 255;
const CLOSE_ENOUGH: i32 = 50;
const HEADER_SEPARATORS: [u8; 3] = *b":= ";
const KEPT_PARAMETERS: [&[u8]; 8] = [
    b"name",
    b"filename",
    b"boundary",
    b"protocol",
    b"id",
    b"number",
    b"total",
    b"type",
];
const UNKNOWN_FILENAME: &[u8] = b"filename=unknown";
const BOUNDARY: &[u8] = b"boundary";
const FILENAME: &[u8] = b"filename";
const NAME: &[u8] = b"name";
const FILENAME_IS: &[u8] = b"filename=";
const NAME_IS: &[u8] = b"name=";
const WORK_OF_LOOKING_FOR_A_PARAMETER_READ_BEFORE_IN_BYTES: usize = 64;
const TIMES_A_PARAMETER_IS_COMPARED: usize = 2;
const WORK_OF_COMPARING_TWO_NAMES_IN_BYTES: usize = 384;
const BYTES_KEPT_WITH_A_PARAMETER_READ_BEFORE: usize = 72;
const BYTES_KEPT_OF_A_VALUE_WITHOUT_ROOM: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum FirstParameter {
    #[default]
    Absent,
    WithoutAValue,
    Value(Vec<u8>),
}

impl FirstParameter {
    fn keep(&mut self, name: &[u8], parameter: &[u8]) {
        if *self != Self::Absent {
            return;
        }
        let after = without_leading_spaces(parameter.get(name.len()..).unwrap_or_default());
        *self = match after.split_first() {
            Some((b'=', value)) => Self::Value(without_its_quotes(value).to_vec()),
            _ => Self::WithoutAValue,
        };
    }

    fn value(&self) -> Option<&[u8]> {
        match self {
            Self::Value(value) => Some(value),
            Self::Absent | Self::WithoutAValue => None,
        }
    }

    fn shortened(&self) -> Self {
        match self {
            Self::Value(value) => Self::Value(shortened(value)),
            Self::Absent => Self::Absent,
            Self::WithoutAValue => Self::WithoutAValue,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Parameters {
    boundary: FirstParameter,
    filename: FirstParameter,
    name: FirstParameter,
}

impl Parameters {
    fn keep(&mut self, parameter: &[u8]) {
        if starts_with_ignoring_case(parameter, BOUNDARY) {
            self.boundary.keep(BOUNDARY, parameter);
        } else if starts_with_ignoring_case(parameter, FILENAME) {
            self.filename.keep(FILENAME, parameter);
        } else if starts_with_ignoring_case(parameter, NAME) {
            self.name.keep(NAME, parameter);
        }
    }

    fn bytes_kept(&self) -> usize {
        [&self.boundary, &self.filename, &self.name]
            .into_iter()
            .map(|parameter| parameter.value().map_or(0, <[u8]>::len))
            .fold(0, usize::saturating_add)
    }

    fn shortened(&self) -> Self {
        Self {
            boundary: self.boundary.shortened(),
            filename: self.filename.shortened(),
            name: self.name.shortened(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MediaType {
    #[default]
    Unstated,
    Text,
    Multipart,
    Application,
    Audio,
    Image,
    Message,
    Video,
    Extension,
}

const MEDIA_TYPES: [(&[u8], MediaType); 7] = [
    (b"text", MediaType::Text),
    (b"multipart", MediaType::Multipart),
    (b"application", MediaType::Application),
    (b"audio", MediaType::Audio),
    (b"image", MediaType::Image),
    (b"message", MediaType::Message),
    (b"video", MediaType::Video),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferEncoding {
    AsWritten,
    QuotedPrintable,
    Base64,
    EightBit,
    Binary,
    Uuencode,
    Yencode,
    Binhex,
}

const UUENCODE_NAME: &[u8] = b"uuencode";

const TRANSFER_ENCODINGS: [(&[u8], TransferEncoding); 12] = [
    (b"7bit", TransferEncoding::AsWritten),
    (b"text/plain", TransferEncoding::AsWritten),
    (b"quoted-printable", TransferEncoding::QuotedPrintable),
    (b"base64", TransferEncoding::Base64),
    (b"8bit", TransferEncoding::EightBit),
    (b"binary", TransferEncoding::Binary),
    (b"x-uuencode", TransferEncoding::Uuencode),
    (b"x-yencode", TransferEncoding::Yencode),
    (b"x-binhex", TransferEncoding::Binhex),
    (b"us-ascii", TransferEncoding::AsWritten),
    (b"x-uue", TransferEncoding::Uuencode),
    (UUENCODE_NAME, TransferEncoding::Uuencode),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentHeader {
    Type,
    TransferEncoding,
    Disposition,
}

pub fn content_header(name: &[u8]) -> Option<ContentHeader> {
    [
        (b"Content-Type".as_slice(), ContentHeader::Type),
        (
            b"Content-Transfer-Encoding",
            ContentHeader::TransferEncoding,
        ),
        (b"Content-Disposition", ContentHeader::Disposition),
    ]
    .into_iter()
    .find(|(known, _)| known.eq_ignore_ascii_case(name))
    .map(|(_, header)| header)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderLine {
    Read,
    Unread,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartHeaders {
    pub media_type: MediaType,
    pub subtype: Vec<u8>,
    pub encodings: Vec<TransferEncoding>,
    disposition: Option<Vec<u8>>,
    parameters: Box<Parameters>,
    parameters_read_before_the_media_type: BTreeSet<Vec<u8>>,
    bytes_of_parameters_read_before: usize,
    pub limits_reached: Vec<Limit>,
    cut_short: bool,
    work_of_comparing_names_in_bytes: usize,
}

impl PartHeaders {
    pub fn encoding(&self) -> TransferEncoding {
        self.encodings
            .first()
            .copied()
            .unwrap_or(TransferEncoding::AsWritten)
    }

    pub fn disposition(&self) -> &[u8] {
        self.disposition.as_deref().unwrap_or_default()
    }

    pub fn reached(&mut self, limit: Limit) {
        if !self.limits_reached.contains(&limit) {
            self.limits_reached.push(limit);
        }
    }

    pub fn cut_short_for_want_of_room(&mut self) {
        self.cut_short = true;
        self.reached(Limit::RegeneratedReadingMemory);
    }

    pub fn bytes_kept(&self) -> usize {
        self.parameters
            .bytes_kept()
            .saturating_add(self.subtype.len())
            .saturating_add(self.disposition().len())
            .saturating_add(self.bytes_of_parameters_read_before)
    }

    pub fn shortened_for_want_of_room(&self) -> Self {
        let mut short = Self {
            media_type: self.media_type,
            subtype: shortened(&self.subtype),
            encodings: self.encodings.clone(),
            disposition: self.disposition.as_deref().map(shortened),
            parameters: Box::new(self.parameters.shortened()),
            parameters_read_before_the_media_type: BTreeSet::new(),
            bytes_of_parameters_read_before: 0,
            limits_reached: self.limits_reached.clone(),
            cut_short: self.cut_short,
            work_of_comparing_names_in_bytes: self.work_of_comparing_names_in_bytes,
        };
        short.cut_short_for_want_of_room();
        short
    }

    pub const fn are_cut_short(&self) -> bool {
        self.cut_short
    }

    pub fn take_work_of_comparing_names_in_bytes(&mut self) -> usize {
        std::mem::take(&mut self.work_of_comparing_names_in_bytes)
    }

    pub fn read_header_line(&mut self, line: &[u8]) -> HeaderLine {
        let Some(separator) = HEADER_SEPARATORS
            .into_iter()
            .find(|separator| line.contains(separator))
        else {
            return HeaderLine::Unread;
        };
        let decoded = with_encoded_words_decoded(line).unwrap_or_else(|| line.to_vec());
        let Some((name, value)) = first_token_and_rest(&decoded, separator) else {
            return HeaderLine::Unread;
        };
        let name = without_trailing_unprintables(name);
        let (false, Some(value)) = (name.is_empty(), value) else {
            return HeaderLine::Unread;
        };
        self.read_content_header(name, value);
        HeaderLine::Read
    }

    fn read_content_header(&mut self, name: &[u8], value: &[u8]) {
        let Some(header) = content_header(&without_comments_or_as_is(name)) else {
            return;
        };
        let cleaned = without_comments_or_as_is(value);
        match header {
            ContentHeader::Type => self.read_content_type(value, &cleaned),
            ContentHeader::TransferEncoding => self.add_transfer_encoding(&cleaned),
            ContentHeader::Disposition => self.read_disposition(&cleaned),
        }
    }

    fn read_content_type(&mut self, raw: &[u8], cleaned: &[u8]) {
        if !cleaned.contains(&b'/') {
            return;
        }
        let parameters_from: &[u8] = if raw.first() == Some(&b'/') {
            self.media_type = MediaType::Application;
            self.subtype = b"octet-stream".to_vec();
            cleaned
        } else {
            let mut start = cleaned
                .iter()
                .position(|byte| !is_c_space(*byte))
                .unwrap_or(cleaned.len());
            if cleaned.get(start) == Some(&b'"') {
                start = start.saturating_add(1);
            }
            let from = cleaned.get(start..).unwrap_or_default();
            if from.first() != Some(&b'/') {
                self.read_type_and_subtype(from);
            }
            from
        };
        let parameters = parameters_from
            .split(|byte| *byte == b';')
            .skip(1)
            .filter(|parameter| !parameter.is_empty());
        for (read, parameter) in parameters.enumerate() {
            if read >= MOST_PARAMETERS_READ {
                self.reached(Limit::EmailMimeArguments);
                break;
            }
            self.add_parameters(parameter);
        }
    }

    fn read_type_and_subtype(&mut self, value: &[u8]) {
        let mut words = field(value, 0, b";").unwrap_or_default();
        let mut last_named = None;
        while let Some((media, after)) = first_token_and_rest(words, b'/') {
            let is_set = self.set_media_type(media);
            let Some(mut subtype) = after else {
                break;
            };
            if is_set {
                let (read, names_one) = without_its_closing_quote(subtype);
                subtype = read;
                if names_one {
                    last_named = Some(read);
                }
            }
            let Some(space) = subtype.iter().position(|byte| is_c_space(*byte)) else {
                break;
            };
            words = subtype.get(space.saturating_add(1)..).unwrap_or_default();
        }
        if let Some(named) = last_named {
            self.subtype = named
                .split(|byte| *byte == b' ')
                .next()
                .unwrap_or_default()
                .to_vec();
        }
    }

    fn set_media_type(&mut self, word: &[u8]) -> bool {
        let Some(letter) = word.iter().position(u8::is_ascii_alphabetic) else {
            return false;
        };
        let word = word.get(letter..).unwrap_or_default();
        if let Some((_, known)) = MEDIA_TYPES
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(word))
        {
            self.media_type = *known;
            return true;
        }
        if self.media_type != MediaType::Unstated {
            return false;
        }
        self.media_type = if starts_with_ignoring_case(word, b"x-") {
            MediaType::Extension
        } else if word.eq_ignore_ascii_case(b"plain") {
            MediaType::Text
        } else {
            self.a_name_is_compared(MEDIA_TYPES.len());
            closest_media_type(word)
        };
        true
    }

    pub fn add_transfer_encoding(&mut self, value: &[u8]) {
        let start = value
            .iter()
            .position(|byte| !is_c_blank(*byte))
            .unwrap_or(value.len());
        let mut value = value.get(start..).unwrap_or_default();
        if value.eq_ignore_ascii_case(b"8 bit") {
            value = b"8bit";
        }
        for token in value
            .split(|byte| is_c_blank(*byte))
            .filter(|token| !token.is_empty())
        {
            self.add_one_transfer_encoding(token);
        }
    }

    fn a_name_is_compared(&mut self, times: usize) {
        self.work_of_comparing_names_in_bytes = self
            .work_of_comparing_names_in_bytes
            .saturating_add(times.saturating_mul(WORK_OF_COMPARING_TWO_NAMES_IN_BYTES));
    }

    fn add_one_transfer_encoding(&mut self, token: &[u8]) {
        let initial = token.first().copied().unwrap_or(0).to_ascii_lowercase();
        let mut best = 0;
        let mut closest = None;
        for (name, encoding) in TRANSFER_ENCODINGS {
            let name_initial = name.first().copied().unwrap_or(0).to_ascii_lowercase();
            if (initial != name_initial && initial != b'x') || name == UUENCODE_NAME {
                continue;
            }
            self.a_name_is_compared(1);
            let score = similarity(token, name);
            if score == IDENTICAL {
                if !self.encodings.contains(&encoding) {
                    self.encodings.push(encoding);
                }
                return;
            }
            if score > best {
                best = score;
                closest = Some(name);
            }
        }
        if let Some(name) = closest.filter(|_| best >= CLOSE_ENOUGH) {
            self.add_transfer_encoding(name);
        } else {
            self.add_transfer_encoding(b"base64");
            self.add_transfer_encoding(b"quoted-printable");
        }
    }

    fn read_disposition(&mut self, value: &[u8]) {
        if let Some(kind) = field(value, 0, b";").filter(|kind| !kind.is_empty()) {
            let start = kind
                .iter()
                .position(|byte| !is_c_space(*byte))
                .unwrap_or(kind.len());
            let kind = kind.get(start..).unwrap_or_default();
            self.disposition =
                (!kind.is_empty()).then(|| without_trailing_unprintables(kind).to_vec());
            if let Some(first) = field(value, 1, b";") {
                self.add_parameter(first);
            }
        }
        if !self.has_filename() {
            self.add_parameter(UNKNOWN_FILENAME);
        }
    }

    pub fn add_parameters(&mut self, text: &[u8]) {
        let mut equals_signs = NextPlace::of(b'=', text);
        let mut colons = NextPlace::of(b':', text);
        let mut quotes = NextPlace::of(b'"', text);
        let mut at = 0usize;
        while let Some(&byte) = text.get(at) {
            if is_c_space(byte) || byte == b';' {
                at = at.saturating_add(1);
                continue;
            }
            let Some(separator) = equals_signs.from(at).or_else(|| colons.from(at)) else {
                return;
            };
            let mut value_at = separator.saturating_add(1);
            while text.get(value_at).is_some_and(|byte| is_c_space(*byte)) {
                value_at = value_at.saturating_add(1);
            }
            let Some(&first) = text.get(value_at) else {
                return;
            };
            if first == b'"' {
                let name = text.get(at..separator).unwrap_or_default();
                let quoted_at = value_at.saturating_add(1);
                let closing = quotes.from(quoted_at).unwrap_or(text.len());
                at = closing.saturating_add(1);
                if is_kept_parameter(name) {
                    let value = text.get(quoted_at..closing).unwrap_or_default();
                    self.add_parameter(&[name, b"=", value].concat());
                }
            } else {
                let mut end = value_at.saturating_add(1);
                while text.get(end).is_some_and(|byte| !is_c_space(*byte)) {
                    end = end.saturating_add(1);
                }
                self.add_parameter(text.get(at..end).unwrap_or_default());
                at = end;
            }
        }
    }

    pub fn add_parameter(&mut self, text: &[u8]) {
        let text = without_leading_spaces(text);
        if !is_kept_parameter(text) {
            return;
        }
        let mut value = parameter_value(text);
        if !value.contains(&b'=') {
            if !value.starts_with(FILENAME) {
                return;
            }
            if let Some(ninth) = value.get_mut(FILENAME.len()) {
                *ninth = b'=';
            }
        }
        if self.media_type == MediaType::Unstated && !self.was_read_before(text, &value) {
            let names_a_file = starts_with_ignoring_case(&value, FILENAME_IS)
                || starts_with_ignoring_case(&value, NAME_IS);
            if names_a_file {
                self.media_type = MediaType::Application;
            }
        }
        self.parameters.keep(&value);
    }

    fn was_read_before(&mut self, text: &[u8], value: &[u8]) -> bool {
        self.work_of_comparing_names_in_bytes = self
            .work_of_comparing_names_in_bytes
            .saturating_add(WORK_OF_LOOKING_FOR_A_PARAMETER_READ_BEFORE_IN_BYTES)
            .saturating_add(text.len().saturating_mul(TIMES_A_PARAMETER_IS_COMPARED));
        if self
            .parameters_read_before_the_media_type
            .contains(&text.to_ascii_lowercase())
        {
            return true;
        }
        let is_new = self
            .parameters_read_before_the_media_type
            .insert(value.to_ascii_lowercase());
        if is_new {
            self.bytes_of_parameters_read_before = self
                .bytes_of_parameters_read_before
                .saturating_add(value.len())
                .saturating_add(BYTES_KEPT_WITH_A_PARAMETER_READ_BEFORE);
        }
        false
    }

    pub fn boundary(&self) -> Option<&[u8]> {
        self.parameters.boundary.value()
    }

    pub fn has_filename(&self) -> bool {
        self.parameters.filename.value().is_some()
    }

    pub fn filename(&self) -> Option<&[u8]> {
        self.parameters
            .filename
            .value()
            .or_else(|| self.parameters.name.value())
    }
}

struct NextPlace<'t> {
    byte: u8,
    text: &'t [u8],
    place: Option<usize>,
}

impl<'t> NextPlace<'t> {
    fn of(byte: u8, text: &'t [u8]) -> Self {
        Self {
            byte,
            text,
            place: text.iter().position(|other| *other == byte),
        }
    }

    fn from(&mut self, at: usize) -> Option<usize> {
        if self.place.is_some_and(|place| place < at) {
            self.place = self
                .text
                .get(at..)
                .and_then(|rest| rest.iter().position(|other| *other == self.byte))
                .map(|after| at.saturating_add(after));
        }
        self.place
    }
}

fn shortened(value: &[u8]) -> Vec<u8> {
    value
        .get(..BYTES_KEPT_OF_A_VALUE_WITHOUT_ROOM)
        .unwrap_or(value)
        .to_vec()
}

fn without_leading_spaces(text: &[u8]) -> &[u8] {
    let start = text
        .iter()
        .position(|byte| !is_c_space(*byte))
        .unwrap_or(text.len());
    text.get(start..).unwrap_or_default()
}

fn without_its_quotes(value: &[u8]) -> &[u8] {
    match value.split_first() {
        Some((b'"', rest)) => rest
            .iter()
            .position(|byte| *byte == b'"')
            .and_then(|closing| rest.get(..closing))
            .unwrap_or(value),
        _ => value,
    }
}

fn without_its_closing_quote(subtype: &[u8]) -> (&[u8], bool) {
    let stripped = without_trailing_unprintables(subtype);
    match stripped.split_last() {
        Some((b'"', before)) => {
            let unquoted = without_trailing_unprintables(before);
            (unquoted, !unquoted.is_empty())
        }
        _ => (stripped, stripped.len() != 1),
    }
}

fn is_kept_parameter(text: &[u8]) -> bool {
    KEPT_PARAMETERS
        .iter()
        .any(|kept| starts_with_ignoring_case(text, kept))
}

fn closest_media_type(word: &[u8]) -> MediaType {
    let mut best = 0;
    let mut closest = MediaType::Application;
    for (name, media_type) in MEDIA_TYPES {
        let score = similarity(name, word);
        if score > best {
            best = score;
            closest = media_type;
        }
    }
    if best >= CLOSE_ENOUGH {
        closest
    } else {
        MediaType::Application
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn headers(lines: &[&[u8]]) -> PartHeaders {
        let mut headers = PartHeaders::default();
        for line in lines {
            headers.read_header_line(line);
        }
        headers
    }

    #[test]
    fn a_content_type_gives_the_media_type_subtype_and_kept_parameters() {
        let read = headers(&[b"Content-Type: multipart/mixed; charset=x; boundary=\"b 1\""]);
        assert_eq!(read.media_type, MediaType::Multipart);
        assert_eq!(read.subtype, b"mixed");
        assert_eq!(read.boundary().unwrap(), b"b 1");
        assert_eq!(read.filename(), None);
    }

    #[test]
    fn a_quoted_value_whose_reading_leaves_a_nul_keeps_its_opening_quote() {
        let mut read = PartHeaders::default();
        read.add_parameter("boundary=\"\u{440}b\"".as_bytes());
        read.add_parameter("name=\"\u{440}.exe\"".as_bytes());
        assert_eq!(read.boundary().unwrap(), b"\"Q");
        assert_eq!(read.filename().unwrap(), b"\"Q");

        let mut without_a_value = PartHeaders::default();
        without_a_value.add_parameter(b"name\x80=a.exe");
        assert_eq!(without_a_value.filename(), None);
        assert_eq!(without_a_value.media_type, MediaType::Unstated);
    }

    #[test]
    fn a_quoted_value_ends_at_its_next_quote_whatever_follows() {
        let mut read = PartHeaders::default();
        read.add_parameter(b"boundary=\"in\"; x=\"y\"");
        read.add_parameter(b"filename=\"a b.exe\"; size=7");
        assert_eq!(read.boundary().unwrap(), b"in");
        assert_eq!(read.filename().unwrap(), b"a b.exe");
    }

    #[test]
    fn an_unknown_encoding_adds_base64_and_quoted_printable() {
        let read = headers(&[b"Content-Transfer-Encoding: x-foo"]);
        assert_eq!(
            read.encodings,
            [TransferEncoding::Base64, TransferEncoding::QuotedPrintable]
        );
    }

    #[test]
    fn a_disposition_without_a_filename_is_given_an_unknown_one() {
        let read = headers(&[b"Content-Disposition: inline"]);
        assert_eq!(read.disposition(), b"inline");
        assert_eq!(read.filename().unwrap(), b"unknown");
        assert_eq!(read.media_type, MediaType::Application);
    }

    #[test]
    fn a_name_parameter_is_found_as_the_filename() {
        let read = headers(&[b"Content-Type: application/octet-stream; name=\"a.bin\""]);
        assert_eq!(read.filename().unwrap(), b"a.bin");
        assert!(!read.has_filename());
    }

    #[test]
    fn a_parameter_read_before_the_media_type_was_known_does_not_state_it_when_it_repeats() {
        let once = {
            let mut headers = PartHeaders::default();
            headers.add_parameter(b"filename*=''b");
            headers
        };
        assert_eq!(once.media_type, MediaType::Application);
        let mut repeated = PartHeaders::default();
        repeated.add_parameter(b"filename**=''''b");
        repeated.add_parameter(b"FILENAME*=''b");
        assert_eq!(repeated.media_type, MediaType::Unstated);
    }

    #[test]
    fn the_first_parameter_of_a_name_is_the_one_kept_even_without_a_value() {
        let read = headers(&[b"Content-Type: a/b; boundary=one; boundary=two"]);
        assert_eq!(read.boundary().unwrap(), b"one");
        let mut without = PartHeaders::default();
        without.add_parameter(b"boundaryx=one");
        without.add_parameter(b"boundary=two");
        assert_eq!(without.boundary(), None);
    }

    #[test]
    fn parameters_separated_by_spaces_are_each_read_whatever_separates_their_values() {
        let mut read = PartHeaders::default();
        read.add_parameters(b"x:y a=\"b c\" boundary = \"d e\" name=f");
        assert_eq!(read.boundary().unwrap(), b"d e");
        assert_eq!(read.filename().unwrap(), b"f");
        let mut colons = PartHeaders::default();
        colons.add_parameters(b"a:b filename:c");
        assert_eq!(colons.filename().unwrap(), b"c");
    }

    #[test]
    fn the_last_known_media_type_of_a_header_and_its_subtype_are_the_ones_read() {
        let read = headers(&[b"Content-Type: text/plain multipart/\"mixed\" odd/x\""]);
        assert_eq!(read.media_type, MediaType::Multipart);
        assert_eq!(read.subtype, b"\"mixed\"");
    }

    #[test]
    fn a_colon_before_the_equals_sign_is_part_of_the_name_of_the_parameter() {
        let mut read = PartHeaders::default();
        read.add_parameters(b"boundary:a=b name=c");
        assert_eq!(read.boundary(), None);
        assert_eq!(read.filename().unwrap(), b"c");
    }

    #[test]
    fn a_quote_that_never_closes_holds_the_rest_of_the_parameters() {
        let mut read = PartHeaders::default();
        read.add_parameters(b"boundary=\"a b name=c");
        assert_eq!(read.boundary().unwrap(), b"a b name=c");
        assert_eq!(read.filename(), None);
    }
}
