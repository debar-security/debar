use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::{memchr, memchr2, memrchr2};

use crate::mail::stored::is_c_blank;
use crate::object::Object;

const FIRST_READ: u64 = 128;
const BYTES_READ_AT_ONCE: u64 = 64 * 1024;
const LINE_START_BYTES_KEPT: usize = 1024;
const LINES_A_CONTENT_LINE_COSTS: u64 = 5;
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";
const MAILBOX_SEPARATOR: &[u8] = b"From ";
const SENDER: &[u8] = b"From";
const FIELDS_BESIDE_A_SENDER: [&[u8]; 6] = [
    b"To",
    b"Cc",
    b"Subject",
    b"Date",
    b"Received",
    b"Message-ID",
];
const CONTENT_TYPE: &[u8] = b"Content-Type";
const TRANSFER_ENCODING: &[u8] = b"Content-Transfer-Encoding";
const MIME_VERSION: &[u8] = b"MIME-Version";
const MEDIA_TYPES_HOLDING_PARTS: [&[u8]; 2] = [b"multipart", b"message"];
const ENCODINGS_THAT_LEAVE_CONTENT_AS_WRITTEN: [&[u8]; 4] = [b"", b"7bit", b"8bit", b"binary"];

pub fn message_an_ordinary_reader_opens(object: &Object<'_>) -> Result<Option<u64>, InputError> {
    Ok(match message_start_in(object)? {
        MessageStart::At(starts_at)
        | MessageStart::HeaderGoesOn {
            starts_at,
            is_a_messages: true,
        } => Some(starts_at),
        MessageStart::HeaderGoesOn { .. } | MessageStart::Nowhere => None,
    })
}

pub fn may_begin_a_message(first_bytes: &Object<'_>) -> Result<bool, InputError> {
    let mut bytes = vec![0u8; usize::try_from(first_bytes.length()).unwrap_or(0)];
    first_bytes.read_at(0, &mut bytes)?;
    let Some(last_line_end) = memrchr2(b'\n', b'\r', &bytes) else {
        return Ok(may_go_on_to_be_a_field(&bytes));
    };
    let whole_lines = first_bytes.window(0, as_offset(last_line_end.saturating_add(1)));
    let start = whole_lines.as_ref().map(message_start_in).transpose()?;
    Ok(start != Some(MessageStart::Nowhere))
}

fn may_go_on_to_be_a_field(line_so_far: &[u8]) -> bool {
    line_so_far.first().copied().is_some_and(is_c_blank)
        || line_so_far
            .iter()
            .find(|byte| **byte == b':' || byte.is_ascii_control())
            .is_none_or(|first| *first == b':')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageStart {
    At(u64),
    HeaderGoesOn { starts_at: u64, is_a_messages: bool },
    Nowhere,
}

fn message_start_in(object: &Object<'_>) -> Result<MessageStart, InputError> {
    let mut lines = LineStarts::from_the_first_text_in(object)?;
    let found = header_read_in(&mut lines)?;
    lines.ahead.charge_reading(0)?;
    Ok(found)
}

fn header_read_in(lines: &mut LineStarts<'_, '_>) -> Result<MessageStart, InputError> {
    let mut header = HeaderSeen::default();
    let starts_at = lines.next_starts_at();
    let mut is_the_first_line = true;
    while let Some(line) = lines.next()? {
        if std::mem::take(&mut is_the_first_line) && line.starts_with(MAILBOX_SEPARATOR) {
            continue;
        }
        if line.is_empty() {
            return Ok(if header.names_a_correspondence() {
                MessageStart::At(starts_at)
            } else {
                MessageStart::Nowhere
            });
        }
        match header.read(line) {
            HeaderStep::Going if header.unfinished.is_some() => lines.ahead.count_a_content_line(),
            HeaderStep::Going => {}
            HeaderStep::HoldsWhatIsNotAsWritten => return Ok(MessageStart::At(starts_at)),
            HeaderStep::NotAHeader => return Ok(MessageStart::Nowhere),
        }
    }
    Ok(MessageStart::HeaderGoesOn {
        starts_at,
        is_a_messages: header.stated_what_is_not_as_written(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderStep {
    Going,
    HoldsWhatIsNotAsWritten,
    NotAHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentField {
    Type,
    TransferEncoding,
}

#[derive(Default)]
struct HeaderSeen {
    names_a_sender: bool,
    names_another_field_of_mail: bool,
    states_its_content: bool,
    unfinished: Option<ContentStated>,
}

struct ContentStated {
    field: ContentField,
    value: Vec<u8>,
    goes_on: bool,
}

impl HeaderSeen {
    fn names_a_correspondence(&self) -> bool {
        self.names_a_sender && self.names_another_field_of_mail
            || self.stated_what_is_not_as_written()
    }

    const fn is_of_mail(&self) -> bool {
        self.names_a_sender || self.names_another_field_of_mail || self.states_its_content
    }

    fn stated_what_is_not_as_written(&self) -> bool {
        self.unfinished
            .as_ref()
            .is_some_and(ContentStated::is_not_as_written)
    }

    fn read(&mut self, line: &[u8]) -> HeaderStep {
        if line.first().copied().is_some_and(is_c_blank) {
            if let Some(stated) = &mut self.unfinished {
                stated.go_on_with(line);
            }
            return HeaderStep::Going;
        }
        if self.stated_what_is_not_as_written() {
            return HeaderStep::HoldsWhatIsNotAsWritten;
        }
        self.unfinished = None;
        let Some((name, value)) = field_of(line) else {
            let goes_on_past_what_is_kept = line.len() >= LINE_START_BYTES_KEPT;
            return if self.is_of_mail() || goes_on_past_what_is_kept {
                HeaderStep::Going
            } else {
                HeaderStep::NotAHeader
            };
        };
        if !name
            .first()
            .is_some_and(|first| begins_a_known_name(*first))
        {
            return HeaderStep::Going;
        }
        let is_named = |known: &[u8]| name.eq_ignore_ascii_case(known);
        self.names_a_sender |= is_named(SENDER);
        self.names_another_field_of_mail |= FIELDS_BESIDE_A_SENDER.into_iter().any(is_named);
        let content = if is_named(CONTENT_TYPE) {
            Some(ContentField::Type)
        } else if is_named(TRANSFER_ENCODING) {
            Some(ContentField::TransferEncoding)
        } else {
            None
        };
        self.states_its_content |= content.is_some() || is_named(MIME_VERSION);
        self.unfinished = content.map(|field| {
            let mut stated = ContentStated {
                field,
                value: Vec::new(),
                goes_on: line.len() >= LINE_START_BYTES_KEPT,
            };
            stated.go_on_with(value);
            stated
        });
        HeaderStep::Going
    }
}

const fn begins_a_known_name(first: u8) -> bool {
    matches!(
        first.to_ascii_lowercase(),
        b'c' | b'd' | b'f' | b'm' | b'r' | b's' | b't'
    )
}

fn field_of(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = memchr(b':', line)?;
    let (name, rest) = line.split_at_checked(colon)?;
    let value = rest.strip_prefix(b":")?;
    let name = name.trim_ascii_end();
    let is_a_name = !name.is_empty() && !name.iter().any(u8::is_ascii_control);
    is_a_name.then_some((name, value))
}

impl ContentStated {
    fn go_on_with(&mut self, value: &[u8]) {
        keep_the_start(&mut self.value, value);
        self.goes_on |= self.value.len() >= LINE_START_BYTES_KEPT;
    }

    fn is_not_as_written(&self) -> bool {
        let stated = self.value.split(|byte| *byte == b';').next();
        let stated = stated.unwrap_or_default();
        match self.field {
            ContentField::Type => {
                let Some(media) = media_type_of(stated) else {
                    return self.goes_on || holds_parts(stated);
                };
                holds_parts(media)
            }
            ContentField::TransferEncoding => {
                let stated = stated
                    .trim_ascii()
                    .trim_prefix(b"\"")
                    .trim_suffix(b"\"")
                    .trim_ascii();
                !ENCODINGS_THAT_LEAVE_CONTENT_AS_WRITTEN
                    .into_iter()
                    .any(|known| stated.eq_ignore_ascii_case(known))
            }
        }
    }
}

fn media_type_of(stated: &[u8]) -> Option<&[u8]> {
    let slash = memchr(b'/', stated)?;
    stated.get(..slash)
}

fn holds_parts(media: &[u8]) -> bool {
    let media = media.trim_ascii_end();
    MEDIA_TYPES_HOLDING_PARTS.into_iter().any(|holding_parts| {
        let from = media.len().checked_sub(holding_parts.len());
        from.and_then(|from| media.get(from..))
            .is_some_and(|end| end.eq_ignore_ascii_case(holding_parts))
    })
}

struct LineStarts<'a, 'o> {
    ahead: BytesAhead<'a, 'o>,
    line: Vec<u8>,
}

impl<'a, 'o> LineStarts<'a, 'o> {
    fn from_the_first_text_in(object: &'a Object<'o>) -> Result<Self, InputError> {
        let mut ahead = BytesAhead {
            object,
            at: 0,
            read: Vec::new(),
            read_from: 0,
            next_read: FIRST_READ,
            lines_uncharged: 0,
        };
        if ahead.bytes()?.starts_with(BYTE_ORDER_MARK) {
            ahead.go_past(BYTE_ORDER_MARK.len());
        }
        ahead.go_past_blank_lines()?;
        Ok(Self {
            ahead,
            line: Vec::new(),
        })
    }

    const fn next_starts_at(&self) -> u64 {
        self.ahead.at
    }

    fn next(&mut self) -> Result<Option<&[u8]>, InputError> {
        self.line.clear();
        let mut anything_read = false;
        loop {
            let bytes = self.ahead.bytes()?;
            if bytes.is_empty() {
                return Ok(anything_read.then_some(&self.line));
            }
            let Some(end) = memchr2(b'\n', b'\r', bytes) else {
                anything_read = true;
                keep_the_start(&mut self.line, bytes);
                let read = bytes.len();
                self.ahead.go_past(read);
                continue;
            };
            let text = bytes.get(..end).unwrap_or_default();
            if anything_read || end.saturating_add(2) > bytes.len() {
                keep_the_start(&mut self.line, text);
                self.ahead.go_past(end);
                self.ahead.go_past_a_line_end()?;
                return Ok(Some(&self.line));
            }
            let starts_at = self.ahead.at;
            self.ahead.go_past(end);
            self.ahead.go_past_a_line_end()?;
            return Ok(Some(self.ahead.held_from(starts_at, end)));
        }
    }
}

const fn ends_a_line(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r')
}

fn keep_the_start(line: &mut Vec<u8>, text: &[u8]) {
    let mut left = text;
    while line.len() < LINE_START_BYTES_KEPT && !left.is_empty() {
        let blanks = left.iter().position(|byte| !is_c_blank(*byte));
        let from = blanks.unwrap_or(left.len());
        if from > 0 && !line.last().copied().is_some_and(is_c_blank) {
            line.push(b' ');
        }
        left = left.get(from..).unwrap_or_default();
        let word = left.iter().position(|byte| is_c_blank(*byte));
        let word = word.unwrap_or(left.len());
        let room = LINE_START_BYTES_KEPT.saturating_sub(line.len());
        line.extend_from_slice(left.get(..word.min(room)).unwrap_or_default());
        left = left.get(word..).unwrap_or_default();
    }
}

fn as_offset(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

struct BytesAhead<'a, 'o> {
    object: &'a Object<'o>,
    at: u64,
    read: Vec<u8>,
    read_from: u64,
    next_read: u64,
    lines_uncharged: u64,
}

impl BytesAhead<'_, '_> {
    fn go_past(&mut self, bytes: usize) {
        self.at = self.at.saturating_add(as_offset(bytes));
    }

    fn go_past_blank_lines(&mut self) -> Result<(), InputError> {
        loop {
            let bytes = self.bytes()?;
            let text = bytes.iter().position(|byte| !ends_a_line(*byte));
            let blank = text.unwrap_or(bytes.len());
            let nothing_left = bytes.is_empty();
            self.go_past(blank);
            if text.is_some() || nothing_left {
                return Ok(());
            }
        }
    }

    fn go_past_a_line_end(&mut self) -> Result<(), InputError> {
        self.lines_uncharged = self.lines_uncharged.saturating_add(1);
        let ended_by = self.bytes()?.first().copied();
        self.go_past(1);
        let next = self.bytes()?.first().copied();
        if next.is_some_and(ends_a_line) && next != ended_by {
            self.go_past(1);
        }
        Ok(())
    }

    fn held_from(&self, start: u64, length: usize) -> &[u8] {
        let from = usize::try_from(start.saturating_sub(self.read_from)).unwrap_or(usize::MAX);
        self.read
            .get(from..from.saturating_add(length))
            .unwrap_or_default()
    }

    fn bytes(&mut self) -> Result<&[u8], InputError> {
        let read_to = self.read_from.saturating_add(as_offset(self.read.len()));
        if self.at >= read_to {
            self.read_on()?;
        }
        let from = usize::try_from(self.at.saturating_sub(self.read_from)).unwrap_or(usize::MAX);
        Ok(self.read.get(from..).unwrap_or_default())
    }

    const fn count_a_content_line(&mut self) {
        self.lines_uncharged = self
            .lines_uncharged
            .saturating_add(LINES_A_CONTENT_LINE_COSTS);
    }

    fn charge_reading(&mut self, bytes: u64) -> Result<(), InputError> {
        let lines = std::mem::take(&mut self.lines_uncharged);
        self.object
            .work()
            .charge_setup_within_the_budget(SetupWork::MessageStartRead { bytes, lines })
    }

    fn read_on(&mut self) -> Result<(), InputError> {
        let wanted = self
            .object
            .length()
            .saturating_sub(self.at)
            .min(self.next_read);
        self.charge_reading(wanted)?;
        self.read.resize(usize::try_from(wanted).unwrap_or(0), 0);
        if wanted > 0 {
            self.object.read_at(self.at, &mut self.read)?;
        }
        self.read_from = self.at;
        self.next_read = self.next_read.saturating_mul(4).min(BYTES_READ_AT_ONCE);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

    use super::*;

    fn opened_from(text: &[u8]) -> Option<u64> {
        message_an_ordinary_reader_opens(&Object::held(text.to_vec(), WorkMeter::unlimited()))
            .unwrap()
    }

    #[test]
    fn a_header_that_states_parts_or_an_encoding_is_a_messages_whatever_it_begins_with() {
        for first in [
            "DKIM-Signature: v=1;\n b=abc=\n",
            " by host\n",
            "MIME-Version: 1.0\n",
            "X-Odd: 1\n",
            "ARC-Seal: i=1;\n\ta=rsa\n",
            "Foo bar: x\n",
            "",
        ] {
            for content in [
                "Content-Type: multipart/mixed; boundary=b\n",
                "content-type:\n\t \n Multipart/Mixed;\n boundary=b\n",
                "Content-Type: message/rfc822\n",
                "Content-Transfer-Encoding: base64\n",
                "CONTENT-TRANSFER-ENCODING : \"quoted-printable\"\n",
                "Content-Type: text/plain\nContent-Transfer-Encoding: x-uuencode\n",
            ] {
                let message = format!("{first}{content}\nbody\n");
                for line_end in ["\n", "\r\n", "\r"] {
                    let message = message.replace('\n', line_end);
                    assert_eq!(opened_from(message.as_bytes()), Some(0), "{message:?}");
                }
                assert_eq!(opened_from(message.trim_end().as_bytes()), Some(0));
            }
        }
    }

    #[test]
    fn a_message_starts_after_a_byte_order_mark_and_the_blank_lines_before_it() {
        let header = "X-Odd: 1\nContent-Transfer-Encoding: base64\n\nQUJD\n";
        for (before, starts_at) in [("\u{feff}", 3), ("\n\n", 2), ("\u{feff}\r\n", 5)] {
            assert_eq!(
                opened_from(format!("{before}{header}").as_bytes()),
                Some(starts_at)
            );
        }
        assert_eq!(
            opened_from(format!("\u{feff}From a@b.c\n{header}").as_bytes()),
            Some(3)
        );
    }

    #[test]
    fn a_header_that_names_a_sender_beside_another_field_of_mail_is_a_messages() {
        assert_eq!(
            opened_from(b"Path: news\nFrom: a@b\nSubject: s\n\nbegin 644 a\n"),
            Some(0)
        );
        assert_eq!(opened_from(b"Path: news\nFrom: a@b\nSubject: s\n"), None);
        assert_eq!(opened_from(b"Path: news\nFrom: here\n\ntext\n"), None);
    }

    #[test]
    fn a_line_that_is_no_field_ends_a_header_that_has_named_nothing_of_mail() {
        let encoded = "Content-Transfer-Encoding: base64\n\nQUJD\n";
        assert_eq!(
            opened_from(format!("X-Odd: 1\nbroken\n{encoded}").as_bytes()),
            None
        );
        assert_eq!(
            opened_from(format!("X-Odd: 1\nTo: a\nbroken\n{encoded}").as_bytes()),
            Some(0)
        );
    }

    #[test]
    fn text_source_code_and_logs_are_no_messages() {
        for text in [
            "just words\nContent-Transfer-Encoding: base64\n\n",
            "name: value\nother: value\n\nContent-Transfer-Encoding: base64\n",
            " Content-Type: multipart/mixed\n\n",
            "Content-Type: text/plain\nContent-Transfer-Encoding: 7bit\n\nwords\n",
            "2026-12-23 10:00:01 INFO started\n2026-12-23 10:00:02 INFO done\n",
            "headers = {\n  \"Content-Type\": \"multipart/form-data\"\n}\n",
            "HTTP/1.1 200 OK\nContent-Type: multipart/mixed\n\n",
            ":\n:\n",
            "\n\n\n",
            "",
        ] {
            assert_eq!(opened_from(text.as_bytes()), None, "{text:?}");
        }
        assert_eq!(
            opened_from(b"MZ\x90\0: x\nContent-Type: multipart/x\n\n"),
            None
        );
    }

    #[test]
    fn the_first_bytes_rule_out_only_what_no_message_begins_with() {
        let message = format!(
            "DKIM-Signature: v=1;\n b=abc=\nX-Odd: {}\nContent-Transfer-Encoding: base64\n\nQUJD",
            "w".repeat(60)
        );
        let may_begin = |bytes: &[u8]| {
            may_begin_a_message(&Object::held(bytes.to_vec(), WorkMeter::unlimited())).unwrap()
        };
        for length in 1..message.len() {
            assert!(may_begin(&message.as_bytes()[..length]), "{length}");
        }
        for text in ["words\nmore", "a: b\n\nmore", "MZ\u{1}\0\nmore", "name\0\0"] {
            assert!(!may_begin(text.as_bytes()), "{text:?}");
        }
    }

    #[test]
    fn a_line_longer_than_any_read_is_read_past() {
        let long = "w".repeat(300_000);
        let message = format!(
            "X-Long: {long}\nContent-Type:{}multipart/mixed\n\n",
            " ".repeat(5_000)
        );
        assert_eq!(opened_from(message.as_bytes()), Some(0));
        let message = format!("X-{long}: a\nContent-Type: ({long}) multipart/mixed\n\n");
        assert_eq!(opened_from(message.as_bytes()), Some(0));
    }
}
