use debar_platform::input::{InputError, ObjectBytes};

use crate::limits::Limit;
use crate::mail::boundaries::is_boundary_start;
use crate::mail::header_text::{field, without_comments_or_as_is, without_trailing_unprintables};
use crate::mail::headers::{HeaderLine, HeaderReading, MediaType, PartHeaders, content_header};
use crate::mail::lines::{
    LineReader, Reading, charge_work_on, up_to_the_first_nul, without_line_ends,
};
use crate::mail::stored::{
    LineSource, Mark, Span, StoredLine, StoredLines, Storing, is_c_blank, is_c_space,
    is_uuencode_begin, next_uudecoded_line,
};
use crate::object::Object;

pub const MOST_HEADER_BYTES: usize = 256 * 1024;
pub const MOST_HEADERS: usize = 1024;
const WORK_OF_READING_A_HEADER_IN_BYTES: usize = 256;
const TIMES_A_HEADER_IS_READ: usize = 6;
const BYTES_OF_AN_UNFINISHED_HEADER_LOOKED_AT_FOR_ONE: usize = 32;
const MBOX_SEPARATOR: &[u8] = b"From ";
const COMMUNIGATE_PREFIX: &[u8] = b"P I ";
const HEADERS_THAT_MAKE_A_MESSAGE: [&[u8]; 3] = [b"From", b"Received", b"De"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Markers {
    FromEveryLine,
    AfterTheFirstLine,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub headers: PartHeaders,
    pub body: Option<Span>,
    pub markers: Markers,
}

pub enum Opened {
    Nothing,
    Mailbox,
    Message(Message),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Separator {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstLineEnds {
    AtALineFeed,
    AtAnyLineEnd,
}

pub fn read_a_header(
    object: &Object<'_>,
    headers: &mut PartHeaders,
    header: &[u8],
) -> Result<HeaderLine, InputError> {
    charge_a_header(object, header.len())?;
    let read = headers.read_header_line(header);
    charge_the_names_compared(object, headers)?;
    Ok(read)
}

pub fn charge_the_names_compared(
    object: &Object<'_>,
    headers: &mut PartHeaders,
) -> Result<(), InputError> {
    charge_work_on(object, headers.take_work_of_comparing_names_in_bytes())
}

fn charge_a_header(object: &Object<'_>, length: usize) -> Result<(), InputError> {
    charge_work_on(
        object,
        length
            .saturating_mul(TIMES_A_HEADER_IS_READ)
            .saturating_add(WORK_OF_READING_A_HEADER_IN_BYTES),
    )
}

fn charge_an_unfinished_header(object: &Object<'_>, length: usize) -> Result<(), InputError> {
    charge_work_on(
        object,
        length.div_euclid(BYTES_OF_AN_UNFINISHED_HEADER_LOOKED_AT_FOR_ONE),
    )
}

pub fn open_message_file(
    object: &Object<'_>,
    first_line_ends: FirstLineEnds,
    header_reading: HeaderReading,
) -> Result<Opened, InputError> {
    let mut reader = LineReader::new(object, 0, object.length(), Reading::First);
    let first = match first_line_ends {
        FirstLineEnds::AtALineFeed => reader.next_line_up_to_a_line_feed()?,
        FirstLineEnds::AtAnyLineEnd => reader.next_line()?,
    };
    let Some(first) = first else {
        return Ok(Opened::Nothing);
    };
    if first.text.starts_with(MBOX_SEPARATOR) {
        return Ok(Opened::Mailbox);
    }
    let mut first_line = match first_line_ends {
        FirstLineEnds::AtALineFeed => FirstLine::UpToALineFeed(first.text),
        FirstLineEnds::AtAnyLineEnd => FirstLine::Ended(first.text),
    };
    if first_line.raw().starts_with(COMMUNIGATE_PREFIX) {
        while let Some(next) = reader.next_line_up_to_a_line_feed()? {
            first_line = FirstLine::UpToALineFeed(next.text);
            if first_line.is_blank() {
                break;
            }
        }
    }
    while first_line.is_blank() {
        let Some(next) = reader.next_line()? else {
            break;
        };
        first_line = FirstLine::Ended(next.text);
    }
    let mut reading = TopHeaders::new(object.length(), header_reading);
    let mut line = first_line.text();
    loop {
        let start = reader.position();
        if let HeaderStep::Ended(found) = reading.read(object, &line, start, &mut reader)? {
            return Ok(found.map_or(Opened::Nothing, Opened::Message));
        }
        let Some(next) = reader.next_line()? else {
            return Ok(reading.finished().map_or(Opened::Nothing, Opened::Message));
        };
        line = next.text;
    }
}

pub struct MailboxSeparators<'o> {
    reader: LineReader<'o>,
    after_an_empty_line: bool,
}

impl<'o> MailboxSeparators<'o> {
    pub fn new(object: &Object<'o>) -> Self {
        Self {
            reader: LineReader::new(object, 0, object.length(), Reading::First),
            after_an_empty_line: false,
        }
    }

    pub fn next_separator(&mut self) -> Result<Option<Separator>, InputError> {
        while let Some(raw) = self.reader.next_line_up_to_a_line_feed()? {
            let line = without_line_ends(up_to_the_first_nul(&raw.text));
            if self.after_an_empty_line && line.starts_with(MBOX_SEPARATOR) {
                return Ok(Some(Separator {
                    start: raw.start,
                    end: self.reader.position(),
                }));
            }
            self.after_an_empty_line = line.is_empty();
            if is_uuencode_begin(line) && field(line, 2, b" ").is_some() {
                let mut decoded = Vec::new();
                while next_uudecoded_line(&mut self.reader, &mut decoded)? {
                    decoded.clear();
                }
            }
        }
        Ok(None)
    }
}

enum FirstLine {
    UpToALineFeed(Vec<u8>),
    Ended(Vec<u8>),
}

impl FirstLine {
    fn raw(&self) -> &[u8] {
        match self {
            Self::UpToALineFeed(raw) | Self::Ended(raw) => raw,
        }
    }

    fn is_blank(&self) -> bool {
        match self {
            Self::UpToALineFeed(raw) => matches!(raw.first(), Some(b'\r' | b'\n' | 0) | None),
            Self::Ended(text) => text.is_empty(),
        }
    }

    fn text(&self) -> Vec<u8> {
        match self {
            Self::UpToALineFeed(raw) => without_line_ends(up_to_the_first_nul(raw)).to_vec(),
            Self::Ended(text) => text.clone(),
        }
    }
}

enum HeaderStep {
    Going,
    Ended(Option<Message>),
}

struct TopHeaders {
    end: u64,
    header_reading: HeaderReading,
    headers: PartHeaders,
    storing: Storing,
    found_a_header: bool,
    boundary: Option<Vec<u8>>,
    after_a_blank_continuation: bool,
    pending: Vec<u8>,
    header_bytes: usize,
    headers_read: usize,
    started_at: Option<u64>,
}

impl TopHeaders {
    fn new(end: u64, header_reading: HeaderReading) -> Self {
        Self {
            end,
            header_reading,
            headers: PartHeaders::reading(header_reading),
            storing: Storing::reading_headers(),
            found_a_header: false,
            boundary: None,
            after_a_blank_continuation: false,
            pending: Vec::new(),
            header_bytes: 0,
            headers_read: 0,
            started_at: None,
        }
    }

    fn finished(self) -> Option<Message> {
        self.found_a_header.then_some(Message {
            headers: self.headers,
            body: None,
            markers: Markers::FromEveryLine,
        })
    }

    fn with_body_from(self, mark: Mark) -> Option<Message> {
        self.found_a_header.then_some(Message {
            body: Some(Span {
                from: mark,
                to: self.end,
            }),
            headers: self.headers,
            markers: Markers::FromEveryLine,
        })
    }

    fn body_storing(&self, storing: Storing) -> Storing {
        Storing {
            lines: if self.headers.media_type == MediaType::Text {
                LineSource::TextMessageFile
            } else {
                LineSource::MessageFile
            },
            after_a_blank_line: false,
            drops_leading_header_lines: true,
            ..storing
        }
    }

    fn read(
        &mut self,
        object: &Object<'_>,
        line: &[u8],
        end_of_line: u64,
        reader: &mut LineReader<'_>,
    ) -> Result<HeaderStep, InputError> {
        let started_at = self.started_at.unwrap_or(0);
        self.started_at = Some(end_of_line);
        let before = self.storing;
        if self
            .storing
            .drops_a_repeated_line_of_blanks_and_semicolons(line)
        {
            return Ok(HeaderStep::Going);
        }
        if self.storing.ends_at_too_many_blank_led_lines(line) {
            self.headers.reached(Limit::EmailLineFolds);
            return Ok(HeaderStep::Ended(self.take().finished()));
        }
        if self.after_a_blank_continuation {
            self.after_a_blank_continuation = false;
            if is_boundary_start(line, self.boundary.as_deref()) {
                let storing = self.body_storing(before);
                let mark = Mark {
                    position: started_at,
                    storing,
                };
                return Ok(HeaderStep::Ended(self.take().with_body_from(mark)));
            }
        }
        if line.first().is_some_and(|first| is_c_space(*first))
            && without_trailing_unprintables(line).is_empty()
            && let Some(step) = self.blank_continuation(object)?
        {
            return Ok(step);
        }
        if !self.pending.is_empty() && self.header_reading.ends_the_field_above(line) {
            let header = std::mem::take(&mut self.pending);
            read_a_header(object, &mut self.headers, &header)?;
        }
        if line.is_empty() && self.pending.is_empty() {
            if !self.found_a_header {
                return Ok(HeaderStep::Going);
            }
            let storing = self.body_storing(self.storing);
            let mark = Mark {
                position: end_of_line,
                storing,
            };
            return Ok(HeaderStep::Ended(self.take().with_body_from(mark)));
        }
        if self.pending.is_empty() {
            if line.first().is_some_and(|first| is_c_blank(*first)) {
                return Ok(HeaderStep::Going);
            }
            let Some(name) = field(line, 0, b":").filter(|_| line.contains(&b':')) else {
                if line.starts_with(MBOX_SEPARATOR) {
                    self.found_a_header = true;
                }
                return Ok(HeaderStep::Going);
            };
            if content_header(&without_comments_or_as_is(name)).is_none() {
                if !self.found_a_header {
                    self.found_a_header = makes_a_message(name);
                }
                return Ok(HeaderStep::Going);
            }
            self.found_a_header = true;
            self.pending.extend_from_slice(line);
        } else {
            self.pending.extend_from_slice(line);
        }
        if !line.is_empty() {
            self.header_bytes = self.header_bytes.saturating_add(line.len());
            if self.header_bytes > MOST_HEADER_BYTES {
                self.headers.reached(Limit::EmailHeaderBytes);
                return Ok(HeaderStep::Ended(self.take().finished()));
            }
        }
        if reader.byte_at_position()?.is_some_and(is_c_blank) {
            return Ok(HeaderStep::Going);
        }
        charge_an_unfinished_header(object, self.pending.len())?;
        let mut unfinished = self.pending.last() == Some(&b';');
        if !unfinished {
            unfinished = !line.is_empty() && has_an_odd_number_of_quotes(&self.pending);
        }
        if !unfinished {
            self.headers_read = self.headers_read.saturating_add(1);
            if self.headers_read > MOST_HEADERS {
                self.headers.reached(Limit::EmailHeaders);
                return Ok(HeaderStep::Ended(self.take().finished()));
            }
            let header = self.pending.clone();
            unfinished = read_a_header(object, &mut self.headers, &header)? == HeaderLine::Unread;
        }
        if !unfinished {
            self.pending.clear();
        }
        Ok(HeaderStep::Going)
    }

    fn blank_continuation(
        &mut self,
        object: &Object<'_>,
    ) -> Result<Option<HeaderStep>, InputError> {
        if !self.pending.is_empty() {
            let header = std::mem::take(&mut self.pending);
            self.headers_read = self.headers_read.saturating_add(1);
            if self.headers_read > MOST_HEADERS {
                self.headers.reached(Limit::EmailHeaders);
                return Ok(Some(HeaderStep::Ended(self.take().finished())));
            }
            if read_a_header(object, &mut self.headers, &header)? == HeaderLine::Unread {
                return Ok(Some(HeaderStep::Going));
            }
        }
        if self.boundary.is_none() {
            self.boundary = self.headers.boundary().map(<[u8]>::to_vec);
        }
        if self.boundary.is_some() {
            self.after_a_blank_continuation = true;
            return Ok(Some(HeaderStep::Going));
        }
        Ok(None)
    }

    fn take(&mut self) -> Self {
        std::mem::replace(self, Self::new(self.end, self.header_reading))
    }
}

fn makes_a_message(name: &[u8]) -> bool {
    HEADERS_THAT_MAKE_A_MESSAGE
        .iter()
        .any(|known| known.eq_ignore_ascii_case(name))
}

pub fn has_an_odd_number_of_quotes(text: &[u8]) -> bool {
    text.iter().fold(false, |odd, byte| odd ^ (*byte == b'"'))
}

pub fn is_folded_into(current: &[u8], next: Option<&StoredLine>) -> bool {
    let Some(next) = next.and_then(|next| next.text.as_deref()) else {
        return false;
    };
    if next.first().is_some_and(|first| is_c_blank(*first)) {
        return true;
    }
    if !next.contains(&b'=') {
        return false;
    }
    for byte in current.iter().skip(1).rev() {
        match byte {
            b';' => return true,
            b'\n' | b' ' | b'\r' | b'\t' => {}
            _ => return false,
        }
    }
    false
}

pub fn is_a_header_line_in_the_body(line: &[u8]) -> bool {
    line.starts_with(b"Message-Id: ") || line.starts_with(b"Date: ")
}

fn begins_a_content_header(text: &[u8], found_a_header: &mut bool) -> bool {
    if text.first().is_some_and(|first| is_c_blank(*first)) {
        return false;
    }
    let Some(name) = field(text, 0, b":").filter(|_| text.contains(&b':')) else {
        *found_a_header |= text.starts_with(MBOX_SEPARATOR);
        return false;
    };
    let is_a_content_header = content_header(&without_comments_or_as_is(name)).is_some();
    *found_a_header = *found_a_header || is_a_content_header || makes_a_message(name);
    is_a_content_header
}

pub fn read_inner_message(
    object: &Object<'_>,
    body: Span,
    outer_has_markers: bool,
    header_reading: HeaderReading,
) -> Result<Option<Message>, InputError> {
    let mut lines = StoredLines::new(object, body, Reading::Again);
    let mut storing = Storing::reading_headers();
    let mut headers = PartHeaders::reading(header_reading);
    let mut found_a_header = false;
    let mut in_headers = true;
    let mut pending: Option<Vec<u8>> = None;
    let mut pending_length = 0usize;
    let mut headers_read = 0usize;
    let mut inner_body = None;
    while let Some(line) = lines.next_line()? {
        let text = line.text();
        if storing.drops_a_repeated_line_of_blanks_and_semicolons(text) {
            continue;
        }
        if storing.ends_at_too_many_blank_led_lines(text) {
            headers.reached(Limit::EmailLineFolds);
            break;
        }
        if !in_headers {
            if line.text.is_none() || is_a_header_line_in_the_body(text) {
                continue;
            }
            inner_body = Some(Span {
                from: line.mark,
                to: body.to,
            });
            break;
        }
        if header_reading.ends_the_field_above(text)
            && let Some(collected) = pending.take()
        {
            read_a_header(object, &mut headers, &without_comments_or_as_is(&collected))?;
        }
        if line.text.is_none() {
            if !found_a_header {
                break;
            }
            in_headers = false;
            continue;
        }
        let collected = if let Some(collected) = pending.as_mut() {
            collected.extend_from_slice(text);
            pending_length = pending_length.saturating_add(text.len()).saturating_add(1);
            collected.clone()
        } else {
            if !begins_a_content_header(text, &mut found_a_header) {
                continue;
            }
            pending = Some(text.to_vec());
            pending_length = text.len().saturating_add(1);
            text.to_vec()
        };
        charge_an_unfinished_header(object, pending_length)?;
        if pending_length > MOST_HEADER_BYTES {
            headers.reached(Limit::EmailHeaderBytes);
            break;
        }
        if is_folded_into(text, lines.peek()?) {
            continue;
        }
        if has_an_odd_number_of_quotes(&collected) {
            continue;
        }
        let header = without_comments_or_as_is(&collected);
        headers_read = headers_read.saturating_add(1);
        if headers_read > MOST_HEADERS && !header_reading.goes_on_past_the_most_with(&header) {
            headers.reached(Limit::EmailHeaders);
            if header_reading == HeaderReading::WithItsQuirks {
                break;
            }
            pending = None;
            continue;
        }
        if read_a_header(object, &mut headers, &header)? == HeaderLine::Unread {
            pending = Some(header);
            continue;
        }
        pending = None;
    }
    if lines.ended_at_the_line_fold_limit() {
        headers.reached(Limit::EmailLineFolds);
    }
    let markers = if outer_has_markers {
        Markers::AfterTheFirstLine
    } else {
        Markers::None
    };
    Ok(found_a_header.then_some(Message {
        headers,
        body: inner_body,
        markers,
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    fn separator_starts(mailbox: &[u8]) -> Vec<u64> {
        let object = Object::held(mailbox.to_vec(), WorkMeter::unlimited());
        let mut separators = MailboxSeparators::new(&object);
        let mut starts = Vec::new();
        while let Some(separator) = separators.next_separator().unwrap() {
            starts.push(separator.start);
        }
        starts
    }

    #[test]
    fn every_from_line_after_an_empty_line_and_the_separators_after_it_is_a_separator() {
        assert_eq!(
            separator_starts(b"From x\n\nFrom a\nFrom b\nFrom c\nbody\nFrom d\n"),
            vec![8, 15, 22]
        );
    }

    #[test]
    fn a_from_line_after_a_uuencoded_block_ended_by_an_empty_line_is_no_separator() {
        assert_eq!(
            separator_starts(b"From x\n\nbegin 644 a\n\nFrom b\n"),
            Vec::<u64>::new()
        );
    }
}
