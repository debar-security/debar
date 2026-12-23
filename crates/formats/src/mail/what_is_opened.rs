use debar_platform::input::InputError;

use crate::mail::boundaries::starts_a_part;
use crate::mail::headers::{MediaType, PartHeaders, TransferEncoding};
use crate::mail::lines::{Reading, without_line_ends};
use crate::mail::marker_lines::{is_a_binhex_notice, names_an_encoding, starts_yenc_data};
use crate::mail::message::{Message, read_inner_message};
use crate::mail::stored::{Mark, Span, StoredLines, Storing};
use crate::object::Object;

pub fn something_is_found_in(
    object: &Object<'_>,
    mut message: Message,
) -> Result<bool, InputError> {
    loop {
        if holds_what_its_header_states(object, &message)? {
            return Ok(true);
        }
        let Some(body) = message.body else {
            return Ok(false);
        };
        match message_attached_in(object, &message)? {
            Some(attached) => message = attached,
            None => return Ok(first_encoded_after_its_header(object, body)?.is_some()),
        }
    }
}

pub fn message_from(
    object: &Object<'_>,
    from: Mark,
    to: u64,
) -> Result<Option<Message>, InputError> {
    let from = Mark {
        position: from.position,
        storing: Storing::reading_headers(),
    };
    let message = read_inner_message(object, Span { from, to }, false)?;
    Ok(message.map(|mut message| {
        message.headers.keep_only_an_encoding_named_as_one();
        message
    }))
}

pub fn first_encoded_after_its_header(
    object: &Object<'_>,
    text: Span,
) -> Result<Option<Mark>, InputError> {
    let mut lines = StoredLines::new(object, text, Reading::Again);
    let mut nothing_escaped_from_here = false;
    let mut a_header_may_end_until = 0;
    while let Some(line) = lines.next_line()? {
        if !names_an_encoding(line.text()) {
            continue;
        }
        let Some(message) = message_from(object, line.mark, text.to)? else {
            continue;
        };
        if message.body.is_none() && line.mark.position >= a_header_may_end_until {
            let Some(empty_line) = first_empty_line(object, line.mark, text.to)? else {
                return Ok(None);
            };
            a_header_may_end_until = empty_line;
        }
        let is_quoted_printable = message.headers.encodings == [TransferEncoding::QuotedPrintable];
        if is_quoted_printable && nothing_escaped_from_here {
            continue;
        }
        if holds_what_its_header_states(object, &message)? {
            return Ok(Some(line.mark));
        }
        nothing_escaped_from_here |= is_quoted_printable && message.body.is_some();
    }
    Ok(None)
}

fn first_empty_line(object: &Object<'_>, from: Mark, to: u64) -> Result<Option<u64>, InputError> {
    let mut lines = StoredLines::new(object, Span { from, to }, Reading::Again);
    while let Some(line) = lines.next_line()? {
        if line.text.is_none() {
            return Ok(Some(line.mark.position));
        }
    }
    Ok(None)
}

pub fn is_written_in(
    object: &Object<'_>,
    body: Span,
    encoding: TransferEncoding,
) -> Result<bool, InputError> {
    let mut lines = StoredLines::new(object, body, Reading::Again);
    while let Some(line) = lines.next_line()? {
        let text = line.text().trim_ascii_end();
        let is_found = match encoding {
            TransferEncoding::Base64 if text.is_empty() => false,
            TransferEncoding::Base64 => return Ok(is_base64(text)),
            TransferEncoding::QuotedPrintable => holds_an_escape(text),
            TransferEncoding::Yencode => starts_yenc_data(text),
            TransferEncoding::Binhex => is_a_binhex_notice(object, text)?,
            TransferEncoding::AsWritten
            | TransferEncoding::EightBit
            | TransferEncoding::Binary
            | TransferEncoding::Uuencode => return Ok(false),
        };
        if is_found {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn can_delimit_parts(boundary: &[u8]) -> bool {
    boundary.iter().any(|byte| *byte != b'-')
}

fn holds_what_its_header_states(
    object: &Object<'_>,
    message: &Message,
) -> Result<bool, InputError> {
    let Some(body) = message.body else {
        return Ok(false);
    };
    for encoding in &message.headers.encodings {
        if is_written_in(object, body, *encoding)? {
            return Ok(true);
        }
    }
    a_part_starts_in(object, &message.headers, body)
}

fn a_part_starts_in(
    object: &Object<'_>,
    headers: &PartHeaders,
    body: Span,
) -> Result<bool, InputError> {
    if headers.media_type != MediaType::Multipart {
        return Ok(false);
    }
    let boundary = headers.boundary().map(without_line_ends);
    let Some(boundary) = boundary.filter(|boundary| can_delimit_parts(boundary)) else {
        return Ok(false);
    };
    let mut lines = StoredLines::new(object, body, Reading::Again);
    while let Some(line) = lines.next_line()? {
        if starts_a_part(object, line.text(), boundary)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn message_attached_in(
    object: &Object<'_>,
    message: &Message,
) -> Result<Option<Message>, InputError> {
    match message.body {
        Some(body) if message.headers.attaches_a_message() => {
            message_from(object, body.from, body.to)
        }
        Some(_) | None => Ok(None),
    }
}

fn is_base64(text: &[u8]) -> bool {
    text.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn holds_an_escape(text: &[u8]) -> bool {
    text.ends_with(b"=")
        || text.windows(3).any(|escape| {
            escape
                .strip_prefix(b"=")
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        })
}
