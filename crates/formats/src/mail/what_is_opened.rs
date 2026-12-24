use debar_platform::input::InputError;

use crate::mail::boundaries::starts_a_part;
use crate::mail::headers::{HeaderReading, MediaType, PartHeaders};
use crate::mail::lines::{Reading, without_line_ends};
use crate::mail::marker_lines::names_an_encoding;
use crate::mail::message::{Markers, Message, read_inner_message};
use crate::mail::stored::{Mark, Span, StoredLines, Storing};
use crate::mail::written_encodings::NotWrittenFromHereOn;
use crate::object::Object;

pub fn something_is_found_in(
    object: &Object<'_>,
    mut message: Message,
) -> Result<bool, InputError> {
    let mut not_written = NotWrittenFromHereOn::default();
    loop {
        if holds_what_its_header_states(object, &message, &mut not_written)? {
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
    let message = read_inner_message(
        object,
        Span { from, to },
        true,
        HeaderReading::AsMailReadersDo,
    )?;
    Ok(message.map(|message| Message {
        markers: Markers::FromEveryLine,
        ..message
    }))
}

pub fn first_encoded_after_its_header(
    object: &Object<'_>,
    text: Span,
) -> Result<Option<(Mark, Message)>, InputError> {
    let mut lines = StoredLines::new(object, text, Reading::Again);
    let mut not_written = NotWrittenFromHereOn::default();
    let mut read_until = 0;
    while let Some(line) = lines.next_line()? {
        if line.mark.position < read_until || !names_an_encoding(line.text()) {
            continue;
        }
        let Some(message) = message_from(object, line.mark, text.to)? else {
            continue;
        };
        let Some(body) = message.body else {
            let ended_at_a_limit = !message.headers.limits_reached.is_empty();
            return Ok(ended_at_a_limit.then_some((line.mark, message)));
        };
        if holds_what_its_header_states(object, &message, &mut not_written)? {
            return Ok(Some((line.mark, message)));
        }
        read_until = body.from.position;
    }
    Ok(None)
}

pub fn can_delimit_parts(boundary: &[u8]) -> bool {
    boundary.iter().any(|byte| *byte != b'-')
}

fn holds_what_its_header_states(
    object: &Object<'_>,
    message: &Message,
    not_written: &mut NotWrittenFromHereOn,
) -> Result<bool, InputError> {
    let Some(body) = message.body else {
        return Ok(false);
    };
    for encoding in &message.headers.encodings {
        if not_written.is_written_in(object, body, *encoding)? {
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
