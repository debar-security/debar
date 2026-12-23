use debar_platform::input::InputError;

use crate::xml::bytes::XmlBytes;

const FIRST_PUSH: u64 = 4;
const LATER_PUSHES: u64 = 512;
const FEWEST_BYTES_OF_AN_OPEN_TEXT: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SeenIn {
    Push(u64),
    TheEnd,
}

pub const fn push_of(position: u64) -> u64 {
    match position
        .saturating_sub(FIRST_PUSH)
        .checked_div(LATER_PUSHES)
    {
        Some(push) => push,
        None => 0,
    }
}

const fn end_of_push(push: u64) -> u64 {
    push.saturating_add(1)
        .saturating_mul(LATER_PUSHES)
        .saturating_add(FIRST_PUSH)
}

pub fn text_seen_in(
    bytes: &mut XmlBytes<'_>,
    text_from: u64,
    fault_at: u64,
) -> Result<SeenIn, InputError> {
    let push = push_of(text_from);
    if push_of(fault_at) > push {
        return Ok(SeenIn::Push(push_of(fault_at)));
    }
    let end = end_of_push(push);
    if end.saturating_sub(text_from) >= FEWEST_BYTES_OF_AN_OPEN_TEXT {
        return Ok(SeenIn::Push(push));
    }
    let markup = first_of(bytes, fault_at, |byte| byte == b'<')?;
    Ok(if markup.is_some_and(|markup| markup < end) {
        SeenIn::Push(push)
    } else {
        SeenIn::Push(push.saturating_add(1))
    })
}

pub fn reference_seen_in(
    bytes: &mut XmlBytes<'_>,
    text_from: u64,
    fault_at: u64,
) -> Result<SeenIn, InputError> {
    let in_the_text = text_seen_in(bytes, text_from, fault_at)?;
    let ends = first_of(bytes, fault_at, |byte| byte == b';')?;
    Ok(ends.map_or(SeenIn::TheEnd, |at| {
        in_the_text.max(SeenIn::Push(push_of(at)))
    }))
}

pub fn tag_seen_in(bytes: &mut XmlBytes<'_>, tag_at: u64) -> Result<SeenIn, InputError> {
    let mut quote = None;
    let ends = first_of(bytes, tag_at, |byte| {
        if quote.is_some() {
            quote = quote.filter(|open| byte != *open);
            return false;
        }
        quote = Some(byte).filter(|byte| matches!(byte, b'"' | b'\''));
        byte == b'>'
    })?;
    Ok(ends.map_or(SeenIn::TheEnd, |at| SeenIn::Push(push_of(at))))
}

pub fn aside_seen_in(
    bytes: &mut XmlBytes<'_>,
    aside_at: u64,
    before_its_end: u8,
) -> Result<SeenIn, InputError> {
    let mut last = 0u8;
    let ends = first_of(bytes, aside_at, |byte| {
        let ends = byte == b'>' && last == before_its_end;
        last = byte;
        ends
    })?;
    Ok(ends.map_or(SeenIn::TheEnd, |at| SeenIn::Push(push_of(at))))
}

fn first_of(
    bytes: &mut XmlBytes<'_>,
    from: u64,
    mut wanted: impl FnMut(u8) -> bool,
) -> Result<Option<u64>, InputError> {
    bytes.go_to(from);
    loop {
        let rest = bytes.rest()?;
        if rest.is_empty() {
            return Ok(None);
        }
        let length = rest.len();
        if let Some(at) = rest.iter().position(|byte| wanted(*byte)) {
            bytes.pass(at);
            return Ok(Some(bytes.position()));
        }
        bytes.pass(length);
    }
}
