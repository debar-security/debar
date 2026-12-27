use debar_platform::input::InputError;

use crate::xml::bytes::XmlBytes;

const FIRST_PUSH: u64 = 4;
const LATER_PUSHES: u64 = 512;
const FEWEST_BYTES_OF_AN_OPEN_TEXT: u64 = 300;
const FEWEST_BYTES_OF_OPEN_CHARACTER_DATA: u64 = 302;
const BYTES_THAT_OPEN_CHARACTER_DATA: u64 = 9;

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

impl SeenIn {
    pub const fn push_of_a_document_of(self, length: u64) -> u64 {
        match self {
            Self::Push(push) => push,
            Self::TheEnd if length <= end_of_push(0) => 1,
            Self::TheEnd => push_of(length),
        }
    }
}

pub fn open_text_seen_in(text_from: u64, length: u64) -> Option<u64> {
    let read_while_open = text_from.saturating_add(FEWEST_BYTES_OF_AN_OPEN_TEXT);
    (read_while_open <= length).then(|| push_of(read_while_open.saturating_sub(1)))
}

pub fn text_after_a_tag_seen_in(text_from: u64, text_ends_at: u64, length: u64) -> Option<u64> {
    let ended = (text_ends_at < length).then(|| push_of(text_ends_at));
    open_text_seen_in(text_from, length)
        .into_iter()
        .chain(ended)
        .min()
}

pub const fn open_character_data_seen_in(opens_at: u64) -> u64 {
    push_of(
        opens_at
            .saturating_add(BYTES_THAT_OPEN_CHARACTER_DATA)
            .saturating_add(FEWEST_BYTES_OF_OPEN_CHARACTER_DATA)
            .saturating_sub(1),
    )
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
    bytes.go_to(tag_at);
    let mut push = push_of(tag_at);
    let mut last_tag = LastTag::default();
    loop {
        let position = bytes.position();
        let here = push_of(position);
        if here > push && last_tag.lets_the_first_be_read() {
            return Ok(SeenIn::Push(push));
        }
        push = here;
        let rest = bytes.rest()?;
        if rest.is_empty() {
            return Ok(if last_tag.lets_the_first_be_read() {
                SeenIn::Push(push_of(position.saturating_sub(1)))
            } else {
                SeenIn::TheEnd
            });
        }
        let in_this_push = usize::try_from(end_of_push(push).saturating_sub(position))
            .unwrap_or(usize::MAX)
            .min(rest.len());
        for byte in rest.iter().take(in_this_push) {
            last_tag.read(*byte);
        }
        bytes.pass(in_this_push);
    }
}

#[derive(Default)]
struct LastTag {
    ends: bool,
    quote: Option<u8>,
    an_end_since_the_first: bool,
    an_end_before_it: bool,
}

impl LastTag {
    const fn lets_the_first_be_read(&self) -> bool {
        self.ends || self.an_end_before_it
    }

    fn read(&mut self, byte: u8) {
        if byte == b'<' {
            self.an_end_before_it = self.an_end_since_the_first;
            self.ends = false;
            self.quote = None;
            return;
        }
        self.an_end_since_the_first |= byte == b'>';
        if self.ends {
            return;
        }
        if self.quote.is_some() {
            self.quote = self.quote.filter(|open| byte != *open);
        } else if matches!(byte, b'"' | b'\'') {
            self.quote = Some(byte);
        } else {
            self.ends = byte == b'>';
        }
    }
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
