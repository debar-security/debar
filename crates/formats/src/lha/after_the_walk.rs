use debar_platform::input::{InputError, ObjectBytes};

use crate::lha::headers::{Header, METHOD_AT, METHOD_BYTES, Read, ReadAs, header_at};
use crate::module::ObjectWindow;
use crate::object::Object;

const BYTES_SEARCHED_AT_ONCE: u64 = 4096;
const BYTES_SEARCHED_FOR_A_UNIT: u64 = 8;

pub struct AfterTheWalk {
    pub unread: Option<ObjectWindow>,
    pub next: Option<Header>,
}

pub fn after_the_walk(archive: &Object<'_>, from: u64) -> Result<AfterTheWalk, InputError> {
    let mut a_mark_was_seen = false;
    let mut search = Search::from(from.max(METHOD_AT));
    let next = loop {
        let Some(mark_at) = search.next_mark(archive)? else {
            break None;
        };
        let at = mark_at.saturating_sub(METHOD_AT);
        match header_at(archive, at, ReadAs::TheHeaderMeasuresItself)? {
            Read::Header(header) => break Some((at, header)),
            Read::EndOfTheArchive | Read::Broken => a_mark_was_seen = true,
        }
    };
    let ends_at = next.as_ref().map_or(archive.length(), |(at, _)| *at);
    let passed_over = ObjectWindow {
        offset: from,
        length: ends_at.saturating_sub(from),
    };
    let was_damaged = passed_over.length > 0
        && (a_mark_was_seen || begins_like_a_header(archive, from, next.is_some())?);
    Ok(AfterTheWalk {
        unread: was_damaged.then_some(passed_over),
        next: next.map(|(_, header)| header),
    })
}

fn begins_like_a_header(
    archive: &Object<'_>,
    at: u64,
    another_follows: bool,
) -> Result<bool, InputError> {
    const WITH_THE_MARK: usize = 7;
    let mut start = [0u8; WITH_THE_MARK];
    let present = usize::try_from(archive.length().saturating_sub(at))
        .unwrap_or(usize::MAX)
        .min(WITH_THE_MARK);
    if let Some(present) = start.get_mut(..present) {
        archive.read_at(at, present)?;
    }
    let [size, _, dash, family, _, _, last_dash] = start;
    let alike = [
        dash == b'-',
        matches!(family, b'l' | b'p'),
        last_dash == b'-',
    ]
    .into_iter()
    .filter(|alike| *alike)
    .count();
    Ok(alike >= 2 || (another_follows && size != 0))
}

struct Search {
    next_at: u64,
    piece: Vec<u8>,
    piece_at: u64,
}

impl Search {
    const fn from(at: u64) -> Self {
        Self {
            next_at: at,
            piece: Vec::new(),
            piece_at: at,
        }
    }

    fn next_mark(&mut self, archive: &Object<'_>) -> Result<Option<u64>, InputError> {
        loop {
            let from =
                usize::try_from(self.next_at.saturating_sub(self.piece_at)).unwrap_or(usize::MAX);
            let found = self
                .piece
                .get(from..)
                .unwrap_or_default()
                .windows(METHOD_BYTES)
                .position(is_a_mark)
                .and_then(|place| u64::try_from(place).ok());
            if let Some(place) = found {
                let mark_at = self.next_at.saturating_add(place);
                self.next_at = mark_at.saturating_add(1);
                return Ok(Some(mark_at));
            }
            let held = u64::try_from(self.piece.len()).unwrap_or(0);
            if held > 0 {
                let kept = u64::try_from(METHOD_BYTES).unwrap_or(0).saturating_sub(1);
                self.next_at = self
                    .piece_at
                    .saturating_add(held.saturating_sub(kept))
                    .max(self.next_at);
            }
            let left = archive.length().saturating_sub(self.next_at);
            if left < u64::try_from(METHOD_BYTES).unwrap_or(0) {
                return Ok(None);
            }
            let read = left.min(BYTES_SEARCHED_AT_ONCE);
            archive
                .work()
                .charge_within_the_budget(read.div_ceil(BYTES_SEARCHED_FOR_A_UNIT))?;
            self.piece.resize(usize::try_from(read).unwrap_or(0), 0);
            archive.read_at(self.next_at, &mut self.piece)?;
            self.piece_at = self.next_at;
        }
    }
}

fn is_a_mark(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        [b'-', b'l', b'h' | b'z', _, b'-'] | [b'-', b'p', b'm', _, b'-']
    )
}
