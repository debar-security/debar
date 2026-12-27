mod conversion;
mod entities;
mod input;
mod markup;
mod nodes;
mod parser;
mod subset;
mod uri_reference;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::apple_disk_image::fed_list::entities::Entities;
use crate::apple_disk_image::fed_list::parser::{BYTES_SHOWING_THE_ENCODING, Parser};
use crate::held_bytes::BoundedMemory;
use crate::object::Object;

const BYTES_IN_A_PIECE: usize = 512;
const PIECES_READ_AT_ONCE: usize = 16;
pub const UNITS_FOR_A_BYTE_READ: u64 = 4;

#[derive(Debug)]
pub enum Stopped {
    IllFormed,
    NoRoom,
    Input(InputError),
}

impl From<InputError> for Stopped {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndOfTheReading {
    AtItsEnd,
    IllFormed,
    ForWantOfRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadByTheReference {
    pub starts_with_a_node_behind: u64,
    pub ended: EndOfTheReading,
}

struct FedList<'o> {
    list: Object<'o>,
    ahead: Vec<u8>,
    ahead_from: u64,
    fed: u64,
    is_all_fed: bool,
    parser: Parser,
}

pub fn read_by_the_reference(
    list: &Object<'_>,
    memory: &BoundedMemory,
) -> Result<ReadByTheReference, InputError> {
    let mut first = [0u8; BYTES_SHOWING_THE_ENCODING];
    let length = usize::try_from(list.length()).unwrap_or(usize::MAX);
    let shown = if length < BYTES_SHOWING_THE_ENCODING {
        &[][..]
    } else {
        list.read_at(0, &mut first)?;
        &first[..]
    };
    let entities = Entities::none(list.work().clone(), memory.clone());
    let (parser, failed) = Parser::started_with(shown, entities);
    let mut fed = FedList {
        list: list.clone(),
        ahead: Vec::new(),
        ahead_from: 0,
        fed: u64::try_from(shown.len()).unwrap_or(u64::MAX),
        is_all_fed: false,
        parser,
    };
    let ended = match failed.map_or_else(|| fed.read_all(), Err) {
        Ok(()) => EndOfTheReading::AtItsEnd,
        Err(Stopped::IllFormed) => EndOfTheReading::IllFormed,
        Err(Stopped::NoRoom) => EndOfTheReading::ForWantOfRoom,
        Err(Stopped::Input(error)) => return Err(error),
    };
    let read = fed.parser.nodes.read();
    let without_a_node = read.a_start_is_the_last && ended != EndOfTheReading::AtItsEnd;
    Ok(ReadByTheReference {
        starts_with_a_node_behind: read.starts.saturating_sub(u64::from(without_a_node)),
        ended,
    })
}

impl FedList<'_> {
    fn read_all(&mut self) -> Result<(), Stopped> {
        while self.parser.nodes.open() == 0 && !self.is_all_fed {
            self.feed()?;
        }
        if !self.read_one()? {
            return Err(Stopped::IllFormed);
        }
        loop {
            let open_before = self.parser.nodes.open();
            while self.parser.nodes.wants_more_before_the_next(open_before)
                && !self.parser.has_ended()
            {
                self.feed()?;
            }
            if !self.read_one()? {
                return if self.is_all_fed {
                    Ok(())
                } else {
                    self.parser.ends()
                };
            }
        }
    }

    fn read_one(&mut self) -> Result<bool, Stopped> {
        if !self.parser.nodes.read_one() {
            return Ok(false);
        }
        while !self.is_all_fed && self.parser.nodes.wants_more_to_end_a_text() {
            self.feed()?;
        }
        self.parser.nodes.one_was_read();
        Ok(true)
    }

    fn feed(&mut self) -> Result<(), Stopped> {
        self.parser.entities.an_element_started = false;
        while !self.parser.entities.an_element_started {
            let left = self.list.length().saturating_sub(self.fed);
            let length = usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(BYTES_IN_A_PIECE);
            let piece = self.piece(length)?;
            self.parser
                .is_fed(piece.get(..length).unwrap_or_default())?;
            if length < BYTES_IN_A_PIECE {
                self.is_all_fed = length == 0;
                break;
            }
        }
        if self.is_all_fed {
            self.parser.ends()?;
        }
        Ok(())
    }

    fn piece(&mut self, length: usize) -> Result<[u8; BYTES_IN_A_PIECE], InputError> {
        let mut piece = [0u8; BYTES_IN_A_PIECE];
        let behind = self
            .ahead_from
            .saturating_add(u64::try_from(self.ahead.len()).unwrap_or(u64::MAX));
        if self.fed >= behind {
            let left = self.list.length().saturating_sub(self.fed);
            let most = BYTES_IN_A_PIECE.saturating_mul(PIECES_READ_AT_ONCE);
            let wanted = usize::try_from(left).unwrap_or(usize::MAX).min(most);
            self.ahead.resize(wanted, 0);
            self.list.read_at(self.fed, &mut self.ahead)?;
            self.ahead_from = self.fed;
        }
        let from = usize::try_from(self.fed.saturating_sub(self.ahead_from)).unwrap_or(usize::MAX);
        let held = self.ahead.iter().skip(from).take(length);
        for (into, byte) in piece.iter_mut().zip(held) {
            *into = *byte;
        }
        self.fed = self
            .fed
            .saturating_add(u64::try_from(length).unwrap_or(u64::MAX));
        Ok(piece)
    }
}

#[cfg(test)]
mod tests;
