use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::module::ModuleError;
use crate::object::Object;

const RAW_READ_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteAction {
    Kept,
    Lowercased,
    Whitespace,
    Dropped,
}

const fn action_for(byte: u8) -> ByteAction {
    match byte {
        0x09..=0x0d | b' ' => ByteAction::Whitespace,
        b'A'..=b'Z' => ByteAction::Lowercased,
        0x21..=0x7f => ByteAction::Kept,
        0x00..=0x08 | 0x0e..=0x1f | 0x80..=0xff => ByteAction::Dropped,
    }
}

const LOWERCASE_OFFSET: u8 = b'a' - b'A';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PieceLength(u64);

impl PieceLength {
    #[must_use]
    pub fn of_raw_bytes(length: u64) -> Option<Self> {
        (length > 0).then_some(Self(length))
    }
}

static ACTIONS: [ByteAction; 256] = {
    let mut actions = [ByteAction::Dropped; 256];
    let mut rest = actions.as_mut_slice();
    let mut byte = 0u8;
    while let Some((action, after)) = rest.split_first_mut() {
        *action = action_for(byte);
        byte = byte.wrapping_add(1);
        rest = after;
    }
    actions
};

struct Normaliser {
    piece: PieceLength,
    raw_into_the_piece: u64,
    space_written: bool,
}

impl Normaliser {
    fn new(piece: PieceLength) -> Self {
        Self {
            piece,
            raw_into_the_piece: 0,
            space_written: false,
        }
    }

    fn normalise(&mut self, raw: &[u8], into: &mut Vec<u8>) {
        for &byte in raw {
            if self.raw_into_the_piece == self.piece.0 {
                self.raw_into_the_piece = 0;
                self.space_written = false;
            }
            self.raw_into_the_piece = self.raw_into_the_piece.saturating_add(1);
            match ACTIONS
                .get(usize::from(byte))
                .copied()
                .unwrap_or(ByteAction::Dropped)
            {
                ByteAction::Whitespace => {
                    if !self.space_written {
                        into.push(b' ');
                    }
                    self.space_written = true;
                }
                ByteAction::Lowercased => {
                    self.space_written = false;
                    into.push(byte.saturating_add(LOWERCASE_OFFSET));
                }
                ByteAction::Kept => {
                    self.space_written = false;
                    into.push(byte);
                }
                ByteAction::Dropped => {}
            }
        }
    }
}

pub fn normalise(
    raw: &Object<'_>,
    piece: PieceLength,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<u64, ModuleError> {
    let mut stream = Stream::new(raw.clone(), piece);
    let mut length = 0u64;
    let mut fresh = Vec::with_capacity(RAW_READ_BYTES);
    loop {
        fresh.clear();
        if !stream.next_bytes(&mut fresh)? {
            return Ok(length);
        }
        length = length.saturating_add(fresh.len().length_as_offset());
        write_within(production, &fresh, most_written)?;
    }
}

trait AsOffset {
    fn length_as_offset(self) -> u64;
}

impl AsOffset for usize {
    fn length_as_offset(self) -> u64 {
        u64::try_from(self).unwrap_or(u64::MAX)
    }
}

struct Stream<'o> {
    raw: Object<'o>,
    normaliser: Normaliser,
    read: u64,
    buffer: Vec<u8>,
}

impl<'o> Stream<'o> {
    fn new(raw: Object<'o>, piece: PieceLength) -> Self {
        Self {
            raw,
            normaliser: Normaliser::new(piece),
            read: 0,
            buffer: Vec::new(),
        }
    }

    fn next_bytes(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        while into.is_empty() {
            let left = self.raw.length().saturating_sub(self.read);
            if left == 0 {
                return Ok(false);
            }
            let take = usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(RAW_READ_BYTES);
            self.buffer.resize(take, 0);
            self.raw.read_at(self.read, &mut self.buffer)?;
            self.read = self.read.saturating_add(take.length_as_offset());
            self.raw
                .work()
                .charge_setup_within_the_budget(SetupWork::TextNormalised {
                    bytes: take.length_as_offset(),
                })?;
            self.normaliser.normalise(&self.buffer, into);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::byte_store::{ProducedInMemory, Production};

    const PIECE_OF_THE_PINNED_DATABASES: u64 = 132_132;

    fn normalised(raw: &[u8], piece: u64) -> Vec<u8> {
        let object = Object::held(raw.to_vec(), debar_matching::WorkMeter::unlimited());
        let piece = PieceLength::of_raw_bytes(piece).unwrap();
        let mut production = ProducedInMemory::default();
        normalise(&object, piece, &mut production, u64::MAX).unwrap();
        production.bytes
    }

    #[test]
    fn letters_are_lowercased_whitespace_runs_become_one_space_and_other_bytes_are_dropped() {
        let raw = b"  \x1b\x80 Hello\x08World \x80 \t END\n";
        assert_eq!(
            normalised(raw, PIECE_OF_THE_PINNED_DATABASES),
            b" helloworld end "
        );
    }

    #[test]
    fn text_past_the_room_is_measured_whole_and_written_only_up_to_it() {
        const ROOM: u64 = 1000;
        let raw = b"word ".repeat(1000);
        let object = Object::held(raw.clone(), debar_matching::WorkMeter::unlimited());
        let piece = PieceLength::of_raw_bytes(PIECE_OF_THE_PINNED_DATABASES).unwrap();
        let mut production = ProducedInMemory::default();

        let length = normalise(&object, piece, &mut production, ROOM).unwrap();

        assert_eq!(
            length,
            u64::try_from(normalised(&raw, PIECE_OF_THE_PINNED_DATABASES).len()).unwrap()
        );
        assert_eq!(production.length(), ROOM);
    }

    #[test]
    fn every_byte_normalised_is_charged_whether_it_is_written_or_not() {
        const BYTES_FOR_A_UNIT_AT_MOST: u64 = 2;
        for raw in [b"a", b" ", b"\x80"] {
            let work = debar_matching::WorkMeter::allowing(u64::from(u32::MAX));
            let raw = raw.repeat(3 * RAW_READ_BYTES);
            let bytes = raw.len().length_as_offset();
            let object = Object::held(raw, work.clone());
            let piece = PieceLength::of_raw_bytes(PIECE_OF_THE_PINNED_DATABASES).unwrap();

            normalise(&object, piece, &mut ProducedInMemory::default(), u64::MAX).unwrap();

            assert!(
                work.spent() >= bytes / BYTES_FOR_A_UNIT_AT_MOST,
                "{} units charged to normalise {bytes} bytes",
                work.spent()
            );
        }
    }

    #[test]
    fn delete_is_kept() {
        assert_eq!(
            normalised(b"ab\x7fcd ef", PIECE_OF_THE_PINNED_DATABASES),
            b"ab\x7fcd ef"
        );
    }

    #[test]
    fn a_whitespace_run_across_a_piece_boundary_gives_two_spaces() {
        let raw = [vec![b'x'; 132_131], b"  y".to_vec()].concat();
        let text = normalised(&raw, PIECE_OF_THE_PINNED_DATABASES);
        assert_eq!(text.get(132_130..).unwrap(), b"x  y");
    }

    #[test]
    fn a_whitespace_run_ending_before_a_piece_boundary_gives_one_space() {
        let raw = [vec![b'x'; 132_130], b"  y".to_vec()].concat();
        let text = normalised(&raw, PIECE_OF_THE_PINNED_DATABASES);
        assert_eq!(text.get(132_129..).unwrap(), b"x y");
    }
}
