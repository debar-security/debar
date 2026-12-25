use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, write_within};
use crate::held_bytes::BoundedMemory;
use crate::made_again::{MadeAgain, MadeFromPlaces, Making, Places, Start};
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
        if !stream.next_piece(&mut fresh)? {
            return Ok(length);
        }
        length = length.saturating_add(fresh.len().length_as_offset());
        write_within(production, &fresh, most_written)?;
    }
}

pub fn made_again_from_places<'o>(
    raw: &Object<'o>,
    piece: PieceLength,
    memory: &BoundedMemory,
) -> Result<Option<MadeAgain<TextForm<'o>>>, InputError> {
    let mut stream = Stream {
        read_again: true,
        ..Stream::new(raw.clone(), piece)
    };
    let mut places = Places::within(memory);
    let mut length = 0u64;
    let mut made = Vec::with_capacity(RAW_READ_BYTES);
    loop {
        if places.wants_one_at(stream.read, 0) {
            let place = TextPlace {
                read: stream.read,
                raw_into_the_piece: stream.normaliser.raw_into_the_piece,
                space_written: stream.normaliser.space_written,
                made_before_it: length,
            };
            if !places.the_first_fits(stream.read, place, 0) {
                return Ok(None);
            }
        }
        made.clear();
        if !stream.next_piece(&mut made)? {
            break;
        }
        length = length.saturating_add(made.len().length_as_offset());
    }
    Ok(Some(MadeAgain::new(TextForm {
        raw: raw.clone(),
        piece,
        length,
        places,
    })))
}

struct TextPlace {
    read: u64,
    raw_into_the_piece: u64,
    space_written: bool,
    made_before_it: u64,
}

pub struct TextForm<'o> {
    raw: Object<'o>,
    piece: PieceLength,
    length: u64,
    places: Places<TextPlace>,
}

impl<'o> MadeFromPlaces for TextForm<'o> {
    type Making = Stream<'o>;

    fn length(&self) -> u64 {
        self.length
    }

    fn start_for(&self, offset: u64) -> Option<Start> {
        let place = self
            .places
            .last_made_up_to(offset, |place| place.made_before_it)?;
        Some(Start {
            place,
            made_before_it: self.places.place(place)?.made_before_it,
        })
    }

    fn making_from(&self, place: usize) -> Option<Stream<'o>> {
        let place = self.places.place(place)?;
        let mut stream = Stream::new(self.raw.clone(), self.piece);
        stream.read_again = true;
        stream.read = place.read;
        stream.normaliser.raw_into_the_piece = place.raw_into_the_piece;
        stream.normaliser.space_written = place.space_written;
        Some(stream)
    }

    fn most_state_bytes(&self) -> u64 {
        RAW_READ_BYTES.saturating_mul(3).length_as_offset()
    }
}

impl Making for Stream<'_> {
    fn next_piece(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let made_before = into.len();
        while into.len() == made_before {
            if !self.read_a_buffer(into)? {
                return Ok(false);
            }
        }
        Ok(true)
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

pub struct Stream<'o> {
    raw: Object<'o>,
    read_again: bool,
    normaliser: Normaliser,
    read: u64,
    buffer: Vec<u8>,
}

impl<'o> Stream<'o> {
    fn new(raw: Object<'o>, piece: PieceLength) -> Self {
        Self {
            raw,
            read_again: false,
            normaliser: Normaliser::new(piece),
            read: 0,
            buffer: Vec::new(),
        }
    }

    fn read_a_buffer(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let left = self.raw.length().saturating_sub(self.read);
        if left == 0 {
            return Ok(false);
        }
        let take = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(RAW_READ_BYTES);
        self.buffer.resize(take, 0);
        if self.read_again {
            self.raw.read_again_at(self.read, &mut self.buffer)?;
        } else {
            self.raw.read_at(self.read, &mut self.buffer)?;
        }
        self.read = self.read.saturating_add(take.length_as_offset());
        self.raw
            .work()
            .charge_setup_within_the_budget(SetupWork::TextNormalised {
                bytes: take.length_as_offset(),
            })?;
        self.normaliser.normalise(&self.buffer, into);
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

    #[test]
    fn a_text_made_again_from_any_place_is_the_text_one_pass_makes() {
        let mixed: Vec<u8> = (0..700_000u32)
            .map(|index| {
                index
                    .wrapping_mul(index)
                    .wrapping_mul(0x9e37_79b9)
                    .to_be_bytes()[0]
            })
            .collect();
        for (raw, piece) in [
            (Vec::new(), 10),
            (
                b"word  WORDS\r\n\t".repeat(40_000),
                PIECE_OF_THE_PINNED_DATABASES,
            ),
            (b" ".repeat(500_000), PIECE_OF_THE_PINNED_DATABASES),
            (b" ".repeat(500_000), 7),
            (b"\x80".repeat(500_000), PIECE_OF_THE_PINNED_DATABASES),
            (mixed.clone(), 65_537),
            (mixed, 100),
        ] {
            let whole = normalised(&raw, piece);
            let object = Object::held(raw, debar_matching::WorkMeter::unlimited());
            let piece = PieceLength::of_raw_bytes(piece).unwrap();
            let text = made_again_from_places(&object, piece, &BoundedMemory::bounded_by(None))
                .unwrap()
                .unwrap();
            assert_eq!(text.length(), ObjectBytes::length(whole.as_slice()));
            for wanted in [1, 5_000, 150_000, whole.len()] {
                let mut end = whole.len();
                while end > 0 {
                    let start = end.saturating_sub(wanted);
                    let mut bytes = vec![0; end - start];
                    text.read_at(u64::try_from(start).unwrap(), &mut bytes)
                        .unwrap();
                    assert!(bytes == whole[start..end], "{start}..{end}");
                    end = start.min(end.saturating_sub(whole.len() / 30));
                }
            }
        }
    }

    #[test]
    fn a_text_whose_places_do_not_fit_is_refused() {
        let object = Object::held(
            b"words ".repeat(100_000),
            debar_matching::WorkMeter::unlimited(),
        );
        let piece = PieceLength::of_raw_bytes(PIECE_OF_THE_PINNED_DATABASES).unwrap();
        let within = |most| {
            let memory = BoundedMemory::bounded_by(Some(most));
            let text = made_again_from_places(&object, piece, &memory).unwrap();
            let held = memory.held();
            drop(text);
            (held, memory.held())
        };
        let (held, held_after) = within(u64::MAX);
        assert_eq!(held_after, 0);
        let (held_within_less, held_after) = within(held);
        assert!(held_within_less > 0 && held_within_less <= held);
        assert_eq!(held_after, 0);
        assert_eq!(within(10), (0, 0));
    }

    #[test]
    fn making_a_text_again_is_charged_for_every_byte_it_reads() {
        const LENGTH: usize = 600_000;
        let work = debar_matching::WorkMeter::unlimited();
        let object = Object::held(b"\x01".repeat(LENGTH), work.clone());
        let piece = PieceLength::of_raw_bytes(PIECE_OF_THE_PINNED_DATABASES).unwrap();
        made_again_from_places(&object, piece, &BoundedMemory::bounded_by(None))
            .unwrap()
            .unwrap();
        assert!(work.spent() >= u64::try_from(LENGTH / 2).unwrap());
    }
}
