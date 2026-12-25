use std::cell::RefCell;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, ChargedRoom, GrowingRoom};
use crate::mail::content_left::{ContentLeft, Decoding, Resumed};
use crate::object::{Object, ReadBesideIt, Regenerable};

const BYTES_BETWEEN_PLACES: u64 = 32 * 1024;
const READERS_GOING_ON_IN_TURN: usize = 2;
const TEXTS_READ_WHOLE_TAKE_ONE_PART_IN: u64 = 4;

struct Place {
    resumed: Resumed,
    decoded_before_it: u64,
}

pub struct DecodedLast {
    memory: BoundedMemory,
    latest_first: RefCell<Vec<Stretch>>,
    _room_of_the_pieces: ChargedRoom,
}

struct Stretch {
    content: ContentLeft,
    starts: u64,
    bytes: Vec<u8>,
    room_of_a_whole_text: Option<ChargedRoom>,
}

#[derive(Clone)]
pub struct DecodedText<'o> {
    object: Object<'o>,
    content: ContentLeft,
    length: u64,
    places: Rc<Places>,
    last: Rc<DecodedLast>,
}

struct Places {
    noted: Vec<Place>,
    _room: GrowingRoom,
}

impl DecodedLast {
    pub fn within(memory: &BoundedMemory) -> Option<Rc<Self>> {
        let readers = u64::try_from(READERS_GOING_ON_IN_TURN).unwrap_or(u64::MAX);
        let room = memory.room_for(
            BYTES_BETWEEN_PLACES
                .saturating_mul(readers)
                .saturating_mul(2),
        )?;
        Some(Rc::new(Self {
            memory: memory.clone(),
            latest_first: RefCell::default(),
            _room_of_the_pieces: room,
        }))
    }

    fn room_for_the_whole_of(&self, length: u64) -> Option<ChargedRoom> {
        let share = self
            .memory
            .most()
            .map_or(u64::MAX, |most| most / TEXTS_READ_WHOLE_TAKE_ONE_PART_IN);
        let no_other_is_whole = !self
            .latest_first
            .borrow()
            .iter()
            .any(|stretch| stretch.room_of_a_whole_text.is_some());
        (length <= share && no_other_is_whole)
            .then(|| self.memory.room_for(length))
            .flatten()
    }

    fn make_room_for_one_that_starts_at(&self, offset: u64, content: &ContentLeft) {
        let mut held = self.latest_first.borrow_mut();
        if held.len() < READERS_GOING_ON_IN_TURN {
            return;
        }
        let its_reader_goes_on = held
            .iter()
            .position(|stretch| stretch.ends_at(offset, content));
        if let Some(at) = its_reader_goes_on.or_else(|| held.len().checked_sub(1)) {
            held.remove(at);
        }
    }

    fn copied_from(
        &self,
        text: &DecodedText<'_>,
        offset: u64,
        into: &mut [u8],
    ) -> Result<usize, InputError> {
        let held = self
            .latest_first
            .borrow()
            .iter()
            .position(|stretch| stretch.holds(&text.content, offset));
        let stretch = if let Some(held) = held {
            self.latest_first.borrow_mut().remove(held)
        } else {
            self.make_room_for_one_that_starts_at(offset, &text.content);
            text.stretch_at(offset)?
        };
        let copied = stretch.copied_to(offset, into);
        self.latest_first.borrow_mut().insert(0, stretch);
        Ok(copied)
    }
}

impl Stretch {
    fn ends_at(&self, offset: u64, content: &ContentLeft) -> bool {
        let ends = self
            .starts
            .saturating_add(ObjectBytes::length(self.bytes.as_slice()));
        self.content == *content && ends == offset
    }

    fn holds(&self, content: &ContentLeft, offset: u64) -> bool {
        self.content == *content
            && offset
                .checked_sub(self.starts)
                .is_some_and(|ahead| ahead < ObjectBytes::length(self.bytes.as_slice()))
    }

    fn copied_to(&self, offset: u64, into: &mut [u8]) -> usize {
        let skipped = usize::try_from(offset.saturating_sub(self.starts)).unwrap_or(usize::MAX);
        let ahead = self.bytes.get(skipped..).unwrap_or_default();
        let copied = ahead.len().min(into.len());
        if let (Some(to), Some(from)) = (into.get_mut(..copied), ahead.get(..copied)) {
            to.copy_from_slice(from);
        }
        copied
    }
}

impl<'o> DecodedText<'o> {
    pub fn of(
        object: &Object<'o>,
        content: ContentLeft,
        last: &Rc<DecodedLast>,
    ) -> Result<Option<Self>, InputError> {
        let mut room = last.memory.growing_room();
        let mut places: Vec<Place> = Vec::new();
        let mut length = 0u64;
        let mut decoding = Decoding::of(object, &content);
        let mut piece = Vec::new();
        loop {
            let here = decoding.place();
            let far_enough = places
                .last()
                .is_none_or(|last| here >= last.resumed.from.saturating_add(BYTES_BETWEEN_PLACES));
            if far_enough {
                let place = Place {
                    resumed: decoding.resumed(),
                    decoded_before_it: length,
                };
                let held = size_of::<Place>().saturating_add(place.resumed.unfinished_escape.len());
                if !room.grown_by(u64::try_from(held).unwrap_or(u64::MAX)) {
                    return Ok(None);
                }
                places.push(place);
            }
            piece.clear();
            if !decoding.next_line(&mut piece)? {
                break;
            }
            length = length.saturating_add(ObjectBytes::length(piece.as_slice()));
        }
        Ok(Some(Self {
            object: object.clone(),
            content,
            length,
            places: Rc::new(Places {
                noted: places,
                _room: room,
            }),
            last: Rc::clone(last),
        }))
    }

    fn stretch_at(&self, offset: u64) -> Result<Stretch, InputError> {
        if let Some(room) = self.last.room_for_the_whole_of(self.length) {
            let whole = usize::try_from(self.length).unwrap_or(usize::MAX);
            let mut bytes = Vec::with_capacity(whole);
            let mut decoding = Decoding::of(&self.object, &self.content);
            while decoding.next_line(&mut bytes)? {}
            return Ok(Stretch {
                content: self.content,
                starts: 0,
                bytes,
                room_of_a_whole_text: Some(room),
            });
        }
        let after = self
            .places
            .noted
            .partition_point(|place| place.decoded_before_it <= offset);
        let next = self.places.noted.get(after).map(|next| next.resumed.from);
        let mut bytes = Vec::new();
        let mut starts = 0;
        if let Some(here) = after
            .checked_sub(1)
            .and_then(|place| self.places.noted.get(place))
        {
            starts = here.decoded_before_it;
            let mut decoding =
                Decoding::resumed_at(&self.object, &self.content, here.resumed.clone())
                    .likely_done_at(next.unwrap_or(self.content.to));
            while next.is_none_or(|next| decoding.place() < next)
                && decoding.next_line(&mut bytes)?
            {}
        }
        Ok(Stretch {
            content: self.content,
            starts,
            bytes,
            room_of_a_whole_text: None,
        })
    }
}

impl ObjectBytes for DecodedText<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let beyond = InputError::BeyondTheEnd {
            offset,
            wanted: ObjectBytes::length(&*into),
            length: self.length,
        };
        if offset
            .checked_add(ObjectBytes::length(&*into))
            .is_none_or(|end| end > self.length)
        {
            return Err(beyond);
        }
        let mut rest = into;
        let mut offset = offset;
        while !rest.is_empty() {
            let copied = self.last.copied_from(self, offset, rest)?;
            if copied == 0 {
                return Err(beyond);
            }
            rest = rest.get_mut(copied..).unwrap_or_default();
            offset = offset.saturating_add(u64::try_from(copied).unwrap_or(u64::MAX));
        }
        Ok(())
    }
}

impl Regenerable for DecodedText<'_> {
    fn release_reading_state(&self) {
        self.last
            .latest_first
            .borrow_mut()
            .retain(|stretch| stretch.content != self.content);
    }

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn is_read_beside_it(&self) -> ReadBesideIt {
        self.content.read_beside_it
    }
}

pub struct WrittenText<'o> {
    object: Object<'o>,
    content: ContentLeft,
}

impl<'o> WrittenText<'o> {
    pub fn of(object: &Object<'o>, content: ContentLeft) -> Self {
        Self {
            object: object.clone(),
            content,
        }
    }
}

impl ObjectBytes for WrittenText<'_> {
    fn length(&self) -> u64 {
        self.content.to.saturating_sub(self.content.from)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        if offset
            .checked_add(ObjectBytes::length(&*into))
            .is_none_or(|end| end > self.length())
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted: ObjectBytes::length(&*into),
                length: self.length(),
            });
        }
        self.object
            .read_again_at(self.content.from.saturating_add(offset), into)
    }
}

impl Regenerable for WrittenText<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn is_read_beside_it(&self) -> ReadBesideIt {
        self.content.read_beside_it
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::mail::content_left::{Decoded, decoded_in_memory};
    use crate::object::ReadingCharged;

    const EVERY_DECODING: [Decoded; 6] = [
        Decoded::QuotedPrintable,
        Decoded::Base64,
        Decoded::Base64StartedAgainAfterPadding,
        Decoded::Base64WithPaddingPassedOver,
        Decoded::Uuencoded,
        Decoded::YEnc,
    ];

    fn content_of(text: &[u8], decoded: Decoded) -> ContentLeft {
        ContentLeft {
            from: 0,
            to: ObjectBytes::length(text),
            decoded,
            is_a_message: false,
            read_beside_it: ReadBesideIt::Nothing,
        }
    }

    #[test]
    fn a_text_read_from_any_place_gives_what_decoding_it_whole_gives() {
        const ROOM_FOR_PIECES_ALONE: u64 = 400 * 1024;
        let long_lines_whose_cut_leaves_an_escape_open =
            format!("{}=4", "w".repeat(997)).repeat(200) + "1";
        let blanks_behind_every_escape = format!("{}=  \t", "w".repeat(995)).repeat(200);
        for text in [
            String::new(),
            "words".to_owned(),
            "=61b=\nwords=20 \n".repeat(20_000),
            "w=\r".repeat(100_000),
            "w=\r\r\n".repeat(60_000),
            "=41".repeat(80_000),
            "QUJDR\nEVGRw==QUI=".repeat(20_000),
            "#0V%T\n".repeat(50_000),
            format!("{}\n", "a=j".repeat(700)).repeat(150),
            long_lines_whose_cut_leaves_an_escape_open,
            blanks_behind_every_escape,
        ] {
            for decoded in EVERY_DECODING {
                for most in [None, Some(ROOM_FOR_PIECES_ALONE)] {
                    assert_read_as_decoded_whole(&text, decoded, most);
                }
            }
        }
    }

    fn assert_read_as_decoded_whole(text: &str, decoded: Decoded, most: Option<u64>) {
        let object = Object::held(text.as_bytes().to_vec(), WorkMeter::unlimited());
        let content = content_of(text.as_bytes(), decoded);
        let whole = decoded_in_memory(&object, &content).unwrap();
        let memory = BoundedMemory::bounded_by(most);
        let last = DecodedLast::within(&memory).unwrap();
        let read = DecodedText::of(&object, content, &last).unwrap().unwrap();
        assert_eq!(read.length(), ObjectBytes::length(whole.as_slice()));
        for wanted in [1, 4096, 200_000] {
            let mut end = whole.len();
            while end > 0 {
                let start = end.saturating_sub(wanted);
                let mut bytes = vec![0; end.saturating_sub(start)];
                read.read_at(u64::try_from(start).unwrap(), &mut bytes)
                    .unwrap();
                assert!(bytes == whole[start..end], "{decoded:?}, {start}..{end}");
                end = start.min(end.saturating_sub(whole.len() / 50));
            }
        }
        let mut beyond = vec![0; whole.len().saturating_add(1)];
        assert!(read.read_at(0, &mut beyond).is_err());
    }

    #[test]
    fn a_text_whose_places_do_not_fit_is_refused() {
        let text = "words\n".repeat(100_000);
        let object = Object::held(text.clone().into_bytes(), WorkMeter::unlimited());
        let read_within = |most| {
            let memory = BoundedMemory::bounded_by(Some(most));
            let content = content_of(text.as_bytes(), Decoded::QuotedPrintable);
            let read = DecodedLast::within(&memory)
                .and_then(|last| DecodedText::of(&object, content, &last).unwrap());
            let held = memory.held();
            drop(read);
            (held, memory.held())
        };
        let (held, held_after) = read_within(u64::MAX);
        assert!(held > 2 * BYTES_BETWEEN_PLACES);
        assert_eq!(held_after, 0);
        assert_eq!(read_within(held), (held, 0));
        assert_eq!(read_within(held - 1), (0, 0));
        assert_eq!(read_within(0), (0, 0));
    }

    #[test]
    fn texts_share_the_room_of_the_ones_read_last() {
        const TEXTS: u64 = 1_000;
        let text = "words\n".repeat(10_000);
        let object = Object::held(text.repeat(2).into_bytes(), WorkMeter::unlimited());
        let memory = BoundedMemory::bounded_by(Some(4 * 1024 * 1024));
        let last = DecodedLast::within(&memory).unwrap();
        let before = memory.held();
        let texts: Vec<_> = (0..TEXTS)
            .map(|from| {
                let content = ContentLeft {
                    from,
                    ..content_of(text.as_bytes(), Decoded::QuotedPrintable)
                };
                DecodedText::of(&object, content, &last).unwrap().unwrap()
            })
            .collect();
        let waiting = memory.held() - before;
        assert!(waiting < TEXTS * 1024, "{waiting}");
        for text in &texts {
            text.read_at(0, &mut [0; 16]).unwrap();
            assert!(memory.held() <= before + waiting + texts[0].length());
        }
        for text in &texts {
            text.release_reading_state();
        }
        assert_eq!(memory.held(), before + waiting);
    }

    #[test]
    fn two_readers_taking_turns_decode_no_more_than_each_alone() {
        const ROOM_FOR_PIECES_ALONE: u64 = 400 * 1024;
        const READ_AT_ONCE: usize = 100;
        const APART: u64 = 5 * BYTES_BETWEEN_PLACES;
        let text = "words\n".repeat(200_000);
        let work_of_reading_from = |starts: &[u64]| {
            let object = Object::held(text.clone().into_bytes(), WorkMeter::unlimited());
            let memory = BoundedMemory::bounded_by(Some(ROOM_FOR_PIECES_ALONE));
            let last = DecodedLast::within(&memory).unwrap();
            let content = content_of(text.as_bytes(), Decoded::QuotedPrintable);
            let read = DecodedText::of(&object, content, &last).unwrap().unwrap();
            let before = object.work().spent();
            for read_up_to in (0..APART).step_by(READ_AT_ONCE) {
                for start in starts {
                    read.read_at(start + read_up_to, &mut [0; READ_AT_ONCE])
                        .unwrap();
                }
            }
            object.work().spent() - before
        };
        let alone = work_of_reading_from(&[0]) + work_of_reading_from(&[APART]);
        let in_turn = work_of_reading_from(&[0, APART]);
        assert!(alone > 0);
        assert!(in_turn <= alone, "{in_turn} {alone}");
    }

    #[test]
    fn a_text_decoded_within_texts_costs_no_more_at_a_deeper_level_than_at_the_one_above() {
        const ROOM_FOR_PIECES_ALONE: u64 = 400 * 1024;
        const LEVELS: usize = 8;
        let text = "words\n".repeat(100_000);
        let length = ObjectBytes::length(text.as_bytes());
        let work = WorkMeter::unlimited();
        let mut object = Object::held(text.clone().into_bytes(), work.clone());
        let mut spent = Vec::new();
        for _ in 0..LEVELS {
            let memory = BoundedMemory::bounded_by(Some(ROOM_FOR_PIECES_ALONE));
            let last = DecodedLast::within(&memory).unwrap();
            let content = content_of(text.as_bytes(), Decoded::QuotedPrintable);
            let read = DecodedText::of(&object, content, &last).unwrap().unwrap();
            assert_eq!(read.length(), length);
            let charged = ReadingCharged::within(&memory, 0).unwrap();
            object = Object::regenerable(Box::new(read), work.clone(), charged);
            let before = work.spent();
            let mut bytes = [0; 4096];
            for offset in (0..length - 4096).step_by(4096) {
                object.read_again_at(offset, &mut bytes).unwrap();
            }
            spent.push(work.spent() - before);
        }
        let more: Vec<u64> = spent.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert!(more[LEVELS - 2] < more[0] * 3 / 2, "{spent:?}");
    }
}
