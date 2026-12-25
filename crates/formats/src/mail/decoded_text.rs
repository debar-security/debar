use std::cell::RefCell;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, ChargedRoom, GrowingRoom};
use crate::mail::content_left::{ContentLeft, Decoding, MailInIt, Resumed};
use crate::object::{Object, Regenerable};

const BYTES_BETWEEN_PLACES: u64 = 64 * 1024;

struct Place {
    resumed: Resumed,
    decoded_before_it: u64,
}

struct PieceRead {
    place: usize,
    bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct DecodedText<'o> {
    object: Object<'o>,
    content: ContentLeft,
    length: u64,
    known: Rc<Known>,
}

struct Known {
    places: Vec<Place>,
    piece_read_last: RefCell<Option<PieceRead>>,
    _room_of_the_places: GrowingRoom,
    _room_of_a_piece: ChargedRoom,
}

impl<'o> DecodedText<'o> {
    pub fn of(
        object: &Object<'o>,
        content: ContentLeft,
        memory: &BoundedMemory,
    ) -> Result<Option<Self>, InputError> {
        let mut room = memory.growing_room();
        let Some(room_of_a_piece) = memory.room_for(BYTES_BETWEEN_PLACES.saturating_mul(2)) else {
            return Ok(None);
        };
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
            known: Rc::new(Known {
                places,
                piece_read_last: RefCell::default(),
                _room_of_the_places: room,
                _room_of_a_piece: room_of_a_piece,
            }),
        }))
    }
}

impl Known {
    fn with_the_piece_at<T>(
        &self,
        text: &DecodedText<'_>,
        place: usize,
        read: impl FnOnce(&[u8]) -> T,
    ) -> Result<T, InputError> {
        let mut last = self.piece_read_last.borrow_mut();
        let mut piece = last.take().unwrap_or_else(|| PieceRead {
            place: usize::MAX,
            bytes: Vec::new(),
        });
        if piece.place != place {
            piece.place = place;
            piece.bytes.clear();
            if let Some(here) = self.places.get(place) {
                let next = place
                    .checked_add(1)
                    .and_then(|next| self.places.get(next))
                    .map(|next| next.resumed.from);
                let mut decoding =
                    Decoding::resumed_at(&text.object, &text.content, here.resumed.clone());
                while next.is_none_or(|next| decoding.place() < next)
                    && decoding.next_line(&mut piece.bytes)?
                {}
            }
        }
        Ok(read(&last.insert(piece).bytes))
    }

    fn place_of(&self, offset: u64) -> usize {
        self.places
            .partition_point(|place| place.decoded_before_it <= offset)
            .saturating_sub(1)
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
        let mut place = self.known.place_of(offset);
        while !rest.is_empty() {
            let Some(here) = self.known.places.get(place) else {
                return Err(beyond);
            };
            let skipped = usize::try_from(offset.saturating_sub(here.decoded_before_it))
                .unwrap_or(usize::MAX);
            let copied = self.known.with_the_piece_at(self, place, |bytes| {
                let ahead = bytes.get(skipped..).unwrap_or_default();
                let copied = ahead.len().min(rest.len());
                if let (Some(to), Some(from)) = (rest.get_mut(..copied), ahead.get(..copied)) {
                    to.copy_from_slice(from);
                }
                copied
            })?;
            rest = rest.get_mut(copied..).unwrap_or_default();
            offset = offset.saturating_add(u64::try_from(copied).unwrap_or(u64::MAX));
            place = place.saturating_add(1);
        }
        Ok(())
    }
}

impl Regenerable for DecodedText<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }

    fn mail_in_it_was_opened(&self) -> bool {
        self.content.mail_in_it == MailInIt::WasOpenedAsItIsWritten
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::mail::content_left::{Decoded, decoded_in_memory};

    fn content_of(text: &[u8]) -> ContentLeft {
        ContentLeft {
            from: 0,
            to: ObjectBytes::length(text),
            decoded: Decoded::QuotedPrintable,
            is_a_message: false,
            mail_in_it: MailInIt::IsOpened,
        }
    }

    #[test]
    fn a_text_read_from_any_place_gives_what_decoding_it_whole_gives() {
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
            long_lines_whose_cut_leaves_an_escape_open,
            blanks_behind_every_escape,
        ] {
            let object = Object::held(text.clone().into_bytes(), WorkMeter::unlimited());
            let content = content_of(text.as_bytes());
            let whole = decoded_in_memory(&object, &content).unwrap();
            let read = DecodedText::of(&object, content, &BoundedMemory::bounded_by(None))
                .unwrap()
                .unwrap();
            assert_eq!(read.length(), ObjectBytes::length(whole.as_slice()));
            for wanted in [1, 4096, 200_000] {
                let mut end = whole.len();
                while end > 0 {
                    let start = end.saturating_sub(wanted);
                    let mut bytes = vec![0; end - start];
                    read.read_at(u64::try_from(start).unwrap(), &mut bytes)
                        .unwrap();
                    assert!(bytes == whole[start..end], "{start}..{end}");
                    end = start.min(end.saturating_sub(whole.len() / 50));
                }
            }
            let mut beyond = vec![0; whole.len() + 1];
            assert!(read.read_at(0, &mut beyond).is_err());
        }
    }

    #[test]
    fn a_text_whose_places_do_not_fit_is_refused() {
        let text = "words\n".repeat(100_000);
        let object = Object::held(text.clone().into_bytes(), WorkMeter::unlimited());
        let read_within = |most| {
            let memory = BoundedMemory::bounded_by(Some(most));
            let read = DecodedText::of(&object, content_of(text.as_bytes()), &memory).unwrap();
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
}
