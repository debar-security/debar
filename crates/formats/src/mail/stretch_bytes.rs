use std::cell::RefCell;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::{BoundedMemory, ChargedRoom};
use crate::mail::content_left::{ContentLeft, LONGEST_STRETCH_IN_BYTES, decoded_in_memory};
use crate::object::{Object, Regenerable};

pub struct StretchReadLast {
    read: RefCell<Option<StretchRead>>,
    _room: ChargedRoom,
}

struct StretchRead {
    stretch: ContentLeft,
    bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct StretchBytes<'o> {
    object: Object<'o>,
    stretch: ContentLeft,
    length: u64,
    read_last: Rc<StretchReadLast>,
}

impl StretchReadLast {
    pub fn within(memory: &BoundedMemory) -> Option<Self> {
        memory.room_for(LONGEST_STRETCH_IN_BYTES).map(|room| Self {
            read: RefCell::default(),
            _room: room,
        })
    }
}

impl<'o> StretchBytes<'o> {
    pub fn of(
        object: &Object<'o>,
        stretch: ContentLeft,
        read_last: &Rc<StretchReadLast>,
    ) -> Result<Self, InputError> {
        let mut bytes = Self {
            object: object.clone(),
            stretch,
            length: 0,
            read_last: Rc::clone(read_last),
        };
        bytes.length = bytes.with_all_of_them(ObjectBytes::length)?;
        Ok(bytes)
    }

    fn with_all_of_them<T>(&self, read: impl FnOnce(&[u8]) -> T) -> Result<T, InputError> {
        let mut last = self.read_last.read.borrow_mut();
        let held = last.take().filter(|held| held.stretch == self.stretch);
        let held = match held {
            Some(held) => held,
            None => StretchRead {
                stretch: self.stretch,
                bytes: decoded_in_memory(&self.object, &self.stretch)?,
            },
        };
        Ok(read(&last.insert(held).bytes))
    }
}

impl ObjectBytes for StretchBytes<'_> {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.with_all_of_them(|bytes| bytes.read_at(offset, into))?
    }
}

impl Regenerable for StretchBytes<'_> {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }

    fn waits_holding_only_its_place(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::mail::content_left::{Decoded, MailInIt};

    #[test]
    fn stretches_read_in_turn_each_give_their_own_bytes() {
        let object = Object::held(b"=61b=\n=63d\n".to_vec(), WorkMeter::unlimited());
        let read_last = Rc::new(StretchReadLast::within(&BoundedMemory::bounded_by(None)).unwrap());
        let stretch = |from, to| {
            let stretch = ContentLeft {
                from,
                to,
                decoded: Decoded::QuotedPrintable,
                is_a_message: false,
                mail_in_it: MailInIt::IsOpened,
            };
            StretchBytes::of(&object, stretch, &read_last).unwrap()
        };
        let (whole, last) = (stretch(0, 11), stretch(6, 11));
        assert_eq!((whole.length(), last.length()), (5, 3));
        for _ in 0..2 {
            let mut bytes = [0; 2];
            whole.read_at(1, &mut bytes).unwrap();
            assert_eq!(&bytes, b"bc");
            last.read_at(1, &mut bytes).unwrap();
            assert_eq!(&bytes, b"d\n");
        }
        assert!(last.read_at(2, &mut [0; 2]).is_err());
    }
}
