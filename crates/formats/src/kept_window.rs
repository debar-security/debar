use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

pub struct KeptWindow {
    unit: Rc<dyn ObjectBytes>,
    offset: u64,
    length: u64,
}

impl KeptWindow {
    pub fn of(unit: &Rc<dyn ObjectBytes>, offset: u64, length: u64) -> Option<Self> {
        offset
            .checked_add(length)
            .filter(|end| *end <= unit.length())?;
        Some(Self {
            unit: Rc::clone(unit),
            offset,
            length,
        })
    }
}

impl ObjectBytes for KeptWindow {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        self.unit.read_at(self.offset.saturating_add(offset), into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = into.length();
        if offset
            .checked_add(wanted)
            .is_none_or(|end| end > self.length)
        {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: self.length,
            });
        }
        self.unit
            .read_again_at(self.offset.saturating_add(offset), into)
    }

    fn pieces_a_read_crosses(&self, offset: u64, length: u64) -> u64 {
        self.unit
            .pieces_a_read_crosses(self.offset.saturating_add(offset), length)
    }

    fn bytes_held_to_join_it(&self) -> u64 {
        self.unit.bytes_held_to_join_it()
    }

    fn start_over(&self) {
        self.unit.start_over();
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        let start = usize::try_from(self.offset).ok()?;
        let end = start.checked_add(usize::try_from(self.length).ok()?)?;
        self.unit.bytes_in_memory()?.get(start..end)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::rc::Rc;

    use debar_platform::input::{InputError, ObjectBytes};

    use super::KeptWindow;
    use crate::byte_store::{ProducedInMemory, Production as _};

    #[test]
    fn a_window_reads_its_part_of_the_unit_and_nothing_beyond() {
        let mut production = Box::new(ProducedInMemory::default());
        production.write(b"0123456789").unwrap();
        let unit: Rc<dyn ObjectBytes> = production.finished();
        let window = KeptWindow::of(&unit, 3, 4).unwrap();
        let mut read = [0u8; 4];
        window.read_at(0, &mut read).unwrap();
        assert_eq!(&read, b"3456");
        assert!(window.read_at(1, &mut read).is_err());
        assert!(KeptWindow::of(&unit, 8, 3).is_none());
    }

    #[test]
    fn a_window_crosses_the_pieces_its_unit_does_where_it_lies() {
        struct JoinedUpTo(u64);

        impl ObjectBytes for JoinedUpTo {
            fn length(&self) -> u64 {
                100
            }

            fn read_at(&self, _offset: u64, _into: &mut [u8]) -> Result<(), InputError> {
                Ok(())
            }

            fn pieces_a_read_crosses(&self, offset: u64, length: u64) -> u64 {
                self.0.saturating_sub(offset).min(length)
            }
        }

        let unit: Rc<dyn ObjectBytes> = Rc::new(JoinedUpTo(50));
        let window = KeptWindow::of(&unit, 40, 60).unwrap();
        assert_eq!(window.pieces_a_read_crosses(3, 5), 5);
        assert_eq!(window.pieces_a_read_crosses(3, 50), 7);
    }
}
