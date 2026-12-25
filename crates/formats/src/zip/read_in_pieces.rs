use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const FIRST_PIECE: u64 = 256;
const PIECE_ONCE_READING_ON: u64 = 16 * 1024;

pub struct ReadInPieces<'a, 'o> {
    object: &'a Object<'o>,
    starts_at: u64,
    piece: Vec<u8>,
    next_length: u64,
}

impl<'a, 'o> ReadInPieces<'a, 'o> {
    pub const fn of(object: &'a Object<'o>) -> Self {
        Self {
            object,
            starts_at: 0,
            piece: Vec::new(),
            next_length: FIRST_PIECE,
        }
    }

    pub fn read<const LENGTH: usize>(
        &mut self,
        at: u64,
    ) -> Result<Option<[u8; LENGTH]>, InputError> {
        let mut bytes = [0u8; LENGTH];
        let Some(held) = self.held(at, bytes.as_slice().length())? else {
            return Ok(None);
        };
        bytes.copy_from_slice(held);
        Ok(Some(bytes))
    }

    pub fn held(&mut self, at: u64, length: u64) -> Result<Option<&[u8]>, InputError> {
        let end = at.saturating_add(length);
        if end > self.object.length() {
            return Ok(None);
        }
        let piece_ends_at = self.piece_ends_at();
        if at < self.starts_at || end > piece_ends_at {
            let reads_on = at >= self.starts_at && at <= piece_ends_at;
            self.next_length = if reads_on && !self.piece.is_empty() {
                self.next_length
                    .saturating_mul(2)
                    .min(PIECE_ONCE_READING_ON)
            } else {
                FIRST_PIECE
            };
            let left = self.object.length().saturating_sub(at);
            let wanted = self.next_length.max(length).min(left);
            self.piece.clear();
            self.piece
                .resize(usize::try_from(wanted).unwrap_or(usize::MAX), 0);
            self.starts_at = at;
            self.object.read_at(at, &mut self.piece)?;
        }
        let start = usize::try_from(at.saturating_sub(self.starts_at)).unwrap_or(usize::MAX);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        Ok(start
            .checked_add(length)
            .and_then(|end| self.piece.get(start..end)))
    }

    fn piece_ends_at(&self) -> u64 {
        self.starts_at
            .saturating_add(self.piece.as_slice().length())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn bytes_read_in_pieces_are_the_objects_in_whatever_order_they_are_asked_for() {
        let bytes: Vec<u8> = (0..100_000u32).flat_map(u32::to_le_bytes).collect();
        let object = Object::held(bytes.clone(), WorkMeter::unlimited());
        let mut reader = ReadInPieces::of(&object);
        let mut at = 0usize;
        for step in 0..20_000usize {
            at = (at + step * 7 % 97 + usize::from(step % 501 == 0) * 60_000) % bytes.len();
            let read = reader.read::<46>(u64::try_from(at).unwrap()).unwrap();
            assert_eq!(
                read.as_ref().map(<[u8; 46]>::as_slice),
                bytes.get(at..at + 46)
            );
        }
    }
}
