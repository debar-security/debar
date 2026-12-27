use crate::encoded_scripts::alphabet::{ESCAPE, PlaceInTheAlphabet, escaped};
use crate::encoded_scripts::length_field::length_stated_in;

pub const LENGTH_FIELD_BYTES: usize = 8;
const CHECKSUM_AND_END_BYTES: usize = 12;
const FIRST_HIGH_BYTE: u8 = 0x80;
const NO_CHARACTER: u8 = 0xff;

#[derive(Debug, Clone, Copy)]
pub struct BlockInChunks {
    characters_left: u32,
    place: PlaceInTheAlphabet,
}

impl BlockInChunks {
    pub fn of_the_length_in(field: &[u8]) -> Self {
        Self {
            characters_left: length_stated_in(field),
            place: PlaceInTheAlphabet::default(),
        }
    }

    pub const fn is_read_whole(self) -> bool {
        self.characters_left == 0
    }

    pub fn decode_where_it_lies(&mut self, chunk: &mut Vec<u8>, from: usize) -> usize {
        let mut read = from;
        let mut written = from;
        let mut write = |chunk: &mut [u8], byte| {
            if let Some(place) = chunk.get_mut(written) {
                *place = byte;
            }
            written = written.saturating_add(1);
        };
        while self.characters_left > 0
            && let Some(&byte) = chunk.get(read)
        {
            read = read.saturating_add(1);
            if matches!(byte, b'\r' | b'\n') {
                continue;
            }
            if byte >= FIRST_HIGH_BYTE {
                write(chunk, byte);
                let Some(&second) = chunk.get(read) else {
                    break;
                };
                write(chunk, second);
                read = read.saturating_add(1);
            } else if byte == ESCAPE {
                self.count_a_character();
                self.place.pass();
                let character = chunk.get(read).copied();
                if character.is_some() {
                    read = read.saturating_add(1);
                }
                write(chunk, character.and_then(escaped).unwrap_or(NO_CHARACTER));
            } else {
                write(chunk, self.place.read(byte));
            }
            self.count_a_character();
        }
        if self.is_read_whole() {
            let rest = chunk.len().saturating_sub(read);
            if rest >= CHECKSUM_AND_END_BYTES {
                read = read.saturating_add(CHECKSUM_AND_END_BYTES);
            }
            chunk.drain(written..read);
        } else {
            chunk.truncate(written);
        }
        read.saturating_sub(from)
    }

    const fn count_a_character(&mut self) {
        self.characters_left = self.characters_left.wrapping_sub(1);
    }
}
