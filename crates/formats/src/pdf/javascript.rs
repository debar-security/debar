use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::byte_store::{Production, write_within};
use crate::module::ModuleError;
use crate::pdf::ciphers::{DecipheredSource, Deciphering};
use crate::pdf::script_walk::ScriptWalk;
use crate::pdf::searchable::Searchable;
use crate::pdf::string_values::unescaped_into;
use crate::pdf::tokens::hex_pair;
use crate::pulled::Pull;

const SCRIPT_BYTES_PER_WRITE: u64 = 64 * 1024;
const DECIPHERED_BYTES_BEYOND_WHAT_IS_WRITTEN: u64 = 32;

pub enum ScriptStrings {
    AsStored,
    Decrypted(Deciphering),
}

pub struct ScriptsWriter<'w> {
    pub admitted: &'w mut dyn FnMut(u64) -> bool,
    pub production: &'w mut dyn Production,
    pub most_written: u64,
    pub strings: &'w ScriptStrings,
    pub work: &'w WorkMeter,
}

impl ScriptsWriter<'_> {
    pub fn write_from<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
        start: u64,
        size: u64,
    ) -> Result<u64, ModuleError> {
        let mut walk = ScriptWalk::new(text, start, size, self.strings.are_decrypted());
        let mut length = 0u64;
        let mut whole_length_known = false;
        let mut fresh = Vec::new();
        while let Some(piece) = walk.next_piece() {
            if !(self.admitted)(length) {
                break;
            }
            if length > size && !whole_length_known {
                let whole = self.length_of_the_scripts(text, start, size)?;
                if whole > self.most_written {
                    return Ok(whole);
                }
                whole_length_known = true;
            }
            let strings = self.strings;
            let (most_written, work) = (self.most_written, self.work);
            strings.pulled_from(piece, text, most_written, work, &mut fresh, &mut |bytes| {
                length = length.saturating_add(bytes.length());
                self.write(bytes)
            })?;
        }
        Ok(length)
    }

    fn length_of_the_scripts<T: Searchable + ?Sized>(
        &self,
        text: &T,
        start: u64,
        size: u64,
    ) -> Result<u64, ModuleError> {
        let mut walk = ScriptWalk::new(text, start, size, self.strings.are_decrypted());
        let mut length = 0u64;
        while length <= self.most_written
            && let Some(piece) = walk.next_piece()
        {
            length = length.saturating_add(self.strings.length_of(
                piece,
                text,
                self.most_written,
                self.work,
            )?);
        }
        Ok(length)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        let room = self.most_written.saturating_sub(self.production.length());
        self.work
            .charge_bytes_within_the_budget(ByteWork::Decoded, room.min(bytes.length()))?;
        write_within(self.production, bytes, self.most_written)?;
        Ok(())
    }
}

fn every_pull(
    source: &mut dyn Pull,
    fresh: &mut Vec<u8>,
    taken: &mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
) -> Result<(), ModuleError> {
    fresh.clear();
    while source.pull(fresh)? {
        taken(fresh)?;
        fresh.clear();
    }
    Ok(())
}

impl ScriptStrings {
    const fn are_decrypted(&self) -> bool {
        matches!(self, Self::Decrypted(_))
    }

    fn pulled_from<T: Searchable + ?Sized>(
        &self,
        piece: ScriptPiece,
        text: &T,
        most_written: u64,
        work: &WorkMeter,
        fresh: &mut Vec<u8>,
        taken: &mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
    ) -> Result<(), ModuleError> {
        let decrypted_string = self.are_decrypted() && piece.is_a_string();
        let mut stored = PieceBytes {
            text,
            piece,
            read: 0,
            most: if decrypted_string {
                most_written.saturating_add(DECIPHERED_BYTES_BEYOND_WHAT_IS_WRITTEN)
            } else {
                u64::MAX
            },
            ended: false,
        };
        match self {
            Self::Decrypted(Deciphering::Deciphered(cipher)) if decrypted_string => {
                let mut deciphered = DecipheredSource::new(Box::new(stored), cipher, work.clone());
                every_pull(&mut deciphered, fresh, taken)
            }
            Self::Decrypted(_) | Self::AsStored => every_pull(&mut stored, fresh, taken),
        }
    }

    fn length_of<T: Searchable + ?Sized>(
        &self,
        piece: ScriptPiece,
        text: &T,
        most_written: u64,
        work: &WorkMeter,
    ) -> Result<u64, ModuleError> {
        if !(self.are_decrypted() && piece.is_a_string()) {
            return Ok(piece.length());
        }
        let mut length = 0u64;
        self.pulled_from(
            piece,
            text,
            most_written,
            work,
            &mut Vec::new(),
            &mut |bytes| {
                length = length.saturating_add(bytes.length());
                Ok(())
            },
        )?;
        Ok(length)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptPiece {
    Copied { from: u64, length: u64 },
    HexDecoded { from: u64, pairs: u64 },
    Unescaped { from: u64, end: u64 },
}

impl ScriptPiece {
    pub const fn length(self) -> u64 {
        match self {
            Self::Copied { length, .. } => length,
            Self::HexDecoded { pairs, .. } => pairs,
            Self::Unescaped { from, end } => end.saturating_sub(from),
        }
    }

    pub const fn is_a_string(self) -> bool {
        matches!(self, Self::HexDecoded { .. } | Self::Unescaped { .. })
    }

    pub fn write<T: Searchable + ?Sized>(
        self,
        text: &T,
        offset: u64,
        most: u64,
        into: &mut Vec<u8>,
    ) {
        let wanted = self.length().saturating_sub(offset).min(most);
        match self {
            Self::Copied { from, .. } | Self::Unescaped { from, .. } => {
                text.copy(from.saturating_add(offset), wanted, into);
            }
            Self::HexDecoded { from, .. } => {
                for pair in offset..offset.saturating_add(wanted) {
                    let at = from.saturating_add(pair.saturating_mul(2));
                    let decoded =
                        hex_pair(text.byte_or_nul(at), text.byte_or_nul(at.saturating_add(1)));
                    into.push(decoded.unwrap_or(0));
                }
            }
        }
    }
}

struct PieceBytes<'t, T: ?Sized> {
    text: &'t T,
    piece: ScriptPiece,
    read: u64,
    most: u64,
    ended: bool,
}

impl<T: Searchable + ?Sized> Pull for PieceBytes<'_, T> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        let wanted = self
            .piece
            .length()
            .min(self.most)
            .saturating_sub(self.read)
            .min(SCRIPT_BYTES_PER_WRITE);
        if self.ended || wanted == 0 {
            return Ok(false);
        }
        let ScriptPiece::Unescaped { from, end } = self.piece else {
            self.piece.write(self.text, self.read, wanted, into);
            self.read = self.read.saturating_add(wanted);
            return Ok(true);
        };
        let at = from.saturating_add(self.read);
        let mut escaped = Vec::new();
        self.text.copy(at, wanted, &mut escaped);
        let last = escaped.as_slice().length() < wanted
            || at.saturating_add(wanted) >= end.min(from.saturating_add(self.most));
        let held = into.len();
        let consumed = unescaped_into(&escaped, last, into);
        self.read = self
            .read
            .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
        self.ended = last;
        let before_a_nul = into
            .get(held..)
            .and_then(|fresh| fresh.iter().position(|byte| *byte == 0));
        if let Some(before_a_nul) = before_a_nul {
            into.truncate(held.saturating_add(before_a_nul));
            self.ended = true;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::{ScriptStrings, ScriptsWriter};
    use crate::byte_store::{ByteStore, StoreInMemory};
    use crate::pdf::drawn_texts::CountedBytes;
    use crate::pdf::searchable::Searchable;
    use debar_matching::WorkMeter;

    const BYTES_WRITTEN_FOR_A_WORK_UNIT: u64 = 256;

    struct Written {
        length: u64,
        kept: u64,
        work_spent: u64,
        sizes_asked_about: Vec<u64>,
    }

    fn written<T: Searchable + ?Sized>(object: &T, most_written: u64) -> Written {
        let mut production = StoreInMemory.produce().unwrap();
        let work = WorkMeter::unlimited();
        let mut sizes_asked_about = Vec::new();
        let length = ScriptsWriter {
            admitted: &mut |so_far| {
                sizes_asked_about.push(so_far);
                so_far <= most_written
            },
            production: production.as_mut(),
            most_written,
            strings: &ScriptStrings::AsStored,
            work: &work,
        }
        .write_from(object, 0, object.length())
        .unwrap();
        Written {
            length,
            kept: production.length(),
            work_spent: work.spent(),
            sizes_asked_about,
        }
    }

    fn scripts_each_followed_by_the_rest_of_their_line(scripts: usize) -> Vec<u8> {
        format!("{}\n1", "/JavaScript/JS<41>%".repeat(scripts)).into_bytes()
    }

    #[test]
    fn text_that_would_be_refused_is_written_no_further_than_the_object_is_long() {
        let object = scripts_each_followed_by_the_rest_of_their_line(1_000);
        let whole = written(object.as_slice(), u64::MAX);
        let longest_piece = object.as_slice().length();

        let refused = written(object.as_slice(), whole.length - 1);

        assert_eq!(refused.length, whole.length);
        assert!(whole.kept > 100 * longest_piece);
        assert!(
            refused.kept <= 2 * longest_piece,
            "{} bytes written of an object of {longest_piece}",
            refused.kept
        );
        assert!(refused.work_spent < whole.work_spent / 50);
    }

    #[test]
    fn text_refused_part_way_has_the_length_it_reached_when_it_no_longer_fits() {
        let object = scripts_each_followed_by_the_rest_of_their_line(200);
        let whole = written(object.as_slice(), u64::MAX);
        for most_written in (5_000..whole.length).step_by(7_001) {
            let first_that_does_not_fit = whole
                .sizes_asked_about
                .iter()
                .copied()
                .find(|so_far| *so_far > most_written)
                .unwrap_or(whole.length);
            assert_eq!(
                written(object.as_slice(), most_written).length,
                first_that_does_not_fit,
                "within {most_written}"
            );
        }
    }

    #[test]
    fn every_byte_written_is_charged() {
        let object = scripts_each_followed_by_the_rest_of_their_line(1_000);

        let whole = written(object.as_slice(), u64::MAX);

        assert_eq!(whole.kept, whole.length);
        assert!(
            whole.work_spent >= whole.kept / BYTES_WRITTEN_FOR_A_WORK_UNIT,
            "{} work units for {} bytes",
            whole.work_spent,
            whole.kept
        );
    }

    #[test]
    fn text_that_is_admitted_reads_the_object_a_few_times_beside_what_it_copies() {
        const MOST_READS_OF_A_BYTE: u64 = 24;
        let object = scripts_each_followed_by_the_rest_of_their_line(1_000);
        let counted = CountedBytes::of(&object);

        let whole = written(&counted, u64::MAX);

        let length = object.as_slice().length();
        assert!(
            counted.read() <= whole.length + MOST_READS_OF_A_BYTE * length,
            "{} bytes read of {length} to copy {}",
            counted.read(),
            whole.length
        );
    }
}
