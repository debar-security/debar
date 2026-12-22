use debar_matching::WorkMeter;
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
    Decrypted(Deciphering, WorkMeter),
}

pub fn scripts_written<T: Searchable + ?Sized>(
    text: &T,
    start: u64,
    size: u64,
    admitted: &mut dyn FnMut(u64) -> bool,
    production: &mut dyn Production,
    most_written: u64,
    strings: &ScriptStrings,
) -> Result<u64, ModuleError> {
    let deciphering = match strings {
        ScriptStrings::AsStored => None,
        ScriptStrings::Decrypted(deciphering, work) => Some((deciphering, work)),
    };
    let mut walk = ScriptWalk::new(text, start, size, deciphering.is_some());
    let mut length = 0u64;
    let mut admitting = true;
    let mut piece_bytes = Vec::new();
    while let Some(piece) = walk.next_piece() {
        admitting = admitted(length) && admitting;
        if !admitting {
            continue;
        }
        if let Some((deciphering, work)) = deciphering
            && piece.is_a_string()
        {
            let most_read = most_written.saturating_add(DECIPHERED_BYTES_BEYOND_WHAT_IS_WRITTEN);
            let stored = StringBytes {
                text,
                piece,
                read: 0,
                most: most_read,
                ended: false,
            };
            let mut string: Box<dyn Pull + '_> = match deciphering {
                Deciphering::Deciphered(cipher) => Box::new(DecipheredSource::new(
                    Box::new(stored),
                    cipher,
                    work.clone(),
                )),
                Deciphering::Copied | Deciphering::Refused => Box::new(stored),
            };
            piece_bytes.clear();
            while string.pull(&mut piece_bytes)? {
                let room = usize::try_from(most_written.saturating_sub(production.length()))
                    .unwrap_or(usize::MAX)
                    .min(piece_bytes.len());
                write_within(
                    production,
                    piece_bytes.get(..room).unwrap_or_default(),
                    most_written,
                )?;
                length =
                    length.saturating_add(u64::try_from(piece_bytes.len()).unwrap_or(u64::MAX));
                piece_bytes.clear();
            }
            continue;
        }
        let mut written = 0u64;
        while written < piece.length() && production.length() < most_written {
            let most = piece
                .length()
                .saturating_sub(written)
                .min(SCRIPT_BYTES_PER_WRITE);
            piece_bytes.clear();
            piece.write(text, written, most, &mut piece_bytes);
            write_within(production, &piece_bytes, most_written)?;
            written = written.saturating_add(most);
        }
        length = length.saturating_add(piece.length());
    }
    Ok(length)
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

struct StringBytes<'t, T: ?Sized> {
    text: &'t T,
    piece: ScriptPiece,
    read: u64,
    most: u64,
    ended: bool,
}

impl<T: Searchable + ?Sized> Pull for StringBytes<'_, T> {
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
