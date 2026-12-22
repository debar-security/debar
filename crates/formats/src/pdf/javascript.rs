use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::byte_store::{Production, write_within};
use crate::module::ModuleError;
use crate::pdf::ciphers::{DecipheredSource, Deciphering};
use crate::pdf::searchable::Searchable;
use crate::pdf::string_values::unescaped_into;
use crate::pdf::tokens::{dictionary_value, hex_pair, next_object};
use crate::pulled::Pull;

const JAVASCRIPT_NAME: &[u8] = b"/JavaScript";
const SCRIPT_KEY: &[u8] = b"/JS";
const SHORTEST_HEX_STRING: i64 = 3;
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
    let mut walk = ScriptWalk::new(start, size, deciphering.is_some());
    let mut length = 0u64;
    let mut admitting = true;
    let mut piece_bytes = Vec::new();
    while let Some(piece) = walk.next_piece(text) {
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

pub struct ScriptWalk {
    at: u64,
    left: i64,
    trailing: Option<ScriptPiece>,
    ended: bool,
    escapes_processed: bool,
}

impl ScriptWalk {
    pub fn new(start: u64, size: u64, escapes_processed: bool) -> Self {
        Self {
            at: start,
            left: i64::try_from(size).unwrap_or(i64::MAX),
            trailing: None,
            ended: false,
            escapes_processed,
        }
    }

    pub fn next_piece<T: Searchable + ?Sized>(&mut self, text: &T) -> Option<ScriptPiece> {
        if let Some(trailing) = self.trailing.take() {
            return Some(trailing);
        }
        while !self.ended {
            let name = text.find(
                JAVASCRIPT_NAME,
                self.at,
                self.at.saturating_add(self.left.unsigned_abs()),
            );
            let Some(name) = name else {
                self.ended = true;
                break;
            };
            self.left = self
                .left
                .saturating_sub(distance(self.at, name).saturating_add(11));
            self.at = name.saturating_add(11);
            let (script, ended_at) =
                script_string(text, self.at, self.left, self.escapes_processed);
            self.left = self.left.saturating_sub(distance(self.at, ended_at));
            self.at = ended_at;
            if script.is_some() && self.left > 0 {
                self.trailing = trailing(text, self.at, self.left);
            }
            if self.left <= 0 {
                self.ended = true;
            }
            if script.is_some() {
                return script;
            }
        }
        None
    }
}

fn trailing<T: Searchable + ?Sized>(text: &T, at: u64, left: i64) -> Option<ScriptPiece> {
    let span = left.unsigned_abs();
    let mut end =
        next_object(text, at, span).unwrap_or_else(|| at.saturating_add(span).saturating_sub(1));
    if let Some(close) = text.find_byte(b')', at, at.saturating_add(span))
        && close < end
    {
        end = close;
    }
    while end > at && text.byte(end.saturating_sub(1)) == Some(b' ') {
        end = end.saturating_sub(1);
    }
    (end > at).then(|| {
        let from = at.saturating_sub(1);
        copied(text, from, end)
    })
}

fn copied<T: Searchable + ?Sized>(text: &T, from: u64, end: u64) -> ScriptPiece {
    ScriptPiece::Copied {
        from,
        length: end.min(text.length()).saturating_sub(from),
    }
}

fn distance(from: u64, to: u64) -> i64 {
    i64::try_from(to.saturating_sub(from)).unwrap_or(i64::MAX)
}

fn script_string<T: Searchable + ?Sized>(
    text: &T,
    from: u64,
    length: i64,
    escapes_processed: bool,
) -> (Option<ScriptPiece>, u64) {
    let Some(value) = dictionary_value(text, from, length, SCRIPT_KEY) else {
        return (None, from);
    };
    if value.left <= 0 {
        return (None, from);
    }
    match text.byte(value.at) {
        Some(b'(') => literal_string(text, value.at, value.left, escapes_processed)
            .map_or((None, from), |(script, end)| (Some(script), end)),
        Some(b'<') if value.left >= SHORTEST_HEX_STRING => {
            match hex_string_close(text, value.at, value.left) {
                Some((start, close)) => (hex_script(text, start, close), close),
                None => (None, from),
            }
        }
        _ => (None, from),
    }
}

fn literal_string<T: Searchable + ?Sized>(
    text: &T,
    open: u64,
    length: i64,
    escapes_processed: bool,
) -> Option<(ScriptPiece, u64)> {
    let start = open.checked_add(1)?;
    let mut at = start;
    let mut left = length.checked_sub(1)?;
    let mut depth = 1u64;
    while depth > 0 && left > 0 {
        match text.byte_or_nul(at) {
            b'(' => depth = depth.saturating_add(1),
            b')' => depth = depth.saturating_sub(1),
            b'\\' => {
                at = at.saturating_add(1);
                left = left.saturating_sub(1);
            }
            _ => {}
        }
        at = at.saturating_add(1);
        left = left.saturating_sub(1);
    }
    if left <= 0 {
        return None;
    }
    let end = at;
    let content_end = at.checked_sub(1)?;
    if escapes_processed {
        return Some((
            ScriptPiece::Unescaped {
                from: start,
                end: content_end,
            },
            end,
        ));
    }
    let before_a_nul = text
        .find_byte(0, start, content_end)
        .unwrap_or(content_end)
        .max(start);
    Some((copied(text, start, before_a_nul), end))
}

fn hex_string_close<T: Searchable + ?Sized>(
    text: &T,
    open: u64,
    length: i64,
) -> Option<(u64, u64)> {
    let mut start = open.checked_add(1)?;
    let mut left = length.checked_sub(1)?;
    while left > 0 && text.byte(start) == Some(b'\n') {
        start = start.checked_add(1)?;
        left = left.checked_sub(1)?;
    }
    if left <= 0 {
        return None;
    }
    let search_from = start.checked_add(1)?;
    let search_length = u64::try_from(left.checked_sub(1)?).ok()?;
    let close = text.find_byte(b'>', search_from, search_from.saturating_add(search_length))?;
    Some((start, close))
}

fn hex_script<T: Searchable + ?Sized>(text: &T, start: u64, close: u64) -> Option<ScriptPiece> {
    let mut pairs_before_a_nul = None;
    let mut pairs = 0u64;
    let mut at = start;
    while at < close {
        let value = hex_pair(text.byte_or_nul(at), text.byte_or_nul(at.saturating_add(1)))?;
        if value == 0 && pairs_before_a_nul.is_none() {
            pairs_before_a_nul = Some(pairs);
        }
        pairs = pairs.saturating_add(1);
        at = at.saturating_add(2);
    }
    Some(ScriptPiece::HexDecoded {
        from: start,
        pairs: pairs_before_a_nul.unwrap_or(pairs),
    })
}
