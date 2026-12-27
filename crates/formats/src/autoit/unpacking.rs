use std::ops::ControlFlow;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::autoit::keystream::Keystream;
use crate::autoit::members::Version;
use crate::byte_store::Production;
use crate::charged_instructions::charge_instructions;
use crate::decoder_history::DecoderHistory;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

const PIECE_BYTES: u64 = 4096;
const WRITTEN_TOGETHER: usize = 4096;
pub const HISTORY_BYTES: usize = 32 * 1024;
pub const PACKED_HEADER_BYTES: usize = 8;
const DISTANCE_BITS: u32 = 15;
const LITERAL_BITS: u32 = 8;
const LEAST_MATCH: u32 = 3;
const LENGTH_FIELDS: [(u32, u32); 3] = [(2, 3), (3, 7), (5, 31)];
const REPEATED_LENGTH_FIELD: (u32, u32) = (8, 255);
const INSTRUCTIONS_FOR_A_SYMBOL: u64 = 200;
const INSTRUCTIONS_FOR_A_COPIED_BYTE: u64 = 25;
const INSTRUCTIONS_FOR_A_BYTE_TAKEN: u64 = 12;
const ADLER_MODULUS: u32 = 65_521;
const ADLER_BYTES_BEFORE_A_REDUCTION: usize = 5552;

pub struct StoredData<'o> {
    object: Object<'o>,
    keystream: Keystream,
    next: u64,
    end: u64,
    piece: Vec<u8>,
    taken: usize,
    adler: (u32, u32),
}

impl<'o> StoredData<'o> {
    pub const fn new(object: Object<'o>, window: ObjectWindow, keystream: Keystream) -> Self {
        Self {
            object,
            keystream,
            next: window.offset,
            end: window.end(),
            piece: Vec::new(),
            taken: 0,
            adler: (1, 0),
        }
    }

    fn read_on(&mut self) -> Result<bool, InputError> {
        let length = self.end.saturating_sub(self.next).min(PIECE_BYTES);
        self.piece.clear();
        self.taken = 0;
        if length == 0 {
            return Ok(false);
        }
        self.piece.resize(usize::try_from(length).unwrap_or(0), 0);
        self.object.read_at(self.next, &mut self.piece)?;
        self.next = self.next.saturating_add(length);
        let work = self.object.work();
        charge_instructions(&work, length.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_TAKEN))?;
        self.keystream.apply(&mut self.piece, &work)?;
        self.adler = adler_after(self.adler, &self.piece);
        Ok(true)
    }

    fn byte(&mut self) -> Result<Option<u8>, InputError> {
        if self.taken >= self.piece.len() && !self.read_on()? {
            return Ok(None);
        }
        let byte = self.piece.get(self.taken).copied();
        self.taken = self.taken.saturating_add(1);
        Ok(byte)
    }

    fn word(&mut self) -> Result<Option<u16>, InputError> {
        Ok(match (self.byte()?, self.byte()?) {
            (Some(high), Some(low)) => Some(u16::from_be_bytes([high, low])),
            _ => None,
        })
    }

    pub fn header(&mut self) -> Result<Option<[u8; PACKED_HEADER_BYTES]>, InputError> {
        let mut header = [0; PACKED_HEADER_BYTES];
        for into in &mut header {
            let Some(byte) = self.byte()? else {
                return Ok(None);
            };
            *into = byte;
        }
        Ok(Some(header))
    }

    pub fn copied_to(&mut self, production: &mut dyn Production) -> Result<(), ModuleError> {
        loop {
            production.write(self.piece.get(self.taken..).unwrap_or_default())?;
            if !self.read_on()? {
                return Ok(());
            }
        }
    }

    pub fn only_zeros_are_left(&mut self) -> Result<bool, InputError> {
        let mut only_zeros = true;
        loop {
            let waiting = self.piece.get(self.taken..).unwrap_or_default();
            only_zeros &= waiting.iter().all(|byte| *byte == 0);
            if !self.read_on()? {
                return Ok(only_zeros);
            }
        }
    }

    pub const fn checksum_of_what_was_read(&self) -> u32 {
        let (low, high) = self.adler;
        (high << 16) | low
    }
}

fn adler_after(adler: (u32, u32), bytes: &[u8]) -> (u32, u32) {
    let (mut low, mut high) = adler;
    for chunk in bytes.chunks(ADLER_BYTES_BEFORE_A_REDUCTION) {
        for byte in chunk {
            low = low.saturating_add(u32::from(*byte));
            high = high.saturating_add(low);
        }
        low %= ADLER_MODULUS;
        high %= ADLER_MODULUS;
    }
    (low, high)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpackingEnd {
    WhereItDeclares,
    BeforeIt,
}

struct Bits<'d, 'o> {
    data: &'d mut StoredData<'o>,
    held: u32,
    waiting: u32,
}

impl Bits<'_, '_> {
    fn next(&mut self, wanted: u32) -> Result<Option<u32>, InputError> {
        if self.waiting < wanted {
            let Some(word) = self.data.word()? else {
                self.waiting = 0;
                return Ok(None);
            };
            self.held = (self.held << 16) | u32::from(word);
            self.waiting = self.waiting.saturating_add(16);
        }
        self.waiting = self.waiting.saturating_sub(wanted);
        let above = self.held.wrapping_shr(self.waiting);
        Ok(Some(above & 1u32.wrapping_shl(wanted).wrapping_sub(1)))
    }

    fn matched(&mut self, work: &WorkMeter) -> Result<Option<Match>, InputError> {
        let Some(distance) = self.next(DISTANCE_BITS)? else {
            return Ok(None);
        };
        let mut length = LEAST_MATCH;
        let fields = LENGTH_FIELDS
            .into_iter()
            .chain(std::iter::repeat(REPEATED_LENGTH_FIELD));
        for (bits, goes_on) in fields {
            charge_instructions(work, INSTRUCTIONS_FOR_A_SYMBOL >> 2)?;
            let Some(more) = self.next(bits)? else {
                return Ok(None);
            };
            length = length.saturating_add(more);
            if more != goes_on {
                break;
            }
        }
        Ok(Some(Match { distance, length }))
    }
}

struct Match {
    distance: u32,
    length: u32,
}

struct Unpacked<'p> {
    production: &'p mut dyn Production,
    history: DecoderHistory,
    waiting: Vec<u8>,
    length: u64,
}

impl Unpacked<'_> {
    fn push(&mut self, byte: u8) -> Result<(), ModuleError> {
        let at = usize::try_from(self.length).unwrap_or(usize::MAX) & HISTORY_BYTES.wrapping_sub(1);
        if let Some(kept) = self.history.bytes_mut(at..at.saturating_add(1)) {
            kept.fill(byte);
        }
        self.length = self.length.saturating_add(1);
        self.waiting.push(byte);
        if self.waiting.len() >= WRITTEN_TOGETHER {
            self.write()?;
        }
        Ok(())
    }

    fn write(&mut self) -> Result<(), ModuleError> {
        self.production.write(&self.waiting)?;
        self.waiting.clear();
        Ok(())
    }

    fn copied(&mut self, found: &Match, work: &WorkMeter) -> Result<(), ModuleError> {
        let mut left = u64::from(found.length);
        while left > 0 {
            let together = left.min(PIECE_BYTES);
            charge_instructions(
                work,
                together.saturating_mul(INSTRUCTIONS_FOR_A_COPIED_BYTE),
            )?;
            for _ in 0..together {
                let from = self.length.saturating_sub(u64::from(found.distance));
                let from =
                    usize::try_from(from).unwrap_or(usize::MAX) & HISTORY_BYTES.wrapping_sub(1);
                let byte = if found.distance == 0 {
                    0
                } else {
                    self.history.byte(from).unwrap_or(0)
                };
                self.push(byte)?;
            }
            left = left.saturating_sub(together);
        }
        Ok(())
    }
}

pub fn unpacked(
    data: &mut StoredData<'_>,
    version: Version,
    declared: u64,
    history: DecoderHistory,
    production: &mut dyn Production,
) -> Result<UnpackingEnd, ModuleError> {
    let work = data.object.work();
    let mut bits = Bits {
        data,
        held: 0,
        waiting: 0,
    };
    let mut unpacked = Unpacked {
        production,
        history,
        waiting: Vec::new(),
        length: 0,
    };
    let mut ended = UnpackingEnd::WhereItDeclares;
    while unpacked.length < declared {
        charge_instructions(&work, INSTRUCTIONS_FOR_A_SYMBOL)?;
        if let ControlFlow::Break(()) =
            one_symbol(&mut bits, version, declared, &mut unpacked, &mut ended)?
        {
            ended = UnpackingEnd::BeforeIt;
            break;
        }
    }
    unpacked.write()?;
    Ok(ended)
}

fn one_symbol(
    bits: &mut Bits<'_, '_>,
    version: Version,
    declared: u64,
    unpacked: &mut Unpacked<'_>,
    ended: &mut UnpackingEnd,
) -> Result<ControlFlow<()>, ModuleError> {
    let work = bits.data.object.work();
    let literal_is_flagged_by = match version {
        Version::Ea05 => 0,
        Version::Ea06 => 1,
    };
    let Some(flag) = bits.next(1)? else {
        if version == Version::Ea05 {
            unpacked.push(0)?;
        }
        return Ok(ControlFlow::Break(()));
    };
    if flag == literal_is_flagged_by {
        let literal = bits.next(LITERAL_BITS)?;
        let byte = literal.map_or(0, |literal| u8::try_from(literal).unwrap_or(0));
        unpacked.push(byte)?;
        return Ok(match literal {
            Some(_) => ControlFlow::Continue(()),
            None => ControlFlow::Break(()),
        });
    }
    let Some(found) = bits.matched(&work)? else {
        return Ok(ControlFlow::Break(()));
    };
    if u64::from(found.distance) > unpacked.length
        || unpacked.length.saturating_add(u64::from(found.length)) > declared
    {
        return Ok(ControlFlow::Break(()));
    }
    if found.distance == 0 {
        *ended = UnpackingEnd::BeforeIt;
    }
    unpacked.copied(&found, &work)?;
    Ok(ControlFlow::Continue(()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS;

    use super::*;
    use crate::byte_store::ProducedInMemory;
    use crate::decoder_history::DecoderMemory;

    const LITERALS: u64 = 16_000;

    #[test]
    fn every_symbol_is_charged() {
        let mut packed = vec![0; usize::try_from(LITERALS * 9 / 8).unwrap()];
        let unlimited = WorkMeter::unlimited();
        Keystream::lagged(1, &unlimited)
            .unwrap()
            .apply(&mut packed, &unlimited)
            .unwrap();
        let window = ObjectWindow {
            offset: 0,
            length: packed.as_slice().length(),
        };
        let work = WorkMeter::unlimited();
        let object = Object::held(packed, work.clone());
        let mut data = StoredData::new(object, window, Keystream::lagged(1, &work).unwrap());
        let history = DecoderMemory::of_its_own(1 << 20)
            .history(HISTORY_BYTES)
            .unwrap();
        let mut production = ProducedInMemory::default();
        let ended = unpacked(&mut data, Version::Ea05, LITERALS, history, &mut production).unwrap();
        assert_eq!(ended, UnpackingEnd::WhereItDeclares);
        assert_eq!(production.length(), LITERALS);
        assert!(
            work.spent()
                >= LITERALS * INSTRUCTIONS_FOR_A_SYMBOL / INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS
        );
    }
}
