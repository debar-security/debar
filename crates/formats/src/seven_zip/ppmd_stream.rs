use std::io::Read;

use debar_matching::Codec;
use debar_platform::input::{InputError, ObjectBytes};
use ppmd_rust::Ppmd7Decoder;

use crate::codec_input::CodecInput;
use crate::object::Object;
use crate::pulled::Reading;
use crate::seven_zip::folder_bytes::PackedStream;

const PACK_PIECE_BYTES: u64 = 64 * 1024;
const BEYOND_THE_PACK_PIECE_BYTES: u64 = 16;
const SYMBOLS_BETWEEN_CHARGES: usize = 4096;

pub struct PpmdStream<'o> {
    decoder: Ppmd7Decoder<PackedInput<'o>>,
    packed_length: u64,
    codec: CodecInput,
    taken_handed_in: u64,
}

pub enum PpmdStep {
    Going,
    Failed,
}

pub enum PpmdStart<'o> {
    Started(Box<PpmdStream<'o>>),
    Failed,
}

struct PackedInput<'o> {
    archive: Object<'o>,
    reading: Reading,
    at: u64,
    pack_end: u64,
    held: Vec<u8>,
    taken: usize,
    consumed: u64,
}

impl<'o> PpmdStream<'o> {
    pub fn start(
        archive: &Object<'o>,
        packed: PackedStream,
        order: u8,
        memory: u32,
        reading: Reading,
    ) -> Result<PpmdStart<'o>, InputError> {
        let codec = CodecInput::new(Codec::Ppmd, archive.work());
        codec.model_memory_set_up(u64::from(memory))?;
        let input = PackedInput {
            archive: archive.clone(),
            reading,
            at: packed.offset,
            pack_end: packed.offset.saturating_add(packed.length),
            held: Vec::new(),
            taken: 0,
            consumed: 0,
        };
        let mut refused = None;
        let started = Ppmd7Decoder::new(input, u32::from(order), memory).map_err(|error| {
            if let ppmd_rust::Error::IoError(error) = error {
                refused = refused_input(error);
            }
        });
        if let Some(refused) = refused {
            return Err(refused);
        }
        Ok(started.map_or(PpmdStart::Failed, |decoder| {
            PpmdStart::Started(Box::new(Self {
                decoder,
                packed_length: packed.length,
                codec,
                taken_handed_in: 0,
            }))
        }))
    }

    pub fn decode(
        &mut self,
        piece: &mut Vec<u8>,
        wanted: usize,
        reaches_the_end: bool,
    ) -> Result<PpmdStep, InputError> {
        let mut symbol = [0u8; 1];
        while piece.len() < wanted {
            let piece_end = piece
                .len()
                .saturating_add(SYMBOLS_BETWEEN_CHARGES)
                .min(wanted);
            let made_before = piece.as_slice().length();
            let mut failed = None;
            while piece.len() < piece_end {
                match self.decoder.read(&mut symbol) {
                    Ok(1) => piece.extend_from_slice(&symbol),
                    Ok(_) => {
                        failed = Some(Ok(PpmdStep::Failed));
                        break;
                    }
                    Err(error) => {
                        failed = Some(match refused_input(error) {
                            Some(refused) => Err(refused),
                            None => Ok(PpmdStep::Failed),
                        });
                        break;
                    }
                }
            }
            self.hand_in_the_work_done(piece.as_slice().length().saturating_sub(made_before))?;
            if let Some(failed) = failed {
                return failed;
            }
        }
        let consumed_all_it_was_given = self.decoder.get_ref().consumed == self.packed_length;
        Ok(if reaches_the_end && !consumed_all_it_was_given {
            PpmdStep::Failed
        } else {
            PpmdStep::Going
        })
    }

    fn hand_in_the_work_done(&mut self, made: u64) -> Result<(), InputError> {
        let taken = self.decoder.get_ref().consumed;
        self.codec
            .taken(taken.saturating_sub(self.taken_handed_in))?;
        self.taken_handed_in = taken;
        self.codec.produced(made)
    }
}

fn refused_input(error: std::io::Error) -> Option<InputError> {
    error
        .into_inner()
        .and_then(|inner| inner.downcast::<RefusedInput>().ok())
        .map(|refused| refused.0)
}

#[derive(Debug)]
struct RefusedInput(InputError);

impl std::fmt::Display for RefusedInput {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:?}", self.0)
    }
}

impl std::error::Error for RefusedInput {}

impl Read for PackedInput<'_> {
    fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
        if self.taken >= self.held.len() {
            self.held.clear();
            self.taken = 0;
            if let Err(refused) = self.refill() {
                return Err(std::io::Error::other(RefusedInput(refused)));
            }
            if self.held.is_empty() {
                return Ok(0);
            }
        }
        let fresh = self.held.get(self.taken..).unwrap_or_default();
        let given = fresh.len().min(into.len());
        into.get_mut(..given)
            .unwrap_or_default()
            .copy_from_slice(fresh.get(..given).unwrap_or_default());
        self.taken = self.taken.saturating_add(given);
        self.consumed = self
            .consumed
            .saturating_add(fresh.get(..given).unwrap_or_default().length());
        Ok(given)
    }
}

impl PackedInput<'_> {
    fn refill(&mut self) -> Result<(), InputError> {
        let piece = if self.at < self.pack_end {
            self.pack_end.saturating_sub(self.at).min(PACK_PIECE_BYTES)
        } else {
            BEYOND_THE_PACK_PIECE_BYTES
        };
        let piece = piece.min(self.archive.length().saturating_sub(self.at));
        self.held.resize(usize::try_from(piece).unwrap_or(0), 0);
        if self.held.is_empty() {
            return Ok(());
        }
        match self.reading {
            Reading::First => self.archive.read_at(self.at, &mut self.held)?,
            Reading::Again => self.archive.read_again_at(self.at, &mut self.held)?,
        }
        self.at = self.at.saturating_add(piece);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

    use std::io::Write as _;

    use debar_matching::WorkMeter;
    use ppmd_rust::Ppmd7Encoder;

    use super::{PpmdStart, PpmdStep, PpmdStream};
    use crate::object::Object;
    use crate::pulled::Reading;
    use crate::seven_zip::folder_bytes::PackedStream;

    const ORDER: u8 = 6;
    const MEMORY: u32 = 1 << 16;
    const FOLLOWING_BYTES: usize = 256 * 1024;
    const PARTS_OF_A_UNIT: usize = 1024;
    const MODEL_PARTS_A_BYTE: usize = 4;
    const UNITS_A_BYTE_TAKEN: usize = 80;
    const UNITS_A_BYTE_PRODUCED: usize = 3;
    const BYTES_TAKEN_PAST_THE_PACK: usize = 16;
    const SLACK_UNITS: usize = 8;

    #[test]
    fn a_ppmd_pack_followed_by_more_of_the_archive_decodes_within_a_budget_for_the_pack_alone() {
        let contents: Vec<u8> = (0..20_000u32)
            .map(|at| b'a' + u8::try_from(at % 23).unwrap())
            .collect();
        let mut encoder = Ppmd7Encoder::new(Vec::new(), u32::from(ORDER), MEMORY).unwrap();
        encoder.write_all(&contents).unwrap();
        let pack = encoder.finish(false).unwrap();
        let mut archive = pack.clone();
        archive.resize(pack.len() + FOLLOWING_BYTES, 0x5a);
        let model_units = usize::try_from(MEMORY).unwrap() * MODEL_PARTS_A_BYTE / PARTS_OF_A_UNIT;
        let units = model_units
            + (pack.len() + BYTES_TAKEN_PAST_THE_PACK) * UNITS_A_BYTE_TAKEN
            + contents.len() * UNITS_A_BYTE_PRODUCED
            + SLACK_UNITS;
        let object = Object::held(archive, WorkMeter::allowing(u64::try_from(units).unwrap()));
        let packed = PackedStream {
            offset: 0,
            length: u64::try_from(pack.len()).unwrap(),
        };

        let PpmdStart::Started(mut stream) =
            PpmdStream::start(&object, packed, ORDER, MEMORY, Reading::First).unwrap()
        else {
            panic!("the stream did not start");
        };
        let mut decoded = Vec::new();
        let step = stream.decode(&mut decoded, contents.len(), true).unwrap();

        assert!(matches!(step, PpmdStep::Going));
        assert_eq!(decoded, contents);
    }
}
