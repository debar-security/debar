use std::io::Read;

use debar_platform::input::{InputError, ObjectBytes};
use ppmd_rust::Ppmd7Decoder;

use crate::object::Object;
use crate::pulled::{Pull, Reading, WindowSource};
use crate::seven_zip::folder_bytes::PackedStream;

pub struct PpmdStream<'o> {
    decoder: Ppmd7Decoder<PackedInput<'o>>,
    packed_length: u64,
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
    source: WindowSource<'o>,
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
        archive.charge_decoded(usize::try_from(memory).unwrap_or(usize::MAX))?;
        let to_the_end = archive.length().saturating_sub(packed.offset);
        let input = PackedInput {
            source: WindowSource::new(archive.clone(), packed.offset, to_the_end, reading),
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
            match self.decoder.read(&mut symbol) {
                Ok(1) => piece.extend_from_slice(&symbol),
                Ok(_) => return Ok(PpmdStep::Failed),
                Err(error) => {
                    return match refused_input(error) {
                        Some(refused) => Err(refused),
                        None => Ok(PpmdStep::Failed),
                    };
                }
            }
        }
        let consumed_all_it_was_given = self.decoder.get_ref().consumed == self.packed_length;
        Ok(if reaches_the_end && !consumed_all_it_was_given {
            PpmdStep::Failed
        } else {
            PpmdStep::Going
        })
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
            match self.source.pull(&mut self.held) {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(refused) => return Err(std::io::Error::other(RefusedInput(refused))),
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
