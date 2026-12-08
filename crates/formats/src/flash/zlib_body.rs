use debar_platform::input::InputError;
use flate2::{Decompress, FlushDecompress, Status};

use crate::flash::header::HEADER_BYTES;
use crate::flash::steps::{AfterTheStep, DECODING_STEP_BYTES, FedInput, Step};
use crate::object::Object;

const ZLIB_HEADER: bool = true;

pub struct ZlibBody<'o> {
    input: FedInput<'o>,
    inflater: Decompress,
    inflated: Vec<u8>,
}

impl<'o> ZlibBody<'o> {
    pub fn new(file: Object<'o>) -> Self {
        Self {
            input: FedInput::from(file, HEADER_BYTES),
            inflater: Decompress::new(ZLIB_HEADER),
            inflated: vec![0; DECODING_STEP_BYTES],
        }
    }

    pub fn next_step(&mut self) -> Result<Step<'_>, InputError> {
        let pending = self.input.pending()?;
        if pending.is_empty() {
            return Ok(Step {
                bytes: &[],
                after: AfterTheStep::CutShort {
                    at: self.input.taken(),
                },
            });
        }
        let in_before = self.inflater.total_in();
        let out_before = self.inflater.total_out();
        let outcome = self
            .inflater
            .decompress(pending, &mut self.inflated, FlushDecompress::Sync);
        let consumed = self.inflater.total_in().saturating_sub(in_before);
        let made = self.inflater.total_out().saturating_sub(out_before);
        self.input
            .consume(usize::try_from(consumed).unwrap_or(usize::MAX));
        let after = match outcome {
            Ok(Status::StreamEnd) => AfterTheStep::Ended,
            Ok(Status::Ok | Status::BufError) if consumed > 0 || made > 0 => AfterTheStep::More,
            Ok(Status::Ok | Status::BufError) | Err(_) => AfterTheStep::Damaged {
                at: self.input.taken(),
            },
        };
        let length = usize::try_from(made)
            .unwrap_or(usize::MAX)
            .min(self.inflated.len());
        Ok(Step {
            bytes: self.inflated.get(..length).unwrap_or_default(),
            after,
        })
    }
}
