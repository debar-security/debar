use debar_platform::input::InputError;
use flate2::{Decompress, FlushDecompress, Status};

use crate::flash::header::HEADER_BYTES;
use crate::flash::pieces::{AfterThePiece, FedInput, Piece};
use crate::object::Object;

const ZLIB_HEADER: bool = true;

pub struct ZlibBody<'o> {
    input: FedInput<'o>,
    inflater: Decompress,
}

impl<'o> ZlibBody<'o> {
    pub fn new(file: Object<'o>) -> Self {
        Self {
            input: FedInput::from(file, HEADER_BYTES),
            inflater: Decompress::new(ZLIB_HEADER),
        }
    }

    pub fn next_piece(&mut self, into: &mut [u8]) -> Result<Piece, InputError> {
        let pending = self.input.pending()?;
        if pending.is_empty() {
            return Ok(Piece::ended());
        }
        let in_before = self.inflater.total_in();
        let out_before = self.inflater.total_out();
        let outcome = self
            .inflater
            .decompress(pending, into, FlushDecompress::Sync);
        let consumed = self.inflater.total_in().saturating_sub(in_before);
        let made = self.inflater.total_out().saturating_sub(out_before);
        self.input
            .consume(usize::try_from(consumed).unwrap_or(usize::MAX));
        let after = match outcome {
            Ok(Status::StreamEnd) => AfterThePiece::Ended,
            Ok(Status::Ok | Status::BufError) if consumed > 0 || made > 0 => AfterThePiece::More,
            Ok(Status::Ok | Status::BufError) | Err(_) => AfterThePiece::Damaged {
                at: self.input.taken(),
            },
        };
        Ok(Piece {
            length: usize::try_from(made).unwrap_or(usize::MAX).min(into.len()),
            after,
        })
    }
}
