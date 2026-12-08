use crate::context::ModuleContext;
use crate::flash::header::{Compression, compressed_header};
use crate::flash::lzma_body::{LzmaBody, LzmaOpening, lzma_body};
use crate::flash::pieces::{AfterThePiece, PIECE_BYTES, Piece};
use crate::flash::zlib_body::ZlibBody;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::Object;

pub struct CompressedChild<'o> {
    file: Object<'o>,
    step: Step,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Decompressing,
    Damaged { at: u64 },
    Finished,
}

enum Body<'o> {
    Zlib(ZlibBody<'o>),
    Lzma(Box<LzmaBody<'o>>),
    HeaderAlone,
}

impl Body<'_> {
    fn next_piece(&mut self, into: &mut [u8]) -> Result<Piece, ModuleError> {
        Ok(match self {
            Self::Zlib(body) => body.next_piece(into)?,
            Self::Lzma(body) => body.next_piece(into)?,
            Self::HeaderAlone => Piece::ended(),
        })
    }

    const fn history_outgrown(&self) -> bool {
        match self {
            Self::Lzma(body) => body.history_outgrown(),
            Self::Zlib(_) | Self::HeaderAlone => false,
        }
    }
}

impl<'o> CompressedChild<'o> {
    pub const fn new(file: Object<'o>) -> Self {
        Self {
            file,
            step: Step::Decompressing,
        }
    }
}

impl<'o> PartSource<'o> for CompressedChild<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match self.step {
            Step::Finished => Ok(None),
            Step::Damaged { at } => {
                self.step = Step::Finished;
                Err(ModuleError::Damaged { at })
            }
            Step::Decompressing => {
                self.step = Step::Finished;
                let Some(bytes) = self.uncompressed(context)? else {
                    return self.next(context);
                };
                Ok(Some(ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child { kind: None },
                })))
            }
        }
    }
}

impl<'o> CompressedChild<'o> {
    fn uncompressed(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let Some(header) = compressed_header(&self.file)? else {
            return Ok(None);
        };
        let mut body = match header.compression {
            Compression::Zlib => Body::Zlib(ZlibBody::new(self.file.clone())),
            Compression::Lzma => match lzma_body(
                &self.file,
                header.declared_length,
                context.largest_decoder_history(),
            )? {
                LzmaOpening::Body(body) => Body::Lzma(body),
                LzmaOpening::HeaderAlone => Body::HeaderAlone,
                LzmaOpening::NoChild => return Ok(None),
            },
        };
        let mut production = context.produce()?;
        production.write(&header.uncompressed_header)?;
        let mut piece_bytes = vec![0u8; PIECE_BYTES];
        let mut body_length = 0u64;
        let damaged_at = loop {
            let piece = body.next_piece(&mut piece_bytes)?;
            let fresh = piece_bytes.get(..piece.length).unwrap_or_default();
            if !fresh.is_empty() {
                self.file.charge_decoded(fresh.len())?;
                let fresh_length = u64::try_from(fresh.len()).unwrap_or(u64::MAX);
                let needed = production.length().saturating_add(fresh_length);
                if context.admit(needed).is_err() {
                    break None;
                }
                production.write(fresh)?;
                body_length = body_length.saturating_add(fresh_length);
            }
            match piece.after {
                AfterThePiece::More => {}
                AfterThePiece::Ended => break None,
                AfterThePiece::Damaged { at } => break Some(at),
            }
        };
        if body.history_outgrown() {
            context.reached_silently(Limit::LargestDecoderHistory);
        }
        if let Some(at) = damaged_at {
            self.step = Step::Damaged { at };
            if body_length == 0 {
                return Ok(None);
            }
        }
        Ok(Some(PartBytes::Kept(production.finished())))
    }
}
