use crate::context::ModuleContext;
use crate::flash::child_output::{ChildOutput, Taken};
use crate::flash::header::{Compression, compressed_header};
use crate::flash::lzma_body::{LzmaBody, LzmaOpening, lzma_body};
use crate::flash::steps::{AfterTheStep, Step};
use crate::flash::zlib_body::ZlibBody;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::Object;
use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

pub struct CompressedChild<'o> {
    file: Object<'o>,
    progress: Progress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    Decompressing,
    Damaged { at: u64 },
    Finished,
}

enum Body<'o> {
    Zlib(Box<ZlibBody<'o>>),
    Lzma(Box<LzmaBody<'o>>),
    HeaderAlone { file_length: u64 },
}

impl Body<'_> {
    fn next_step(&mut self, output: &ChildOutput) -> Result<Step<'_>, ModuleError> {
        Ok(match self {
            Self::Zlib(body) => body.next_step()?,
            Self::Lzma(body) => body.next_step(output.kept_so_far(), output.body_starts_at())?,
            Self::HeaderAlone { file_length } => Step {
                bytes: &[],
                after: AfterTheStep::CutShort { at: *file_length },
            },
        })
    }

    fn history_outgrown(&self) -> bool {
        match self {
            Self::Lzma(body) => body.history_outgrown(),
            Self::Zlib(_) | Self::HeaderAlone { .. } => false,
        }
    }
}

impl<'o> CompressedChild<'o> {
    pub const fn new(file: Object<'o>) -> Self {
        Self {
            file,
            progress: Progress::Decompressing,
        }
    }
}

impl<'o> PartSource<'o> for CompressedChild<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match self.progress {
            Progress::Finished => Ok(None),
            Progress::Damaged { at } => {
                self.progress = Progress::Finished;
                Err(ModuleError::Damaged { at })
            }
            Progress::Decompressing => {
                self.progress = Progress::Finished;
                let Some(bytes) = self.uncompressed(context)? else {
                    return self.next(context);
                };
                Ok(Some(ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::TheReference,
                    },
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
            Compression::Zlib => Body::Zlib(Box::new(ZlibBody::new(self.file.clone()))),
            Compression::Lzma => {
                match lzma_body(&self.file, header.declared_length, context.room_to_decode())? {
                    LzmaOpening::Body(body) => Body::Lzma(body),
                    LzmaOpening::HeaderAlone => Body::HeaderAlone {
                        file_length: self.file.length(),
                    },
                    LzmaOpening::NoChild => return Ok(None),
                    LzmaOpening::HistoryRefused => {
                        context.reached_silently(Limit::LargestDecoderHistory);
                        return Ok(None);
                    }
                }
            }
        };
        let mut output = ChildOutput::start(context, &header.uncompressed_header)?;
        let ending = loop {
            let step = body.next_step(&output)?;
            if output.take(step.bytes, &self.file, context)? == Taken::RefusedByALimit {
                break AfterTheStep::Ended;
            }
            if step.after != AfterTheStep::More {
                break step.after;
            }
        };
        if body.history_outgrown() && output.kept_so_far().kept_whole().is_ok() {
            context.reached_silently(Limit::LargestDecoderHistory);
        }
        match ending {
            AfterTheStep::More | AfterTheStep::Ended => {}
            AfterTheStep::CutShort { at } => self.progress = Progress::Damaged { at },
            AfterTheStep::Damaged { at } => {
                self.progress = Progress::Damaged { at };
                if output.body_length() == 0 {
                    return Ok(None);
                }
            }
        }
        Ok(Some(output.finished()))
    }
}
