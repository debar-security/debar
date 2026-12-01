use std::rc::Rc;

use debar_platform::input::InputError;

use crate::ole2::codepages::{Codepage, ConversionCheck, Converter};
use crate::ole2::compressed_container::{Decompressed, Decompression, StreamedContainer};
use crate::ole2::normalised_source::SourceNormaliser;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::pulled::Pull;

const UNDECODABLE_SOURCE: &[u8] = b"\n<Error decoding module data>\n";

pub enum TextSegment {
    Text(Vec<u8>),
    Source {
        chains: Vec<StreamChain>,
        offset: u32,
        codepage: Codepage,
    },
}

pub struct ProjectTextReading<'o> {
    sectors: Rc<Sectors<'o>>,
    segments: Rc<[TextSegment]>,
    next: usize,
    source: Option<SourceReading<'o>>,
}

impl<'o> ProjectTextReading<'o> {
    pub fn new(sectors: Rc<Sectors<'o>>, segments: Rc<[TextSegment]>) -> Self {
        Self {
            sectors,
            segments,
            next: 0,
            source: None,
        }
    }
}

impl Pull for ProjectTextReading<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        loop {
            if let Some(source) = &mut self.source {
                if source.pull(into)? {
                    return Ok(true);
                }
                self.source = None;
            }
            let Some(segment) = self.segments.get(self.next) else {
                return Ok(false);
            };
            self.next = self.next.saturating_add(1);
            match segment {
                TextSegment::Text(text) => {
                    into.extend_from_slice(text);
                    return Ok(true);
                }
                TextSegment::Source {
                    chains,
                    offset,
                    codepage,
                } => {
                    self.source = SourceReading::first_decompressing(
                        &self.sectors,
                        chains,
                        *offset,
                        *codepage,
                    )?;
                }
            }
        }
    }
}

enum SourceReading<'o> {
    Undecodable,
    Converting(Box<Converting<'o>>),
    Done,
}

struct Converting<'o> {
    container: StreamedContainer<ChainedStream<'o>>,
    decompression: Decompression,
    converter: Converter,
    normaliser: SourceNormaliser,
    converted: Vec<u8>,
}

enum Checked {
    NotDecompressed,
    Undecodable,
    Converts(Converter),
}

impl<'o> SourceReading<'o> {
    fn first_decompressing(
        sectors: &Rc<Sectors<'o>>,
        chains: &[StreamChain],
        offset: u32,
        codepage: Codepage,
    ) -> Result<Option<Self>, InputError> {
        for chain in chains {
            let stream = ChainedStream::measured(Rc::clone(sectors), *chain)?;
            let mut container = StreamedContainer::new(stream);
            let converter = match checked(&mut container, offset, codepage)? {
                Checked::NotDecompressed => continue,
                Checked::Undecodable => return Ok(Some(Self::Undecodable)),
                Checked::Converts(converter) => converter,
            };
            let Some(decompression) = Decompression::from(u64::from(offset), u64::MAX) else {
                continue;
            };
            return Ok(Some(Self::Converting(Box::new(Converting {
                container,
                decompression,
                converter,
                normaliser: SourceNormaliser::new(),
                converted: Vec::new(),
            }))));
        }
        Ok(None)
    }

    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        match self {
            Self::Undecodable => {
                into.extend_from_slice(UNDECODABLE_SOURCE);
                *self = Self::Done;
                Ok(true)
            }
            Self::Converting(converting) => {
                let Converting {
                    container,
                    decompression,
                    converter,
                    normaliser,
                    converted,
                } = converting.as_mut();
                converted.clear();
                let ended = match decompression.next(container)? {
                    Decompressed::Chunk(chunk) => {
                        converter.convert(chunk, converted);
                        false
                    }
                    Decompressed::End(tail) => {
                        converter.convert(tail, converted);
                        true
                    }
                    Decompressed::Damaged => return Ok(false),
                };
                normaliser.take(converted, into);
                if ended {
                    normaliser.finish(into);
                    *self = Self::Done;
                }
                Ok(true)
            }
            Self::Done => Ok(false),
        }
    }
}

fn checked(
    container: &mut StreamedContainer<ChainedStream<'_>>,
    offset: u32,
    codepage: Codepage,
) -> Result<Checked, InputError> {
    let Some(mut decompression) = Decompression::from(u64::from(offset), u64::MAX) else {
        return Ok(Checked::NotDecompressed);
    };
    let mut check = ConversionCheck::new(codepage);
    let mut produced = false;
    loop {
        match decompression.next(container)? {
            Decompressed::Chunk(chunk) => {
                produced |= !chunk.is_empty();
                check.take(chunk);
            }
            Decompressed::End(tail) => {
                produced |= !tail.is_empty();
                check.take(tail);
                break;
            }
            Decompressed::Damaged => return Ok(Checked::NotDecompressed),
        }
    }
    if !produced {
        return Ok(Checked::NotDecompressed);
    }
    Ok(match check.finish() {
        Some(converter) => Checked::Converts(converter),
        None => Checked::Undecodable,
    })
}
