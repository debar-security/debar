use std::collections::BTreeMap;
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::ole2::codepages::{Codepage, ConversionCheck, Converter};
use crate::ole2::compressed_container::{Decompressed, Decompression, StreamedContainer};
use crate::ole2::normalised_source::SourceNormaliser;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::pulled::{Pull, Reading};

const UNDECODABLE_SOURCE: &[u8] = b"\n<Error decoding module data>\n";

pub enum LocatedSegment {
    Text(Vec<u8>),
    Source {
        chains: Vec<StreamChain>,
        offset: u32,
        codepage: Codepage,
    },
}

pub enum TextSegment {
    Text(Vec<u8>),
    Source(ConvertedModule),
}

#[derive(Debug, Clone)]
pub struct ConvertedModule {
    chain: StreamChain,
    offset: u32,
    converter: Converter,
}

pub enum CheckedText {
    Within(Rc<[TextSegment]>),
    Past { needed: u64 },
}

pub fn checked_text(
    sectors: &Rc<Sectors<'_>>,
    located: Vec<LocatedSegment>,
    most_decompressed: u64,
) -> Result<CheckedText, InputError> {
    let mut tally = Tally {
        most: most_decompressed,
        decompressed: 0,
    };
    let mut modules: BTreeMap<ModuleKey, Rc<CheckedModule>> = BTreeMap::new();
    let mut segments = Vec::new();
    for segment in located {
        let (chains, offset, codepage) = match segment {
            LocatedSegment::Text(text) => {
                segments.push(TextSegment::Text(text));
                continue;
            }
            LocatedSegment::Source {
                chains,
                offset,
                codepage,
            } => (chains, offset, codepage),
        };
        let key = ModuleKey {
            chains,
            offset,
            codepage: codepage.0,
        };
        let module = if let Some(module) = modules.get(&key) {
            tally.decompress(module.decompressed);
            Rc::clone(module)
        } else {
            let Some(module) = first_check(sectors, &key.chains, offset, codepage, &mut tally)?
            else {
                return Ok(tally.past());
            };
            let module = Rc::new(module);
            modules.insert(key, Rc::clone(&module));
            module
        };
        if tally.is_past() {
            return Ok(tally.past());
        }
        match &module.text {
            ModuleText::Nothing => {}
            ModuleText::Undecodable => {
                segments.push(TextSegment::Text(UNDECODABLE_SOURCE.to_vec()));
            }
            ModuleText::Converts(converted) => {
                segments.push(TextSegment::Source(converted.clone()));
            }
        }
    }
    Ok(CheckedText::Within(segments.into()))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ModuleKey {
    chains: Vec<StreamChain>,
    offset: u32,
    codepage: u16,
}

struct CheckedModule {
    text: ModuleText,
    decompressed: u64,
}

enum ModuleText {
    Nothing,
    Undecodable,
    Converts(ConvertedModule),
}

struct Tally {
    most: u64,
    decompressed: u64,
}

impl Tally {
    const fn decompress(&mut self, bytes: u64) {
        self.decompressed = self.decompressed.saturating_add(bytes);
    }

    const fn room_to_decompress(&self) -> u64 {
        self.most.saturating_sub(self.decompressed)
    }

    const fn is_past(&self) -> bool {
        self.decompressed > self.most
    }

    fn past(&self) -> CheckedText {
        CheckedText::Past {
            needed: self.decompressed.max(self.most.saturating_add(1)),
        }
    }
}

fn first_check(
    sectors: &Rc<Sectors<'_>>,
    chains: &[StreamChain],
    offset: u32,
    codepage: Codepage,
    tally: &mut Tally,
) -> Result<Option<CheckedModule>, InputError> {
    let mut decompressed = 0u64;
    for chain in chains {
        let stream = ChainedStream::measured(Rc::clone(sectors), *chain)?;
        let mut container = StreamedContainer::new(stream, Reading::First);
        let check = checked(&mut container, offset, codepage, tally.room_to_decompress())?;
        tally.decompress(check.decompressed);
        decompressed = decompressed.saturating_add(check.decompressed);
        let text = match check.verdict {
            Verdict::PastTheMost => return Ok(None),
            Verdict::NotDecompressed => continue,
            Verdict::Undecodable => ModuleText::Undecodable,
            Verdict::Converts(converter) => ModuleText::Converts(ConvertedModule {
                chain: *chain,
                offset,
                converter,
            }),
        };
        return Ok(Some(CheckedModule { text, decompressed }));
    }
    Ok(Some(CheckedModule {
        text: ModuleText::Nothing,
        decompressed,
    }))
}

struct Check {
    verdict: Verdict,
    decompressed: u64,
}

enum Verdict {
    NotDecompressed,
    PastTheMost,
    Undecodable,
    Converts(Converter),
}

fn checked(
    container: &mut StreamedContainer<ChainedStream<'_>>,
    offset: u32,
    codepage: Codepage,
    most_decompressed: u64,
) -> Result<Check, InputError> {
    let Some(mut decompression) = Decompression::from(u64::from(offset), most_decompressed) else {
        return Ok(Check {
            verdict: Verdict::NotDecompressed,
            decompressed: 0,
        });
    };
    let mut check = ConversionCheck::new(codepage);
    let mut produced = false;
    let ended = loop {
        match decompression.next(container)? {
            Decompressed::Chunk(chunk) => {
                produced |= !chunk.is_empty();
                check.take(chunk);
            }
            Decompressed::End(tail) => {
                produced |= !tail.is_empty();
                check.take(tail);
                break None;
            }
            Decompressed::Damaged => break Some(Verdict::NotDecompressed),
            Decompressed::PastTheMost => break Some(Verdict::PastTheMost),
        }
    };
    let verdict = match ended {
        Some(verdict) => verdict,
        None if !produced => Verdict::NotDecompressed,
        None => check
            .finish()
            .map_or(Verdict::Undecodable, Verdict::Converts),
    };
    Ok(Check {
        verdict,
        decompressed: decompression.produced(),
    })
}

pub struct ProjectTextReading<'o> {
    sectors: Rc<Sectors<'o>>,
    segments: Rc<[TextSegment]>,
    next: usize,
    module: Option<ModuleReading<'o>>,
}

impl<'o> ProjectTextReading<'o> {
    pub fn new(sectors: Rc<Sectors<'o>>, segments: Rc<[TextSegment]>) -> Self {
        Self {
            sectors,
            segments,
            next: 0,
            module: None,
        }
    }
}

impl Pull for ProjectTextReading<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        loop {
            if let Some(module) = &mut self.module {
                if module.pull(into)? {
                    return Ok(true);
                }
                self.module = None;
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
                TextSegment::Source(module) => {
                    self.module = ModuleReading::new(&self.sectors, module)?;
                }
            }
        }
    }
}

struct ModuleReading<'o> {
    container: StreamedContainer<ChainedStream<'o>>,
    decompression: Decompression,
    converter: Converter,
    normaliser: SourceNormaliser,
    converted: Vec<u8>,
    ended: bool,
}

impl<'o> ModuleReading<'o> {
    fn new(
        sectors: &Rc<Sectors<'o>>,
        module: &ConvertedModule,
    ) -> Result<Option<Self>, InputError> {
        let Some(decompression) = Decompression::from(u64::from(module.offset), u64::MAX) else {
            return Ok(None);
        };
        let stream = ChainedStream::measured(Rc::clone(sectors), module.chain)?;
        Ok(Some(Self {
            container: StreamedContainer::new(stream, Reading::Again),
            decompression,
            converter: module.converter.clone(),
            normaliser: SourceNormaliser::new(),
            converted: Vec::new(),
            ended: false,
        }))
    }

    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if self.ended {
            return Ok(false);
        }
        self.converted.clear();
        match self.decompression.next(&mut self.container)? {
            Decompressed::Chunk(chunk) => self.converter.convert(chunk, &mut self.converted),
            Decompressed::End(tail) => {
                self.converter.convert(tail, &mut self.converted);
                self.ended = true;
            }
            Decompressed::Damaged | Decompressed::PastTheMost => return Ok(false),
        }
        self.normaliser.take(&self.converted, into);
        if self.ended {
            self.normaliser.finish(into);
        }
        Ok(true)
    }
}
