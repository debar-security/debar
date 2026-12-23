use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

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
        stream_name: String,
        chains: Rc<[StreamChain]>,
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
    kept: u64,
}

pub struct CheckedText {
    pub segments: Rc<[TextSegment]>,
    pub cut_by_the_module_size: bool,
    pub a_source_is_damaged: bool,
    pub a_source_is_in_an_unread_codepage: bool,
}

pub fn checked_text(
    sectors: &Rc<Sectors<'_>>,
    located: Vec<LocatedSegment>,
    largest_module: Option<u64>,
    work: &WorkMeter,
) -> Result<CheckedText, InputError> {
    let mut modules = Modules {
        work: work.clone(),
        streams: BTreeMap::new(),
        indices: BTreeMap::new(),
        texts: Vec::new(),
        largest_module: largest_module.unwrap_or(u64::MAX),
        cut_by_the_module_size: false,
        a_source_is_damaged: false,
        a_source_is_in_an_unread_codepage: false,
    };
    let mut written = Vec::new();
    for segment in located {
        match segment {
            LocatedSegment::Text(text) => written.push(Written::Text(text)),
            LocatedSegment::Source {
                stream_name,
                chains,
                offset,
                codepage,
            } => {
                let key = ModuleKey {
                    stream_name,
                    offset,
                    codepage: codepage.0,
                };
                written.push(Written::Module(
                    modules.index_of(sectors, key, &chains, codepage)?,
                ));
            }
        }
    }
    Ok(modules.text(written))
}

enum Written {
    Text(Vec<u8>),
    Module(usize),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ModuleKey {
    stream_name: String,
    offset: u32,
    codepage: u16,
}

enum ModuleText {
    Nothing,
    Undecodable,
    Converts(ConvertedModule),
}

struct Modules<'o> {
    work: WorkMeter,
    streams: BTreeMap<StreamChain, ChainedStream<'o>>,
    indices: BTreeMap<ModuleKey, usize>,
    texts: Vec<ModuleText>,
    largest_module: u64,
    cut_by_the_module_size: bool,
    a_source_is_damaged: bool,
    a_source_is_in_an_unread_codepage: bool,
}

impl<'o> Modules<'o> {
    fn index_of(
        &mut self,
        sectors: &Rc<Sectors<'o>>,
        key: ModuleKey,
        chains: &[StreamChain],
        codepage: Codepage,
    ) -> Result<usize, InputError> {
        if let Some(index) = self.indices.get(&key) {
            return Ok(*index);
        }
        let text = self.first_text(sectors, &key, chains, codepage)?;
        let index = self.texts.len();
        self.texts.push(text);
        self.indices.insert(key, index);
        Ok(index)
    }

    fn first_text(
        &mut self,
        sectors: &Rc<Sectors<'o>>,
        key: &ModuleKey,
        chains: &[StreamChain],
        codepage: Codepage,
    ) -> Result<ModuleText, InputError> {
        let mut damaged = chains.is_empty();
        for chain in chains {
            let Some(stream) = measured(&mut self.streams, sectors, *chain)? else {
                return Ok(ModuleText::Nothing);
            };
            let mut container = StreamedContainer::new(stream, Reading::First);
            let check = checked(
                &mut container,
                Decompression::from(u64::from(key.offset), self.work.clone()),
                codepage,
                self.largest_module,
            )?;
            self.a_source_is_damaged |= check.copies_from_before_its_start;
            let converter = match check.verdict {
                Verdict::NotDecompressed if check.cut_by_the_module_size => {
                    self.cut_by_the_module_size = true;
                    continue;
                }
                Verdict::Damaged => {
                    damaged = true;
                    continue;
                }
                Verdict::NotDecompressed => continue,
                Verdict::Undecodable => {
                    self.cut_by_the_module_size |= check.cut_by_the_module_size;
                    self.a_source_is_in_an_unread_codepage |= !check.cut_by_the_module_size;
                    return Ok(ModuleText::Undecodable);
                }
                Verdict::Converts(converter) => {
                    self.cut_by_the_module_size |= check.cut_by_the_module_size;
                    converter
                }
            };
            return Ok(ModuleText::Converts(ConvertedModule {
                chain: *chain,
                offset: key.offset,
                converter,
                kept: check.kept,
            }));
        }
        self.a_source_is_damaged |= damaged;
        Ok(ModuleText::Nothing)
    }

    fn text(self, written: Vec<Written>) -> CheckedText {
        let segments: Vec<TextSegment> = written
            .into_iter()
            .filter_map(|written| match written {
                Written::Text(text) => Some(TextSegment::Text(text)),
                Written::Module(index) => match self.texts.get(index) {
                    None | Some(ModuleText::Nothing) => None,
                    Some(ModuleText::Undecodable) => {
                        Some(TextSegment::Text(UNDECODABLE_SOURCE.to_vec()))
                    }
                    Some(ModuleText::Converts(module)) => Some(TextSegment::Source(module.clone())),
                },
            })
            .collect();
        CheckedText {
            segments: segments.into(),
            cut_by_the_module_size: self.cut_by_the_module_size,
            a_source_is_damaged: self.a_source_is_damaged,
            a_source_is_in_an_unread_codepage: self.a_source_is_in_an_unread_codepage,
        }
    }
}

fn measured<'s, 'o>(
    streams: &'s mut BTreeMap<StreamChain, ChainedStream<'o>>,
    sectors: &Rc<Sectors<'o>>,
    chain: StreamChain,
) -> Result<Option<&'s ChainedStream<'o>>, InputError> {
    Ok(match streams.entry(chain) {
        Entry::Occupied(measured) => Some(measured.into_mut()),
        Entry::Vacant(unmeasured) => ChainedStream::measured(Rc::clone(sectors), chain)?
            .map(|stream| &*unmeasured.insert(stream)),
    })
}

struct Check {
    verdict: Verdict,
    kept: u64,
    cut_by_the_module_size: bool,
    copies_from_before_its_start: bool,
}

enum Verdict {
    Damaged,
    NotDecompressed,
    Undecodable,
    Converts(Converter),
}

fn checked<S: ObjectBytes>(
    container: &mut StreamedContainer<S>,
    mut decompression: Decompression,
    codepage: Codepage,
    largest_module: u64,
) -> Result<Check, InputError> {
    const NOT_DECOMPRESSED: Check = Check {
        verdict: Verdict::NotDecompressed,
        kept: 0,
        cut_by_the_module_size: false,
        copies_from_before_its_start: false,
    };
    const CUT_TO_NOTHING: Check = Check {
        verdict: Verdict::NotDecompressed,
        kept: 0,
        cut_by_the_module_size: true,
        copies_from_before_its_start: false,
    };
    let mut check = ConversionCheck::new(codepage);
    let mut kept = 0u64;
    let mut past_the_largest = false;
    loop {
        match decompression.next(container)? {
            Decompressed::Chunk(window) => {
                if past_the_largest {
                    continue;
                }
                let after = kept.saturating_add(window.length());
                if after > largest_module {
                    past_the_largest = true;
                    decompression.keep_positions_only();
                    continue;
                }
                check.take(window);
                kept = after;
            }
            Decompressed::End(tail) => {
                let after = kept.saturating_add(tail.length());
                if past_the_largest || after > largest_module {
                    if !tail.is_empty() {
                        return Ok(CUT_TO_NOTHING);
                    }
                } else {
                    check.take(tail);
                    kept = after;
                }
                break;
            }
            Decompressed::Damaged => {
                return Ok(Check {
                    verdict: Verdict::Damaged,
                    ..NOT_DECOMPRESSED
                });
            }
        }
    }
    if kept == 0 {
        return Ok(if past_the_largest {
            CUT_TO_NOTHING
        } else {
            NOT_DECOMPRESSED
        });
    }
    let converts_within = check.allocates_within(largest_module);
    let verdict = if converts_within {
        check
            .finish()
            .map_or(Verdict::Undecodable, Verdict::Converts)
    } else {
        Verdict::Undecodable
    };
    Ok(Check {
        verdict,
        kept,
        cut_by_the_module_size: past_the_largest || !converts_within,
        copies_from_before_its_start: decompression.copied_from_before_its_start(),
    })
}

pub struct ProjectTextReading<'o> {
    sectors: Rc<Sectors<'o>>,
    work: WorkMeter,
    segments: Rc<[TextSegment]>,
    next: usize,
    module: Option<ModuleReading<'o>>,
}

impl<'o> ProjectTextReading<'o> {
    pub const fn new(
        sectors: Rc<Sectors<'o>>,
        segments: Rc<[TextSegment]>,
        work: WorkMeter,
    ) -> Self {
        Self {
            sectors,
            work,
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
                    self.module = ModuleReading::new(
                        &self.sectors,
                        module,
                        Decompression::from(u64::from(module.offset), self.work.clone()),
                    )?;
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
    kept: u64,
    read: u64,
    ended: bool,
}

impl<'o> ModuleReading<'o> {
    fn new(
        sectors: &Rc<Sectors<'o>>,
        module: &ConvertedModule,
        decompression: Decompression,
    ) -> Result<Option<Self>, InputError> {
        let Some(stream) = ChainedStream::measured(Rc::clone(sectors), module.chain)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            container: StreamedContainer::new(stream, Reading::Again),
            decompression,
            converter: module.converter.clone(),
            normaliser: SourceNormaliser::new(),
            converted: Vec::new(),
            kept: module.kept,
            read: 0,
            ended: false,
        }))
    }

    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if self.ended {
            return Ok(false);
        }
        self.converted.clear();
        let left = usize::try_from(self.kept.saturating_sub(self.read)).unwrap_or(usize::MAX);
        let piece = match self.decompression.next(&mut self.container)? {
            Decompressed::Chunk(window) => window,
            Decompressed::End(tail) => {
                self.ended = true;
                tail
            }
            Decompressed::Damaged => return Ok(false),
        };
        let piece = piece.get(..left).unwrap_or(piece);
        self.read = self.read.saturating_add(piece.length());
        self.converter.convert(piece, &mut self.converted);
        self.ended |= self.read >= self.kept;
        self.normaliser.take(&self.converted, into);
        if self.ended {
            self.normaliser.finish(into);
        }
        Ok(true)
    }
}
