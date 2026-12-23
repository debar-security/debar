use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::StoreError;
use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::ole2::codepages::{ConversionCheck, Converter, Decoding, Losses};
use crate::ole2::compressed_container::{Decompressed, Decompression, StreamedContainer};
use crate::ole2::normalised_source::SourceNormaliser;
use crate::ole2::project_text::{ModuleSource, ProjectSegment, ProjectText};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::pulled::{Pull, Reading};

const UNDECODABLE_SOURCE: &[u8] = b"\n<Error decoding module data>\n";
const MAP_ENTRY_BYTES: u64 = 128;

#[derive(Debug, Clone)]
struct ConvertedModule {
    chain: StreamChain,
    offset: u32,
    converter: Converter,
    kept: u64,
}

enum SourceText {
    Undecodable,
    Converts(ConvertedModule),
}

struct SourceAt {
    record: usize,
    text: usize,
}

pub enum StreamsOfAModule {
    FirstThatConverts(Vec<StreamChain>),
    Every(Vec<StreamChain>),
    GivenBefore,
}

pub trait ModuleStreams {
    fn of(&mut self, source: &ModuleSource) -> Result<StreamsOfAModule, InputError>;

    fn may_be_read(&mut self, bytes: u64) -> bool;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LeftOutOfTheText {
    pub cut_by_the_module_size: bool,
    pub damaged: bool,
    pub read_too_often: bool,
}

type ModuleKey = (String, u32, u16);

pub struct ProjectSources<'o> {
    sectors: Rc<Sectors<'o>>,
    work: WorkMeter,
    streams: BTreeMap<StreamChain, ChainedStream<'o>>,
    given: BTreeMap<ModuleKey, Option<usize>>,
    room_for_the_given: GrowingRoom,
    texts: ChargedList<SourceText>,
    sources: ChargedList<SourceAt>,
    largest_module: u64,
    left_out: LeftOutOfTheText,
    decoding: Decoding,
    losses: Losses,
}

impl<'o> ProjectSources<'o> {
    pub fn within(
        sectors: &Rc<Sectors<'o>>,
        decoding: Decoding,
        largest_module: Option<u64>,
        work: WorkMeter,
        memory: &BoundedMemory,
    ) -> Self {
        Self {
            sectors: Rc::clone(sectors),
            work,
            streams: BTreeMap::new(),
            given: BTreeMap::new(),
            room_for_the_given: memory.growing_room(),
            texts: ChargedList::within(memory),
            sources: ChargedList::within(memory),
            largest_module: largest_module.unwrap_or(u64::MAX),
            left_out: LeftOutOfTheText::default(),
            decoding,
            losses: Losses::default(),
        }
    }

    pub const fn left_out(&self) -> LeftOutOfTheText {
        self.left_out
    }

    pub const fn losses(&self) -> Losses {
        self.losses
    }

    pub fn note(
        &mut self,
        record: usize,
        source: &ModuleSource,
        beside_it: &mut dyn ModuleStreams,
    ) -> Result<(), ModuleError> {
        let key = (source.stream_name.clone(), source.offset, source.codepage.0);
        if let Some(text) = self.given.get(&key) {
            return match *text {
                Some(text) => self.note_a_text(SourceAt { record, text }),
                None => Ok(()),
            };
        }
        let text = match beside_it.of(source)? {
            StreamsOfAModule::GivenBefore => return Ok(()),
            StreamsOfAModule::Every(chains) => {
                return self.every_one(record, source, &chains, beside_it);
            }
            StreamsOfAModule::FirstThatConverts(chains) => {
                self.first_that_converts(record, source, &chains)?
            }
        };
        let bytes = u64::try_from(key.0.capacity()).unwrap_or(u64::MAX);
        if !self
            .room_for_the_given
            .grown_by(bytes.saturating_add(MAP_ENTRY_BYTES))
        {
            return Err(without_memory());
        }
        self.given.insert(key, text);
        Ok(())
    }

    fn first_that_converts(
        &mut self,
        record: usize,
        source: &ModuleSource,
        chains: &[StreamChain],
    ) -> Result<Option<usize>, ModuleError> {
        let mut damaged = false;
        for chain in chains {
            let Some(stream) = measured(&mut self.streams, &self.sectors, *chain)? else {
                return Ok(None);
            };
            let check = checked(
                stream,
                (source, self.decoding),
                self.largest_module,
                &self.work,
            )?;
            damaged |= check.is_damaged();
            if let Some(text) = self.text_of(*chain, source, check) {
                return self.text_kept(record, text).map(Some);
            }
        }
        self.left_out.damaged |= damaged;
        Ok(None)
    }

    fn every_one(
        &mut self,
        record: usize,
        source: &ModuleSource,
        chains: &[StreamChain],
        beside_it: &mut dyn ModuleStreams,
    ) -> Result<(), ModuleError> {
        let mut damaged = false;
        let mut converted = false;
        for chain in chains {
            let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), *chain)? else {
                continue;
            };
            let read = stream.length().saturating_sub(u64::from(source.offset));
            if !beside_it.may_be_read(read) {
                self.left_out.read_too_often = true;
                break;
            }
            let check = checked(
                &stream,
                (source, self.decoding),
                self.largest_module,
                &self.work,
            )?;
            damaged |= check.is_damaged();
            if let Some(text) = self.text_of(*chain, source, check) {
                converted = true;
                self.text_kept(record, text)?;
            }
        }
        self.left_out.damaged |= damaged && !converted;
        Ok(())
    }

    fn text_of(
        &mut self,
        chain: StreamChain,
        source: &ModuleSource,
        check: Check,
    ) -> Option<SourceText> {
        self.losses = self.losses.and(check.losses);
        self.left_out.cut_by_the_module_size |= check.cut_by_the_module_size;
        match check.verdict {
            Verdict::Damaged | Verdict::Empty => None,
            Verdict::Undecodable => Some(SourceText::Undecodable),
            Verdict::Converts(converter) => Some(SourceText::Converts(ConvertedModule {
                chain,
                offset: source.offset,
                converter,
                kept: check.kept,
            })),
        }
    }

    fn text_kept(&mut self, record: usize, kept: SourceText) -> Result<usize, ModuleError> {
        let text = self.texts.len();
        if !self.texts.pushed(kept) {
            return Err(without_memory());
        }
        self.note_a_text(SourceAt { record, text })?;
        Ok(text)
    }

    fn note_a_text(&mut self, source: SourceAt) -> Result<(), ModuleError> {
        if self.sources.pushed(source) {
            Ok(())
        } else {
            Err(without_memory())
        }
    }
}

fn without_memory() -> ModuleError {
    StoreError::Refused(Limit::RegeneratedReadingMemory).into()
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
    losses: Losses,
}

impl Check {
    const fn is_damaged(&self) -> bool {
        matches!(self.verdict, Verdict::Damaged)
    }
}

enum Verdict {
    Damaged,
    Empty,
    Undecodable,
    Converts(Converter),
}

fn checked(
    stream: &ChainedStream<'_>,
    (source, decoding): (&ModuleSource, Decoding),
    largest_module: u64,
    work: &WorkMeter,
) -> Result<Check, InputError> {
    let without_text = |verdict, cut_by_the_module_size| Check {
        verdict,
        kept: 0,
        cut_by_the_module_size,
        losses: Losses::default(),
    };
    let mut container = StreamedContainer::new(stream, Reading::First);
    let mut decompression = Decompression::from(u64::from(source.offset), work.clone());
    let mut check = ConversionCheck::new(source.codepage);
    let mut kept = 0u64;
    let mut past_the_largest = false;
    loop {
        match decompression.next(&mut container)? {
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
                        return Ok(without_text(Verdict::Empty, true));
                    }
                } else {
                    check.take(tail);
                    kept = after;
                }
                break;
            }
            Decompressed::Damaged => return Ok(without_text(Verdict::Damaged, false)),
        }
    }
    if kept == 0 {
        return Ok(without_text(Verdict::Empty, past_the_largest));
    }
    let converts_within = check.allocates_within(largest_module);
    let (converter, losses) = check.finish(decoding);
    let verdict = converter
        .filter(|_| converts_within)
        .map_or(Verdict::Undecodable, Verdict::Converts);
    Ok(Check {
        verdict,
        kept,
        cut_by_the_module_size: past_the_largest || !converts_within,
        losses,
    })
}

pub struct ProjectTextReading<'s, 'd, 'o> {
    text: ProjectText<'d>,
    sources: &'s ProjectSources<'o>,
    records: usize,
    next_source: usize,
    module: Option<ModuleReading<'o>>,
}

impl<'s, 'd, 'o> ProjectTextReading<'s, 'd, 'o> {
    pub fn new(records: &'d [u8], sources: &'s ProjectSources<'o>) -> Self {
        Self {
            text: ProjectText::of(records, sources.decoding),
            sources,
            records: 0,
            next_source: 0,
            module: None,
        }
    }

    fn next_source_of_the_records_read(&mut self) -> Option<&'s SourceText> {
        let source = self.sources.sources.as_slice().get(self.next_source)?;
        if source.record >= self.records {
            return None;
        }
        self.next_source = self.next_source.saturating_add(1);
        self.sources.texts.as_slice().get(source.text)
    }
}

impl Pull for ProjectTextReading<'_, '_, '_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        loop {
            if let Some(module) = &mut self.module {
                if module.pull(into)? {
                    return Ok(true);
                }
                self.module = None;
            }
            match self.next_source_of_the_records_read() {
                Some(SourceText::Undecodable) => {
                    into.extend_from_slice(UNDECODABLE_SOURCE);
                    return Ok(true);
                }
                Some(SourceText::Converts(module)) => {
                    self.module =
                        ModuleReading::new(&self.sources.sectors, module, &self.sources.work)?;
                    continue;
                }
                None => {}
            }
            match self.text.next_segment() {
                Ok(Some(ProjectSegment::Text(text))) => {
                    into.extend_from_slice(&text);
                    return Ok(true);
                }
                Ok(Some(ProjectSegment::Source(_))) => {
                    self.records = self.records.saturating_add(1);
                }
                Ok(None) | Err(_) => return Ok(false),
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
        work: &WorkMeter,
    ) -> Result<Option<Self>, InputError> {
        let Some(stream) = ChainedStream::measured(Rc::clone(sectors), module.chain)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            container: StreamedContainer::new(stream, Reading::Again),
            decompression: Decompression::from(u64::from(module.offset), work.clone()),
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
        if self.ended {
            self.converter.finish(&mut self.converted);
        }
        self.normaliser.take(&self.converted, into);
        if self.ended {
            self.normaliser.finish(into);
        }
        Ok(true)
    }
}
