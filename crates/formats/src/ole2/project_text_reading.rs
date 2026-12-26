use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::StoreError;
use crate::charged_list::ChargedList;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::ole2::codepages::{Codepage, Converter, Decoding, Losses, work_of_converting};
use crate::ole2::compressed_container::{Decompressed, StreamedContainer};
use crate::ole2::normalised_source::SourceNormaliser;
use crate::ole2::project_text::{ModuleSource, ProjectSegment, ProjectText};
use crate::ole2::sectors::Sectors;
use crate::ole2::source_decompression::{SourceDecompression, SourceReading};
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::stream_texts::{
    Check, Checking, ChunksTaken, SourceDamage, TextAt, TextsChecked, Verdict,
};
use crate::pulled::{Pull, Reading};

const UNDECODABLE_SOURCE: &[u8] = b"\n<Error decoding module data>\n";
const MAP_ENTRY_BYTES: u64 = 128;
const ONE_TEXT_LOOKED_UP: SetupWork = SetupWork::DocumentWalk {
    objects_read: 1,
    bytes_examined: 0,
    searches: 0,
};

#[derive(Debug, Clone)]
struct ConvertedModule {
    chain: StreamChain,
    offset: u32,
    codepage: Codepage,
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

    fn may_be_read(&mut self, chain: StreamChain, bytes: u64, sources: SourceReading) -> bool;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LeftOutOfTheText {
    pub cut_by_the_module_size: bool,
    pub damage: SourceDamage,
    pub read_too_often: bool,
    pub is_read_otherwise: bool,
}

impl LeftOutOfTheText {
    fn note(&mut self, check: &Check) {
        self.damage = self.damage.max(check.damage());
        self.is_read_otherwise |= check.chunks_taken == ChunksTaken::Otherwise;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReadAs {
    pub decoding: Decoding,
    pub sources: SourceReading,
}

type ModuleKey = (String, TextAt);

fn key_of(source: &ModuleSource) -> ModuleKey {
    (source.stream_name.clone(), text_at(source))
}

const fn text_at(source: &ModuleSource) -> TextAt {
    TextAt {
        offset: source.offset,
        codepage: source.codepage,
    }
}

pub struct ProjectSources<'o> {
    sectors: Rc<Sectors<'o>>,
    work: WorkMeter,
    memory: BoundedMemory,
    modules: BTreeSet<ModuleKey>,
    checked: BTreeMap<String, BTreeMap<StreamChain, Option<TextsChecked>>>,
    given: BTreeMap<ModuleKey, Option<usize>>,
    room_for_the_given: GrowingRoom,
    texts: ChargedList<SourceText>,
    sources: ChargedList<SourceAt>,
    largest_module: u64,
    left_out: LeftOutOfTheText,
    read_as: ReadAs,
    losses: Losses,
}

impl<'o> ProjectSources<'o> {
    pub fn within(
        sectors: &Rc<Sectors<'o>>,
        read_as: ReadAs,
        largest_module: Option<u64>,
        work: WorkMeter,
        memory: &BoundedMemory,
    ) -> Self {
        Self {
            sectors: Rc::clone(sectors),
            work,
            memory: memory.clone(),
            modules: BTreeSet::new(),
            checked: BTreeMap::new(),
            given: BTreeMap::new(),
            room_for_the_given: memory.growing_room(),
            texts: ChargedList::within(memory),
            sources: ChargedList::within(memory),
            largest_module: largest_module.unwrap_or(u64::MAX),
            left_out: LeftOutOfTheText::default(),
            read_as,
            losses: Losses::default(),
        }
    }

    pub const fn left_out(&self) -> LeftOutOfTheText {
        self.left_out
    }

    pub const fn losses(&self) -> Losses {
        self.losses
    }

    pub const fn note_a_module_not_found(&mut self) {
        self.left_out.damage = SourceDamage::LeavesSourceUnread;
    }

    pub fn expect(&mut self, source: &ModuleSource) -> Result<(), ModuleError> {
        let key = key_of(source);
        if self.modules.contains(&key) {
            return Ok(());
        }
        self.hold_the_name(&key.0)?;
        self.modules.insert(key);
        Ok(())
    }

    fn hold_the_name(&mut self, name: &String) -> Result<(), ModuleError> {
        let bytes = u64::try_from(name.capacity()).unwrap_or(u64::MAX);
        if self
            .room_for_the_given
            .grown_by(bytes.saturating_add(MAP_ENTRY_BYTES))
        {
            Ok(())
        } else {
            Err(without_memory())
        }
    }

    fn checked(
        &mut self,
        chain: StreamChain,
        source: &ModuleSource,
    ) -> Result<Option<Check>, ModuleError> {
        self.work
            .charge_setup_within_the_budget(ONE_TEXT_LOOKED_UP)?;
        let name = &source.stream_name;
        let known = |checked: &BTreeMap<String, BTreeMap<_, _>>| {
            checked
                .get(name)
                .is_some_and(|streams| streams.contains_key(&chain))
        };
        if !known(&self.checked) {
            self.hold_the_name(name)?;
            let texts = self.texts_checked(chain, name)?;
            self.checked
                .entry(name.clone())
                .or_default()
                .insert(chain, texts);
        }
        Ok(self
            .checked
            .get(name)
            .and_then(|streams| streams.get(&chain))
            .and_then(Option::as_ref)
            .and_then(|texts| texts.at(text_at(source)))
            .cloned())
    }

    fn texts_checked(
        &self,
        chain: StreamChain,
        name: &str,
    ) -> Result<Option<TextsChecked>, ModuleError> {
        let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), chain)? else {
            return Ok(None);
        };
        let mut texts = ChargedList::within(&self.memory);
        let from = (name.to_owned(), TextAt::FIRST_IN_ORDER);
        for (_, text) in self
            .modules
            .range(from..)
            .take_while(|(module, _)| module == name)
        {
            if !texts.pushed(*text) {
                return Err(without_memory());
            }
        }
        let checking = Checking {
            reading: self.read_as.sources,
            decoding: self.read_as.decoding,
            largest_text: self.largest_module,
            stream_length: stream.length(),
            work: &self.work,
            memory: &self.memory,
        };
        match checking.texts_of(&stream, texts.as_slice())? {
            Some(checked) => Ok(Some(checked)),
            None => Err(without_memory()),
        }
    }

    pub fn note(
        &mut self,
        record: usize,
        source: &ModuleSource,
        beside_it: &mut dyn ModuleStreams,
    ) -> Result<(), ModuleError> {
        let key = key_of(source);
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
                self.first_that_converts(record, source, &chains, beside_it)?
            }
        };
        self.hold_the_name(&key.0)?;
        self.given.insert(key, text);
        Ok(())
    }

    fn first_that_converts(
        &mut self,
        record: usize,
        source: &ModuleSource,
        chains: &[StreamChain],
        beside_it: &mut dyn ModuleStreams,
    ) -> Result<Option<usize>, ModuleError> {
        for chain in chains {
            let read = u64::from(chain.declared_size.saturating_sub(source.offset));
            if !beside_it.may_be_read(*chain, read, self.read_as.sources) {
                self.left_out.read_too_often = true;
                return Ok(None);
            }
            let Some(check) = self.checked(*chain, source)? else {
                return Ok(None);
            };
            self.left_out.note(&check);
            if let Some(text) = self.text_of(*chain, source, check) {
                return self.text_kept(record, text).map(Some);
            }
        }
        Ok(None)
    }

    fn every_one(
        &mut self,
        record: usize,
        source: &ModuleSource,
        chains: &[StreamChain],
        beside_it: &mut dyn ModuleStreams,
    ) -> Result<(), ModuleError> {
        for chain in chains {
            let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), *chain)? else {
                continue;
            };
            let read = stream.length().saturating_sub(u64::from(source.offset));
            if !beside_it.may_be_read(*chain, read, self.read_as.sources) {
                self.left_out.read_too_often = true;
                break;
            }
            let Some(check) = self.checked(*chain, source)? else {
                continue;
            };
            self.left_out.note(&check);
            if let Some(text) = self.text_of(*chain, source, check) {
                self.text_kept(record, text)?;
            }
        }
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
                codepage: source.codepage,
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
            text: ProjectText::of(records, sources.read_as.decoding, sources.work.clone()),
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
                    self.module = ModuleReading::new(self.sources, module)?;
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
    decompression: SourceDecompression,
    codepage: Codepage,
    converter: Converter,
    normaliser: SourceNormaliser,
    converted: Vec<u8>,
    kept: u64,
    read: u64,
    ended: bool,
    work: WorkMeter,
}

impl<'o> ModuleReading<'o> {
    fn new(
        sources: &ProjectSources<'o>,
        module: &ConvertedModule,
    ) -> Result<Option<Self>, InputError> {
        let work = &sources.work;
        let Some(stream) = ChainedStream::measured(Rc::clone(&sources.sectors), module.chain)?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            container: StreamedContainer::new(stream, Reading::Again),
            decompression: SourceDecompression::from(
                sources.read_as.sources,
                u64::from(module.offset),
                work.clone(),
            ),
            codepage: module.codepage,
            converter: module.converter.clone(),
            work: work.clone(),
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
        self.work
            .charge_setup_within_the_budget(work_of_converting(piece, self.codepage))?;
        self.converter.convert(piece, &mut self.converted);
        self.ended |= self.read >= self.kept;
        if self.ended {
            self.converter.finish(&mut self.converted);
        }
        self.work
            .charge_setup_within_the_budget(SetupWork::SourceNormalised {
                bytes: self.converted.len(),
            })?;
        self.normaliser.take(&self.converted, into);
        if self.ended {
            self.normaliser.finish(into);
        }
        Ok(true)
    }
}
