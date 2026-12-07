use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BinaryHeap};
use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::held_bytes::HeldBytes;
use crate::ole2::codepages::{Codepage, ConversionCheck, Converter};
use crate::ole2::compressed_container::{Decompressed, Decompression, StreamedContainer};
use crate::ole2::normalised_source::SourceNormaliser;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::pulled::{Pull, Reading};

const HELD_PIECE_BYTES: usize = 64 * 1024;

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
    Held(Rc<[HeldBytes]>),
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
    pub length: u64,
    pub cut_by_the_module_size: bool,
}

pub fn checked_text(
    sectors: &Rc<Sectors<'_>>,
    located: Vec<LocatedSegment>,
    largest_module: Option<u64>,
    room_to_hold: u64,
    work: &WorkMeter,
    hold: &dyn Fn(Vec<u8>) -> Result<HeldBytes, Vec<u8>>,
) -> Result<CheckedText, InputError> {
    let mut modules = Modules {
        hold,
        work: work.clone(),
        streams: BTreeMap::new(),
        indices: BTreeMap::new(),
        texts: Vec::new(),
        held: BinaryHeap::new(),
        held_bytes: 0,
        most_held: room_to_hold.checked_div(2).unwrap_or(0),
        largest_module: largest_module.unwrap_or(u64::MAX),
        cut_by_the_module_size: false,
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
    Converts {
        module: ConvertedModule,
        length: u64,
        held: Option<Rc<[HeldBytes]>>,
    },
}

struct Modules<'o, 'h> {
    hold: &'h dyn Fn(Vec<u8>) -> Result<HeldBytes, Vec<u8>>,
    work: WorkMeter,
    streams: BTreeMap<StreamChain, ChainedStream<'o>>,
    indices: BTreeMap<ModuleKey, usize>,
    texts: Vec<ModuleText>,
    held: BinaryHeap<(u64, usize)>,
    held_bytes: u64,
    most_held: u64,
    largest_module: u64,
    cut_by_the_module_size: bool,
}

impl<'o> Modules<'o, '_> {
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
        let (text, normalised) = self.first_text(sectors, &key, chains, codepage)?;
        let index = self.texts.len();
        self.texts.push(text);
        self.indices.insert(key, index);
        if let Some(normalised) = normalised {
            self.offer_to_hold(index, normalised);
        }
        Ok(index)
    }

    fn first_text(
        &mut self,
        sectors: &Rc<Sectors<'o>>,
        key: &ModuleKey,
        chains: &[StreamChain],
        codepage: Codepage,
    ) -> Result<(ModuleText, Option<Vec<HeldBytes>>), InputError> {
        for chain in chains {
            let stream = measured(&mut self.streams, sectors, *chain)?;
            let mut container = StreamedContainer::new(stream, Reading::First);
            let check = checked(
                &mut container,
                Decompression::from(u64::from(key.offset), self.work.clone()),
                codepage,
                self.largest_module,
            )?;
            let converter = match check.verdict {
                Verdict::NotDecompressed if check.cut_by_the_module_size => {
                    self.cut_by_the_module_size = true;
                    continue;
                }
                Verdict::NotDecompressed => continue,
                Verdict::Undecodable => {
                    self.cut_by_the_module_size |= check.cut_by_the_module_size;
                    return Ok((ModuleText::Undecodable, None));
                }
                Verdict::Converts(converter) => {
                    self.cut_by_the_module_size |= check.cut_by_the_module_size;
                    converter
                }
            };
            let module = ConvertedModule {
                chain: *chain,
                offset: key.offset,
                converter,
                kept: check.kept,
            };
            let normalised = self.normalised(sectors, &module)?;
            return Ok((
                ModuleText::Converts {
                    module,
                    length: normalised.length,
                    held: None,
                },
                normalised.bytes,
            ));
        }
        Ok((ModuleText::Nothing, None))
    }

    fn normalised(
        &self,
        sectors: &Rc<Sectors<'_>>,
        module: &ConvertedModule,
    ) -> Result<Normalised, InputError> {
        let mut normalised = Normalised {
            length: 0,
            bytes: Some(Vec::new()),
        };
        let mut reading = ModuleReading::new(
            sectors,
            module,
            Decompression::from(u64::from(module.offset), self.work.clone()),
        )?;
        let mut piece = Vec::new();
        let mut filling = Vec::new();
        while reading.pull(&mut piece)? {
            normalised.length = normalised.length.saturating_add(piece.length());
            if normalised.length > self.most_held {
                normalised.bytes = None;
            }
            if let Some(held) = &mut normalised.bytes {
                for byte_run in piece.chunks(HELD_PIECE_BYTES) {
                    let room = HELD_PIECE_BYTES.saturating_sub(filling.len());
                    let (into_this, rest) = byte_run.split_at(room.min(byte_run.len()));
                    filling.extend_from_slice(into_this);
                    if filling.len() == HELD_PIECE_BYTES {
                        let full =
                            std::mem::replace(&mut filling, Vec::with_capacity(HELD_PIECE_BYTES));
                        let Ok(charged) = (self.hold)(full) else {
                            normalised.bytes = None;
                            break;
                        };
                        held.push(charged);
                        filling.extend_from_slice(rest);
                    }
                }
            }
            if normalised.bytes.is_none() {
                filling = Vec::new();
            }
            piece.clear();
        }
        if !filling.is_empty() {
            let last = normalised
                .bytes
                .as_mut()
                .map(|held| (self.hold)(filling).map(|charged| held.push(charged)));
            if matches!(last, Some(Err(_))) {
                normalised.bytes = None;
            }
        }
        Ok(normalised)
    }

    fn offer_to_hold(&mut self, index: usize, normalised: Vec<HeldBytes>) {
        let length = held_length(&normalised);
        while self.held_bytes.saturating_add(length) > self.most_held {
            match self.held.peek() {
                Some(&(largest, _)) if largest > length => {}
                _ => break,
            }
            let Some((released, released_index)) = self.held.pop() else {
                break;
            };
            if let Some(ModuleText::Converts { held, .. }) = self.texts.get_mut(released_index) {
                *held = None;
            }
            self.held_bytes = self.held_bytes.saturating_sub(released);
        }
        if self.held_bytes.saturating_add(length) > self.most_held {
            return;
        }
        if let Some(ModuleText::Converts { held, .. }) = self.texts.get_mut(index) {
            *held = Some(normalised.into());
            self.held.push((length, index));
            self.held_bytes = self.held_bytes.saturating_add(length);
        }
    }

    fn text(self, written: Vec<Written>) -> CheckedText {
        let mut length = 0u64;
        let mut segments = Vec::new();
        for written in written {
            let segment = match written {
                Written::Text(text) => Some(TextSegment::Text(text)),
                Written::Module(index) => match self.texts.get(index) {
                    None | Some(ModuleText::Nothing) => None,
                    Some(ModuleText::Undecodable) => {
                        Some(TextSegment::Text(UNDECODABLE_SOURCE.to_vec()))
                    }
                    Some(ModuleText::Converts {
                        held: Some(held), ..
                    }) => Some(TextSegment::Held(Rc::clone(held))),
                    Some(ModuleText::Converts {
                        module,
                        length: module_length,
                        held: None,
                    }) => {
                        length = length.saturating_add(*module_length);
                        Some(TextSegment::Source(module.clone()))
                    }
                },
            };
            match &segment {
                Some(TextSegment::Text(text)) => length = length.saturating_add(text.length()),
                Some(TextSegment::Held(held)) => {
                    length = length.saturating_add(held_length(held));
                }
                Some(TextSegment::Source(_)) | None => {}
            }
            segments.extend(segment);
        }
        CheckedText {
            segments: segments.into(),
            length,
            cut_by_the_module_size: self.cut_by_the_module_size,
        }
    }
}

fn measured<'s, 'o>(
    streams: &'s mut BTreeMap<StreamChain, ChainedStream<'o>>,
    sectors: &Rc<Sectors<'o>>,
    chain: StreamChain,
) -> Result<&'s ChainedStream<'o>, InputError> {
    Ok(match streams.entry(chain) {
        Entry::Occupied(measured) => measured.into_mut(),
        Entry::Vacant(unmeasured) => {
            unmeasured.insert(ChainedStream::measured(Rc::clone(sectors), chain)?)
        }
    })
}

struct Normalised {
    length: u64,
    bytes: Option<Vec<HeldBytes>>,
}

struct Check {
    verdict: Verdict,
    kept: u64,
    cut_by_the_module_size: bool,
}

enum Verdict {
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
    };
    const CUT_TO_NOTHING: Check = Check {
        verdict: Verdict::NotDecompressed,
        kept: 0,
        cut_by_the_module_size: true,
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
            Decompressed::Damaged => return Ok(NOT_DECOMPRESSED),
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
    })
}

pub struct ProjectTextReading<'o> {
    sectors: Rc<Sectors<'o>>,
    work: WorkMeter,
    segments: Rc<[TextSegment]>,
    next: usize,
    module: Option<ModuleReading<'o>>,
    held: Option<HeldReading>,
}

struct HeldReading {
    pieces: Rc<[HeldBytes]>,
    next: usize,
}

impl HeldReading {
    fn pull(&mut self, into: &mut Vec<u8>) -> bool {
        let Some(piece) = self.pieces.get(self.next) else {
            return false;
        };
        self.next = self.next.saturating_add(1);
        into.extend_from_slice(piece.as_slice());
        true
    }
}

fn held_length(pieces: &[HeldBytes]) -> u64 {
    pieces.iter().fold(0, |length, piece| {
        length.saturating_add(piece.as_slice().length())
    })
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
            held: None,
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
            if let Some(held) = &mut self.held {
                if held.pull(into) {
                    return Ok(true);
                }
                self.held = None;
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
                TextSegment::Held(held) => {
                    self.held = Some(HeldReading {
                        pieces: Rc::clone(held),
                        next: 0,
                    });
                }
                TextSegment::Source(module) => {
                    self.module = Some(ModuleReading::new(
                        &self.sectors,
                        module,
                        Decompression::reading_again(u64::from(module.offset), self.work.clone()),
                    )?);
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
    ) -> Result<Self, InputError> {
        let stream = ChainedStream::measured(Rc::clone(sectors), module.chain)?;
        Ok(Self {
            container: StreamedContainer::new(stream, Reading::Again),
            decompression,
            converter: module.converter.clone(),
            normaliser: SourceNormaliser::new(),
            converted: Vec::new(),
            kept: module.kept,
            read: 0,
            ended: false,
        })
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
