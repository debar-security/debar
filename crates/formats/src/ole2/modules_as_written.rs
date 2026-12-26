use std::collections::VecDeque;
use std::rc::Rc;

use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::ole2::beside_the_reference::{BesideTheReference, DamageBeside};
use crate::ole2::compressed_container::{Decompressed, StreamedContainer};
use crate::ole2::fields_in_order::FieldsInOrder;
use crate::ole2::folders::{FolderScan, PROJECT_DIRECTORY_STREAM};
use crate::ole2::macros_looked_for::MacrosLookedFor;
use crate::ole2::performance_cache::{PerformanceCache, modules_named_in};
use crate::ole2::sectors::Sectors;
use crate::ole2::source_decompression::{Ending, SourceDecompression, SourceReading};
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::stream_decoding::matched_as_a_macro;
use crate::ole2::walk::FolderId;
use crate::pulled::Reading;

const OBJECTS_READ_IN_THE_TIME_A_PROJECT_IS_TAKEN_UP: u64 = 4;
const OBJECTS_READ_IN_THE_TIME_A_SOURCE_IS_TAKEN_UP: u64 = 4;
const SEARCHES_FOR_A_MODULE: u64 = 1;
const BYTES_EXAMINED_IN_THE_TIME_A_TOKENS_BYTE_IS_READ: u64 = 2;

pub struct ModulesAsWritten<'o> {
    sectors: Rc<Sectors<'o>>,
    folder: FolderId,
    cache: Rc<PerformanceCache>,
    modules_taken_up: usize,
    streams_of_a_module: Vec<StreamChain>,
    offset: u32,
}

impl<'o> ModulesAsWritten<'o> {
    pub fn of_a_project(
        sectors: &Rc<Sectors<'o>>,
        (project, folder): (StreamChain, FolderId),
        scan: &FolderScan,
        looked_for: &mut MacrosLookedFor,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        context
            .work()
            .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                objects_read: OBJECTS_READ_IN_THE_TIME_A_PROJECT_IS_TAKEN_UP,
                bytes_examined: 0,
                searches: 0,
            })?;
        let Some(cache) = cache_in(sectors, project, scan, looked_for, context)? else {
            return Ok(None);
        };
        match *cache {
            PerformanceCache::Names(_) => Ok(Some(Self {
                sectors: Rc::clone(sectors),
                folder,
                cache,
                modules_taken_up: 0,
                streams_of_a_module: Vec::new(),
                offset: 0,
            })),
            PerformanceCache::WithoutMemory => {
                context
                    .left_out_under(Limit::RegeneratedReadingMemory)
                    .settles(context.content_owed());
                Ok(None)
            }
            PerformanceCache::Unreadable
                if scan
                    .streams_named(folder, PROJECT_DIRECTORY_STREAM)
                    .is_empty() =>
            {
                context
                    .left_out_under(Limit::DamagedStructure)
                    .settles(context.content_owed());
                Ok(None)
            }
            PerformanceCache::Unreadable | PerformanceCache::HoldsNoModule => {
                context.content_owed().was_never_of_this_format(
                    "a cache of compiled modules that names none, whose sources its project's directory names",
                );
                Ok(None)
            }
        }
    }

    pub fn next(
        &mut self,
        scan: &FolderScan,
        looked_for: &mut MacrosLookedFor,
        beside_the_reference: &mut BesideTheReference<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        while pending.is_empty() {
            if let Some(chain) = self.streams_of_a_module.pop() {
                self.sectors.charge_an_entry_kept()?;
                if self.offset >= chain.declared_size {
                    context.reached_silently(Limit::DamagedStructure);
                } else if looked_for.a_source_for_the_first_time(chain, self.offset) {
                    self.source_in(chain, beside_the_reference, context, pending)?;
                }
                continue;
            }
            let PerformanceCache::Names(named) = &*self.cache else {
                return Ok(());
            };
            let Some(module) = named.modules.get(self.modules_taken_up) else {
                return Ok(());
            };
            self.modules_taken_up = self.modules_taken_up.saturating_add(1);
            context
                .work()
                .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                    objects_read: 0,
                    bytes_examined: module.name_bytes(),
                    searches: SEARCHES_FOR_A_MODULE,
                })?;
            if !looked_for.a_module_for_the_first_time(module) {
                continue;
            }
            self.offset = module.offset;
            self.streams_of_a_module = scan.streams_named(self.folder, &module.stream_name);
            if self.streams_of_a_module.is_empty() {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
        Ok(())
    }

    fn source_in(
        &self,
        chain: StreamChain,
        beside_the_reference: &mut BesideTheReference<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        let place = SourceAt {
            chain,
            offset: self.offset,
        };
        let Some(source) =
            source_read(&self.sectors, place, SourceReading::AsTheReference, context)?
        else {
            return Ok(());
        };
        if !(source.is_read_otherwise && BesideTheReference::takes_a_second_reading(context)) {
            if source.is_damaged() {
                context.reached_silently(Limit::DamagedStructure);
            }
            source.handed_on(context, pending);
            return Ok(());
        }
        let mut beside = DamageBeside::left_open_by(source.is_damaged(), context);
        source.handed_on(context, pending);
        beside_the_reference.read(
            &self.sectors,
            context,
            pending,
            |sectors, streams_read, beyond, found| {
                let bytes = u64::from(chain.declared_size.saturating_sub(self.offset));
                if !streams_read.may_be_read(chain, bytes) {
                    beyond.reached_silently(Limit::ExtraSize);
                    return Ok(());
                }
                let reading = SourceReading::AsTheFormatDefines;
                if let Some(source) = source_read(sectors, place, reading, beyond)? {
                    beside.note(source.is_damaged(), beyond);
                    source.handed_on(beyond, found);
                }
                Ok(())
            },
        )?;
        beside.settle(context);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct SourceAt {
    chain: StreamChain,
    offset: u32,
}

struct SourceRead {
    production: Box<dyn Production>,
    written: Written,
    is_read_otherwise: bool,
}

impl SourceRead {
    fn is_damaged(&self) -> bool {
        self.written.is_damaged || self.written.ended == SourceEnded::Damaged
    }

    fn handed_on(self, context: &mut ModuleContext, pending: &mut VecDeque<ModuleOutput<'_>>) {
        let Self {
            production,
            written,
            ..
        } = self;
        if written.is_cut {
            context.reached_silently(Limit::LargestVbaModule);
        }
        let left_out = match written.ended {
            SourceEnded::Damaged => {
                released_unfinished(production);
                return;
            }
            SourceEnded::LeftOutUnder(limit) => Some(limit),
            SourceEnded::HoldsNothing => {
                released_unfinished(production);
                context.content_owed().was_never_of_this_format(
                    "a module's stream that holds nothing but zeros where its source would lie",
                );
                return;
            }
            SourceEnded::HoldsASource => context.admit_a_view(written.length).err(),
        };
        let owed = context.content_owed();
        if let Some(limit) = left_out {
            released_unfinished(production);
            context.left_out_under(limit).settles(owed);
            return;
        }
        pending.push_back(owed.handed_on_as(matched_as_a_macro(production.finished())));
    }
}

fn source_read(
    sectors: &Rc<Sectors<'_>>,
    SourceAt { chain, offset }: SourceAt,
    reading: SourceReading,
    context: &ModuleContext,
) -> Result<Option<SourceRead>, ModuleError> {
    let Some(stream) = ChainedStream::measured(Rc::clone(sectors), chain)? else {
        return Ok(None);
    };
    context
        .work()
        .charge_setup_within_the_budget(SetupWork::DocumentWalk {
            objects_read: OBJECTS_READ_IN_THE_TIME_A_SOURCE_IS_TAKEN_UP,
            bytes_examined: 0,
            searches: 0,
        })?;
    let mut source = SourceDecompressed {
        stream_ends_at: stream.length(),
        container: StreamedContainer::new(stream, Reading::First),
        decompression: SourceDecompression::from(reading, u64::from(offset), context.work()),
        charged_up_to: u64::from(offset),
        work: context.work(),
    };
    let mut production = context.produce()?;
    let written = source.written_into(
        production.as_mut(),
        &Bounds {
            most_written: context.most_written_before_admission(),
            refused_alike_past: context.length_past_which_every_length_is_refused_alike(),
            largest_module: context.largest_vba_module().unwrap_or(u64::MAX),
        },
    )?;
    Ok(Some(SourceRead {
        production,
        written,
        is_read_otherwise: source.decompression.took_a_chunk_otherwise(),
    }))
}

fn cache_in(
    sectors: &Rc<Sectors<'_>>,
    project: StreamChain,
    scan: &FolderScan,
    looked_for: &mut MacrosLookedFor,
    context: &ModuleContext,
) -> Result<Option<Rc<PerformanceCache>>, ModuleError> {
    if let Some(cache) = looked_for.cache_read_before(project) {
        sectors.charge_an_entry_kept()?;
        return Ok(Some(cache));
    }
    loop {
        let Some(stream) = ChainedStream::measured(Rc::clone(sectors), project)? else {
            return Ok(None);
        };
        let cache = Rc::new(modules_named_in(
            &mut FieldsInOrder::of(stream, context.work()),
            &|name| scan.a_stream_is_named(name),
            sectors.memory(),
        )?);
        if matches!(*cache, PerformanceCache::WithoutMemory) && looked_for.forget_the_caches_read()
        {
            continue;
        }
        looked_for.cache_read(project, &cache);
        return Ok(Some(cache));
    }
}

struct Bounds {
    most_written: u64,
    refused_alike_past: u64,
    largest_module: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceEnded {
    HoldsASource,
    HoldsNothing,
    Damaged,
    LeftOutUnder(Limit),
}

struct Written {
    length: u64,
    is_cut: bool,
    is_damaged: bool,
    ended: SourceEnded,
}

struct SourceDecompressed<S> {
    container: StreamedContainer<S>,
    stream_ends_at: u64,
    decompression: SourceDecompression,
    charged_up_to: u64,
    work: WorkMeter,
}

impl<S: ObjectBytes> SourceDecompressed<S> {
    fn written_into(
        &mut self,
        production: &mut dyn Production,
        bounds: &Bounds,
    ) -> Result<Written, ModuleError> {
        let mut written = Written {
            length: 0,
            is_cut: false,
            is_damaged: false,
            ended: SourceEnded::HoldsASource,
        };
        while written.length <= bounds.refused_alike_past {
            self.charge_the_tokens_read()?;
            if written.is_cut {
                self.decompression.keep_no_more_bytes();
            }
            let (piece, ended) = match self.decompression.next(&mut self.container)? {
                Decompressed::Chunk(window) => (window, false),
                Decompressed::End(tail) => (tail, true),
                Decompressed::Damaged => {
                    written.ended = SourceEnded::Damaged;
                    break;
                }
            };
            let piece_is_empty = piece.is_empty();
            let with_it = written.length.saturating_add(piece.length());
            written.is_cut |= with_it > bounds.largest_module;
            if !written.is_cut {
                write_within(production, piece, bounds.most_written)?;
                written.length = with_it;
            }
            if ended {
                let ending = self.decompression.ending(self.stream_ends_at);
                written.is_damaged =
                    ending == Ending::Damaged || self.decompression.copied_from_before_its_start();
                written.ended = if written.is_cut && !piece_is_empty {
                    SourceEnded::LeftOutUnder(Limit::LargestVbaModule)
                } else if written.length > 0 {
                    SourceEnded::HoldsASource
                } else if ending == Ending::Whole && written.is_cut {
                    SourceEnded::LeftOutUnder(Limit::LargestVbaModule)
                } else if ending == Ending::Whole {
                    SourceEnded::HoldsNothing
                } else {
                    SourceEnded::Damaged
                };
                break;
            }
        }
        self.charge_the_tokens_read()?;
        Ok(written)
    }

    fn charge_the_tokens_read(&mut self) -> Result<(), InputError> {
        let read_up_to = self.decompression.position();
        let bytes_read = read_up_to.saturating_sub(self.charged_up_to);
        self.charged_up_to = read_up_to;
        self.work
            .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                objects_read: 0,
                bytes_examined: bytes_read
                    .saturating_mul(BYTES_EXAMINED_IN_THE_TIME_A_TOKENS_BYTE_IS_READ),
                searches: 0,
            })
    }
}
