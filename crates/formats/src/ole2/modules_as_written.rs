use std::rc::Rc;

use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::ole2::compressed_container::{Decompressed, Decompression, StreamedContainer};
use crate::ole2::fields_in_order::FieldsInOrder;
use crate::ole2::folders::{FolderScan, PROJECT_DIRECTORY_STREAM};
use crate::ole2::macros_looked_for::MacrosLookedFor;
use crate::ole2::performance_cache::{PerformanceCache, modules_named_in};
use crate::ole2::sectors::Sectors;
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
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(chain) = self.streams_of_a_module.pop() {
                self.sectors.charge_an_entry_kept()?;
                if self.offset >= chain.declared_size {
                    context.reached_silently(Limit::DamagedStructure);
                } else if looked_for.a_source_for_the_first_time(chain, self.offset)
                    && let Some(source) = self.source_in(chain, context)?
                {
                    return Ok(Some(source));
                }
                continue;
            }
            let PerformanceCache::Names(named) = &*self.cache else {
                return Ok(None);
            };
            let Some(module) = named.modules.get(self.modules_taken_up) else {
                return Ok(None);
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
    }

    fn source_in(
        &self,
        chain: StreamChain,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), chain)? else {
            return Ok(None);
        };
        context
            .work()
            .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                objects_read: OBJECTS_READ_IN_THE_TIME_A_SOURCE_IS_TAKEN_UP,
                bytes_examined: 0,
                searches: 0,
            })?;
        let owed = context.content_owed();
        let mut source = SourceDecompressed {
            stream_ends_at: stream.length(),
            container: StreamedContainer::new(stream, Reading::First),
            decompression: Decompression::from(u64::from(self.offset), context.work()),
            charged_up_to: u64::from(self.offset),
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
        if written.is_cut {
            context.reached_silently(Limit::LargestVbaModule);
        }
        if written.is_damaged {
            context.reached_silently(Limit::DamagedStructure);
        }
        if let Some(limit) = written
            .left_out_under
            .or_else(|| context.admit_a_view(written.length).err())
        {
            released_unfinished(production);
            context.left_out_under(limit).settles(owed);
            return Ok(None);
        }
        Ok(Some(
            owed.handed_on_as(matched_as_a_macro(production.finished())),
        ))
    }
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

#[derive(Default)]
struct Written {
    length: u64,
    is_cut: bool,
    is_damaged: bool,
    left_out_under: Option<Limit>,
}

struct SourceDecompressed<S> {
    container: StreamedContainer<S>,
    stream_ends_at: u64,
    decompression: Decompression,
    charged_up_to: u64,
    work: WorkMeter,
}

impl<S: ObjectBytes> SourceDecompressed<S> {
    fn written_into(
        &mut self,
        production: &mut dyn Production,
        bounds: &Bounds,
    ) -> Result<Written, ModuleError> {
        let mut written = Written::default();
        while written.length <= bounds.refused_alike_past {
            self.charge_the_tokens_read()?;
            if written.is_cut {
                self.decompression.keep_positions_only();
            }
            let (piece, ended) = match self.decompression.next(&mut self.container)? {
                Decompressed::Chunk(window) => (window, false),
                Decompressed::End(tail) => (tail, true),
                Decompressed::Damaged => {
                    written.left_out_under = Some(Limit::DamagedStructure);
                    break;
                }
            };
            let with_it = written.length.saturating_add(piece.length());
            written.is_cut |= with_it > bounds.largest_module;
            if !written.is_cut {
                write_within(production, piece, bounds.most_written)?;
                written.length = with_it;
            }
            if ended {
                written.left_out_under = if written.is_cut && !piece.is_empty() {
                    Some(Limit::LargestVbaModule)
                } else if written.length == 0 {
                    Some(Limit::DamagedStructure)
                } else {
                    None
                };
                written.is_damaged = self.is_damaged_at_its_end()?;
                break;
            }
        }
        self.charge_the_tokens_read()?;
        Ok(written)
    }

    fn is_damaged_at_its_end(&mut self) -> Result<bool, InputError> {
        Ok(self.decompression.copied_from_before_its_start()
            || self
                .decompression
                .last_chunk_ends_at(&mut self.container)?
                .is_none_or(|end| end > self.stream_ends_at))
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
