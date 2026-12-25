use std::ops::Range;
use std::rc::Rc;

use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::{Production, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::ole2::compressed_container::{Decompressed, Decompression, StreamedContainer};
use crate::ole2::folders::FolderScan;
use crate::ole2::performance_cache::PerformanceCache;
use crate::ole2::sectors::Sectors;
use crate::ole2::sources_read::SourcesRead;
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::stream_decoding::{matched_as_a_macro, what_fits_of};
use crate::ole2::streams_read_again::{Opened, StreamsReadAgain};
use crate::ole2::walk::FolderId;
use crate::pulled::Reading;

const OBJECTS_READ_IN_THE_TIME_A_SOURCE_IS_TAKEN_UP: u64 = 4;
const SEARCHES_FOR_A_MODULE: u64 = 1;
const BYTES_EXAMINED_IN_THE_TIME_A_TOKENS_BYTE_IS_READ: u64 = 2;

pub struct ModulesAsWritten {
    folder: FolderId,
    project: StreamChain,
    cache: Rc<PerformanceCache>,
    modules_taken_up: usize,
    streams_of_a_module: Range<usize>,
    offset: u32,
    a_module_was_not_found: bool,
}

pub struct StreamsOfAProject<'a, 'o> {
    pub sectors: &'a Rc<Sectors<'o>>,
    pub folders: &'a FolderScan,
    pub read: &'a mut SourcesRead,
    pub read_again: &'a mut StreamsReadAgain,
}

impl ModulesAsWritten {
    pub const fn of(folder: FolderId, project: StreamChain, cache: Rc<PerformanceCache>) -> Self {
        Self {
            folder,
            project,
            cache,
            modules_taken_up: 0,
            streams_of_a_module: 0..0,
            offset: 0,
            a_module_was_not_found: false,
        }
    }

    pub const fn folder(&self) -> FolderId {
        self.folder
    }

    pub const fn a_module_was_not_found(&self) -> bool {
        self.a_module_was_not_found
    }

    pub fn next<'o>(
        &mut self,
        streams: &mut StreamsOfAProject<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(place) = self.streams_of_a_module.next() {
                streams.sectors.charge_an_entry_kept()?;
                if !streams.read_again.has_a_step_left() {
                    context.reached_silently(Limit::DamagedStructure);
                    return Ok(None);
                }
                if let Some(chain) = streams.folders.chain_in_name_order(place)
                    && streams.read.for_the_first_time(chain, self.offset)
                    && let Some(source) = self.source_in(chain, streams, context)?
                {
                    return Ok(Some(source));
                }
                continue;
            }
            let Some(module) = self.cache.modules.get(self.modules_taken_up) else {
                return Ok(None);
            };
            self.modules_taken_up = self.modules_taken_up.saturating_add(1);
            if !streams
                .read_again
                .may_read_more_of(streams.sectors, self.project)
            {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(None);
            }
            streams
                .read_again
                .has_read(streams.sectors, self.project, module.name_bytes());
            context
                .work()
                .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                    objects_read: 0,
                    bytes_examined: module.name_bytes(),
                    searches: SEARCHES_FOR_A_MODULE,
                })?;
            self.offset = module.offset;
            self.streams_of_a_module = module
                .stream_name
                .as_ref()
                .map_or(0..0, |name| streams.folders.places_of(self.folder, name));
            self.a_module_was_not_found |= self.streams_of_a_module.is_empty();
        }
    }

    fn source_in<'o>(
        &self,
        chain: StreamChain,
        streams: &mut StreamsOfAProject<'_, 'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.offset >= chain.declared_size {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(None);
        }
        context
            .work()
            .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                objects_read: OBJECTS_READ_IN_THE_TIME_A_SOURCE_IS_TAKEN_UP,
                bytes_examined: 0,
                searches: 0,
            })?;
        let stream = match streams.read_again.opened(streams.sectors, chain)? {
            Opened::Stream(stream) => stream,
            Opened::ReadTooOften => {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(None);
            }
            Opened::WithoutMemory => return Ok(None),
        };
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
        streams.read_again.has_read(
            streams.sectors,
            chain,
            source.charged_up_to.saturating_sub(u64::from(self.offset)),
        );
        if written.is_cut {
            context.reached_silently(Limit::LargestVbaModule);
        }
        if written.is_damaged {
            context.reached_silently(Limit::DamagedStructure);
        }
        if let Some(limit) = written
            .left_out_under
            .or_else(|| what_fits_of(written.length, context).err())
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
