use std::collections::BTreeMap;
use std::rc::Rc;

use debar_matching::SetupWork;
use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::context::{ModuleContext, PartOutcome};
use crate::held_bytes::GrowingRoom;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::ole2::fields_in_order::FieldsInOrder;
use crate::ole2::folders::{
    COMPILED_PROJECT_STREAM, FolderScan, WORD_DOCUMENT_STREAM, is_of_a_project_itself,
};
use crate::ole2::modules_as_written::{ModulesAsWritten, StreamsOfAProject};
use crate::ole2::modules_given::ModulesGiven;
use crate::ole2::performance_cache::{CacheEnd, PerformanceCache, modules_named_in};
use crate::ole2::sectors::Sectors;
use crate::ole2::sources_read::SourcesRead;
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::streams_read_again::{Opened, StreamsReadAgain};
use crate::ole2::walk::FolderId;
use crate::ole2::word_basic_macros::WordBasicMacros;

const OBJECTS_READ_IN_THE_TIME_A_PROJECT_IS_TAKEN_UP: u64 = 4;
const FOLDER_HELD_BYTES: u64 = 64;

pub struct OfficeMacros<'o> {
    sectors: Rc<Sectors<'o>>,
    folders: FolderScan,
    given: ModulesGiven,
    read: SourcesRead,
    read_again: StreamsReadAgain,
    projects: ChargedList<(StreamChain, FolderId)>,
    word_documents: ChargedList<(StreamChain, FolderId)>,
    cache: Option<(StreamChain, Rc<PerformanceCache>)>,
    being_read: Option<MacrosBeingRead<'o>>,
    left_by_the_caches: BTreeMap<FolderId, LeftByACache>,
    held: GrowingRoom,
}

enum MacrosBeingRead<'o> {
    Modules(ModulesAsWritten),
    WordBasic(Box<WordBasicMacros<'o>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LeftByACache {
    EveryModule,
    SomeModules,
}

pub enum MacrosLookedFor<'o> {
    Found(Box<OfficeMacros<'o>>),
    NoneThere,
    WithoutMemory,
}

impl<'o> OfficeMacros<'o> {
    pub fn looked_for(
        sectors: &Sectors<'o>,
        folders: FolderScan,
        given: ModulesGiven,
        context: &ModuleContext,
    ) -> MacrosLookedFor<'o> {
        if !folders.steps.projects_are_read {
            return MacrosLookedFor::NoneThere;
        }
        let (Some(projects), Some(word_documents)) = (
            folders.streams_everywhere_named(COMPILED_PROJECT_STREAM),
            folders.streams_everywhere_named(WORD_DOCUMENT_STREAM),
        ) else {
            return MacrosLookedFor::WithoutMemory;
        };
        if projects.len() == 0 && word_documents.len() == 0 {
            return MacrosLookedFor::NoneThere;
        }
        let memory = context.regenerated_reading();
        let sectors = Rc::new(sectors.read_again_by(context.work(), memory));
        let Some(read_again) = StreamsReadAgain::none_yet(&sectors) else {
            return MacrosLookedFor::WithoutMemory;
        };
        MacrosLookedFor::Found(Box::new(Self {
            sectors,
            folders,
            given,
            read: SourcesRead::within(memory),
            read_again,
            projects,
            word_documents,
            cache: None,
            being_read: None,
            left_by_the_caches: BTreeMap::new(),
            held: memory.growing_room(),
        }))
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(PartOutcome::Refused(
            Limit::ScanTime | Limit::MostFiles | Limit::LargestScan | Limit::DeepestLevel,
        )) = context.last_part()
        {
            return Ok(None);
        }
        let found = self.next_macro(context);
        if self.sectors.take_reading_refused() {
            context.reached_silently(Limit::RegeneratedReadingMemory);
        }
        found
    }

    fn next_macro(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(being_read) = &mut self.being_read {
                let next = match being_read {
                    MacrosBeingRead::Modules(modules) => modules.next(
                        &mut StreamsOfAProject {
                            sectors: &self.sectors,
                            folders: &self.folders,
                            read: &mut self.read,
                            read_again: &mut self.read_again,
                        },
                        context,
                    )?,
                    MacrosBeingRead::WordBasic(macros) => {
                        macros.next(&self.sectors, &mut self.read_again, context)?
                    }
                };
                if next.is_some() {
                    return Ok(next);
                }
                if let Some(MacrosBeingRead::Modules(modules)) = self.being_read.take()
                    && modules.a_module_was_not_found()
                {
                    self.note_what_is_left(modules.folder(), LeftByACache::SomeModules, context);
                }
            } else if let Some((chain, folder)) = self.projects.pop() {
                self.being_read = self
                    .project_taken_up(chain, folder, context)?
                    .map(MacrosBeingRead::Modules);
            } else if let Some((chain, _)) = self.word_documents.pop() {
                self.word_documents_of_the_same_chain_passed_over(chain);
                self.being_read =
                    WordBasicMacros::of(&self.sectors, chain, &mut self.read_again, context)?
                        .map(|macros| MacrosBeingRead::WordBasic(Box::new(macros)));
            } else {
                self.name_the_modules_no_text_gave(context)?;
                return Ok(None);
            }
        }
    }

    fn word_documents_of_the_same_chain_passed_over(&mut self, chain: StreamChain) {
        while self
            .word_documents
            .as_slice()
            .last()
            .is_some_and(|(next, _)| *next == chain)
        {
            self.word_documents.pop();
        }
    }

    fn project_taken_up(
        &mut self,
        project: StreamChain,
        folder: FolderId,
        context: &mut ModuleContext,
    ) -> Result<Option<ModulesAsWritten>, ModuleError> {
        context
            .work()
            .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                objects_read: OBJECTS_READ_IN_THE_TIME_A_PROJECT_IS_TAKEN_UP,
                bytes_examined: 0,
                searches: 0,
            })?;
        let Some(cache) = self.cache_in(project, context)? else {
            return Ok(None);
        };
        match cache.end {
            CacheEnd::AfterItsModules if cache.modules.is_empty() => {
                context
                    .content_owed()
                    .was_never_of_this_format("a cache of compiled modules that names none");
                self.note_what_is_left(folder, LeftByACache::EveryModule, context);
            }
            CacheEnd::AfterItsModules => {}
            CacheEnd::BeforeItsModules => {
                self.note_what_is_left(folder, LeftByACache::SomeModules, context);
            }
            CacheEnd::WithoutMemory => context
                .left_out_under(Limit::RegeneratedReadingMemory)
                .settles(context.content_owed()),
        }
        Ok(Some(ModulesAsWritten::of(folder, project, cache)))
    }

    fn cache_in(
        &mut self,
        project: StreamChain,
        context: &mut ModuleContext,
    ) -> Result<Option<Rc<PerformanceCache>>, ModuleError> {
        if let Some((read, cache)) = &self.cache
            && *read == project
        {
            return Ok(Some(Rc::clone(cache)));
        }
        self.cache = None;
        let stream = match self.read_again.opened(&self.sectors, project)? {
            Opened::Stream(stream) => stream,
            Opened::ReadTooOften => {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(None);
            }
            Opened::WithoutMemory => return Ok(None),
        };
        let mut fields = FieldsInOrder::of(stream, context.work());
        let cache = Rc::new(modules_named_in(&mut fields, self.sectors.memory())?);
        self.read_again
            .has_read(&self.sectors, project, fields.bytes_read());
        self.cache = Some((project, Rc::clone(&cache)));
        Ok(Some(cache))
    }

    fn note_what_is_left(
        &mut self,
        folder: FolderId,
        left: LeftByACache,
        context: &mut ModuleContext,
    ) {
        if !self.left_by_the_caches.contains_key(&folder) && !self.held.grown_by(FOLDER_HELD_BYTES)
        {
            context.reached_silently(Limit::RegeneratedReadingMemory);
            return;
        }
        let noted = self.left_by_the_caches.entry(folder).or_insert(left);
        *noted = left.max(*noted);
    }

    fn name_the_modules_no_text_gave(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        while let Some((folder, left)) = self.left_by_the_caches.pop_first() {
            let mut a_stream_may_hold_modules = false;
            let mut every_such_stream_was_read = true;
            for (name, chain) in self.folders.streams_of(folder) {
                self.sectors.charge_an_entry_kept()?;
                if chain.declared_size == 0 || name.is_some_and(is_of_a_project_itself) {
                    continue;
                }
                a_stream_may_hold_modules = true;
                every_such_stream_was_read &= name
                    .is_some_and(|name| self.given.hold(folder, name))
                    || self.read.hold_one_of(chain);
            }
            let is_told_of_by_a_text = match left {
                LeftByACache::EveryModule => true,
                LeftByACache::SomeModules => self.given.hold_one_in(folder),
            };
            if a_stream_may_hold_modules && !(every_such_stream_was_read && is_told_of_by_a_text) {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
        Ok(())
    }
}
