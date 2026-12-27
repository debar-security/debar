use std::collections::BTreeSet;
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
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
use crate::ole2::streams_left_out::StreamsLeftOut;
use crate::ole2::streams_read_again::{NotOpened, StreamsReadAgain};
use crate::ole2::walk::FolderId;
use crate::ole2::word_basic_macros::WordBasicMacros;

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
    read_in_part: BTreeSet<FolderId>,
    a_stream_is_out_of_reach: bool,
    damage_is_named: bool,
    held: GrowingRoom,
}

enum MacrosBeingRead<'o> {
    Modules(ModulesAsWritten),
    WordBasic(Box<WordBasicMacros<'o>>),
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
            read_in_part: BTreeSet::new(),
            a_stream_is_out_of_reach: false,
            damage_is_named: false,
            held: memory.growing_room(),
        }))
    }

    pub const fn note_what_was_left_out(&mut self, left: &StreamsLeftOut<'_>) {
        self.a_stream_is_out_of_reach = left.a_stream_is_out_of_reach();
        self.damage_is_named = left.names_damage();
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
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
                    if self.a_stream_is_out_of_reach {
                        context.reached_silently(Limit::DamagedStructure);
                    } else {
                        self.note_read_in_part(modules.folder(), context);
                    }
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
        let Some(cache) = self.cache_in(project, context)? else {
            return Ok(None);
        };
        match cache.end {
            CacheEnd::AfterItsModules if cache.modules.is_empty() => {
                context
                    .content_owed()
                    .was_never_of_this_format("a cache of compiled modules that names none");
                self.note_read_in_part(folder, context);
            }
            CacheEnd::AfterItsModules => {}
            CacheEnd::BeforeItsModules => {
                self.note_read_in_part(folder, context);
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
            Ok(stream) => stream,
            Err(NotOpened::ReadTooOften) => {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(None);
            }
            Err(NotOpened::WithoutMemory) => return Ok(None),
        };
        let mut fields = FieldsInOrder::of(stream, context.work());
        let cache = Rc::new(modules_named_in(&mut fields, self.sectors.memory())?);
        self.read_again
            .has_read(&self.sectors, project, fields.bytes_read());
        self.cache = Some((project, Rc::clone(&cache)));
        Ok(Some(cache))
    }

    fn note_read_in_part(&mut self, folder: FolderId, context: &mut ModuleContext) {
        if !self.read_in_part.contains(&folder) {
            if self.held.grown_by(FOLDER_HELD_BYTES) {
                self.read_in_part.insert(folder);
            } else {
                context.reached_silently(Limit::RegeneratedReadingMemory);
            }
        }
    }

    fn name_the_modules_no_text_gave(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        while let Some(folder) = self.read_in_part.pop_first() {
            if self.damage_is_named || self.given.are_named_unread(folder) {
                continue;
            }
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
            if a_stream_may_hold_modules
                && !(every_such_stream_was_read && self.given.hold_one_in(folder))
            {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
        Ok(())
    }
}
