use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::ole2::performance_cache::{ModuleAt, PerformanceCache};
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::walk::FolderId;

const PLACE_HELD_BYTES: u64 = 64;

pub struct MacrosLookedFor {
    word_documents: BTreeSet<StreamChain>,
    caches: BTreeMap<StreamChain, Rc<PerformanceCache>>,
    projects_in_the_folder: ProjectsInAFolder,
    sources: BTreeSet<(StreamChain, u32)>,
    held: GrowingRoom,
    memory: BoundedMemory,
}

struct ProjectsInAFolder {
    folder: Option<FolderId>,
    caches: BTreeSet<StreamChain>,
    modules: BTreeSet<ModuleAt>,
    held: GrowingRoom,
}

impl ProjectsInAFolder {
    fn within(memory: &BoundedMemory, folder: Option<FolderId>) -> Self {
        Self {
            folder,
            caches: BTreeSet::new(),
            modules: BTreeSet::new(),
            held: memory.growing_room(),
        }
    }
}

impl MacrosLookedFor {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            word_documents: BTreeSet::new(),
            caches: BTreeMap::new(),
            projects_in_the_folder: ProjectsInAFolder::within(memory, None),
            sources: BTreeSet::new(),
            held: memory.growing_room(),
            memory: memory.clone(),
        }
    }

    pub fn a_word_document_for_the_first_time(&mut self, chain: StreamChain) -> bool {
        !self.word_documents.contains(&chain)
            && (!self.held.grown_by(PLACE_HELD_BYTES) || self.word_documents.insert(chain))
    }

    pub fn a_project_for_the_first_time_in(
        &mut self,
        folder: FolderId,
        project: StreamChain,
    ) -> bool {
        if self.projects_in_the_folder.folder != Some(folder) {
            self.projects_in_the_folder = ProjectsInAFolder::within(&self.memory, Some(folder));
        }
        let here = &mut self.projects_in_the_folder;
        !here.caches.contains(&project)
            && (!here.held.grown_by(PLACE_HELD_BYTES) || here.caches.insert(project))
    }

    pub fn a_module_for_the_first_time(&mut self, module: &ModuleAt) -> bool {
        let here = &mut self.projects_in_the_folder;
        !here.modules.contains(module)
            && (!here
                .held
                .grown_by(PLACE_HELD_BYTES.saturating_add(module.name_bytes()))
                || here.modules.insert(module.clone()))
    }

    pub fn a_source_for_the_first_time(&mut self, chain: StreamChain, offset: u32) -> bool {
        !self.sources.contains(&(chain, offset))
            && (!self.held.grown_by(PLACE_HELD_BYTES) || self.sources.insert((chain, offset)))
    }

    pub fn cache_read_before(&self, project: StreamChain) -> Option<Rc<PerformanceCache>> {
        self.caches.get(&project).cloned()
    }

    pub fn cache_read(&mut self, project: StreamChain, cache: &Rc<PerformanceCache>) {
        if self.held.grown_by(PLACE_HELD_BYTES) {
            self.caches.insert(project, Rc::clone(cache));
        }
    }

    pub fn forget_the_caches_read(&mut self) -> bool {
        let some_were_kept = !self.caches.is_empty();
        self.caches.clear();
        some_were_kept
    }
}
