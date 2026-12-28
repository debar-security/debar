use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::ObjectBytes;

use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::folder_kept::{FolderKept, FolderSoFar};
use crate::held_bytes::GrowingRoom;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::nullsoft_installer::block_stream::{BlockStream, OUTPUT_AT_ONCE};
use crate::nullsoft_installer::the_references_end::{FileRead, KeptOfAFile};
use crate::solid_blocks::SolidBlockKept;

const FIRST_UNIT_BYTES: u64 = 64 * 1024;
const UNIT_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunIs {
    Required,
    Extra,
}

pub struct KeptRun<'o> {
    work: WorkMeter,
    is: RunIs,
    stream: BlockStream<'o>,
    held_to_decode_it: GrowingRoom,
    kept: FolderKept,
    unit: u64,
    within_the_solid_blocks: Option<SolidBlockKept>,
    refused: Option<Limit>,
}

impl<'o> KeptRun<'o> {
    pub fn of(
        stream: BlockStream<'o>,
        is: RunIs,
        work: WorkMeter,
        held_to_decode_it: GrowingRoom,
        context: &ModuleContext,
    ) -> Self {
        let mut run = Self {
            work,
            is,
            stream,
            held_to_decode_it,
            kept: FolderKept::within(context.regenerated_reading()),
            unit: FIRST_UNIT_BYTES,
            within_the_solid_blocks: (is == RunIs::Required).then(|| context.keep_a_solid_block()),
            refused: None,
        };
        run.charge_what_decodes_it();
        run
    }

    fn charge_what_decodes_it(&mut self) {
        if self.stream.ended().is_some() {
            self.let_go_of_what_decodes_it();
            return;
        }
        let held = self.stream.bytes_held();
        let more = held.saturating_sub(self.held_to_decode_it.charged());
        if self.held_to_decode_it.grown_by(more) {
            self.held_to_decode_it.shrunk_to(held);
            return;
        }
        self.let_go_of_what_decodes_it();
        self.refused.get_or_insert(Limit::RegeneratedReadingMemory);
    }

    fn let_go_of_what_decodes_it(&mut self) {
        self.stream.let_its_decoder_go();
        self.held_to_decode_it.shrunk_to(0);
    }

    pub const fn stream(&self) -> &BlockStream<'o> {
        &self.stream
    }

    pub const fn end(&self) -> u64 {
        self.kept.end()
    }

    pub const fn is(&self) -> RunIs {
        self.is
    }

    pub const fn work(&self) -> &WorkMeter {
        &self.work
    }

    pub const fn goes_on_before(&self, wanted: u64) -> bool {
        wanted > self.kept.end() && self.stream.ended().is_none() && self.refused.is_none()
    }

    pub fn up_to(&mut self, wanted: u64, context: &ModuleContext) -> Result<(), ModuleError> {
        if !self.goes_on_before(wanted) {
            return Ok(());
        }
        let until = wanted.max(self.kept.end().saturating_add(self.unit));
        self.unit = self.unit.saturating_mul(2).min(UNIT_BYTES);
        let mut production = match context.produce() {
            Err(StoreError::Refused(limit)) => {
                self.refused = Some(limit);
                return Ok(());
            }
            production => production?,
        };
        let mut fresh = Vec::new();
        let mut written = Ok(());
        while self.kept.end().saturating_add(production.length()) < until
            && self.stream.ended().is_none()
            && self.refused.is_none()
        {
            let kept = FolderSoFar {
                kept: &self.kept,
                producing: Some(&*production),
            };
            written = self.stream.pull(&mut fresh, OUTPUT_AT_ONCE, &kept);
            if written.is_err() {
                break;
            }
            self.refused = self
                .within_the_solid_blocks
                .as_mut()
                .and_then(|kept| kept.reserve(fresh.as_slice().length()).err());
            if self.refused.is_none() {
                match production.write(&fresh) {
                    Ok(()) => {}
                    Err(StoreError::Refused(limit)) => self.refused = Some(limit),
                    Err(fault) => written = Err(fault.into()),
                }
            }
            if written.is_err() {
                break;
            }
            self.charge_what_decodes_it();
        }
        if let Err(limit) = self.kept.extended_by(production.finished()) {
            self.refused = Some(limit);
        }
        written
    }

    pub fn kept_by_the_reference(
        &self,
        file: ObjectWindow,
        context: &ModuleContext,
    ) -> Result<KeptOfAFile, ModuleError> {
        let kept = FolderSoFar {
            kept: &self.kept,
            producing: None,
        };
        let file = FileRead::InAStream(file);
        self.stream.kept_by_the_reference(file, &kept, context)
    }

    pub fn word_at(&self, at: u64) -> Result<Option<u32>, ModuleError> {
        let mut word = [0; 4];
        if at.saturating_add(word.as_slice().length()) > self.kept.end() {
            return Ok(None);
        }
        self.kept.read(at, &mut word, &self.work)?;
        Ok(Some(u32::from_le_bytes(word)))
    }

    pub fn window(
        &self,
        at: u64,
        length: u64,
        context: &mut ModuleContext,
    ) -> Option<Rc<dyn ObjectBytes>> {
        if at.saturating_add(length) > self.kept.end() {
            return None;
        }
        self.kept
            .window(at, length, &self.work)
            .map_err(|limit| self.name(limit, context))
            .ok()
    }

    pub fn name_what_refused_it(&self, context: &mut ModuleContext) {
        if let Some(limit) = self.refused {
            self.name(limit, context);
        }
    }

    fn name(&self, limit: Limit, context: &mut ModuleContext) {
        match self.is {
            RunIs::Required => context.reached_silently(limit),
            RunIs::Extra => context.reached_beyond_the_reference(match limit {
                Limit::RegeneratedReadingMemory => Limit::ExtraSize,
                limit => context.limit_of_extra_content(limit),
            }),
        }
    }
}
