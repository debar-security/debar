use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::beyond_the_reference::contained_beyond_the_reference;
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput};
use crate::ole2::project_text::ModuleSource;
use crate::ole2::project_text_reading::{ModuleStreams, StreamsOfAModule};
use crate::ole2::projects_left_out::BYTES_COUNTED_FOR_OPENING_A_STREAM;
use crate::ole2::sectors::Sectors;
use crate::ole2::source_decompression::SourceReading;
use crate::ole2::stream_bytes::StreamChain;
use crate::ole2::stream_decoding::found_by_debar_alone;
use crate::ole2::streams_left_out::bytes_that_may_be_read_again;

const STREAM_HELD_BYTES: u64 = 64;

pub struct StreamsReadBeside {
    read: BTreeSet<StreamChain>,
    held: GrowingRoom,
    bytes_that_may_be_read_again: u64,
}

impl StreamsReadBeside {
    fn within(memory: &BoundedMemory, bytes_that_may_be_read_again: u64) -> Self {
        Self {
            read: BTreeSet::new(),
            held: memory.growing_room(),
            bytes_that_may_be_read_again,
        }
    }

    pub fn may_be_read(&mut self, chain: StreamChain, bytes: u64) -> bool {
        if !self.read.contains(&chain) && self.held.grown_by(STREAM_HELD_BYTES) {
            self.read.insert(chain);
            return true;
        }
        let left = self
            .bytes_that_may_be_read_again
            .checked_sub(bytes.max(BYTES_COUNTED_FOR_OPENING_A_STREAM));
        self.bytes_that_may_be_read_again = left.unwrap_or(0);
        left.is_some()
    }
}

pub struct ModulesReadBeside<'m> {
    pub modules: &'m mut dyn ModuleStreams,
    pub streams_read: &'m mut StreamsReadBeside,
}

impl ModuleStreams for ModulesReadBeside<'_> {
    fn of(&mut self, source: &ModuleSource) -> Result<StreamsOfAModule, InputError> {
        self.modules.of(source)
    }

    fn may_be_read(&mut self, chain: StreamChain, bytes: u64, _sources: SourceReading) -> bool {
        self.streams_read.may_be_read(chain, bytes)
    }
}

pub struct BesideTheReference<'o> {
    sectors: Option<Rc<Sectors<'o>>>,
    streams_read: StreamsReadBeside,
}

impl<'o> BesideTheReference<'o> {
    pub fn of(sectors: &Sectors<'o>) -> Self {
        let memory = sectors.memory();
        Self {
            sectors: None,
            streams_read: StreamsReadBeside::within(
                memory,
                bytes_that_may_be_read_again(sectors, memory),
            ),
        }
    }

    pub fn takes_a_second_reading(context: &ModuleContext) -> bool {
        context.beyond_the_reference().is_some()
    }

    pub fn read(
        &mut self,
        read_by_the_reference: &Sectors<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
        read: impl FnOnce(
            &Rc<Sectors<'o>>,
            &mut StreamsReadBeside,
            &mut ModuleContext,
            &mut VecDeque<ModuleOutput<'o>>,
        ) -> Result<(), ModuleError>,
    ) -> Result<(), ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(());
        };
        let sectors = self.sectors.take().or_else(|| {
            read_by_the_reference
                .read_beyond_the_reference(beyond.work(), beyond.regenerated_reading())
                .map(Rc::new)
        });
        let Some(sectors) = sectors else {
            beyond.reached_silently(Limit::RegeneratedReadingMemory);
            context.name_what_was_left_out_of(beyond);
            return Ok(());
        };
        let mut found = VecDeque::new();
        let read = match read(&sectors, &mut self.streams_read, &mut beyond, &mut found) {
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                beyond.reached_silently(limit);
                Ok(())
            }
            read => read,
        };
        if sectors.take_reading_refused() {
            beyond.reached_silently(Limit::RegeneratedReadingMemory);
        }
        sectors.a_stream_is_no_longer_read();
        self.sectors = Some(sectors);
        context.name_what_was_left_out_of(beyond);
        pending.extend(found.into_iter().map(found_by_debar_alone));
        contained_beyond_the_reference(FoundBy::DebarAlone, read, context).map(|_| ())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DamageBeside {
    NoneLeftOpen,
    LeftOpen,
    ReadPast,
}

impl DamageBeside {
    pub fn left_open_by(is_damaged: bool, context: &mut ModuleContext) -> Self {
        if !is_damaged {
            return Self::NoneLeftOpen;
        }
        if context.records_wanted() {
            return Self::LeftOpen;
        }
        context.reached_silently(Limit::DamagedStructure);
        Self::NoneLeftOpen
    }

    pub fn note(&mut self, is_damaged: bool, beyond: &mut ModuleContext) {
        match (*self, is_damaged) {
            (Self::LeftOpen, false) => *self = Self::ReadPast,
            (Self::NoneLeftOpen, true) => beyond.reached_silently(Limit::DamagedStructure),
            (Self::LeftOpen | Self::ReadPast, true)
            | (Self::NoneLeftOpen | Self::ReadPast, false) => {}
        }
    }

    pub fn settle(self, context: &mut ModuleContext) {
        match self {
            Self::LeftOpen => context.reached_silently(Limit::DamagedStructure),
            Self::NoneLeftOpen | Self::ReadPast => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BYTES_COUNTED_FOR_OPENING_A_STREAM, StreamsReadBeside};
    use crate::held_bytes::BoundedMemory;
    use crate::ole2::stream_bytes::StreamChain;

    #[test]
    fn each_stream_is_read_beside_the_reference_once_and_again_only_within_what_is_allowed() {
        let one = StreamChain {
            start: 1,
            declared_size: 1000,
        };
        let other = StreamChain { start: 2, ..one };
        let mut streams =
            StreamsReadBeside::within(&BoundedMemory::bounded_by(Some(1 << 20)), 1000);

        assert!(streams.may_be_read(one, 1000));
        assert!(streams.may_be_read(one, 1000 - BYTES_COUNTED_FOR_OPENING_A_STREAM));
        assert!(streams.may_be_read(one, 0));
        assert!(!streams.may_be_read(one, 0));
        assert!(streams.may_be_read(other, 1000));
        assert!(!streams.may_be_read(other, 0));
    }
}
