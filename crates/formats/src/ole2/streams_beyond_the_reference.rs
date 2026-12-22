use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::byte_store::{StoreError, released_unfinished};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, PartBytes};
use crate::object::{Object, ReadingCharged};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::streams::{
    COMPRESSED_STREAM_MARK_AT, carries_the_compressed_stream_mark, child_found_by,
};
use crate::ole2::zlib_stream::{HeldAtTheDamage, inflate};

pub struct StreamsBeyondTheReference<'o> {
    sectors: Rc<Sectors<'o>>,
    looked_for: bool,
}

impl Drop for StreamsBeyondTheReference<'_> {
    fn drop(&mut self) {
        self.sectors.a_stream_is_no_longer_read();
    }
}

impl<'o> StreamsBeyondTheReference<'o> {
    pub fn of(read_by_the_reference: &Sectors<'o>, context: &mut ModuleContext) -> Option<Self> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return None;
        }
        let work = context.work_beyond_the_reference()?;
        let memory = context.reading_beyond_the_reference()?;
        let Some(sectors) = read_by_the_reference.read_beyond_the_reference(work, memory) else {
            context.reached_beyond_the_reference(Limit::ExtraSize);
            return None;
        };
        Some(Self {
            sectors: Rc::new(sectors),
            looked_for: true,
        })
    }

    pub fn stream(
        &mut self,
        chain: StreamChain,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        if !self.looked_for {
            return Ok(());
        }
        let found = self.stream_and_what_it_inflates_to(chain, context, pending);
        if self.sectors.take_reading_refused() {
            context.reached_beyond_the_reference(Limit::ExtraSize);
        }
        match found {
            Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
                context.reached_beyond_the_reference(Limit::AddedScanTime);
                self.looked_for = false;
                Ok(())
            }
            found => found,
        }
    }

    fn stream_and_what_it_inflates_to(
        &mut self,
        chain: StreamChain,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        if let Some(limit) = context.no_place_beyond_the_reference() {
            if ChainedStream::holds_more_than(&self.sectors, chain, LARGEST_OBJECT_LEFT_UNSCANNED)?
            {
                context.reached_beyond_the_reference(limit);
                self.looked_for = false;
            }
            return Ok(());
        }
        let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), chain)? else {
            return Ok(());
        };
        let compressed = if carries_the_compressed_stream_mark(&stream)? {
            stream.read_apart()
        } else {
            None
        };
        pending.push_back(child_found_by(
            FoundBy::DebarAlone,
            PartBytes::Regenerable(Box::new(stream)),
        ));
        match compressed {
            Some(compressed) => self.inflated(compressed, context, pending),
            None => Ok(()),
        }
    }

    fn inflated(
        &self,
        compressed: ChainedStream<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        let Some(reading_charged) = ReadingCharged::within(self.sectors.memory(), 0) else {
            return Ok(());
        };
        let work = self.sectors.document().work();
        let Some(compressed) = Object::regenerable(Box::new(compressed), work, reading_charged)
            .onward_from(COMPRESSED_STREAM_MARK_AT)
        else {
            return Ok(());
        };
        let mut production = match context.produce_beyond_the_reference() {
            Ok(production) => production,
            Err(refused) => return left_out(refused, context),
        };
        let inflated = inflate(
            &compressed,
            context.largest_file(),
            HeldAtTheDamage::HandedOut,
            production.as_mut(),
        );
        match inflated {
            Ok((inflation, extent)) => {
                if let Extent::Cut { .. } = extent {
                    context.reached_beyond_the_reference(Limit::LargestFile);
                }
                if inflation.left_something_once_its_damage_is_named(FoundBy::DebarAlone, context) {
                    pending.push_back(child_found_by(
                        FoundBy::DebarAlone,
                        PartBytes::Kept(production.finished()),
                    ));
                } else {
                    released_unfinished(production);
                }
            }
            Err(ModuleError::Store(refused)) => {
                released_unfinished(production);
                return left_out(refused, context);
            }
            Err(error) => {
                released_unfinished(production);
                return Err(error);
            }
        }
        Ok(())
    }
}

fn left_out(refused: StoreError, context: &mut ModuleContext) -> Result<(), ModuleError> {
    match refused {
        StoreError::Refused(limit) => {
            context.reached_beyond_the_reference(limit);
            Ok(())
        }
        StoreError::Fault(fault) => Err(ModuleError::Store(StoreError::Fault(fault))),
    }
}
