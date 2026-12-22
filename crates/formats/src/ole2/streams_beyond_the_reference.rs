use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;

use crate::byte_store::{StoreError, released_unfinished};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, PartBytes};
use crate::object::{Object, ReadingCharged};
use crate::ole2::extra_reading::left_out_for_want_of_work;
use crate::ole2::packaged_files::file_packaged_in;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::streams::{
    COMPRESSED_STREAM_MARK_AT, carries_the_compressed_stream_mark, child_found_by,
};
use crate::ole2::zlib_stream::{Inflation, inflate};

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

    pub fn scanned(
        &mut self,
        chain: StreamChain,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        if !self.looked_for {
            return Ok(());
        }
        let found = self.found_with_a_place(chain, context, pending);
        self.unless_out_of_work_or_room(found, context)
    }

    pub fn inflated_beside(
        &mut self,
        scanned_by_the_reference: &ChainedStream<'o>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        if !self.looked_for {
            return Ok(());
        }
        let found = match scanned_by_the_reference.read_apart_through(&self.sectors) {
            Some(stream) => inflated_if_compressed(&stream, context, pending),
            None => Ok(()),
        };
        self.unless_out_of_work_or_room(found, context)
    }

    pub fn read_apart(&self, stream: &ChainedStream<'o>) -> Option<Object<'o>> {
        let apart = stream.read_apart_through(&self.sectors)?;
        let reading_charged = ReadingCharged::within(self.sectors.memory(), 0)?;
        let work = self.sectors.document().work();
        Some(Object::regenerable(Box::new(apart), work, reading_charged))
    }

    fn found_with_a_place(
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
        match ChainedStream::measured(Rc::clone(&self.sectors), chain)? {
            Some(stream) => stream_and_what_it_inflates_to(stream, context, pending),
            None => Ok(()),
        }
    }

    fn unless_out_of_work_or_room(
        &mut self,
        found: Result<(), ModuleError>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if self.sectors.take_reading_refused() {
            context.reached_beyond_the_reference(Limit::ExtraSize);
        }
        if let Err(error) = found {
            left_out_for_want_of_work(error, context)?;
            self.looked_for = false;
        }
        Ok(())
    }
}

pub fn stream_and_what_it_inflates_to<'o>(
    stream: ChainedStream<'o>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    let apart = stream.read_apart();
    pending.push_back(child_found_by(
        FoundBy::DebarAlone,
        PartBytes::Regenerable(Box::new(stream)),
    ));
    match apart {
        Some(apart) => inflated_if_compressed(&apart, context, pending),
        None => Ok(()),
    }
}

pub fn file_of_the_package<'o>(
    stream: &ChainedStream<'o>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    let sectors = stream.sectors();
    let (Some(apart), Some(reading_charged)) = (
        stream.read_apart(),
        ReadingCharged::within(sectors.memory(), 0),
    ) else {
        return Ok(());
    };
    let work = sectors.document().work();
    let file = file_packaged_in(&Object::regenerable(Box::new(apart), work, reading_charged))?;
    if file.damaged {
        context.reached_beyond_the_reference(Limit::DamagedStructure);
    }
    if let Some(bytes) = file.bytes {
        pending.push_back(child_found_by(
            FoundBy::DebarAlone,
            PartBytes::Regenerable(Box::new(bytes)),
        ));
    }
    Ok(())
}

fn inflated_if_compressed<'o>(
    stream: &ChainedStream<'o>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    if !carries_the_compressed_stream_mark(stream)? {
        return Ok(());
    }
    if let Some(limit) = context.no_place_beyond_the_reference() {
        context.reached_beyond_the_reference(limit);
        return Ok(());
    }
    let sectors = stream.sectors();
    let (Some(apart), Some(reading_charged)) = (
        stream.read_apart(),
        ReadingCharged::within(sectors.memory(), 0),
    ) else {
        return Ok(());
    };
    let work = sectors.document().work();
    let Some(compressed) = Object::regenerable(Box::new(apart), work, reading_charged)
        .onward_from(COMPRESSED_STREAM_MARK_AT)
    else {
        return Ok(());
    };
    let mut production = match context.produce_beyond_the_reference() {
        Ok(production) => production,
        Err(refused) => return left_out(refused, context),
    };
    match inflate(&compressed, context.largest_file(), production.as_mut()) {
        Ok((Inflation::Failed, _)) => released_unfinished(production),
        Ok((Inflation::Kept, extent)) => {
            if let Extent::Cut { .. } = extent {
                context.reached_beyond_the_reference(Limit::LargestFile);
            }
            pending.push_back(child_found_by(
                FoundBy::DebarAlone,
                PartBytes::Kept(production.finished()),
            ));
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

fn left_out(refused: StoreError, context: &mut ModuleContext) -> Result<(), ModuleError> {
    match refused {
        StoreError::Refused(limit) => {
            context.reached_beyond_the_reference(limit);
            Ok(())
        }
        StoreError::Fault(fault) => Err(ModuleError::Store(StoreError::Fault(fault))),
    }
}
