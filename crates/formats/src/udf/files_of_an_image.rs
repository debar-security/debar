use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::context::{ModuleContext, PartOutcome};
use crate::iso_9660::files_listed::{FilesListed, place_of_a_part};
use crate::iso_9660::files_of_an_image::name_what_was_left_unread;
use crate::iso_9660::structures_used::StructuresUsed;
use crate::iso_9660::volume_listing::LeftUnread;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartSource};
use crate::object::Object;
use crate::places_handed_on::PlaceOfAPart;
use crate::strided_bytes::{RunsInOrder, Strided, file_of_an_image};
use crate::udf::extents::RunsOfExtents;
use crate::udf::recognition::FIRST_MARK_AT;
use crate::udf::reference_reading::{FoundInOrder, VolumesTheReferenceReads};
use crate::udf::volume_listing::UdfListing;
use crate::udf::{is_the_first_mark_of_an_image, listing_of};

pub struct FilesOfAUdfImage<'o> {
    object: Object<'o>,
    phase: Phase,
    files: FilesListed,
}

enum Phase {
    InTheOrderOfTheReference(Box<VolumesTheReferenceReads>),
    WhatTheReferencePassedOver,
    Listing(Box<UdfListing>),
    Finished,
}

impl<'o> FilesOfAUdfImage<'o> {
    pub fn new(object: Object<'o>, context: &ModuleContext) -> Self {
        let memory = context.regenerated_reading();
        Self {
            phase: if is_the_first_mark_of_an_image(&object) {
                Phase::InTheOrderOfTheReference(Box::new(VolumesTheReferenceReads::after_the_mark(
                    FIRST_MARK_AT,
                    memory,
                )))
            } else {
                Phase::Finished
            },
            object,
            files: FilesListed::within(memory),
        }
    }

    fn next_the_reference_reads(
        &mut self,
        volumes: &mut VolumesTheReferenceReads,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if matches!(context.last_part(), Some(PartOutcome::Refused(_))) {
            return Ok(None);
        }
        loop {
            let window = match volumes.next(&self.object)? {
                FoundInOrder::File(window) => window,
                FoundInOrder::Ended => return Ok(None),
                FoundInOrder::NoRoom => {
                    context.reached_silently(Limit::RegeneratedReadingMemory);
                    return Ok(None);
                }
            };
            let run = [Strided::contiguous(window)];
            if self.files.holds(run.as_slice()) {
                continue;
            }
            let _ = self.files.list(run.as_slice());
            if context.admit(window.length).is_err() {
                return Ok(None);
            }
            let lies_at = place_of_a_part(run.as_slice());
            return Ok(self
                .part_of(run.as_slice(), FoundBy::TheReference, context)?
                .map(|part| handed_on_from(lies_at, part, context)));
        }
    }

    fn part_of(
        &self,
        runs: &(impl RunsInOrder + ?Sized),
        found_by: FoundBy,
        context: &ModuleContext,
    ) -> Result<Option<Part<'o>>, InputError> {
        file_of_an_image(&self.object, runs, found_by, context)
    }

    fn listing_of_the_rest(&mut self, context: &mut ModuleContext) -> Result<Phase, ModuleError> {
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(Phase::Finished);
        };
        let object = self.object.clone().read_again_and_metered_by(beyond.work());
        let memory = context.regenerated_reading();
        let files = std::mem::replace(&mut self.files, FilesListed::within(memory));
        let listing = listing_of(
            &object,
            files,
            memory,
            &StructuresUsed::told_to(beyond.accounts(), memory),
        );
        context.name_what_was_left_out_of(beyond);
        match listing {
            Ok(Some(listing)) => Ok(Phase::Listing(Box::new(listing))),
            Ok(None) => Ok(Phase::Finished),
            Err(error) => {
                context.left_out_for_want_of_work(error.into())?;
                Ok(Phase::Finished)
            }
        }
    }

    fn next_listed(
        &self,
        listing: &mut UdfListing,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let object = self.object.clone().read_again_and_metered_by(beyond.work());
        let mut lies_at = None;
        let output = match listing.next_file_or_what_lies_across_structures(&object) {
            Ok(Some(extents)) => {
                let runs = RunsOfExtents {
                    extents: &extents,
                    volume: listing.volume(),
                };
                lies_at = place_of_a_part(&runs);
                let part = self.part_of(&runs, FoundBy::DebarAlone, &beyond);
                if matches!(part, Ok(None)) {
                    beyond.reached_silently(Limit::RegeneratedReadingMemory);
                }
                part
            }
            Ok(None) => {
                let left = listing.left_unread();
                if left.for_want_of_room || listing.a_file_found_no_room() {
                    context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
                }
                name_what_was_left_unread(
                    LeftUnread {
                        for_want_of_room: false,
                        ..left
                    },
                    &mut beyond,
                );
                Ok(None)
            }
            Err(error) => Err(error),
        };
        context.name_what_was_left_out_of(beyond);
        match output {
            Ok(part) => Ok(part.map(|part| handed_on_from(lies_at, part, context))),
            Err(error) => {
                context.left_out_for_want_of_work(error.into())?;
                Ok(None)
            }
        }
    }
}

fn handed_on_from<'o>(
    place: Option<PlaceOfAPart>,
    part: Part<'o>,
    context: &ModuleContext,
) -> ModuleOutput<'o> {
    let owed = context.content_owed();
    match place {
        Some(place) => owed.lying_at(place),
        None => owed,
    }
    .handed_on_as(part)
}

impl<'o> PartSource<'o> for FilesOfAUdfImage<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(&mut self.phase, Phase::Finished) {
                Phase::InTheOrderOfTheReference(mut volumes) => {
                    if let Some(output) = self.next_the_reference_reads(&mut volumes, context)? {
                        self.phase = Phase::InTheOrderOfTheReference(volumes);
                        return Ok(Some(output));
                    }
                    self.phase = Phase::WhatTheReferencePassedOver;
                }
                Phase::WhatTheReferencePassedOver => {
                    self.phase = self.listing_of_the_rest(context)?;
                }
                Phase::Listing(mut listing) => {
                    if let Some(output) = self.next_listed(&mut listing, context)? {
                        self.phase = Phase::Listing(listing);
                        return Ok(Some(output));
                    }
                }
                Phase::Finished => return Ok(None),
            }
        }
    }
}
