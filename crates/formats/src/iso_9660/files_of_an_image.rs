use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::context::{ModuleContext, PartOutcome};
use crate::iso_9660::directory_records::StoredExtent;
use crate::iso_9660::files_listed::FilesListed;
use crate::iso_9660::names::NamesStoredAs;
use crate::iso_9660::placement::{Placement, placement_of};
use crate::iso_9660::reference_reading::{
    FoundInTheTree, ImageTheReferenceReads, OpenedAs, TreeTheReferenceReads,
};
use crate::iso_9660::volume::Volume;
use crate::iso_9660::volume_listing::{LeftUnread, VolumeListing};
use crate::limits::Limit;
use crate::module::{ContainerEntry, ModuleError, ModuleOutput, Part, PartRole, PartSource};
use crate::object::Object;
use crate::strided_bytes::{Strided, part_bytes_of};

pub struct FilesOfAnImage<'o> {
    object: Object<'o>,
    mark_at: u64,
    phase: Phase,
    joliet_root: Option<StoredExtent>,
    files: FilesListed,
    file_after_its_record: Option<StoredExtent>,
    being_scanned: Option<Strided>,
}

enum Walked<'o> {
    Output(ModuleOutput<'o>),
    TreeEnded,
    ReadingEnded,
}

enum Phase {
    Opening,
    TreeOfTheReference(Box<TreeTheReferenceReads>),
    WhatTheReferencePassedOver,
    Listing(Box<VolumeListing>),
    Finished,
}

impl<'o> FilesOfAnImage<'o> {
    pub fn new(object: Object<'o>, mark_at: u64, context: &ModuleContext) -> Self {
        Self {
            object,
            mark_at,
            phase: Phase::Opening,
            joliet_root: None,
            files: FilesListed::within(context.regenerated_reading()),
            file_after_its_record: None,
            being_scanned: None,
        }
    }
}

impl<'o> PartSource<'o> for FilesOfAnImage<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        self.note_how_the_last_part_ended(context);
        loop {
            match std::mem::replace(&mut self.phase, Phase::Finished) {
                Phase::Opening => self.phase = self.opened(context)?,
                Phase::TreeOfTheReference(mut tree) => match self.next_of(&mut tree, context)? {
                    Walked::Output(output) => {
                        self.phase = Phase::TreeOfTheReference(tree);
                        return Ok(Some(output));
                    }
                    Walked::TreeEnded => {
                        self.phase = self.joliet_root.take().map_or(
                            Phase::WhatTheReferencePassedOver,
                            |root| {
                                tree_from(
                                    root,
                                    *tree.volume(),
                                    NamesStoredAs::WideCharacters,
                                    context,
                                )
                            },
                        );
                    }
                    Walked::ReadingEnded => self.phase = Phase::WhatTheReferencePassedOver,
                },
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

impl<'o> FilesOfAnImage<'o> {
    fn note_how_the_last_part_ended(&mut self, context: &ModuleContext) {
        let Some(run) = self.being_scanned.take() else {
            return;
        };
        let _ = self.files.list(&[run]);
        if matches!(context.last_part(), Some(PartOutcome::Refused(_))) {
            self.file_after_its_record = None;
            self.phase = Phase::WhatTheReferencePassedOver;
        }
    }

    fn opened(&mut self, context: &ModuleContext) -> Result<Phase, ModuleError> {
        let Some(image) = ImageTheReferenceReads::at_the_mark(&self.object, self.mark_at)? else {
            return Ok(Phase::WhatTheReferencePassedOver);
        };
        self.joliet_root = image.joliet_root;
        Ok(tree_from(
            image.primary_root,
            image.volume,
            NamesStoredAs::Bytes,
            context,
        ))
    }

    fn next_of(
        &mut self,
        tree: &mut TreeTheReferenceReads,
        context: &mut ModuleContext,
    ) -> Result<Walked<'o>, ModuleError> {
        loop {
            if let Some(file) = self.file_after_its_record.take() {
                let volume = tree.volume();
                let run = volume.run_from(
                    volume.address_of(u64::from(file.block)),
                    u64::from(file.length),
                );
                if file.length == 0 || self.files.holds(&[run]) {
                    continue;
                }
                if context.admit(run.length).is_err() {
                    let _ = self.files.list(&[run]);
                    continue;
                }
                if !volume.the_reference_reads_all_of(file.block, file.length) {
                    return Ok(Walked::TreeEnded);
                }
                let Some(part) = self.part_of(&[run], FoundBy::TheReference, context) else {
                    context.reached_silently(Limit::RegeneratedReadingMemory);
                    continue;
                };
                self.being_scanned = Some(run);
                return Ok(Walked::Output(context.content_owed().handed_on_as(part)));
            }
            match tree.next(&self.object)? {
                FoundInTheTree::Record {
                    name,
                    extent,
                    opened_as,
                } => {
                    match opened_as {
                        OpenedAs::Nothing => {}
                        OpenedAs::ADirectory => tree.open_a_directory(extent),
                        OpenedAs::AFile => self.file_after_its_record = Some(extent),
                    }
                    return Ok(Walked::Output(ModuleOutput::Entry(ContainerEntry {
                        name: Some(name),
                        compressed_size: u64::from(extent.length),
                        real_size: u64::from(extent.length),
                        encrypted: false,
                        position: 0,
                    })));
                }
                FoundInTheTree::Ended => return Ok(Walked::TreeEnded),
                FoundInTheTree::EndedWithTheReading => return Ok(Walked::ReadingEnded),
            }
        }
    }

    fn part_of(
        &self,
        runs: &[Strided],
        found_by: FoundBy,
        context: &ModuleContext,
    ) -> Option<Part<'o>> {
        let bytes = part_bytes_of(
            &self.object,
            runs,
            context.regenerated_reading(),
            context.accounts(),
        )?;
        Some(Part {
            bytes,
            role: PartRole::Child {
                kind: None,
                found_by,
            },
        })
    }

    fn listing_of_the_rest(&mut self, context: &mut ModuleContext) -> Result<Phase, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(Phase::Finished);
        };
        let object = self.object.clone().read_again_and_metered_by(beyond.work());
        let files = std::mem::replace(
            &mut self.files,
            FilesListed::within(context.regenerated_reading()),
        );
        let listing = listing_in(&object, self.mark_at, files, &mut beyond);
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
        listing: &mut VolumeListing,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let object = self.object.clone().read_again_and_metered_by(beyond.work());
        let output = match listing.next_file(&object) {
            Ok(Some(file)) => {
                let part = self.part_of(file.runs(), FoundBy::DebarAlone, &beyond);
                if part.is_none() {
                    beyond.reached_silently(Limit::RegeneratedReadingMemory);
                }
                Ok(part)
            }
            Ok(None) => {
                name_what_was_left_unread(listing.left_unread(), &mut beyond);
                Ok(None)
            }
            Err(error) => Err(error),
        };
        context.name_what_was_left_out_of(beyond);
        match output {
            Ok(part) => Ok(part.map(|part| context.content_owed().handed_on_as(part))),
            Err(error) => {
                context.left_out_for_want_of_work(error.into())?;
                Ok(None)
            }
        }
    }
}

fn tree_from(
    root: StoredExtent,
    volume: Volume,
    names: NamesStoredAs,
    context: &ModuleContext,
) -> Phase {
    Phase::TreeOfTheReference(Box::new(TreeTheReferenceReads::from(
        root,
        volume,
        names,
        context.regenerated_reading(),
    )))
}

fn listing_in(
    object: &Object<'_>,
    mark_at: u64,
    files: FilesListed,
    beyond: &mut ModuleContext,
) -> Result<Option<VolumeListing>, InputError> {
    match placement_of(object, mark_at)? {
        Placement::At(placed) => {
            VolumeListing::of(&placed, files, beyond.regenerated_reading(), object).map(Some)
        }
        Placement::NoPlaceHoldsItsRoot => {
            beyond.reached_silently(Limit::DamagedStructure);
            Ok(None)
        }
        Placement::ReadForAnEarlierMark | Placement::NoVolume => Ok(None),
    }
}

fn name_what_was_left_unread(left: LeftUnread, beyond: &mut ModuleContext) {
    for (was_left, limit) in [
        (left.something_was_damaged, Limit::DamagedStructure),
        (left.udf_beside_it, Limit::NotBuilt),
        (left.interleaved_in_raw_sectors, Limit::NotBuilt),
        (left.for_want_of_room, Limit::RegeneratedReadingMemory),
    ] {
        if was_left {
            beyond.reached_silently(limit);
        }
    }
}
