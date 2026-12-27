use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::accounts::ReadFrom;
use crate::byte_store::{StoreError, released_unfinished};
use crate::charged_list::ChargedList;
use crate::context::{ModuleContext, PartOutcome};
use crate::iso_9660::directory_records::StoredExtent;
use crate::iso_9660::files_listed::{FilesListed, an_earlier_run_handed_on};
use crate::iso_9660::names::NamesStoredAs;
use crate::iso_9660::reference_reading::{
    FoundInTheTree, ImageTheReferenceReads, OpenedAs, TreeTheReferenceReads,
};
use crate::iso_9660::structures_used::StructuresUsed;
use crate::iso_9660::volume::Volume;
use crate::iso_9660::volume_listing::{FileFound, LeftUnread, RunsOfAFile, VolumeListing};
use crate::iso_9660::zisofs::{Packed, PackedAs, Unpacked, packed_as};
use crate::iso_9660::{FoundAtTheMark, listing_in};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::strided_bytes::{RunsInOrder, ScatteredBytes, Strided, file_of_an_image};

pub struct FilesOfAnImage<'o> {
    object: Object<'o>,
    phase: Phase,
    joliet_root: Option<StoredExtent>,
    files: FilesListed,
    file_after_its_record: Option<StoredExtent>,
    being_scanned: Option<Strided>,
    packed: ChargedList<(RunsOfAFile, PackedAs)>,
    a_packed_file_found_no_room: bool,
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
    pub fn new(object: Object<'o>, context: &ModuleContext) -> Self {
        Self {
            object,
            phase: Phase::Opening,
            joliet_root: None,
            files: FilesListed::within(context.regenerated_reading()),
            file_after_its_record: None,
            being_scanned: None,
            packed: ChargedList::within(context.regenerated_reading()),
            a_packed_file_found_no_room: false,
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
            if matches!(self.phase, Phase::Listing(_) | Phase::Finished)
                && let Some((runs, packed_as)) = self.packed.pop()
            {
                if let Some(output) = self.unpacked(runs.as_slice(), packed_as, context)? {
                    return Ok(Some(output));
                }
                continue;
            }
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
                Phase::Finished => {
                    if std::mem::take(&mut self.a_packed_file_found_no_room) {
                        context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
                    }
                    return Ok(None);
                }
            }
        }
    }
}

impl<'o> FilesOfAnImage<'o> {
    fn note_how_the_last_part_ended(&mut self, context: &ModuleContext) {
        let Some(run) = self.being_scanned.take() else {
            return;
        };
        let _ = self.files.list([run].as_slice());
        if matches!(context.last_part(), Some(PartOutcome::Refused(_))) {
            self.file_after_its_record = None;
            self.phase = Phase::WhatTheReferencePassedOver;
        }
    }

    fn opened(&mut self, context: &ModuleContext) -> Result<Phase, ModuleError> {
        let Some(mark_at) = self.object.recognised_at() else {
            return Ok(Phase::Finished);
        };
        let Some(image) = ImageTheReferenceReads::at_the_mark(&self.object, mark_at)? else {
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
                if file.length == 0 || self.files.holds([run].as_slice()) {
                    continue;
                }
                let is_there = volume.the_reference_reads_all_of(file.block, file.length);
                let the_rest_is_read_too = context.content_the_reference_passes_over_is_scanned();
                if !is_there && the_rest_is_read_too {
                    if context.admit_what_is_not_there(run.length).is_err() {
                        continue;
                    }
                    return Ok(Walked::TreeEnded);
                }
                if context.admit(run.length).is_err() {
                    let _ = self.files.list([run].as_slice());
                    continue;
                }
                if !is_there {
                    return Ok(Walked::TreeEnded);
                }
                let Some(part) = self.part_of([run].as_slice(), FoundBy::TheReference, context)?
                else {
                    context.reached_silently(Limit::RegeneratedReadingMemory);
                    continue;
                };
                self.note_if_packed(RunsOfAFile::One(run), context)?;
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
                        stated_check: None,
                    })));
                }
                FoundInTheTree::Ended => return Ok(Walked::TreeEnded),
                FoundInTheTree::EndedForWantOfRoom => {
                    context.reached_silently(Limit::RegeneratedReadingMemory);
                    return Ok(Walked::TreeEnded);
                }
                FoundInTheTree::EndedWithTheReading => return Ok(Walked::ReadingEnded),
            }
        }
    }

    fn file_at(&self, runs: &[Strided], context: &mut ModuleContext) -> Option<Object<'o>> {
        let work = context.work();
        if let [run] = runs
            && let Some(ObjectWindow { offset, length }) = run.as_one_window()
        {
            return self
                .object
                .window(offset, length)
                .map(|file| file.read_again_and_metered_by(work));
        }
        let memory = context.regenerated_reading();
        let scattered = ScatteredBytes::of(self.object.clone(), runs, memory, None)?;
        let reading_charged = context.regenerated_reading_charged(0)?;
        Some(Object::regenerable(
            Box::new(scattered),
            work,
            reading_charged,
        ))
    }

    fn note_if_packed(
        &mut self,
        runs: RunsOfAFile,
        context: &mut ModuleContext,
    ) -> Result<(), InputError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(());
        }
        let Some(file) = self.file_at(runs.as_slice(), context) else {
            return Ok(());
        };
        if let Some(packed_as) = packed_as(&file)? {
            self.unpack_later(runs, packed_as);
        }
        Ok(())
    }

    fn unpack_later(&mut self, runs: RunsOfAFile, packed_as: PackedAs) {
        self.a_packed_file_found_no_room |= !self.packed.pushed((runs, packed_as));
    }

    fn unpacked(
        &self,
        runs: &[Strided],
        packed_as: PackedAs,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let kept = match packed_as {
            PackedAs::TheSecondVersion | PackedAs::BlocksOfASizeNoWriterUses => {
                beyond.reached_silently(Limit::UndecodedCompression);
                Ok(None)
            }
            PackedAs::BlocksOfDeflate(packed) => {
                if let Some(file) = self.file_at(runs, &mut beyond) {
                    kept_unpacked(packed, &file, &mut beyond)
                } else {
                    beyond.reached_silently(Limit::RegeneratedReadingMemory);
                    Ok(None)
                }
            }
        };
        context.name_what_was_left_out_of(beyond);
        match kept {
            Ok(kept) => Ok(kept.map(|bytes| {
                ModuleOutput::Part(Part {
                    bytes,
                    role: PartRole::Child {
                        kind: None,
                        found_by: FoundBy::DebarAlone,
                    },
                })
            })),
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached_beyond_the_reference(limit);
                Ok(None)
            }
            Err(error) => {
                context.left_out_for_want_of_work(error)?;
                Ok(None)
            }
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
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(Phase::Finished);
        };
        let object = self.object.clone().read_again_and_metered_by(beyond.work());
        let files = std::mem::replace(
            &mut self.files,
            FilesListed::within(context.regenerated_reading()),
        );
        let found = listing_in(
            &object,
            files,
            beyond.regenerated_reading(),
            StructuresUsed::told_to(beyond.accounts(), beyond.regenerated_reading()),
        );
        if matches!(found, Ok(FoundAtTheMark::OneWhoseRootIsNowhere(_))) {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        context.name_what_was_left_out_of(beyond);
        match found {
            Ok(
                FoundAtTheMark::AVolume(listing)
                | FoundAtTheMark::OneWhoseRootIsNowhere(Some(listing)),
            ) => Ok(Phase::Listing(Box::new(listing))),
            Ok(FoundAtTheMark::OneWhoseRootIsNowhere(None) | FoundAtTheMark::NothingToRead) => {
                Ok(Phase::Finished)
            }
            Err(error) => {
                context.left_out_for_want_of_work(error.into())?;
                Ok(Phase::Finished)
            }
        }
    }

    fn next_listed(
        &mut self,
        listing: &mut VolumeListing,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let object = self.object.clone().read_again_and_metered_by(beyond.work());
        let output = self.next_part_listed(listing, &object, &mut beyond);
        context.name_what_was_left_out_of(beyond);
        if listing.a_file_found_no_room() {
            context.reached_beyond_the_reference(Limit::RegeneratedReadingMemory);
        }
        match output {
            Ok(part) => Ok(part.map(|part| context.content_owed().handed_on_as(part))),
            Err(error) => {
                context.left_out_for_want_of_work(error.into())?;
                Ok(None)
            }
        }
    }
}

impl<'o> FilesOfAnImage<'o> {
    fn next_part_listed(
        &mut self,
        listing: &mut VolumeListing,
        object: &Object<'_>,
        beyond: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, InputError> {
        while let Some(file) = listing.next_file(object)? {
            match file {
                FileFound::Listed(runs) => {
                    if an_earlier_run_handed_on(runs.as_slice(), object)? {
                        self.note_if_packed(runs, beyond)?;
                        continue;
                    }
                    let part = self.part_of(runs.as_slice(), FoundBy::DebarAlone, beyond)?;
                    self.note_if_packed(runs, beyond)?;
                    if part.is_some() {
                        return Ok(part);
                    }
                    beyond.reached_silently(Limit::RegeneratedReadingMemory);
                }
                FileFound::OfAUdfVolume { .. } => {
                    if an_earlier_run_handed_on(&file, object)? {
                        continue;
                    }
                    let part = self.part_of(&file, FoundBy::DebarAlone, beyond)?;
                    if part.is_some() {
                        return Ok(part);
                    }
                    beyond.reached_silently(Limit::RegeneratedReadingMemory);
                }
                FileFound::ListedAndStatedToBePacked { run, packed_as } => {
                    self.unpack_later(RunsOfAFile::One(run), packed_as);
                }
            }
        }
        name_what_was_left_unread(listing.left_unread(), beyond);
        Ok(None)
    }
}

fn kept_unpacked(
    packed: Packed,
    file: &Object<'_>,
    beyond: &mut ModuleContext,
) -> Result<Option<PartBytes<'static>>, ModuleError> {
    let mut production = beyond.produce_beyond_the_reference()?;
    let unpacked = match packed.unpacked_into(production.as_mut(), file, beyond.largest_file()) {
        Ok(unpacked) => unpacked,
        Err(error) => {
            released_unfinished(production);
            return Err(error);
        }
    };
    match unpacked {
        Unpacked::Whole => {}
        Unpacked::CutAtTheLargestFile => beyond.reached_silently(Limit::LargestFile),
        Unpacked::UpToTheDamage => beyond.reached_silently(Limit::DamagedStructure),
    }
    Ok(Some(PartBytes::Decoded {
        kept: production.finished(),
        from: ReadFrom::BytesOtherPartsHold,
        ended: unpacked.ended(),
    }))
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

pub fn name_what_was_left_unread(left: LeftUnread, beyond: &mut ModuleContext) {
    for (was_left, limit) in [
        (left.something_was_damaged, Limit::DamagedStructure),
        (left.something_is_not_built, Limit::NotBuilt),
        (left.for_want_of_room, Limit::RegeneratedReadingMemory),
    ] {
        if was_left {
            beyond.reached_silently(limit);
        }
    }
}
