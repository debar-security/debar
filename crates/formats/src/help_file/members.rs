use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodedRun, DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::StoreError;
use crate::context::{ModuleContext, PartOutcome};
use crate::held_bytes::ChargedRoom;
use crate::help_file::chain::{MemberRead, ReadBy, SectionReading};
use crate::help_file::header::{Header, HeaderRead, header_of};
use crate::help_file::intervals::interval_of;
use crate::help_file::left_out::{HandedOn, Overlapping, are_alike, is_one_byte_repeated};
use crate::help_file::listing::{Chunks, Listed, ListedAs, Listing, Place};
use crate::help_file::section::{Section, SystemFiles};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const COPIED_AT_ONCE: u64 = 512;

pub struct HelpFileMembers<'o> {
    file: Object<'o>,
    state: State<'o>,
    awaiting_the_member: bool,
}

enum State<'o> {
    Unopened,
    Members(Box<Walk<'o>>),
    LeftOut(Box<Walk<'o>>),
    Finished,
}

struct Walk<'o> {
    header: Header,
    system: SystemFiles,
    listing: Listing,
    position: u64,
    tested: Option<Place>,
    section: SectionFound<'o>,
    run: Option<DecodedRun>,
    handed_on: Option<HandedOnOfBothSections>,
    next: LeftOut,
    read_again: Option<ReadAgain>,
    beside_a_gap: Vec<BesideAGap>,
    chunks_read: Vec<ObjectWindow>,
    _chunk_charged: ChargedRoom,
}

struct HandedOnOfBothSections {
    in_the_file: HandedOn,
    in_the_section: HandedOn,
}

enum SectionFound<'o> {
    NotLookedFor,
    Unreadable,
    Found(Box<SectionReading<'o>>),
}

enum ReadAgain {
    Stored(ObjectWindow),
    Unused(ObjectWindow),
    OfTheSection {
        at: u64,
        end: u64,
        the_references_reading: Option<Rc<dyn ObjectBytes>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BesideAGap {
    Section(ObjectWindow),
    SectionUnlessTheGapIsOneByteRepeated { window: ObjectWindow, gap_at: u64 },
    File(ObjectWindow),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeftOut {
    EntriesTheReferenceReads,
    EntriesBesideThem,
    StretchesOfTheSection { from: u64 },
    StretchesOfTheFile { from: u64 },
    Nothing,
}

enum Step<'o> {
    Output(ModuleOutput<'o>),
    On,
    Ended,
    LimitReached,
}

impl<'o> HelpFileMembers<'o> {
    pub const fn of(file: Object<'o>) -> Self {
        Self {
            file,
            state: State::Unopened,
            awaiting_the_member: false,
        }
    }
}

impl<'o> PartSource<'o> for HelpFileMembers<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_the_member)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.state = State::Finished;
        }
        loop {
            match std::mem::replace(&mut self.state, State::Finished) {
                State::Unopened => match header_of(&self.file)? {
                    HeaderRead::OfAnotherFile => {}
                    HeaderRead::Damaged => return Err(damaged(context)),
                    HeaderRead::Holds(header) => {
                        let the_reference_opens_it = header.the_reference_opens_it;
                        let Some(chunk_charged) = context
                            .regenerated_reading()
                            .room_for(u64::from(header.chunk_bytes))
                        else {
                            let _named = context.left_out_under(Limit::RegeneratedReadingMemory);
                            return Ok(None);
                        };
                        let Some(mut walk) =
                            Walk::opened(&self.file, header, chunk_charged, context)?
                        else {
                            return Err(damaged(context));
                        };
                        self.state = if the_reference_opens_it {
                            State::Members(Box::new(walk))
                        } else {
                            walk.every_member_was_read();
                            State::LeftOut(Box::new(walk))
                        };
                    }
                },
                State::Members(mut walk) => match walk.next_member(&self.file, context)? {
                    Step::Output(output) => {
                        self.awaiting_the_member = output.hands_a_part_on();
                        self.state = State::Members(walk);
                        return Ok(Some(output));
                    }
                    Step::On => self.state = State::Members(walk),
                    Step::Ended => {
                        walk.every_member_was_read();
                        self.state = State::LeftOut(walk);
                    }
                    Step::LimitReached => {}
                },
                State::LeftOut(mut walk) => {
                    match walk.next_beyond_the_reference(&self.file, context)? {
                        Step::Output(output) => {
                            self.state = State::LeftOut(walk);
                            return Ok(Some(output));
                        }
                        Step::On => self.state = State::LeftOut(walk),
                        Step::Ended | Step::LimitReached => {}
                    }
                }
                State::Finished => return Ok(None),
            }
        }
    }
}

fn damaged(context: &mut ModuleContext) -> ModuleError {
    context.reached_silently(Limit::DamagedStructure);
    ModuleError::Damaged { at: 0 }
}

impl<'o> Walk<'o> {
    fn opened(
        file: &Object<'o>,
        header: Header,
        chunk_charged: ChargedRoom,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, InputError> {
        let mut system = SystemFiles::default();
        let mut chunks = Chunks::TheReferenceReads;
        let mut listing = Listing::starting(chunks, &header);
        let mut anything_listed = false;
        let mut unreadable = false;
        loop {
            match listing.next(file, &header)? {
                Listed::Entry {
                    name,
                    place,
                    listed_as,
                } => match listed_as {
                    ListedAs::SystemFile => {
                        anything_listed = true;
                        system.note(name, place);
                    }
                    ListedAs::Member => anything_listed = true,
                    ListedAs::PassedOver if !header.the_reference_opens_it => {
                        anything_listed = true;
                        system.note(name, place);
                    }
                    ListedAs::PassedOver => {}
                },
                Listed::RestOfTheChunkUnreadable => unreadable = true,
                Listed::ChunkNotAsItSays | Listed::UnusedSpace(_) => {}
                Listed::ChunkCutShort if chunks == Chunks::TheReferenceReads => return Ok(None),
                Listed::Ended
                    if chunks == Chunks::TheReferenceReads && !header.the_reference_opens_it =>
                {
                    chunks = Chunks::BesideThem;
                    listing = Listing::starting(chunks, &header);
                }
                Listed::ChunkCutShort | Listed::Ended => break,
            }
        }
        if unreadable && !anything_listed {
            return Ok(None);
        }
        if unreadable || system.listed_twice() {
            context.reached_silently(Limit::DamagedStructure);
        }
        let handed_on = context.beyond_the_reference().map(|beyond| {
            let memory = beyond.regenerated_reading();
            HandedOnOfBothSections {
                in_the_file: HandedOn::none_yet(memory),
                in_the_section: HandedOn::none_yet(memory),
            }
        });
        Ok(Some(Self {
            listing: Listing::starting(Chunks::TheReferenceReads, &header).read_again(),
            header,
            system,
            position: 0,
            tested: None,
            section: SectionFound::NotLookedFor,
            run: None,
            handed_on,
            next: LeftOut::EntriesTheReferenceReads,
            read_again: None,
            beside_a_gap: Vec::new(),
            chunks_read: Vec::new(),
            _chunk_charged: chunk_charged,
        }))
    }

    fn every_member_was_read(&mut self) {
        self.listing = Listing::starting(Chunks::TheReferenceReads, &self.header)
            .read_again()
            .telling_the_unused_space();
    }

    fn next_member(
        &mut self,
        file: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        if self.read_again.is_some() {
            return Ok(match self.next_beyond_the_reference(file, context)? {
                Step::Output(output) => Step::Output(output),
                Step::On | Step::Ended | Step::LimitReached => Step::On,
            });
        }
        if let Some(place) = self.tested.take() {
            return self.member(file, place, context);
        }
        Ok(match self.listing.next(file, &self.header)? {
            Listed::Entry {
                name,
                place,
                listed_as: ListedAs::Member,
            } => {
                let position = self.position;
                self.position = position.saturating_add(1);
                self.tested = Some(place);
                let name = name.split(|byte| *byte == 0).next().unwrap_or_default();
                Step::Output(ModuleOutput::Entry(ContainerEntry {
                    name: Some(name.to_vec()),
                    compressed_size: 0,
                    real_size: place.length,
                    encrypted: false,
                    position,
                    stated_check: None,
                }))
            }
            Listed::Entry { .. }
            | Listed::UnusedSpace(_)
            | Listed::RestOfTheChunkUnreadable
            | Listed::ChunkNotAsItSays => Step::On,
            Listed::ChunkCutShort | Listed::Ended => Step::Ended,
        })
    }

    fn member(
        &mut self,
        file: &Object<'o>,
        place: Place,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let admitted = context.admit(0).is_ok();
        let scan_size_spent = context.scan_bytes_left() == Some(0);
        if admitted && scan_size_spent {
            if place.length == 0 && !self.a_later_member_holds_content(file)? {
                return Ok(Step::Ended);
            }
            context.reached_silently(Limit::LargestScan);
        }
        if !admitted || scan_size_spent {
            return Ok(Step::LimitReached);
        }
        if place.length == 0 {
            return Ok(Step::On);
        }
        let room = context.room_to_decode().unwrap_or(u64::MAX);
        if place.section == 0 {
            return Ok(self.stored_member(file, place, room, context));
        }
        self.compressed_member(file, place, room, context)
    }

    fn a_later_member_holds_content(&mut self, file: &Object<'o>) -> Result<bool, InputError> {
        loop {
            match self.listing.next(file, &self.header)? {
                Listed::Entry {
                    place,
                    listed_as: ListedAs::Member,
                    ..
                } if place.length > 0 => return Ok(true),
                Listed::Entry { .. }
                | Listed::UnusedSpace(_)
                | Listed::RestOfTheChunkUnreadable
                | Listed::ChunkNotAsItSays => {}
                Listed::ChunkCutShort | Listed::Ended => return Ok(false),
            }
        }
    }

    fn stored_member(
        &mut self,
        file: &Object<'o>,
        place: Place,
        room: u64,
        context: &mut ModuleContext,
    ) -> Step<'o> {
        let owed = context.content_owed();
        let Some(present) = self.present(file, place) else {
            context
                .left_out_under(Limit::DamagedStructure)
                .settles(owed);
            return Step::On;
        };
        let mut read = present.length;
        if read < place.length {
            read = read.saturating_sub(read % COPIED_AT_ONCE);
            context.reached_silently(Limit::DamagedStructure);
            if read < present.length {
                self.read_again = Some(ReadAgain::Stored(present));
            }
        }
        let length = read.min(room);
        self.handed_on_in_the_file(
            ObjectWindow {
                length: read,
                ..present
            },
            context,
        );
        if length < read {
            context.reached_silently(cut_by(context));
        }
        if length == 0 {
            context
                .left_out_under(Limit::DamagedStructure)
                .settles(owed);
            return Step::On;
        }
        Step::Output(owed.handed_on_as(child(
            PartBytes::Window {
                offset: present.offset,
                length,
            },
            FoundBy::TheReference,
        )))
    }

    fn present(&self, file: &Object<'o>, place: Place) -> Option<ObjectWindow> {
        let offset = self.header.in_the_stored_section(place.offset)?;
        let present = file.length().checked_sub(offset)?;
        Some(ObjectWindow {
            offset,
            length: place.length.min(present),
        })
    }

    fn compressed_member(
        &mut self,
        file: &Object<'o>,
        place: Place,
        room: u64,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let owed = context.content_owed();
        let read = match self.section(file, context)? {
            Some(section) => section.member(file, place.offset, place.length, room, context)?,
            None => MemberRead::Nothing,
        };
        let end = place.offset.saturating_add(place.length);
        let (bytes, length, read_by, whole, cut) = match read {
            MemberRead::Bytes {
                bytes,
                length,
                read_by,
                whole,
                cut,
            } => (bytes, length, read_by, whole, cut),
            MemberRead::Nothing => {
                context
                    .left_out_under(Limit::DamagedStructure)
                    .settles(owed);
                return Ok(Step::On);
            }
            MemberRead::LeftOutUnder(limit) => {
                context.left_out_under(limit).settles(owed);
                return Ok(Step::On);
            }
        };
        if !whole || end > self.declared_length_of_the_section() {
            context.reached_silently(Limit::DamagedStructure);
        }
        if cut {
            context.reached_silently(cut_by(context));
        }
        let window = ObjectWindow {
            offset: place.offset,
            length,
        };
        let from = match read_by {
            ReadBy::EachIntervalAlone => self.of_the_run(window),
            ReadBy::OneDecoderFromTheBeginning => ReadFrom::BytesOtherPartsHold,
            ReadBy::TheReferenceAlone => {
                self.read_again = Some(ReadAgain::OfTheSection {
                    at: place.offset,
                    end: if cut { window.end() } else { end },
                    the_references_reading: Some(Rc::clone(&bytes)),
                });
                ReadFrom::BytesOtherPartsHold
            }
        };
        if read_by != ReadBy::TheReferenceAlone {
            let left_unscanned = if cut { place.length } else { length };
            self.handed_on_in_the_section(
                ObjectWindow {
                    length: left_unscanned,
                    ..window
                },
                context,
            );
        }
        Ok(Step::Output(owed.handed_on_as(child(
            PartBytes::Decoded {
                kept: bytes,
                from,
                ended: ended(whole && !cut),
            },
            FoundBy::TheReference,
        ))))
    }

    fn of_the_run(&self, window: ObjectWindow) -> ReadFrom {
        self.run
            .as_ref()
            .map_or(ReadFrom::BytesOtherPartsHold, |run| ReadFrom::ARun {
                run: run.clone(),
                window,
            })
    }

    fn section(
        &mut self,
        file: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<&mut SectionReading<'o>>, InputError> {
        if matches!(self.section, SectionFound::NotLookedFor) {
            self.section = match Section::of(file, &self.header, &self.system)? {
                Some(section) => {
                    let listed = section
                        .intervals_listed()
                        .saturating_mul(section.interval_bytes());
                    if section.has_a_table() {
                        self.run = Some(context.decoded_run(listed));
                    }
                    if listed < section.declared_length() {
                        context.reached_silently(Limit::DamagedStructure);
                    }
                    SectionFound::Found(Box::new(SectionReading::of(section, context)))
                }
                None => SectionFound::Unreadable,
            };
        }
        Ok(match &mut self.section {
            SectionFound::Found(section) => Some(section),
            SectionFound::NotLookedFor | SectionFound::Unreadable => None,
        })
    }

    fn handed_on_in_the_file(&mut self, stretch: ObjectWindow, context: &ModuleContext) {
        if let (Some(handed_on), Some(work)) =
            (&mut self.handed_on, context.work_beyond_the_reference())
        {
            handed_on.in_the_file.note(stretch, &work);
        }
    }

    fn handed_on_in_the_section(&mut self, stretch: ObjectWindow, context: &ModuleContext) {
        if let (Some(handed_on), Some(work)) =
            (&mut self.handed_on, context.work_beyond_the_reference())
        {
            handed_on.in_the_section.note(stretch, &work);
        }
    }

    fn next_beyond_the_reference(
        &mut self,
        file: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            self.read_again = None;
            return Ok(Step::LimitReached);
        };
        let file = file.clone().read_again_and_metered_by(beyond.work());
        let stepped = self.next_left_out(&file, &mut beyond);
        context.name_what_was_left_out_of(beyond);
        match stepped {
            Ok(step) => Ok(step),
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached_beyond_the_reference(limit);
                Ok(Step::LimitReached)
            }
            Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
                context.reached_beyond_the_reference(Limit::AddedScanTime);
                Ok(Step::LimitReached)
            }
            Err(error) => Err(error),
        }
    }

    fn next_left_out(
        &mut self,
        file: &Object<'o>,
        beyond: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        beyond
            .work()
            .charge_decoding_within_the_budget(DecodingWork::HelpFileStep)?;
        match self.read_again.take() {
            Some(ReadAgain::Stored(window)) => {
                self.handed_on_in_the_file(window, beyond);
                return Ok(left_out_window(window));
            }
            Some(ReadAgain::Unused(window)) => {
                return Ok(if is_one_byte_repeated(file, window, &beyond.work())? {
                    Step::On
                } else {
                    left_out_window(window)
                });
            }
            Some(ReadAgain::OfTheSection {
                at,
                end,
                the_references_reading,
            }) => return self.stretch(file, at, end, the_references_reading.as_ref(), beyond),
            None => {}
        }
        match self.beside_a_gap.pop() {
            Some(BesideAGap::Section(window)) => {
                return self.beside_a_gap_of_the_section(file, window, None, beyond);
            }
            Some(BesideAGap::SectionUnlessTheGapIsOneByteRepeated { window, gap_at }) => {
                return self.beside_a_gap_of_the_section(file, window, Some(gap_at), beyond);
            }
            Some(BesideAGap::File(window)) => {
                return Ok(left_out_window(window));
            }
            None => {}
        }
        match self.next {
            LeftOut::EntriesTheReferenceReads | LeftOut::EntriesBesideThem => {
                self.next_entry_left_out(file, beyond)
            }
            LeftOut::StretchesOfTheSection { from } => {
                self.next_stretch_of_the_section(file, from, beyond)
            }
            LeftOut::StretchesOfTheFile { from } => {
                self.next_stretch_of_the_file(file, from, beyond)
            }
            LeftOut::Nothing => Ok(Step::Ended),
        }
    }

    fn next_entry_left_out(
        &mut self,
        file: &Object<'o>,
        beyond: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let (name_starts_a_member, place) = match self.listing.next(file, &self.header)? {
            Listed::Entry {
                place, listed_as, ..
            } => (listed_as == ListedAs::Member, place),
            Listed::RestOfTheChunkUnreadable | Listed::ChunkNotAsItSays => {
                beyond.reached_silently(Limit::DamagedStructure);
                return Ok(Step::On);
            }
            Listed::UnusedSpace(window) => {
                self.read_again = Some(ReadAgain::Unused(window));
                return Ok(Step::On);
            }
            ended @ (Listed::ChunkCutShort | Listed::Ended) => {
                if matches!(ended, Listed::ChunkCutShort) {
                    beyond.reached_silently(Limit::DamagedStructure);
                }
                self.chunks_read
                    .extend_from_slice(self.listing.chunks_read());
                if self.next == LeftOut::EntriesTheReferenceReads {
                    self.next = LeftOut::EntriesBesideThem;
                    self.listing = Listing::starting(Chunks::BesideThem, &self.header)
                        .read_again()
                        .telling_the_unused_space();
                } else {
                    self.every_entry_was_read(file, beyond)?;
                }
                return Ok(Step::On);
            }
        };
        let was_read_as_a_member = name_starts_a_member && self.header.the_reference_opens_it;
        if was_read_as_a_member || place.length == 0 || self.system.is_the_content(place) {
            return Ok(Step::On);
        }
        match place.section {
            0 => {
                let present = self
                    .present(file, place)
                    .filter(|present| present.length > 0);
                if present.is_none_or(|present| present.length < place.length) {
                    beyond.reached_silently(Limit::DamagedStructure);
                }
                self.read_again = present.map(ReadAgain::Stored);
            }
            1 => {
                let end = place.offset.saturating_add(place.length);
                if self.section(file, beyond)?.is_some()
                    && end > self.declared_length_of_the_section()
                {
                    beyond.reached_silently(Limit::DamagedStructure);
                }
                self.read_again = Some(ReadAgain::OfTheSection {
                    at: place.offset,
                    end,
                    the_references_reading: None,
                });
            }
            _ => beyond.reached_silently(Limit::DamagedStructure),
        }
        Ok(Step::On)
    }

    fn every_entry_was_read(
        &mut self,
        file: &Object<'o>,
        beyond: &mut ModuleContext,
    ) -> Result<(), InputError> {
        self.next = LeftOut::StretchesOfTheSection { from: 0 };
        if self.section(file, beyond)?.is_none()
            && Section::is_declared(file, &self.header, &self.system)?
        {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        if let Some(handed_on) = &mut self.handed_on {
            if handed_on.in_the_file.every_one_was_noted()
                && handed_on.in_the_section.every_one_was_noted()
            {
                if handed_on.in_the_section.put_in_order(&beyond.work())? == Overlapping::Some {
                    beyond.reached_silently(Limit::DamagedStructure);
                }
            } else {
                beyond.reached_silently(Limit::ExtraSize);
                self.next = LeftOut::Nothing;
            }
        }
        Ok(())
    }

    fn stretch(
        &mut self,
        file: &Object<'o>,
        at: u64,
        end: u64,
        the_references_reading: Option<&Rc<dyn ObjectBytes>>,
        beyond: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        if self.section(file, beyond)?.is_none() {
            beyond.reached_silently(Limit::DamagedStructure);
            return Ok(Step::On);
        }
        let run = self.run.clone();
        let Some(reading) = self.section(file, beyond)? else {
            return Ok(Step::On);
        };
        let found = if run.is_some() {
            let interval_bytes = reading.section.interval_bytes();
            let end = end.min(
                reading
                    .section
                    .intervals_listed()
                    .saturating_mul(interval_bytes),
            );
            if at >= end {
                beyond.reached_silently(Limit::DamagedStructure);
                return Ok(Step::On);
            }
            if let Err(limit) =
                reading
                    .intervals
                    .decoded_through(file, &reading.section, at, end, beyond)?
            {
                beyond.reached_silently(limit);
                return Ok(Step::LimitReached);
            }
            match reading.intervals.whole_run_from(
                at,
                end,
                &file.work(),
                beyond.regenerated_reading(),
            )? {
                Ok(run) => run,
                Err(limit) => {
                    beyond.reached_silently(limit);
                    return Ok(Step::LimitReached);
                }
            }
        } else {
            match reading.read_from_the_beginning(file, at, end, beyond)? {
                MemberRead::Bytes { bytes, length, .. } => Some((bytes, length)),
                MemberRead::Nothing => None,
                MemberRead::LeftOutUnder(limit) => {
                    beyond.reached_silently(limit);
                    return Ok(Step::LimitReached);
                }
            }
        };
        let Some((bytes, length)) = found else {
            self.passed_over_what_does_not_decode(at, end, beyond);
            return Ok(Step::On);
        };
        let window = ObjectWindow { offset: at, length };
        self.handed_on_in_the_section(window, beyond);
        if window.end() < end {
            self.read_again = Some(ReadAgain::OfTheSection {
                at: window.end(),
                end,
                the_references_reading: None,
            });
        }
        let whole = ObjectWindow { offset: 0, length };
        let needs_no_scan = match the_references_reading {
            Some(reading) => are_alike(reading.as_ref(), bytes.as_ref(), &beyond.work())?,
            None => is_one_byte_repeated(bytes.as_ref(), whole, &beyond.work())?,
        };
        if needs_no_scan {
            if let Some(run) = &run {
                run.is_free(
                    window,
                    "it is one byte repeated, or the reference's reading of it was handed on alike",
                );
            }
            return Ok(Step::On);
        }
        Ok(Step::Output(ModuleOutput::Part(child(
            PartBytes::Decoded {
                kept: bytes,
                from: self.of_the_run(window),
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
            FoundBy::DebarAlone,
        ))))
    }

    fn passed_over_what_does_not_decode(&mut self, at: u64, end: u64, beyond: &mut ModuleContext) {
        let SectionFound::Found(reading) = &self.section else {
            return;
        };
        if at < reading.section.declared_length() {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        let Some(run) = &self.run else {
            return;
        };
        let interval_bytes = reading.section.interval_bytes();
        let next = interval_of(at, interval_bytes)
            .saturating_add(1)
            .saturating_mul(interval_bytes)
            .min(end);
        let window = ObjectWindow {
            offset: at,
            length: next.saturating_sub(at),
        };
        run.is_free(
            window,
            "it does not decode: past the section's end nothing need be there, and before it the damage is named",
        );
        self.handed_on_in_the_section(window, beyond);
        if next < end {
            self.read_again = Some(ReadAgain::OfTheSection {
                at: next,
                end,
                the_references_reading: None,
            });
        }
    }

    fn next_stretch_of_the_section(
        &mut self,
        file: &Object<'o>,
        from: u64,
        beyond: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let declared_length = self.declared_length_of_the_section();
        let end = match &self.section {
            SectionFound::Found(reading) if self.run.is_some() => reading
                .section
                .intervals_listed()
                .saturating_mul(reading.section.interval_bytes()),
            SectionFound::Found(_) | SectionFound::NotLookedFor | SectionFound::Unreadable => {
                declared_length
            }
        };
        let gap = match &mut self.handed_on {
            Some(handed_on) => handed_on
                .in_the_section
                .next_gap(from, end, &beyond.work())?,
            None => None,
        };
        let Some(gap) = gap else {
            self.next = LeftOut::StretchesOfTheFile { from: 0 };
            self.note_what_the_section_was_decoded_from(beyond)?;
            return Ok(Step::On);
        };
        self.next = LeftOut::StretchesOfTheSection {
            from: gap.window.end(),
        };
        self.beside_a_gap.extend(
            [
                gap.across_the_start_of_the_entry_after(),
                gap.with_the_entry_before(),
            ]
            .into_iter()
            .flatten()
            .map(BesideAGap::Section),
        );
        self.beside_a_gap.extend(
            gap.as_long_as_the_entry_before(declared_length)
                .map(|window| BesideAGap::SectionUnlessTheGapIsOneByteRepeated {
                    window,
                    gap_at: gap.window.offset,
                }),
        );
        let step = self.stretch(file, gap.window.offset, gap.window.end(), None, beyond)?;
        if gap.after.is_none() && self.read_again.is_none() && matches!(step, Step::On) {
            self.beside_a_gap.clear();
        }
        Ok(step)
    }

    fn declared_length_of_the_section(&self) -> u64 {
        match &self.section {
            SectionFound::Found(reading) => reading.section.declared_length(),
            SectionFound::NotLookedFor | SectionFound::Unreadable => 0,
        }
    }

    fn beside_a_gap_of_the_section(
        &mut self,
        file: &Object<'o>,
        window: ObjectWindow,
        unless_one_byte_is_repeated_from: Option<u64>,
        beyond: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let Some(reading) = self.section(file, beyond)? else {
            return Ok(Step::On);
        };
        if let Err(limit) = reading.intervals.decoded_through(
            file,
            &reading.section,
            window.offset,
            window.end(),
            beyond,
        )? {
            beyond.reached_silently(limit);
            return Ok(Step::LimitReached);
        }
        let run = reading.intervals.whole_run_from(
            window.offset,
            window.end(),
            &file.work(),
            beyond.regenerated_reading(),
        )?;
        let bytes = match run {
            Ok(Some((bytes, _))) => bytes,
            Ok(None) => return Ok(Step::On),
            Err(limit) => {
                beyond.reached_silently(limit);
                return Ok(Step::LimitReached);
            }
        };
        if let Some(gap_at) = unless_one_byte_is_repeated_from {
            let from = gap_at.saturating_sub(window.offset);
            let of_the_gap = ObjectWindow {
                offset: from,
                length: bytes.length().saturating_sub(from),
            };
            if of_the_gap.length > 1
                && is_one_byte_repeated(bytes.as_ref(), of_the_gap, &beyond.work())?
            {
                return Ok(Step::On);
            }
        }
        Ok(Step::Output(ModuleOutput::Part(child(
            PartBytes::Decoded {
                kept: bytes,
                from: ReadFrom::BytesOtherPartsHold,
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
            FoundBy::DebarAlone,
        ))))
    }

    fn note_what_the_section_was_decoded_from(
        &mut self,
        beyond: &mut ModuleContext,
    ) -> Result<(), InputError> {
        let mut lies = WhereItLies::noted_in(beyond.accounts());
        let work = beyond.work();
        if let (SectionFound::Found(reading), Some(handed_on)) =
            (&self.section, &mut self.handed_on)
        {
            reading.intervals.each_compressed_window(&mut |window| {
                lies.read_on_from(window);
                handed_on.in_the_file.note(window, &work);
            });
        }
        if let Some(run) = self.run.take() {
            run.was_decoded_from(lies, DecodingEnd::WhereTheFormatEndsIt);
        }
        if let Some(handed_on) = &mut self.handed_on
            && handed_on.in_the_file.put_in_order(&work)? == Overlapping::Some
        {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        Ok(())
    }

    fn next_stretch_of_the_file(
        &mut self,
        file: &Object<'o>,
        from: u64,
        beyond: &mut ModuleContext,
    ) -> Result<Step<'o>, ModuleError> {
        let work = beyond.work();
        let mut found = None;
        if let Some(handed_on) = &mut self.handed_on {
            if !handed_on.in_the_file.every_one_was_noted() {
                beyond.reached_silently(Limit::ExtraSize);
                self.next = LeftOut::Nothing;
                return Ok(Step::On);
            }
            self.header.each_window_beside_the_structure(
                file.length(),
                &self.chunks_read,
                &mut |window| {
                    if found.is_none() {
                        let from = window.offset.max(from);
                        found = handed_on.in_the_file.next_gap(from, window.end(), &work)?;
                    }
                    Ok::<(), InputError>(())
                },
            )?;
        }
        let Some(gap) = found else {
            self.next = LeftOut::Nothing;
            return Ok(Step::On);
        };
        self.next = LeftOut::StretchesOfTheFile {
            from: gap.window.end(),
        };
        let one_byte_repeated = is_one_byte_repeated(file, gap.window, &work)?;
        let beside = [
            (gap.after, gap.across_the_start_of_the_entry_after()),
            (gap.before, gap.with_the_entry_before()),
            (
                gap.before,
                gap.as_long_as_the_entry_before(u64::MAX)
                    .filter(|_| gap.window.length == 1 || !one_byte_repeated),
            ),
        ];
        for (entry, joined) in beside {
            if let Some(joined) = joined
                && !entry.is_none_or(|entry| self.lies_in_the_compressed_content(entry))
            {
                self.beside_a_gap.push(BesideAGap::File(joined));
            }
        }
        let nothing_follows = gap.after.is_none();
        let gap = gap.window;
        if one_byte_repeated {
            if nothing_follows {
                self.beside_a_gap.clear();
            }
            return Ok(Step::On);
        }
        if self.lies_in_the_compressed_content(gap) {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        Ok(left_out_window(gap))
    }

    fn lies_in_the_compressed_content(&self, gap: ObjectWindow) -> bool {
        let SectionFound::Found(reading) = &self.section else {
            return false;
        };
        let content = reading.section.content;
        self.header
            .in_the_stored_section(content.offset)
            .is_some_and(|at| gap.offset < at.saturating_add(content.length) && gap.end() > at)
    }
}

const fn ended(whole: bool) -> DecodingEnd {
    if whole {
        DecodingEnd::WhereTheFormatEndsIt
    } else {
        DecodingEnd::BeforeIt
    }
}

const fn left_out_window<'o>(window: ObjectWindow) -> Step<'o> {
    Step::Output(ModuleOutput::Part(child(
        PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        FoundBy::DebarAlone,
    )))
}

const fn child(bytes: PartBytes<'_>, found_by: FoundBy) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}

fn cut_by(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}
