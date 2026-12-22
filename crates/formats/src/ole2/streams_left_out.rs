use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, PartBytes};
use crate::ole2::directory::{DirectoryEntry, EntryIndex, EntryType, raw_entry};
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::findings::{Findings, LISTED_WORKBOOK_NAME};
use crate::ole2::folders::{PACKAGE_STREAM, PRESENTATION_STREAM, PROJECT_DIRECTORY_STREAM};
use crate::ole2::header::Geometry;
use crate::ole2::powerpoint_storages::PowerPointStorages;
use crate::ole2::projects_left_out::{ProjectsLeftOut, StreamsToLookIn};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, ClaimedUnits};
use crate::ole2::stream_decoding::{
    BYTES_SHOWING_THE_COMPRESSED_STREAM_MARK, carries_the_compressed_stream_mark, child,
    file_of_the_package, inflated_stream, listing_and_pictures_of, project_text_of,
};
use crate::ole2::visited::{Visited, VisitedCharge};
use crate::ole2::walk::{Visit, Walk, WalkEnd};
use crate::ole2::zlib_stream::HeldAtTheDamage;

const FIRST_ENTRY: EntryIndex = EntryIndex(0);
const BITMAPS_HELD: u64 = 6;

pub enum NotLookedFor {
    PastTheDeepestStorage,
    WithoutMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamsHandedOver {
    AsRead,
    AsStored,
    NotAtAll,
}

#[derive(Debug, Clone, Copy)]
pub struct ReadByTheReference {
    pub findings: Findings,
    pub streams: StreamsHandedOver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOutStep {
    On,
    Ended,
}

pub struct StreamsLeftOut<'o> {
    sectors: Rc<Sectors<'o>>,
    read_otherwise_by_the_reference: Option<Rc<Sectors<'o>>>,
    by_the_reference: ReadByTheReference,
    charge: VisitedCharge,
    reached: Visited,
    read_whole_by_the_reference: Visited,
    claimed: ClaimedUnits,
    directory: DirectoryInOrder,
    findings: Findings,
    storages: Option<Box<PowerPointStorages<'o>>>,
    projects: Option<ProjectsLeftOut>,
    holds_a_project_directory: bool,
    left_a_stream_out: bool,
    farthest_link: i32,
    lost_something: bool,
    places: Places,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Places {
    Left,
    NoneLeft,
}

struct LeftToHandOver {
    as_stored: bool,
    inflated: bool,
    decoded: bool,
}

impl Drop for StreamsLeftOut<'_> {
    fn drop(&mut self) {
        self.sectors.a_stream_is_no_longer_read();
    }
}

impl<'o> StreamsLeftOut<'o> {
    pub fn of(
        read_by_the_reference: &Sectors<'o>,
        by_the_reference: ReadByTheReference,
        most_storage_levels: u32,
        context: &ModuleContext,
    ) -> Result<Result<Self, NotLookedFor>, InputError> {
        let read_apart = |geometry: Geometry| {
            read_by_the_reference
                .read_beyond_the_reference_as(
                    Box::new(geometry),
                    context.work(),
                    context.regenerated_reading(),
                )
                .map(Rc::new)
        };
        let as_the_reference_reads = read_by_the_reference.geometry();
        let as_the_format_does = as_the_reference_reads.read_by_the_format();
        let reads_alike = as_the_format_does.reads_as(as_the_reference_reads);
        let Some(as_the_reference_does) = read_apart(as_the_reference_reads.clone()) else {
            return Ok(Err(NotLookedFor::WithoutMemory));
        };
        let Some(charge) = as_the_reference_does.visited_charge_for_each_of(BITMAPS_HELD) else {
            return Ok(Err(NotLookedFor::WithoutMemory));
        };
        let mut reached = Visited::new(&charge);
        if let Err(why) =
            every_stream_reached_marked(&as_the_reference_does, most_storage_levels, &mut reached)?
        {
            return Ok(Err(why));
        }
        let (sectors, read_otherwise_by_the_reference) = if reads_alike {
            (as_the_reference_does, None)
        } else {
            let Some(sectors) = read_apart(as_the_format_does) else {
                return Ok(Err(NotLookedFor::WithoutMemory));
            };
            (sectors, Some(as_the_reference_does))
        };
        Ok(Ok(Self {
            sectors,
            read_otherwise_by_the_reference,
            by_the_reference,
            reached,
            read_whole_by_the_reference: Visited::new(&charge),
            claimed: ClaimedUnits::new(&charge),
            directory: DirectoryInOrder::starting(&charge),
            charge,
            findings: Findings::default(),
            storages: None,
            projects: None,
            holds_a_project_directory: false,
            left_a_stream_out: false,
            farthest_link: 0,
            lost_something: reads_alike && read_by_the_reference.a_stream_was_not_read_whole(),
            places: Places::Left,
        }))
    }

    pub const fn findings(&self) -> (Findings, Findings) {
        (self.findings, self.by_the_reference.findings)
    }

    pub fn step(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<LeftOutStep, ModuleError> {
        let mut stepped = Ok(LeftOutStep::On);
        while pending.is_empty() && matches!(stepped, Ok(LeftOutStep::On)) {
            stepped = self.next_part(context, pending);
            if self.sectors.take_reading_refused() | self.the_other_reading_was_refused() {
                context.reached_silently(Limit::RegeneratedReadingMemory);
            }
        }
        if matches!(stepped, Ok(LeftOutStep::Ended)) && self.lost_something {
            context.reached_silently(Limit::DamagedStructure);
        }
        stepped
    }

    fn the_other_reading_was_refused(&self) -> bool {
        self.read_otherwise_by_the_reference
            .as_ref()
            .is_some_and(|sectors| sectors.take_reading_refused())
    }

    fn next_part(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<LeftOutStep, ModuleError> {
        if self.places == Places::NoneLeft {
            return Ok(LeftOutStep::Ended);
        }
        if let Some(storages) = &mut self.storages {
            match storages.next(context)? {
                Some(storage) => pending.push_back(child(storage.bytes)),
                None => self.storages = None,
            }
            return Ok(LeftOutStep::On);
        }
        if !self.directory.has_ended() {
            self.next_entry(context, pending)?;
            return Ok(LeftOutStep::On);
        }
        let projects = match self.projects.take() {
            Some(projects) => projects,
            None => self.projects_left_out()?,
        };
        let projects = self.projects.insert(projects);
        let Some(project) = projects.next_project() else {
            return Ok(LeftOutStep::Ended);
        };
        let projects = &*projects;
        project_text_of(
            &self.sectors,
            project.directory,
            &|name| projects.streams_named(project.folder, name),
            context,
            pending,
        )?;
        Ok(LeftOutStep::On)
    }

    fn projects_left_out(&self) -> Result<ProjectsLeftOut, InputError> {
        let all_of_them = !self.by_the_reference.findings.project.names_a_macro_stream;
        if !self.holds_a_project_directory || !(all_of_them || self.left_a_stream_out) {
            return Ok(ProjectsLeftOut::default());
        }
        let look_in = if all_of_them {
            StreamsToLookIn::EveryFolder
        } else {
            StreamsToLookIn::FoldersNotReadWhole(&self.read_whole_by_the_reference)
        };
        ProjectsLeftOut::found_in(
            &self.sectors,
            DirectoryInOrder::starting(&self.charge),
            &look_in,
        )
    }

    fn next_entry(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        let Some(place) = self.directory.next_place(&self.sectors)? else {
            self.lost_something |=
                self.directory.ended_broken() || self.farthest_link >= self.directory.entries();
            return Ok(());
        };
        let Some(raw) = raw_entry(&self.sectors, place.sector, place.slot)? else {
            self.lost_something = true;
            return Ok(());
        };
        if raw.is_unused() {
            return Ok(());
        }
        self.lost_something |= !raw.lies_whole_in_the_document();
        let entry = raw.entry(place.index);
        for link in [entry.left, entry.right, entry.child].into_iter().flatten() {
            self.farthest_link = self.farthest_link.max(link.0);
        }
        let name = raw.whole_name();
        if let Some(name) = &name {
            self.findings.note_an_entrys_name(name);
        }
        match entry.entry_type {
            EntryType::Stream => self.stream(&entry, name.as_deref(), context, pending)?,
            EntryType::Storage => {}
            EntryType::Root if entry.index == FIRST_ENTRY => {
                self.sectors.set_mini_stream_start(entry.start_sector());
            }
            EntryType::Root | EntryType::Unknown => {
                self.lost_something |= entry.chain.declared_size > 0;
            }
        }
        Ok(())
    }

    fn stream(
        &mut self,
        entry: &DirectoryEntry,
        name: Option<&str>,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        self.holds_a_project_directory |= name == Some(PROJECT_DIRECTORY_STREAM);
        let reached = !self.reached.first_visit(entry.index.0);
        let named_alike = entry.name.as_deref() == name;
        if reached
            && named_alike
            && self.read_otherwise_by_the_reference.is_none()
            && let Some(beginning) = ChainedStream::beginning(
                &self.sectors,
                entry.chain,
                BYTES_SHOWING_THE_COMPRESSED_STREAM_MARK,
            )?
        {
            let is_compressed = self.is_compressed(&beginning)?;
            if self
                .left_to_hand_over(reached, named_alike, is_compressed)
                .is_nothing()
            {
                self.read_whole_by_the_reference.first_visit(entry.index.0);
                return Ok(());
            }
        }
        let Some(claimed) = ChainedStream::claiming_its_units(
            &self.sectors,
            entry.chain,
            &mut self.claimed,
            self.read_otherwise_by_the_reference.as_deref(),
        )?
        else {
            return Ok(());
        };
        self.lost_something |= !claimed.is_read_whole;
        let read_alike = reached
            && (self.read_otherwise_by_the_reference.is_none()
                || claimed.lies_where_the_other_reading_puts_it);
        if read_alike && named_alike {
            self.read_whole_by_the_reference.first_visit(entry.index.0);
        } else {
            self.left_a_stream_out = true;
        }
        let stream = claimed.stream;
        let is_compressed = self.is_compressed(&stream)?;
        let left = self.left_to_hand_over(read_alike, named_alike, is_compressed);
        self.handed_over(stream, name, &left, context, pending)
    }

    fn is_compressed(&self, stream: &ChainedStream<'_>) -> Result<bool, InputError> {
        let is_hangul = self.by_the_reference.findings.is_hangul || self.findings.is_hangul;
        Ok(!is_hangul && carries_the_compressed_stream_mark(stream)?)
    }

    fn left_to_hand_over(
        &self,
        read_alike: bool,
        named_alike: bool,
        is_compressed: bool,
    ) -> LeftToHandOver {
        let (as_stored, inflated) = match self.by_the_reference.streams {
            StreamsHandedOver::AsStored if read_alike => (true, false),
            StreamsHandedOver::AsRead if read_alike => (!is_compressed, is_compressed),
            StreamsHandedOver::AsStored
            | StreamsHandedOver::AsRead
            | StreamsHandedOver::NotAtAll => (false, false),
        };
        LeftToHandOver {
            as_stored: !as_stored,
            inflated: is_compressed && !inflated,
            decoded: !(read_alike && named_alike),
        }
    }

    fn handed_over(
        &mut self,
        stream: ChainedStream<'o>,
        name: Option<&str>,
        left: &LeftToHandOver,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        if stream.length() > LARGEST_OBJECT_LEFT_UNSCANNED
            && !left.is_nothing()
            && let Some(limit) = context.no_place_beyond_the_reference()
        {
            context.reached_beyond_the_reference(limit);
            self.places = Places::NoneLeft;
            return Ok(());
        }
        let decoded_as = name.filter(|_| left.decoded);
        let findings = match decoded_as {
            Some(name) => Findings::of_a_stream(name, &stream)?,
            None => Findings::default(),
        };
        self.findings = self.findings.and(findings);
        let compressed = left.inflated.then(|| stream.read_apart()).flatten();
        let presentation = decoded_as
            .filter(|name| *name == PRESENTATION_STREAM)
            .and_then(|_| stream.read_apart())
            .and_then(ChainedStream::into_an_object);
        self.storages = presentation
            .map(|document| Box::new(PowerPointStorages::the_reference_never_reads(document)));
        let workbook = decoded_as
            .filter(|name| *name == LISTED_WORKBOOK_NAME && findings.lists_a_workbook())
            .and_then(|_| stream.read_apart());
        let package = decoded_as
            .filter(|name| *name == PACKAGE_STREAM)
            .and_then(|_| stream.read_apart());
        if left.as_stored {
            pending.push_back(child(PartBytes::Regenerable(Box::new(stream))));
        }
        if let Some(workbook) = workbook {
            listing_and_pictures_of(&workbook, context, pending)?;
        }
        if let Some(package) = package {
            file_of_the_package(package, context, pending)?;
        }
        match compressed {
            Some(compressed) => {
                inflated_stream(compressed, HeldAtTheDamage::HandedOut, context, pending)
            }
            None => Ok(()),
        }
    }
}

impl LeftToHandOver {
    const fn is_nothing(&self) -> bool {
        !(self.as_stored || self.inflated || self.decoded)
    }
}

fn every_stream_reached_marked(
    sectors: &Sectors<'_>,
    most_storage_levels: u32,
    reached: &mut Visited,
) -> Result<Result<(), NotLookedFor>, InputError> {
    let Some(mut walk) = Walk::new(sectors) else {
        return Ok(Err(NotLookedFor::WithoutMemory));
    };
    let mut streams = 0u64;
    while let Some(visit) = walk.next(sectors, streams, most_storage_levels)? {
        match visit {
            Visit::Stream { entry, .. } => {
                streams = streams.saturating_add(1);
                reached.first_visit(place_in_the_directory(sectors.geometry(), entry.index));
            }
            Visit::Root { .. } | Visit::Storage { .. } | Visit::Dropped { .. } => {}
            Visit::Ended(WalkEnd::Loop { .. }) => break,
            Visit::Ended(WalkEnd::TooDeep) => {
                return Ok(Err(NotLookedFor::PastTheDeepestStorage));
            }
            Visit::Ended(WalkEnd::ReadingRefused) => {
                return Ok(Err(NotLookedFor::WithoutMemory));
            }
        }
    }
    Ok(Ok(()))
}

fn place_in_the_directory(geometry: &Geometry, index: EntryIndex) -> i32 {
    let read = geometry.sectors_hold.directory_entries;
    let held = geometry.read_by_the_format().sectors_hold.directory_entries;
    let sector = index.0.checked_div(read).unwrap_or(0);
    let slot = index.0.checked_rem(read).unwrap_or(0);
    sector.saturating_mul(held).saturating_add(slot)
}
