use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::{ModuleError, PartBytes};
use crate::ole2::codepages::Decoding;
use crate::ole2::deciphered_stream::StreamsDeciphered;
use crate::ole2::default_password::KeysOfTheDefaultPassword;
use crate::ole2::directory::{DirectoryEntry, EntryIndex, EntryType, raw_entry};
use crate::ole2::directory_in_order::DirectoryInOrder;
use crate::ole2::encrypted_packages::{
    EncryptedPackages, PartsNamed, ReadBefore, SectorsReadBothWays,
};
use crate::ole2::fields_in_order::FieldsInOrder;
use crate::ole2::findings::{Findings, LISTED_WORKBOOK_NAME};
use crate::ole2::folders::{
    COMPILED_PROJECT_STREAM, PACKAGE_STREAM, PRESENTATION_STREAM, PROJECT_DIRECTORY_STREAM,
    WORD_DOCUMENT_STREAM,
};
use crate::ole2::hangul_documents::{HangulHeader, number_of_a_binary_item};
use crate::ole2::hangul_streams_left_out::{HangulDocument, HangulStreamsLeftOut};
use crate::ole2::header::Geometry;
use crate::ole2::pending_outputs::PendingOutputs;
use crate::ole2::performance_cache::{CacheEnd, modules_named_in};
use crate::ole2::powerpoint_storages::StoragesLeftOut;
use crate::ole2::presentation_directory::{
    CURRENT_USER_STREAM, current_edit, is_of_the_format_before_1997, places_listed,
};
use crate::ole2::projects_left_out::{ProjectTexts, ProjectsLeftOut, StreamsToLookIn};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{
    BITMAPS_OF_THE_UNITS_READ, ChainedStream, ReadAlone, StreamChain, UnitsRead,
};
use crate::ole2::stream_decoding::{
    AsciiInTheText, BYTES_SHOWING_THE_COMPRESSED_STREAM_MARK, Compressed, CompressedAs,
    InflatedUpTo, ListedFor, NotWhole, carries_the_compressed_stream_mark, child, child_owed,
    file_of_the_package, inflated_stream, listing_and_pictures_of, project_text_of,
};
use crate::ole2::visited::{Visited, VisitedCharge};
use crate::ole2::walk::{Visit, Walk, WalkEnd};
use crate::ole2::word_basic_macros::WordBasicMacros;

const FIRST_ENTRY: EntryIndex = EntryIndex(0);
const BITMAPS_BESIDE_THE_UNITS_READ: u64 = 5;
const CURRENT_USER_BYTES_READ: u64 = 20;
const HANDED_OVER_HELD_BYTES: u64 = 128;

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

pub struct ReadByTheReference {
    pub findings: Findings,
    pub streams: StreamsHandedOver,
    pub storages: Option<StoragesHandedOver>,
    pub workbooks_left: Option<WorkbooksLeft>,
    pub raw_streams: Option<RawStreamsInflated>,
    pub deciphered: Option<StreamsDeciphered>,
    pub keys: KeysOfTheDefaultPassword,
    pub a_project_leaves_a_stream_out: bool,
    pub a_projects_ascii_reads_otherwise: bool,
}

impl ReadByTheReference {
    pub fn with(findings: Findings, streams: StreamsHandedOver) -> Self {
        Self {
            findings,
            streams,
            storages: None,
            workbooks_left: None,
            raw_streams: None,
            deciphered: None,
            keys: KeysOfTheDefaultPassword::default(),
            a_project_leaves_a_stream_out: false,
            a_projects_ascii_reads_otherwise: false,
        }
    }
}

pub struct RawStreamsInflated {
    up_to: BTreeMap<StreamChain, InflatedUpTo>,
    held: GrowingRoom,
}

impl RawStreamsInflated {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            up_to: BTreeMap::new(),
            held: memory.growing_room(),
        }
    }

    pub fn noted(&mut self, chain: StreamChain, up_to: InflatedUpTo) -> bool {
        let has_room = self.held.grown_by(HANDED_OVER_HELD_BYTES);
        if has_room {
            self.up_to.insert(chain, up_to);
        }
        has_room
    }
}

pub struct WorkbooksLeft {
    chains: BTreeSet<StreamChain>,
    not_listed_yet: BTreeSet<StreamChain>,
    held: GrowingRoom,
}

impl WorkbooksLeft {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            chains: BTreeSet::new(),
            not_listed_yet: BTreeSet::new(),
            held: memory.growing_room(),
        }
    }

    pub fn noted(&mut self, chain: StreamChain) -> bool {
        let has_room = self.held.grown_by(HANDED_OVER_HELD_BYTES);
        if has_room {
            self.chains.insert(chain);
            self.not_listed_yet.insert(chain);
        }
        has_room
    }
}

pub struct StoragesHandedOver(ChargedList<(StreamChain, u64)>);

impl StoragesHandedOver {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self(ChargedList::within(memory))
    }

    pub fn note(&mut self, presentation: StreamChain, at: u64) {
        if !self.0.pushed((presentation, at)) {
            self.0.clear();
        }
    }

    fn of(&self, presentation: StreamChain, memory: &BoundedMemory) -> ChargedList<u64> {
        let mut places = ChargedList::within(memory);
        for (_, at) in self
            .0
            .as_slice()
            .iter()
            .filter(|(chain, _)| *chain == presentation)
        {
            if !places.pushed(*at) {
                places.clear();
                break;
            }
        }
        places.sort_by_key(|at| Reverse(*at));
        places
    }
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
    linked: Visited,
    units_read: UnitsRead,
    handed_over: BTreeMap<StreamChain, HandedOver>,
    decoded: BTreeSet<(StreamChain, String)>,
    held_for_what_was_read: GrowingRoom,
    presentations: ChargedList<Presentation>,
    current_edits: BTreeSet<u32>,
    directory: DirectoryInOrder,
    findings: Findings,
    storages: Option<Box<StoragesLeftOut<'o>>>,
    deciphered_looked_through_to: Option<StreamChain>,
    packages: Packages<'o>,
    parts_named: PartsNamed,
    hangul_streams: HangulStreamsLeftOut,
    hangul_document: Option<HangulDocument>,
    projects: Option<ProjectsLeftOut>,
    caches_out_of_reach: ChargedList<StreamChain>,
    a_stream_is_out_of_reach: bool,
    holds_a_project_directory: bool,
    projects_wanted: ProjectsWanted,
    farthest_link: i32,
    lost_something: bool,
    places: Places,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ProjectsWanted {
    None,
    OfFoldersNotReadWhole,
    Every,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Places {
    Left,
    NoneLeft,
}

#[derive(Debug, Clone, Copy)]
struct Presentation {
    chain: StreamChain,
    the_reference_reads_alike: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct HandedOver {
    is_compressed: bool,
    lies_where_the_other_reading_puts_it: bool,
    inflates_to_its_last_byte: bool,
    given: Given,
}

#[derive(Debug, Clone, Copy, Default)]
struct Given {
    storages: bool,
    as_stored: bool,
    inflated: bool,
}

enum Packages<'o> {
    NotLookedFor,
    LeftToOpen(Box<EncryptedPackages<'o>>),
    LookedThrough,
}

#[derive(Debug, Clone, Copy)]
struct LeftToHandOver {
    as_stored: bool,
    inflated: Option<NotWhole>,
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
        let Some(charge) = as_the_reference_does.visited_charge_for_each_of(
            BITMAPS_BESIDE_THE_UNITS_READ.saturating_add(BITMAPS_OF_THE_UNITS_READ),
        ) else {
            return Ok(Err(NotLookedFor::WithoutMemory));
        };
        let mut reached = Visited::new(&charge);
        if let Err(why) = every_stream_reached_marked(
            &as_the_reference_does,
            by_the_reference
                .deciphered
                .as_ref()
                .and_then(StreamsDeciphered::where_the_walk_ended),
            most_storage_levels,
            &mut reached,
        )? {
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
        let projects_wanted = if by_the_reference.findings.project.names_a_macro_stream
            && !by_the_reference.a_project_leaves_a_stream_out
        {
            ProjectsWanted::None
        } else {
            ProjectsWanted::Every
        };
        let memory = context.regenerated_reading();
        let units_read =
            UnitsRead::none_yet(&charge, bytes_that_may_be_read_again(&sectors, memory));
        Ok(Ok(Self {
            sectors,
            read_otherwise_by_the_reference,
            by_the_reference,
            reached,
            read_whole_by_the_reference: Visited::new(&charge),
            linked: Visited::new(&charge),
            units_read,
            handed_over: BTreeMap::new(),
            decoded: BTreeSet::new(),
            held_for_what_was_read: memory.growing_room(),
            presentations: ChargedList::within(memory),
            current_edits: BTreeSet::new(),
            directory: DirectoryInOrder::starting(&charge),
            charge,
            findings: Findings::default(),
            storages: None,
            deciphered_looked_through_to: None,
            packages: Packages::NotLookedFor,
            parts_named: PartsNamed::none_yet(memory),
            hangul_streams: HangulStreamsLeftOut::none_yet(memory),
            hangul_document: None,
            projects: None,
            caches_out_of_reach: ChargedList::within(memory),
            a_stream_is_out_of_reach: false,
            holds_a_project_directory: false,
            projects_wanted,
            farthest_link: 0,
            lost_something: reads_alike && read_by_the_reference.a_stream_was_not_read_whole(),
            places: Places::Left,
        }))
    }

    pub const fn findings(&self) -> (Findings, Findings) {
        (self.findings, self.by_the_reference.findings)
    }

    pub const fn names_damage(&self) -> bool {
        self.lost_something
    }

    pub const fn a_stream_is_out_of_reach(&self) -> bool {
        self.a_stream_is_out_of_reach
    }

    pub fn step(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut PendingOutputs<'o>,
    ) -> Result<LeftOutStep, ModuleError> {
        let mut stepped = Ok(LeftOutStep::On);
        while pending.is_empty() && matches!(stepped, Ok(LeftOutStep::On)) {
            stepped = self.next_part(context, pending);
            if self.sectors.take_reading_refused() | self.the_other_reading_was_refused() {
                context.reached_silently(Limit::RegeneratedReadingMemory);
            }
        }
        if matches!(stepped, Ok(LeftOutStep::Ended))
            && (self.lost_something || self.a_workbook_left_was_not_listed())
        {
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
        pending: &mut PendingOutputs<'o>,
    ) -> Result<LeftOutStep, ModuleError> {
        if self.places == Places::NoneLeft {
            return Ok(LeftOutStep::Ended);
        }
        if let Some(storages) = &mut self.storages {
            match storages.next(context)? {
                Some(storage) => pending.push_back(child(storage)),
                None => self.storages = None,
            }
            return Ok(LeftOutStep::On);
        }
        if !self.directory.has_ended() {
            self.next_entry(context, pending)?;
            return Ok(LeftOutStep::On);
        }
        if self.next_deciphered_stream_not_given_as_stored(context, pending)?
            || self.next_encrypted_package(context, pending)?
        {
            return Ok(LeftOutStep::On);
        }
        if let Some(presentation) = self.presentations.pop() {
            self.storages = self.storages_left_out(presentation, context)?;
            return Ok(LeftOutStep::On);
        }
        if self.next_hangul_stream(context, pending)? {
            return Ok(LeftOutStep::On);
        }
        let projects = match self.projects.take() {
            Some(projects) => projects,
            None => self.projects_left_out(context.regenerated_reading())?,
        };
        let projects = self.projects.insert(projects);
        let Some(folder) = projects.next_folder() else {
            self.caches_out_of_reach.sort_unstable();
            self.lost_something |= projects
                .leave_out_a_module_of(self.caches_out_of_reach.as_slice(), &self.sectors)?;
            return Ok(LeftOutStep::Ended);
        };
        let mut text_decoded = |decoding| {
            let mut beside_them = projects.modules_of(folder.folder, decoding, &self.sectors);
            let ascii = project_text_of(
                &self.sectors,
                &folder.directories,
                &mut beside_them,
                decoding,
                context,
                pending,
            )?;
            self.lost_something |= beside_them.lack_a_stream();
            Ok::<_, ModuleError>(ascii)
        };
        if folder.texts == ProjectTexts::KeepingAscii
            || text_decoded(Decoding::AsTheReference)? == AsciiInTheText::ReadOtherwise
        {
            text_decoded(Decoding::KeepingAscii)?;
        }
        Ok(LeftOutStep::On)
    }

    fn next_deciphered_stream_not_given_as_stored(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut PendingOutputs<'o>,
    ) -> Result<bool, ModuleError> {
        let Some(deciphered) = &self.by_the_reference.deciphered else {
            return Ok(false);
        };
        let Some(chain) = deciphered.next_behind(self.deciphered_looked_through_to) else {
            return Ok(false);
        };
        self.deciphered_looked_through_to = Some(chain);
        if self
            .handed_over
            .get(&chain)
            .is_some_and(|before| before.given.as_stored && self.lies_alike(*before))
        {
            return Ok(true);
        }
        let as_the_reference_reads = self
            .read_otherwise_by_the_reference
            .as_ref()
            .unwrap_or(&self.sectors);
        match ChainedStream::read_alone(
            as_the_reference_reads,
            chain,
            &mut self.units_read,
            None,
            context.accounts(),
        )? {
            ReadAlone::Read(read) => {
                self.lost_something |=
                    !read.is_read_whole && self.read_otherwise_by_the_reference.is_none();
                let left = LeftToHandOver {
                    as_stored: true,
                    inflated: carries_the_compressed_stream_mark(&read.stream)?
                        .then_some(NotWhole::Damaged),
                    decoded: false,
                };
                self.handed_over(chain, read.stream, None, left, context, pending)?;
            }
            ReadAlone::SharesMoreThanMayBeReadAgain => {
                context.reached_silently(Limit::ExtraSize);
            }
            ReadAlone::WithoutMemory => {}
        }
        Ok(true)
    }

    fn next_encrypted_package(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut PendingOutputs<'o>,
    ) -> Result<bool, ModuleError> {
        let mut packages = match std::mem::replace(&mut self.packages, Packages::LookedThrough) {
            Packages::LookedThrough => return Ok(false),
            Packages::NotLookedFor => {
                if !self.parts_named.may_hold_a_package_to_open() {
                    return Ok(false);
                }
                match self.packages_named(context)? {
                    Some(packages) => Box::new(packages),
                    None => return Ok(false),
                }
            }
            Packages::LeftToOpen(packages) => packages,
        };
        if let Some(limit) = context.no_place_beyond_the_reference() {
            context.reached_beyond_the_reference(limit);
            return Ok(false);
        }
        let before = ReadBefore {
            deciphered: self.by_the_reference.deciphered.as_ref(),
            otherwise: self.read_otherwise_by_the_reference.as_deref(),
        };
        let keys = &mut self.by_the_reference.keys;
        if packages.next(&before, keys, &mut self.units_read, context, pending)? {
            self.packages = Packages::LeftToOpen(packages);
        }
        Ok(true)
    }

    fn packages_named(
        &mut self,
        context: &ModuleContext,
    ) -> Result<Option<EncryptedPackages<'o>>, InputError> {
        let memory = context.regenerated_reading();
        self.units_read = UnitsRead::none_yet(
            &self.charge,
            bytes_that_may_be_read_again(&self.sectors, memory),
        );
        let parts = std::mem::replace(&mut self.parts_named, PartsNamed::none_yet(memory));
        let mut by_the_headers_cutoff = None;
        if let Some(as_the_reference_reads) = &self.read_otherwise_by_the_reference {
            let by_the_cutoff = as_the_reference_reads
                .geometry()
                .read_by_the_format_but_for_the_cutoff();
            if !by_the_cutoff.reads_as(self.sectors.geometry()) {
                let Some(sectors) = self.sectors.read_beyond_the_reference_as(
                    Box::new(by_the_cutoff),
                    context.work(),
                    memory,
                ) else {
                    self.sectors.note_reading_refused();
                    return Ok(None);
                };
                sectors.follow_the_mini_stream_to_its_end()?;
                by_the_headers_cutoff = Some(Rc::new(sectors));
            }
        }
        let sectors = SectorsReadBothWays {
            as_the_format_does: Rc::clone(&self.sectors),
            by_the_headers_cutoff,
        };
        Ok(Some(EncryptedPackages::of(sectors, parts)))
    }

    fn next_hangul_stream(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut PendingOutputs<'o>,
    ) -> Result<bool, ModuleError> {
        if self.hangul_document.is_none() {
            let findings = self.by_the_reference.findings.and(self.findings);
            if findings.hangul.is_none() && !self.hangul_streams.show_a_document() {
                return Ok(false);
            }
            self.findings.encrypted |= findings.hangul.is_some_and(HangulHeader::says_encrypted);
            self.units_read = UnitsRead::none_yet(
                &self.charge,
                bytes_that_may_be_read_again(&self.sectors, context.regenerated_reading()),
            );
            self.hangul_document = Some(HangulDocument {
                header: findings.hangul,
                document_information: findings.document_information,
            });
        }
        let Some(document) = &self.hangul_document else {
            return Ok(false);
        };
        self.hangul_streams.next(
            document,
            &self.sectors,
            &mut self.units_read,
            context,
            pending,
        )
    }

    fn storages_left_out(
        &mut self,
        presentation: Presentation,
        context: &ModuleContext,
    ) -> Result<Option<Box<StoragesLeftOut<'o>>>, InputError> {
        let sectors = &self.sectors;
        let memory = context.regenerated_reading();
        let Some(stream) = ChainedStream::measured(Rc::clone(sectors), presentation.chain)? else {
            return Ok(None);
        };
        let Some(document) = stream
            .knowing_where_its_units_lie()?
            .and_then(ChainedStream::into_an_object)
        else {
            return Ok(None);
        };
        let Some(listed) = places_listed(&document, &self.current_edits, memory)? else {
            sectors.note_reading_refused();
            return Ok(None);
        };
        self.lost_something |=
            !listed.every_edit_was_followed && !is_of_the_format_before_1997(&document)?;
        let read_by_the_reference = self
            .by_the_reference
            .storages
            .as_ref()
            .filter(|_| presentation.the_reference_reads_alike)
            .map_or_else(
                || ChargedList::within(memory),
                |storages| storages.of(presentation.chain, memory),
            );
        Ok(Some(Box::new(StoragesLeftOut::of(
            document,
            listed.highest_first,
            read_by_the_reference,
        ))))
    }

    fn projects_left_out(&self, memory: &BoundedMemory) -> Result<ProjectsLeftOut, InputError> {
        let look_in = match self.projects_wanted {
            _ if !self.holds_a_project_directory => return Ok(ProjectsLeftOut::default()),
            ProjectsWanted::None if !self.by_the_reference.a_projects_ascii_reads_otherwise => {
                return Ok(ProjectsLeftOut::default());
            }
            ProjectsWanted::None => StreamsToLookIn::NoFolder,
            ProjectsWanted::OfFoldersNotReadWhole => {
                StreamsToLookIn::FoldersNotReadWhole(&self.read_whole_by_the_reference)
            }
            ProjectsWanted::Every => StreamsToLookIn::EveryFolder,
        };
        ProjectsLeftOut::found_in(
            &self.sectors,
            DirectoryInOrder::starting(&self.charge),
            &look_in,
            self.by_the_reference.a_projects_ascii_reads_otherwise,
            bytes_that_may_be_read_again(&self.sectors, memory),
        )
    }

    fn next_entry(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut PendingOutputs<'o>,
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
        self.parts_named.note(&raw, &self.sectors);
        if raw.is_unused() {
            return Ok(());
        }
        self.lost_something |= !raw.lies_whole_in_the_document();
        let entry = raw.entry(place.index);
        for link in [entry.left, entry.right, entry.child].into_iter().flatten() {
            self.farthest_link = self.farthest_link.max(link.0);
            if !self.linked.first_visit(link.0) {
                self.projects_wanted = ProjectsWanted::Every;
            }
        }
        let name = raw.whole_name();
        if let Some(name) = &name {
            self.findings.note_an_entrys_name(name);
            self.hangul_streams.note_an_entrys_name(name);
        }
        match entry.entry_type {
            EntryType::Stream => self.stream(&entry, name.as_deref(), context, pending)?,
            EntryType::Storage => {}
            EntryType::Root if entry.index == FIRST_ENTRY => {
                self.sectors.set_mini_stream_start(entry.start_sector());
                self.sectors.follow_the_mini_stream_to_its_end()?;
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
        pending: &mut PendingOutputs<'o>,
    ) -> Result<(), ModuleError> {
        let name = if self.is_a_workbook_left(entry.chain) {
            entry.name.as_deref()
        } else {
            name
        };
        self.holds_a_project_directory |= name == Some(PROJECT_DIRECTORY_STREAM);
        if let Some(name) = name {
            self.findings.note_a_streams_name(name);
            self.findings.note_a_document_information(name, entry.chain);
        }
        if name == Some(CURRENT_USER_STREAM) {
            self.note_the_current_edit(entry.chain)?;
        }
        let reached = !self.reached.first_visit(entry.index.0);
        self.a_stream_is_out_of_reach |= !reached && entry.chain.declared_size > 0;
        let named_alike = entry.name.as_deref() == name;
        let inflated_as_raw = self.the_reference_inflates_as_raw(entry);
        let the_reference_inflated_it = inflated_as_raw
            && !self.the_reference_deciphered(entry.chain)
            && self.raw_stream_inflated(entry.chain) != Some(InflatedUpTo::ByteTheReferenceStopsAt)
            && reached
            && self.read_otherwise_by_the_reference.is_none();
        self.hangul_streams
            .note(&self.sectors, entry.chain, name, the_reference_inflated_it)?;
        let is_a_presentation = name == Some(PRESENTATION_STREAM);
        if let Some(handed_over) = self.handed_over.get(&entry.chain).copied() {
            let read_alike = reached && self.lies_alike(handed_over);
            let left = self.still_left(entry, name, handed_over, read_alike, named_alike);
            if left.is_nothing() && (handed_over.given.storages || !is_a_presentation) {
                self.note_who_read(entry, read_alike && named_alike);
                return Ok(());
            }
        }
        if reached
            && named_alike
            && !is_a_presentation
            && self.read_otherwise_by_the_reference.is_none()
            && let Some(beginning) = ChainedStream::beginning(
                &self.sectors,
                entry.chain,
                BYTES_SHOWING_THE_COMPRESSED_STREAM_MARK,
            )?
        {
            let is_compressed = carries_the_compressed_stream_mark(&beginning)?;
            if self
                .left_to_hand_over(entry, reached, named_alike, is_compressed)
                .is_nothing()
            {
                self.note_who_read(entry, true);
                return Ok(());
            }
        }
        let read = match ChainedStream::read_alone(
            &self.sectors,
            entry.chain,
            &mut self.units_read,
            self.read_otherwise_by_the_reference.as_deref(),
            context.accounts(),
        )? {
            ReadAlone::Read(read) => *read,
            ReadAlone::SharesMoreThanMayBeReadAgain => {
                context.reached_silently(Limit::ExtraSize);
                self.note_who_read(entry, false);
                return Ok(());
            }
            ReadAlone::WithoutMemory => return Ok(()),
        };
        let is_new = !self.handed_over.contains_key(&entry.chain);
        self.lost_something |= !read.is_read_whole || (is_new && read.shares_what_another_holds);
        let stream = read.stream;
        let mut handed_over = HandedOver {
            is_compressed: carries_the_compressed_stream_mark(&stream)?,
            lies_where_the_other_reading_puts_it: read.lies_where_the_other_reading_puts_it,
            inflates_to_its_last_byte: self.inflates_to_its_last_byte(entry.chain, &stream),
            ..self
                .handed_over
                .get(&entry.chain)
                .copied()
                .unwrap_or_default()
        };
        let read_alike = reached && self.lies_alike(handed_over);
        self.note_who_read(entry, read_alike && named_alike);
        if read_alike {
            self.tell_the_account_it_is_read_alike(&stream, context)?;
        }
        if is_a_presentation && !handed_over.given.storages {
            let presentation = Presentation {
                chain: entry.chain,
                the_reference_reads_alike: read_alike && named_alike,
            };
            handed_over.given.storages = self.sectors.kept(&mut self.presentations, presentation);
        }
        if !reached && name == Some(COMPILED_PROJECT_STREAM) {
            self.note_a_cache_out_of_reach(entry.chain, &stream, context)?;
        }
        let left = self.still_left(entry, name, handed_over, read_alike, named_alike);
        self.note_what_is_handed_over(entry.chain, name, handed_over, left);
        self.handed_over(entry.chain, stream, name, left, context, pending)
    }

    fn tell_the_account_it_is_read_alike(
        &self,
        stream: &ChainedStream<'_>,
        context: &ModuleContext,
    ) -> Result<(), InputError> {
        if self.read_otherwise_by_the_reference.is_some()
            && let Some(accounts) = context.accounts()
            && let Some(begins_at) = stream.begins_at()?
        {
            accounts.a_part_was_read_as_the_format_states(begins_at);
        }
        Ok(())
    }

    fn note_a_cache_out_of_reach(
        &mut self,
        chain: StreamChain,
        stream: &ChainedStream<'_>,
        context: &ModuleContext,
    ) -> Result<(), InputError> {
        let Some(along) = stream.read_apart() else {
            return Ok(());
        };
        let mut fields = FieldsInOrder::of(along, context.work());
        let cache = modules_named_in(&mut fields, context.regenerated_reading())?;
        if cache.end != CacheEnd::AfterItsModules || !cache.modules.is_empty() {
            self.lost_something |= !self.sectors.kept(&mut self.caches_out_of_reach, chain);
        }
        Ok(())
    }

    fn still_left(
        &self,
        entry: &DirectoryEntry,
        name: Option<&str>,
        handed_over: HandedOver,
        read_alike: bool,
        named_alike: bool,
    ) -> LeftToHandOver {
        let left =
            self.left_to_hand_over(entry, read_alike, named_alike, handed_over.is_compressed);
        let may_be_an_item_kept_as_it_is = [name, entry.name.as_deref()]
            .into_iter()
            .flatten()
            .any(|name| number_of_a_binary_item(name).is_some());
        LeftToHandOver {
            as_stored: left.as_stored
                && !handed_over.given.as_stored
                && (!handed_over.inflates_to_its_last_byte || may_be_an_item_kept_as_it_is),
            inflated: left.inflated.filter(|_| !handed_over.given.inflated),
            decoded: left.decoded
                && name.is_some_and(|name| {
                    (name == PACKAGE_STREAM || Findings::are_read_from_a_stream_named(name))
                        && !self.decoded.contains(&(entry.chain, name.to_owned()))
                }),
        }
    }

    fn note_what_is_handed_over(
        &mut self,
        chain: StreamChain,
        name: Option<&str>,
        before: HandedOver,
        now: LeftToHandOver,
    ) {
        let handed_over = HandedOver {
            given: Given {
                as_stored: before.given.as_stored || now.as_stored,
                inflated: before.given.inflated || now.inflated.is_some(),
                ..before.given
            },
            ..before
        };
        let held = &mut self.held_for_what_was_read;
        if self.handed_over.contains_key(&chain) || held.grown_by(HANDED_OVER_HELD_BYTES) {
            self.handed_over.insert(chain, handed_over);
        }
        if let Some(name) = name.filter(|_| now.decoded)
            && held.grown_by(HANDED_OVER_HELD_BYTES)
        {
            self.decoded.insert((chain, name.to_owned()));
        }
    }

    fn note_the_current_edit(&mut self, chain: StreamChain) -> Result<(), InputError> {
        if let Some(current_user) =
            ChainedStream::beginning(&self.sectors, chain, CURRENT_USER_BYTES_READ)?
            && let Some(edit) = current_edit(&current_user)?
        {
            self.current_edits.insert(edit);
        }
        Ok(())
    }

    fn note_who_read(&mut self, entry: &DirectoryEntry, by_the_reference: bool) {
        if by_the_reference {
            self.read_whole_by_the_reference.first_visit(entry.index.0);
        } else {
            self.projects_wanted = self
                .projects_wanted
                .max(ProjectsWanted::OfFoldersNotReadWhole);
        }
    }

    const fn lies_alike(&self, handed_over: HandedOver) -> bool {
        self.read_otherwise_by_the_reference.is_none()
            || handed_over.lies_where_the_other_reading_puts_it
    }

    fn raw_stream_inflated(&self, chain: StreamChain) -> Option<InflatedUpTo> {
        self.by_the_reference
            .raw_streams
            .as_ref()
            .filter(|_| self.read_otherwise_by_the_reference.is_none())
            .and_then(|inflated| inflated.up_to.get(&chain))
            .copied()
    }

    fn inflates_to_its_last_byte(&self, chain: StreamChain, stream: &ChainedStream<'_>) -> bool {
        matches!(
            self.raw_stream_inflated(chain),
            Some(InflatedUpTo::TheEnd(up_to)) if up_to >= stream.length()
        )
    }

    fn the_reference_inflates_as_raw(&self, entry: &DirectoryEntry) -> bool {
        self.by_the_reference.streams == StreamsHandedOver::AsRead
            && self
                .by_the_reference
                .findings
                .hangul
                .is_some_and(|header| header.the_reference_inflates(entry.name.as_deref()))
    }

    fn the_reference_deciphered(&self, chain: StreamChain) -> bool {
        self.by_the_reference
            .deciphered
            .as_ref()
            .is_some_and(|deciphered| deciphered.hold(chain))
    }

    fn a_workbook_left_was_not_listed(&self) -> bool {
        self.by_the_reference
            .workbooks_left
            .as_ref()
            .is_some_and(|left| !left.not_listed_yet.is_empty())
    }

    fn note_a_workbook_listed(&mut self, chain: StreamChain) {
        let lies_alike = self
            .handed_over
            .get(&chain)
            .is_some_and(|handed_over| self.lies_alike(*handed_over));
        if lies_alike && let Some(left) = &mut self.by_the_reference.workbooks_left {
            left.not_listed_yet.remove(&chain);
        }
    }

    fn is_a_workbook_left(&self, chain: StreamChain) -> bool {
        self.by_the_reference
            .workbooks_left
            .as_ref()
            .is_some_and(|left| left.chains.contains(&chain))
    }

    fn left_to_hand_over(
        &self,
        entry: &DirectoryEntry,
        read_alike: bool,
        named_alike: bool,
        is_compressed: bool,
    ) -> LeftToHandOver {
        let decoded = !(read_alike && named_alike) || self.is_a_workbook_left(entry.chain);
        if self.the_reference_deciphered(entry.chain) {
            return LeftToHandOver {
                as_stored: true,
                inflated: is_compressed.then_some(NotWhole::Damaged),
                decoded,
            };
        }
        let read_as_raw = self.the_reference_inflates_as_raw(entry);
        let to_the_reference = is_compressed && self.by_the_reference.findings.hangul.is_none();
        let (as_stored, inflated) = match self.by_the_reference.streams {
            StreamsHandedOver::AsStored if read_alike => (true, false),
            StreamsHandedOver::AsRead if read_alike => {
                (!read_as_raw && !to_the_reference, to_the_reference)
            }
            StreamsHandedOver::AsStored
            | StreamsHandedOver::AsRead
            | StreamsHandedOver::NotAtAll => (false, false),
        };
        LeftToHandOver {
            as_stored: !as_stored,
            inflated: (is_compressed && !inflated).then_some(if read_as_raw {
                NotWhole::NeverCompressed
            } else {
                NotWhole::Damaged
            }),
            decoded,
        }
    }

    fn handed_over(
        &mut self,
        chain: StreamChain,
        stream: ChainedStream<'o>,
        name: Option<&str>,
        left: LeftToHandOver,
        context: &mut ModuleContext,
        pending: &mut PendingOutputs<'o>,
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
        let compressed = left
            .inflated
            .and_then(|where_not_whole| Some((where_not_whole, stream.read_apart()?)));
        let workbook = decoded_as
            .filter(|name| {
                *name == LISTED_WORKBOOK_NAME
                    && (findings.lists_a_workbook() || self.is_a_workbook_left(chain))
            })
            .and_then(|_| stream.read_apart());
        let package = decoded_as
            .filter(|name| *name == PACKAGE_STREAM)
            .and_then(|_| stream.read_apart());
        if decoded_as == Some(WORD_DOCUMENT_STREAM)
            && !self.lost_something
            && let Some(document) = stream.read_apart()
        {
            self.lost_something |= WordBasicMacros::may_be_in(document, context)?;
        }
        if left.as_stored {
            let ended_before = match self.raw_stream_inflated(chain) {
                Some(InflatedUpTo::TheEnd(up_to)) => Some(up_to),
                Some(InflatedUpTo::ByteTheReferenceStopsAt) | None => None,
            };
            if let Some(up_to) = ended_before
                && let Some(whole) = stream.read_apart()
                && let Some(tail) = whole.tail_from(up_to, context.accounts())?
            {
                pending.push_back(child_owed(PartBytes::Regenerable(Box::new(tail)), context));
            }
            pending.push_back(child_owed(
                PartBytes::Regenerable(Box::new(stream)),
                context,
            ));
        }
        if let Some(workbook) = workbook {
            self.note_a_workbook_listed(chain);
            listing_and_pictures_of(&workbook, ListedFor::DebarAlone, context, pending)?;
        }
        if let Some(package) = package {
            file_of_the_package(package, context, pending)?;
        }
        match compressed {
            Some((where_not_whole, stream)) => {
                let mut not_whole = |_: &mut ModuleContext| Ok(where_not_whole);
                let compressed =
                    Compressed::from_its_start(CompressedAs::ZlibBehindItsSize, &mut not_whole);
                inflated_stream(Box::new(stream), compressed, context, pending).map(drop)
            }
            None => Ok(()),
        }
    }
}

impl LeftToHandOver {
    const fn is_nothing(self) -> bool {
        !(self.as_stored || self.inflated.is_some() || self.decoded)
    }
}

fn bytes_that_may_be_read_again(sectors: &Sectors<'_>, memory: &BoundedMemory) -> u64 {
    sectors
        .document()
        .length()
        .saturating_add(memory.most().unwrap_or(u64::MAX))
}

fn every_stream_reached_marked(
    sectors: &Sectors<'_>,
    up_to: Option<EntryIndex>,
    most_storage_levels: u32,
    reached: &mut Visited,
) -> Result<Result<(), NotLookedFor>, InputError> {
    let Some(mut walk) = Walk::new(sectors) else {
        return Ok(Err(NotLookedFor::WithoutMemory));
    };
    let mut streams = 0u64;
    while let Some(visit) = walk.next(sectors, streams, most_storage_levels)? {
        match visit {
            Visit::Stream { entry, .. } if Some(entry.index) == up_to => break,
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
