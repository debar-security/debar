use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::released_unfinished;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact, MacroLanguage, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::{Object, Regenerable};
use crate::ole2::compressed_container::{Records, decompressed};
use crate::ole2::directory::DirectoryEntry;
use crate::ole2::drawing_group_pictures::drawing_group_pictures;
use crate::ole2::extra_reading::left_out_for_want_of_work;
use crate::ole2::findings::Findings;
use crate::ole2::folders::{FolderOutput, FolderScan, FolderSteps, Folders, StreamsScanned};
use crate::ole2::header::{Header, header_of};
use crate::ole2::macro_sheet_listing::{ListingEnd, MacroSheetListing};
use crate::ole2::packaged_files::file_packaged_in;
use crate::ole2::powerpoint_storages::PowerPointStorages;
use crate::ole2::project_text::{ProjectSegment, project_text};
use crate::ole2::project_text_reading::{LocatedSegment, ProjectTextReading, checked_text};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::streams_beyond_the_reference::{
    StreamsBeyondTheReference, file_of_the_package, stream_and_what_it_inflates_to,
};
use crate::ole2::streams_left_behind::{NotLookedFor, StreamLeftBehind, StreamsLeftBehind};
use crate::ole2::walk::{FolderId, Visit, Walk, WalkEnd};
use crate::ole2::zlib_stream::{Inflation, inflate};
use crate::pulled::pull_into;

pub const COMPRESSED_STREAM_MARK_AT: u64 = 4;
const COMPRESSED_STREAM_MARK: [u8; 2] = [0x78, 0x9c];

pub struct DocumentStreams<'o> {
    document: Object<'o>,
    sectors: Option<Rc<Sectors<'o>>>,
    initial_scan_budget: u64,
    phase: Phase<'o>,
    pending: VecDeque<ModuleOutput<'o>>,
    encryption_reported: bool,
}

enum Phase<'o> {
    Opening,
    StreamsAsRead(Pass<'o>),
    Folders(FolderPass<'o>),
    LeftBehind(Box<StreamsLeftBehind<'o>>),
    Finished,
}

struct Pass<'o> {
    sectors: Rc<Sectors<'o>>,
    findings: Findings,
    walk: Walk,
    counted: u64,
    scan_budget: u64,
}

struct FolderPass<'o> {
    sectors: Rc<Sectors<'o>>,
    findings: Findings,
    streams_beyond_the_reference: Option<StreamsBeyondTheReference<'o>>,
    storages: Option<Box<PowerPointStorages<'o>>>,
    scan: FolderScan,
}

enum Admission {
    Counted,
    Skipped,
    Stopped,
}

impl<'o> DocumentStreams<'o> {
    pub fn new(document: Object<'o>, context: &ModuleContext) -> Self {
        Self {
            document,
            sectors: None,
            initial_scan_budget: context.scan_bytes_left().unwrap_or(u64::MAX),
            phase: Phase::Opening,
            pending: VecDeque::new(),
            encryption_reported: false,
        }
    }
}

impl<'o> PartSource<'o> for DocumentStreams<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            let stepped = self.step(context);
            self.name_a_refused_reading(context);
            if stepped? == Stepped::Finished {
                return Ok(None);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stepped {
    On,
    Finished,
}

impl<'o> DocumentStreams<'o> {
    fn step(&mut self, context: &mut ModuleContext) -> Result<Stepped, ModuleError> {
        match std::mem::replace(&mut self.phase, Phase::Finished) {
            Phase::Opening => self.phase = self.open(context)?,
            Phase::StreamsAsRead(mut pass) => {
                if pass.next_stream_as_read(context, &mut self.pending)? {
                    self.phase = Phase::StreamsAsRead(pass);
                } else {
                    self.finish(pass.findings, context);
                    self.phase = self.streams_left_behind(context)?;
                }
            }
            Phase::Folders(mut pass) => {
                if pass.next_stream_in_a_folder(context, &mut self.pending)? {
                    self.phase = Phase::Folders(pass);
                } else {
                    self.finish(pass.findings, context);
                    self.phase = self.streams_left_behind(context)?;
                }
            }
            Phase::LeftBehind(mut left) => {
                let next = left.next();
                if left.take_reading_refused() {
                    context.reached_beyond_the_reference(Limit::ExtraSize);
                }
                match next {
                    Ok(Some(StreamLeftBehind {
                        stream,
                        is_a_package,
                    })) => {
                        if stream.length() > LARGEST_OBJECT_LEFT_UNSCANNED
                            && let Some(limit) = context.no_place_beyond_the_reference()
                        {
                            context.reached_beyond_the_reference(limit);
                            return Ok(Stepped::On);
                        }
                        let unpacked = if is_a_package {
                            file_of_the_package(&stream, context, &mut self.pending)
                        } else {
                            Ok(())
                        };
                        match unpacked.and_then(|()| {
                            stream_and_what_it_inflates_to(stream, context, &mut self.pending)
                        }) {
                            Ok(()) => self.phase = Phase::LeftBehind(left),
                            Err(error) => left_out_for_want_of_work(error, context)?,
                        }
                    }
                    Ok(None) if left.lost_something() => {
                        context.reached_beyond_the_reference(Limit::DamagedStructure);
                    }
                    Ok(None) => {}
                    Err(error) => left_out_for_want_of_work(error.into(), context)?,
                }
            }
            Phase::Finished => return Ok(Stepped::Finished),
        }
        Ok(Stepped::On)
    }

    fn streams_left_behind(&self, context: &mut ModuleContext) -> Result<Phase<'o>, ModuleError> {
        let (true, Some(sectors), Some(work), Some(memory)) = (
            context.content_the_reference_passes_over_is_scanned(),
            &self.sectors,
            context.work_beyond_the_reference(),
            context.reading_beyond_the_reference(),
        ) else {
            return Ok(Phase::Finished);
        };
        let left = StreamsLeftBehind::after_the_reference_walk(
            sectors,
            &work,
            memory,
            most_storage_levels(context),
        );
        match left {
            Ok(Ok(left)) => return Ok(Phase::LeftBehind(Box::new(left))),
            Ok(Err(NotLookedFor::PastTheDeepestStorage)) => {}
            Ok(Err(NotLookedFor::WithoutMemory)) => {
                context.reached_beyond_the_reference(Limit::ExtraSize);
            }
            Err(error) => left_out_for_want_of_work(error.into(), context)?,
        }
        Ok(Phase::Finished)
    }

    fn open(&mut self, context: &mut ModuleContext) -> Result<Phase<'o>, ModuleError> {
        let geometry = match header_of(&self.document)? {
            Header::Holds(geometry) => geometry,
            Header::TooShort => return Ok(Phase::Finished),
            Header::Rejected { at } => return Err(ModuleError::Damaged { at }),
        };
        if context.scan_bytes_left() == Some(0) {
            context.reached_silently(Limit::LargestScan);
            return Ok(Phase::Finished);
        }
        let sectors = Rc::new(Sectors::new(
            self.document.clone(),
            geometry,
            context.regenerated_reading(),
        ));
        self.sectors = Some(Rc::clone(&sectors));
        let Some(mut first) = Pass::new(
            Rc::clone(&sectors),
            Findings::default(),
            self.initial_scan_budget,
        ) else {
            return Ok(Phase::Finished);
        };
        first.look(context, &mut self.pending)?;
        self.report_encryption(first.findings, context);
        if first.counted == 0 {
            return self.streams_left_behind(context);
        }
        let findings = first.findings;
        drop(first);
        if context.facts_wanted() && findings.project.holds_a_vba_project {
            self.pending
                .push_back(ModuleOutput::Fact(Fact::Macros(MacroLanguage::VisualBasic)));
        }
        if context.facts_wanted() && findings.workbook.has_macro_sheets {
            self.pending.push_back(ModuleOutput::Fact(Fact::Macros(
                MacroLanguage::SpreadsheetFormulas,
            )));
        }
        let records_wanted = context.records_wanted() || context.facts_wanted();
        if records_wanted && findings.workbook.has_macro_sheets_left_unlisted {
            self.pending.push_back(ModuleOutput::Fact(Fact::Unsupported(
                Unsupported::MacroSheetInABookStream,
            )));
        }
        if records_wanted && findings.is_hangul {
            self.pending.push_back(ModuleOutput::Fact(Fact::Unsupported(
                Unsupported::HangulDocument,
            )));
        }
        let Some(second) = Pass::new(sectors, findings, self.initial_scan_budget) else {
            return Ok(Phase::Finished);
        };
        if findings.streams_go_to_a_folder() {
            return second.into_folders(context, &mut self.pending);
        }
        Ok(Phase::StreamsAsRead(second))
    }

    fn name_a_refused_reading(&self, context: &mut ModuleContext) {
        if self
            .sectors
            .as_ref()
            .is_some_and(|sectors| sectors.take_reading_refused())
        {
            context.reached_silently(Limit::RegeneratedReadingMemory);
        }
    }

    fn finish(&mut self, findings: Findings, context: &ModuleContext) {
        self.phase = Phase::Finished;
        self.report_encryption(findings, context);
    }

    fn report_encryption(&mut self, findings: Findings, context: &ModuleContext) {
        let wanted = context.records_wanted() || context.facts_wanted();
        if findings.encrypted && wanted && !self.encryption_reported {
            self.encryption_reported = true;
            self.pending.push_back(ModuleOutput::Fact(Fact::Encrypted {
                content: EncryptedContent::Document,
                decryptable: false,
            }));
        }
    }
}

impl<'o> Pass<'o> {
    fn new(sectors: Rc<Sectors<'o>>, findings: Findings, scan_budget: u64) -> Option<Self> {
        let walk = Walk::new(&sectors)?;
        Some(Self {
            sectors,
            findings,
            walk,
            counted: 0,
            scan_budget,
        })
    }

    fn look(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), InputError> {
        while let Some(visit) = self.next_visit(context)? {
            let entry = match visit {
                Visit::Stream { entry, .. } => entry,
                Visit::Ended(end) => {
                    ended(end, context, pending);
                    break;
                }
                Visit::Root { .. } | Visit::Dropped { .. } | Visit::Storage { .. } => continue,
            };
            match self.admission(&entry, context) {
                Admission::Counted => self.findings.note_counted_stream(&self.sectors, &entry)?,
                Admission::Skipped => {}
                Admission::Stopped => break,
            }
        }
        Ok(())
    }

    fn into_folders(
        mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<Phase<'o>, ModuleError> {
        let mut folders = Folders::within(self.sectors.memory());
        while let Some(visit) = self.next_visit(context)? {
            let kept = match visit {
                Visit::Stream { entry, folder } => match self.admission(&entry, context) {
                    Admission::Counted => {
                        let name = &entry.name;
                        self.sectors
                            .required(|| {
                                folders
                                    .stream_added(folder, entry.chain, name.clone())
                                    .then_some(())
                            })
                            .is_some()
                    }
                    Admission::Skipped => true,
                    Admission::Stopped => break,
                },
                Visit::Storage { folder, inner, .. } => self
                    .sectors
                    .required(|| folders.folder_added(folder, inner).then_some(()))
                    .is_some(),
                Visit::Ended(end) => {
                    ended(end, context, pending);
                    break;
                }
                Visit::Root { .. } | Visit::Dropped { .. } => true,
            };
            if !kept {
                self.sectors.note_reading_refused();
                break;
            }
        }
        let streams_beyond_the_reference = StreamsBeyondTheReference::of(&self.sectors, context);
        let streams_are_scanned = if self.findings.the_reference_scans_the_streams() {
            StreamsScanned::OnceMoreForEachStorage
        } else if streams_beyond_the_reference.is_some() {
            StreamsScanned::Once
        } else {
            StreamsScanned::Never
        };
        Ok(Phase::Folders(FolderPass {
            sectors: self.sectors,
            findings: self.findings,
            streams_beyond_the_reference,
            storages: None,
            scan: folders.scan_order(FolderSteps {
                projects_are_read: self.findings.project.names_a_macro_stream,
                workbooks_are_listed: self.findings.workbook.has_macro_sheets
                    || self.findings.workbook.has_drawing_group,
                streams_are_scanned,
            }),
        }))
    }

    fn next_stream_as_read(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, ModuleError> {
        while let Some(visit) = self.next_visit(context)? {
            let entry = match visit {
                Visit::Stream { entry, .. } => entry,
                Visit::Ended(end) => {
                    ended(end, context, pending);
                    return Ok(false);
                }
                Visit::Root { .. } | Visit::Dropped { .. } | Visit::Storage { .. } => continue,
            };
            match self.admission(&entry, context) {
                Admission::Counted => {
                    self.stream_as_read(entry.chain, context, pending)?;
                    if !pending.is_empty() {
                        return Ok(true);
                    }
                }
                Admission::Skipped => {}
                Admission::Stopped => return Ok(false),
            }
        }
        Ok(false)
    }

    fn stream_as_read(
        &self,
        chain: StreamChain,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), chain)? else {
            return Ok(());
        };
        if !self.findings.is_hangul && carries_the_compressed_stream_mark(&stream)? {
            let Some(reading_charged) =
                context.regenerated_reading_charged(stream.most_reading_state_bytes())
            else {
                return Ok(());
            };
            let compressed = Object::regenerable(Box::new(stream), context.work(), reading_charged);
            if let Some(inflated) = compressed.onward_from(COMPRESSED_STREAM_MARK_AT)
                && matches!(
                    inflated_stream(&inflated, context, pending)?,
                    Inflation::Failed
                )
                && let Some(mut streams) = StreamsBeyondTheReference::of(&self.sectors, context)
            {
                streams.scanned(chain, context, pending)?;
            }
            return Ok(());
        }
        pending.push_back(child(PartBytes::Regenerable(Box::new(stream))));
        Ok(())
    }

    fn next_visit(&mut self, context: &ModuleContext) -> Result<Option<Visit>, InputError> {
        let visit = self
            .walk
            .next(&self.sectors, self.counted, most_storage_levels(context))?;
        match &visit {
            Some(
                Visit::Stream { entry, .. }
                | Visit::Storage { entry, .. }
                | Visit::Root { entry }
                | Visit::Dropped { entry },
            ) => self.findings.note_encryption(&self.sectors, entry)?,
            Some(Visit::Ended(_)) | None => {}
        }
        Ok(visit)
    }

    fn admission(&mut self, entry: &DirectoryEntry, context: &mut ModuleContext) -> Admission {
        if let Some(most) = context.most_files() {
            let scanned = most.saturating_sub(context.files_left().unwrap_or(most));
            if self.counted > most || scanned > most.saturating_sub(self.counted) {
                context.reached(Limit::MostFiles);
                return Admission::Stopped;
            }
        }
        let declared = u64::from(entry.chain.declared_size);
        let fits = context
            .largest_file()
            .is_none_or(|largest| declared <= largest)
            || declared <= self.scan_budget;
        if !fits {
            context.reached_silently(Limit::LargestFile);
            return Admission::Skipped;
        }
        self.counted = self.counted.saturating_add(1);
        self.scan_budget = self.scan_budget.wrapping_sub(declared);
        Admission::Counted
    }
}

impl<'o> FolderPass<'o> {
    fn next_stream_in_a_folder(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, ModuleError> {
        if context.last_part() == Some(PartOutcome::Refused(Limit::MostFiles)) {
            return Ok(false);
        }
        if self.next_storage(context, pending)? {
            return Ok(true);
        }
        while let Some(output) = self.scan.next() {
            match output {
                FolderOutput::Stream {
                    chain,
                    scanned_before,
                } => {
                    if !self.findings.the_reference_scans_the_streams() {
                        if let Some(streams) = &mut self.streams_beyond_the_reference {
                            streams.scanned(chain, context, pending)?;
                        }
                        if pending.is_empty() {
                            continue;
                        }
                        return Ok(true);
                    }
                    let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), chain)?
                    else {
                        continue;
                    };
                    let mut inflated = VecDeque::new();
                    if let Some(streams) = &mut self.streams_beyond_the_reference
                        && !scanned_before
                        && !self.findings.is_hangul
                    {
                        streams.inflated_beside(&stream, context, &mut inflated)?;
                    }
                    pending.push_back(child(PartBytes::Regenerable(Box::new(stream))));
                    pending.append(&mut inflated);
                    return Ok(true);
                }
                FolderOutput::Package(chain) => {
                    if self.package(chain, context, pending)? {
                        return Ok(true);
                    }
                }
                FolderOutput::Presentation(chain) => {
                    self.storages = self.presentation(chain, context)?;
                    if self.next_storage(context, pending)? {
                        return Ok(true);
                    }
                }
                FolderOutput::Workbook(chain) => {
                    if self.workbook(chain, context, pending)? {
                        return Ok(true);
                    }
                }
                FolderOutput::ProjectText { dir, folder } => {
                    if let Some(bytes) = self.project_text(dir, folder, context)? {
                        pending.push_back(ModuleOutput::Part(Part {
                            bytes,
                            role: PartRole::View {
                                matched_as: ObjectKind::Script,
                            },
                        }));
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn package(
        &self,
        chain: StreamChain,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, ModuleError> {
        let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), chain)? else {
            return Ok(false);
        };
        let Some(reading_charged) =
            context.regenerated_reading_charged(stream.most_reading_state_bytes())
        else {
            return Ok(false);
        };
        let stream = Object::regenerable(Box::new(stream), context.work(), reading_charged);
        let file = file_packaged_in(&stream)?;
        if file.damaged {
            context.reached_silently(Limit::DamagedStructure);
        }
        let Some(bytes) = file.bytes else {
            return Ok(false);
        };
        pending.push_back(child(PartBytes::Regenerable(Box::new(bytes))));
        Ok(true)
    }

    fn presentation(
        &self,
        chain: StreamChain,
        context: &mut ModuleContext,
    ) -> Result<Option<Box<PowerPointStorages<'o>>>, ModuleError> {
        let Some(stream) = ChainedStream::measured(Rc::clone(&self.sectors), chain)? else {
            return Ok(None);
        };
        let Some(reading_charged) =
            context.regenerated_reading_charged(stream.most_reading_state_bytes())
        else {
            return Ok(None);
        };
        let read_beyond_the_reference = self
            .streams_beyond_the_reference
            .as_ref()
            .and_then(|streams| streams.read_apart(&stream));
        let document = Object::regenerable(Box::new(stream), context.work(), reading_charged);
        Ok(Some(Box::new(PowerPointStorages::of(
            document,
            read_beyond_the_reference,
            context,
        )?)))
    }

    fn next_storage(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, ModuleError> {
        let Some(storages) = &mut self.storages else {
            return Ok(false);
        };
        if let Some(storage) = storages.next(context)? {
            pending.push_back(child_found_by(storage.found_by, storage.bytes));
            return Ok(true);
        }
        self.storages = None;
        Ok(false)
    }

    fn project_text(
        &self,
        dir: StreamChain,
        folder: FolderId,
        context: &mut ModuleContext,
    ) -> Result<Option<PartBytes<'o>>, ModuleError> {
        let room = context.room_to_produce();
        let work = context.work();
        let located = match self.located_project(dir, folder, room, &work)? {
            ProjectLocation::Located(located) => located,
            ProjectLocation::NotFound => return Ok(None),
            ProjectLocation::BeyondTheHeldBytes => {
                context.reached_silently(Limit::MostProducedBytesHeld);
                return Ok(None);
            }
        };
        let checked = checked_text(&self.sectors, located, context.largest_vba_module(), &work)?;
        if checked.cut_by_the_module_size {
            context.reached_silently(Limit::LargestVbaModule);
        }
        let mut reading = ProjectTextReading::new(Rc::clone(&self.sectors), checked.segments, work);
        let mut production = context.produce()?;
        let pulled = pull_into(
            &mut reading,
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        if context.admit_a_view(pulled.length).is_err() {
            return Ok(None);
        }
        Ok(Some(PartBytes::Kept(production.finished())))
    }

    fn workbook(
        &self,
        chain: StreamChain,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, ModuleError> {
        let Some(workbook) = ChainedStream::measured(Rc::clone(&self.sectors), chain)? else {
            return Ok(false);
        };
        match listing(&workbook, context)? {
            Listing::Damaged => {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(false);
            }
            Listing::PastALimit => {}
            Listing::Whole(bytes) => pending.push_back(ModuleOutput::Part(Part {
                bytes,
                role: PartRole::View {
                    matched_as: ObjectKind::Script,
                },
            })),
        }
        drawing_group_pictures(&workbook, context, pending)?;
        Ok(!pending.is_empty())
    }

    fn located_project(
        &self,
        dir: StreamChain,
        folder: FolderId,
        room: u64,
        work: &WorkMeter,
    ) -> Result<ProjectLocation, InputError> {
        let held_room = usize::try_from(room).unwrap_or(usize::MAX);
        let Some(dir_stream) = ChainedStream::measured(Rc::clone(&self.sectors), dir)? else {
            return Ok(ProjectLocation::NotFound);
        };
        let Some(compressed) = whole_stream(&dir_stream, held_room)? else {
            return Ok(ProjectLocation::BeyondTheHeldBytes);
        };
        let records = match decompressed(&compressed, held_room, work.clone())? {
            Records::Written(records) => records,
            Records::Unreadable => return Ok(ProjectLocation::NotFound),
            Records::BeyondTheMostWritten => return Ok(ProjectLocation::BeyondTheHeldBytes),
        };
        let Some(segments) = project_text(&records) else {
            return Ok(ProjectLocation::NotFound);
        };
        let mut streams_named: BTreeMap<String, Rc<[StreamChain]>> = BTreeMap::new();
        Ok(ProjectLocation::Located(
            segments
                .into_iter()
                .map(|segment| match segment {
                    ProjectSegment::Text(text) => LocatedSegment::Text(text),
                    ProjectSegment::Source(source) => {
                        let chains = Rc::clone(
                            streams_named
                                .entry(source.stream_name.clone())
                                .or_insert_with(|| {
                                    self.scan.streams_named(folder, &source.stream_name).into()
                                }),
                        );
                        LocatedSegment::Source {
                            stream_name: source.stream_name,
                            chains,
                            offset: source.offset,
                            codepage: source.codepage,
                        }
                    }
                })
                .collect(),
        ))
    }
}

enum Listing<'o> {
    Whole(PartBytes<'o>),
    PastALimit,
    Damaged,
}

fn listing<'o>(
    workbook: &ChainedStream<'_>,
    context: &mut ModuleContext,
) -> Result<Listing<'o>, ModuleError> {
    let mut lines = MacroSheetListing::new(workbook, context.work());
    let mut production = context.produce()?;
    let pulled = pull_into(
        &mut lines,
        production.as_mut(),
        context.most_written_before_admission(),
    )?;
    let listing = match pulled.ending {
        ListingEnd::Damaged => Listing::Damaged,
        ListingEnd::Whole if context.admit_a_view(pulled.length).is_err() => Listing::PastALimit,
        ListingEnd::Whole => return Ok(Listing::Whole(PartBytes::Kept(production.finished()))),
    };
    released_unfinished(production);
    Ok(listing)
}

enum ProjectLocation {
    Located(Vec<LocatedSegment>),
    NotFound,
    BeyondTheHeldBytes,
}

fn whole_stream(stream: &ChainedStream<'_>, room: usize) -> Result<Option<Vec<u8>>, InputError> {
    let Ok(length) = usize::try_from(stream.length()) else {
        return Ok(None);
    };
    if length > room {
        return Ok(None);
    }
    let mut bytes = vec![0u8; length];
    stream.read_at(0, &mut bytes)?;
    Ok(Some(bytes))
}

fn most_storage_levels(context: &ModuleContext) -> u32 {
    context.deepest_level().saturating_add(1)
}

fn ended(end: WalkEnd, context: &mut ModuleContext, pending: &mut VecDeque<ModuleOutput<'_>>) {
    match end {
        WalkEnd::TooDeep => context.reached(Limit::DeepestLevel),
        WalkEnd::ReadingRefused => context.reached_silently(Limit::RegeneratedReadingMemory),
        WalkEnd::Loop { at } => pending.push_back(ModuleOutput::Fact(Fact::BrokenStructure {
            at: u64::try_from(at.0).unwrap_or(0),
        })),
    }
}

pub fn carries_the_compressed_stream_mark(stream: &ChainedStream<'_>) -> Result<bool, InputError> {
    let mark_end = COMPRESSED_STREAM_MARK_AT.saturating_add(COMPRESSED_STREAM_MARK.length());
    if stream.length() < mark_end {
        return Ok(false);
    }
    let mut mark = [0u8; 2];
    stream.read_at(COMPRESSED_STREAM_MARK_AT, &mut mark)?;
    Ok(mark == COMPRESSED_STREAM_MARK)
}

fn inflated_stream<'o>(
    compressed: &Object<'o>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<Inflation, ModuleError> {
    let left = context.scan_bytes_left();
    let cut = match (context.largest_file(), left) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    };
    let mut production = context.produce()?;
    let (inflation, extent) = inflate(compressed, cut, production.as_mut())?;
    if let Extent::Cut {
        dropped_bytes_end_at,
    } = extent
    {
        context.reached(if left.is_some_and(|left| dropped_bytes_end_at > left) {
            Limit::LargestScan
        } else {
            Limit::LargestFile
        });
    }
    match inflation {
        Inflation::Failed => released_unfinished(production),
        Inflation::Kept => pending.push_back(child(PartBytes::Kept(production.finished()))),
    }
    Ok(inflation)
}

const fn child(bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    child_found_by(FoundBy::TheReference, bytes)
}

pub const fn child_found_by(found_by: FoundBy, bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    })
}
