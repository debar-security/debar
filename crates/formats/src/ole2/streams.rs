use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodedFrom, DecodingEnd, Named, WhereItLies};
use crate::byte_store::released_unfinished;
use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact, MacroLanguage, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::{Object, Regenerable};
use crate::ole2::compressed_container::{
    Records, StreamedContainer, decompressed, starts_as_a_container,
};
use crate::ole2::directory::DirectoryEntry;
use crate::ole2::drawing_group_pictures::drawing_group_pictures;
use crate::ole2::findings::Findings;
use crate::ole2::folders::{FolderOutput, FolderScan, FolderSteps, Folders, StreamsScanned};
use crate::ole2::header::{Header, header_of};
use crate::ole2::macro_sheet_listing::{ListingEnd, MacroSheetListing};
use crate::ole2::project_text::{ProjectSegment, ProjectUnread, project_text};
use crate::ole2::project_text_reading::{LocatedSegment, ProjectTextReading, checked_text};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::streams_beyond_the_reference::StreamsBeyondTheReference;
use crate::ole2::walk::{FolderId, Visit, Walk, WalkEnd};
use crate::ole2::zlib_stream::{HeldAtTheDamage, InflatedStream, inflate};
use crate::pulled::{Reading, pull_into};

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
                }
            }
            Phase::Folders(mut pass) => {
                if pass.next_stream_in_a_folder(context, &mut self.pending)? {
                    self.phase = Phase::Folders(pass);
                } else {
                    self.finish(pass.findings, context);
                }
            }
            Phase::Finished => return Ok(Stepped::Finished),
        }
        Ok(Stepped::On)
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
            return Ok(Phase::Finished);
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
        let (streams_are_scanned, streams_beyond_the_reference) =
            if self.findings.the_reference_scans_the_streams() {
                (StreamsScanned::OnceMoreForEachStorage, None)
            } else if let Some(streams) = StreamsBeyondTheReference::of(&self.sectors, context) {
                (StreamsScanned::Once, Some(streams))
            } else {
                (StreamsScanned::Never, None)
            };
        Ok(Phase::Folders(FolderPass {
            sectors: self.sectors,
            findings: self.findings,
            streams_beyond_the_reference,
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
        let accounts = context.accounts();
        let stream = ChainedStream::to_hand_on(Rc::clone(&self.sectors), chain, accounts)?;
        let Some(stream) = stream else {
            return Ok(());
        };
        if !self.findings.is_hangul && carries_the_compressed_stream_mark(&stream)? {
            let Some(reading_charged) =
                context.regenerated_reading_charged(stream.most_reading_state_bytes())
            else {
                return Ok(());
            };
            let lies = stream.where_it_lies();
            let compressed = Object::regenerable(Box::new(stream), context.work(), reading_charged);
            if let Some(inflated) = compressed.onward_from(COMPRESSED_STREAM_MARK_AT) {
                inflated_stream(&inflated, lies, context, pending)?;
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
        while let Some(output) = self.scan.next() {
            match output {
                FolderOutput::Stream(chain) => {
                    if let Some(streams) = &mut self.streams_beyond_the_reference {
                        streams.stream(chain, context, pending)?;
                        if pending.is_empty() {
                            continue;
                        }
                        return Ok(true);
                    }
                    let accounts = context.accounts();
                    let sectors = Rc::clone(&self.sectors);
                    let Some(stream) = ChainedStream::to_hand_on(sectors, chain, accounts)? else {
                        continue;
                    };
                    pending.push_back(child(PartBytes::Regenerable(Box::new(stream))));
                    return Ok(true);
                }
                FolderOutput::Workbook(chain) => {
                    if self.workbook(chain, context, pending)? {
                        return Ok(true);
                    }
                }
                FolderOutput::ProjectText { dir, folder } => {
                    if let Some(output) = self.project_text(dir, folder, context)? {
                        pending.push_back(output);
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn project_text(
        &self,
        dir: StreamChain,
        folder: FolderId,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let work = context.work();
        let owed = context.content_owed();
        let located = match self.located_project(dir, folder, context)? {
            ProjectLocation::Located(located) => located,
            ProjectLocation::LeftOutAndNamed(named) => {
                named.settles(owed);
                return Ok(None);
            }
            ProjectLocation::NotAProject => {
                owed.was_never_of_this_format("a dir stream that is no compressed container");
                return Ok(None);
            }
            ProjectLocation::WithoutUnicodeModuleNames => {
                let wanted = context.records_wanted() || context.facts_wanted();
                return Ok(wanted.then(|| {
                    owed.named_by(Fact::Unsupported(
                        Unsupported::VbaProjectWithoutUnicodeModuleNames,
                    ))
                }));
            }
            ProjectLocation::Damaged => {
                context
                    .left_out_under(Limit::DamagedStructure)
                    .settles(owed);
                return Ok(None);
            }
        };
        let checked = checked_text(&self.sectors, located, context.largest_vba_module(), &work)?;
        if checked.cut_by_the_module_size {
            context.reached_silently(Limit::LargestVbaModule);
        }
        if checked.a_source_is_damaged && context.records_wanted() {
            context.reached_silently(Limit::DamagedStructure);
        }
        let mut reading = ProjectTextReading::new(Rc::clone(&self.sectors), checked.segments, work);
        let mut production = context.produce()?;
        let pulled = pull_into(
            &mut reading,
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        if let Err(limit) = context.admit_a_view(pulled.length) {
            context.left_out_under(limit).settles(owed);
            return Ok(None);
        }
        let text = view(production.finished());
        Ok(Some(if checked.a_source_is_in_an_unread_codepage {
            ModuleOutput::Part(text)
        } else {
            owed.handed_on_as(text)
        }))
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
            Listing::Whole(listing) => pending.push_back(ModuleOutput::Part(view(listing))),
        }
        drawing_group_pictures(&workbook, context, pending)?;
        Ok(!pending.is_empty())
    }

    fn located_project(
        &self,
        dir: StreamChain,
        folder: FolderId,
        context: &mut ModuleContext,
    ) -> Result<ProjectLocation, InputError> {
        let Some(dir_stream) = ChainedStream::measured(Rc::clone(&self.sectors), dir)? else {
            return Ok(ProjectLocation::LeftOutAndNamed(
                context.left_out_under(Limit::RegeneratedReadingMemory),
            ));
        };
        let work = context.work();
        let mut compressed = StreamedContainer::new(dir_stream, Reading::First);
        let unread = if starts_as_a_container(&mut compressed)? {
            ProjectLocation::Damaged
        } else {
            ProjectLocation::NotAProject
        };
        let mut room_for_the_records = Vec::new();
        let records = match decompressed(&mut compressed, work, &mut |bytes| {
            context
                .charge_or_name_the_limit(bytes)
                .map(|charged| room_for_the_records.push(charged))
        })? {
            Records::Written(records) => records,
            Records::Unreadable => return Ok(unread),
            Records::LeftOutUnder(limit) => {
                return Ok(ProjectLocation::LeftOutAndNamed(
                    context.left_out_under(limit),
                ));
            }
        };
        let segments = match project_text(&records) {
            Ok(segments) => segments,
            Err(ProjectUnread::Damaged) => return Ok(unread),
            Err(ProjectUnread::WithoutUnicodeModuleNames) => {
                return Ok(ProjectLocation::WithoutUnicodeModuleNames);
            }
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

enum Listing {
    Whole(Rc<dyn ObjectBytes>),
    PastALimit,
    Damaged,
}

fn listing(
    workbook: &ChainedStream<'_>,
    context: &mut ModuleContext,
) -> Result<Listing, ModuleError> {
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
        ListingEnd::Whole => return Ok(Listing::Whole(production.finished())),
    };
    released_unfinished(production);
    Ok(listing)
}

enum ProjectLocation {
    Located(Vec<LocatedSegment>),
    Damaged,
    NotAProject,
    WithoutUnicodeModuleNames,
    LeftOutAndNamed(Named),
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
    lies: Option<Box<WhereItLies>>,
    context: &mut ModuleContext,
    pending: &mut VecDeque<ModuleOutput<'o>>,
) -> Result<(), ModuleError> {
    let owed = context.content_owed();
    let left = context.scan_bytes_left();
    let cut = match (context.largest_file(), left) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    };
    let mut production = context.produce()?;
    let InflatedStream {
        inflation,
        extent,
        read,
    } = inflate(
        compressed,
        cut,
        HeldAtTheDamage::LeftOut,
        production.as_mut(),
    )?;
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
    match inflation.left_something_or_named_its_damage(FoundBy::TheReference, context) {
        Ok(()) => pending.push_back(owed.handed_on_as(part_found_by(
            FoundBy::TheReference,
            PartBytes::Decoded {
                kept: production.finished(),
                from: lies.map_or(DecodedFrom::BytesOtherPartsHold, |lies| {
                    let read = COMPRESSED_STREAM_MARK_AT.saturating_add(read);
                    DecodedFrom::TheObject(Box::new(lies.up_to(read)))
                }),
                ended: inflation.end(),
            },
        ))),
        Err(named) => named.settles(owed),
    }
    Ok(())
}

const fn child(bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(part_found_by(FoundBy::TheReference, bytes))
}

pub const fn part_found_by(found_by: FoundBy, bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}

fn view<'o>(text: Rc<dyn ObjectBytes>) -> Part<'o> {
    Part {
        bytes: PartBytes::Decoded {
            kept: text,
            from: DecodedFrom::BytesOtherPartsHold,
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: PartRole::View {
            matched_as: ObjectKind::Script,
        },
    }
}
