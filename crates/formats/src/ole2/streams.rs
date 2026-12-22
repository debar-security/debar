use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounting::{
    Container, Covered, HoldsNothing, Named, Settled, StructureBeside, Visited,
};
use crate::charged_list::ChargedList;
use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact, MacroLanguage, Unsupported};
use crate::limits::{Extent, Limit};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::{Object, Regenerable};
use crate::ole2::bytes_in_use::{Tables, bytes_in_use};
use crate::ole2::compressed_container::{Records, decompressed, starts_as_a_container};
use crate::ole2::directory::DirectoryEntry;
use crate::ole2::findings::Findings;
use crate::ole2::folders::{FolderOutput, FolderScan, FolderSteps, Folders};
use crate::ole2::header::{Header, header_of};
use crate::ole2::project_text::{ProjectSegment, ProjectUnread, project_text};
use crate::ole2::project_text_reading::{LocatedSegment, ProjectTextReading, checked_text};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::walk::{FolderId, Visit, Walk, WalkEnd};
use crate::ole2::zlib_stream::{Inflation, inflate};
use crate::pulled::pull_into;

const COMPRESSED_STREAM_MARK_AT: u64 = 4;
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

pub enum Entry {
    StreamAsRead { chain: StreamChain, is_hangul: bool },
    StreamInAFolder(StreamChain),
    ProjectText { dir: StreamChain, folder: FolderId },
}

impl<'o> Container<'o> for DocumentStreams<'o> {
    type Entry = Entry;

    fn next_entry(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Visited<'o, Entry>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Visited::Output(output));
            }
            let stepped = self.step(context);
            self.name_a_refused_reading(context);
            match stepped? {
                Stepped::On => {}
                Stepped::To(entry) => return Ok(Visited::Entry(entry)),
                Stepped::Finished => return Ok(Visited::Ended),
            }
        }
    }

    fn settled(
        &mut self,
        entry: Entry,
        context: &mut ModuleContext,
    ) -> Result<Settled<'o>, ModuleError> {
        let settled = self.entry_settled(entry, context);
        self.name_a_refused_reading(context);
        settled
    }

    fn bytes_in_use(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<ChargedList<ObjectWindow>, ModuleError> {
        let none = || ChargedList::within(context.regenerated_reading());
        let Some(sectors) = &self.sectors else {
            return Ok(none());
        };
        match bytes_in_use(
            &self.document,
            sectors.geometry(),
            context.regenerated_reading(),
        )? {
            Tables::Read(in_use) => Ok(in_use),
            Tables::BeyondTheMemory => {
                let none = none();
                context.reached_silently(Limit::RegeneratedReadingMemory);
                Ok(none)
            }
        }
    }
}

enum Stepped {
    On,
    To(Entry),
    Finished,
}

impl<'o> DocumentStreams<'o> {
    fn step(&mut self, context: &mut ModuleContext) -> Result<Stepped, ModuleError> {
        match std::mem::replace(&mut self.phase, Phase::Finished) {
            Phase::Opening => self.phase = self.open(context)?,
            Phase::StreamsAsRead(mut pass) => {
                match pass.next_counted_stream(context, &mut self.pending)? {
                    Some(chain) => {
                        let is_hangul = pass.findings.is_hangul;
                        self.phase = Phase::StreamsAsRead(pass);
                        return Ok(Stepped::To(Entry::StreamAsRead { chain, is_hangul }));
                    }
                    None => self.finish(pass.findings, context),
                }
            }
            Phase::Folders(mut pass) => match pass.next_entry_of_a_folder(context) {
                Some(entry) => {
                    self.phase = Phase::Folders(pass);
                    return Ok(Stepped::To(entry));
                }
                None => self.finish(pass.findings, context),
            },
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
        let records_wanted = context.records_wanted() || context.facts_wanted();
        if records_wanted && findings.workbook.has_macro_sheets {
            self.pending.push_back(ModuleOutput::Fact(Fact::Macros(
                MacroLanguage::SpreadsheetFormulas,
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

    fn entry_settled(
        &self,
        entry: Entry,
        context: &mut ModuleContext,
    ) -> Result<Settled<'o>, ModuleError> {
        let (Some(sectors), phase) = (&self.sectors, &self.phase) else {
            return Ok(Settled::holds_nothing(HoldsNothing::StoresNoBytes));
        };
        match (entry, phase) {
            (Entry::StreamAsRead { chain, is_hangul }, _) => {
                stream_settled(sectors, chain, inflating_unless(is_hangul), context)
            }
            (Entry::StreamInAFolder(chain), _) => {
                stream_settled(sectors, chain, CompressedStreams::AsStored, context)
            }
            (Entry::ProjectText { dir, folder }, Phase::Folders(pass)) => {
                pass.project_settled(dir, folder, context)
            }
            (
                Entry::ProjectText { .. },
                Phase::Opening | Phase::StreamsAsRead(_) | Phase::Finished,
            ) => Ok(Settled::holds_nothing(HoldsNothing::NoStepReadsIt)),
        }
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
        Ok(Phase::Folders(FolderPass {
            sectors: self.sectors,
            findings: self.findings,
            scan: folders.scan_order(FolderSteps {
                projects_are_read: self.findings.project.names_a_macro_stream,
                streams_are_scanned: self.findings.folder_is_scanned(),
            }),
        }))
    }

    fn next_counted_stream(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<Option<StreamChain>, ModuleError> {
        while let Some(visit) = self.next_visit(context)? {
            let entry = match visit {
                Visit::Stream { entry, .. } => entry,
                Visit::Ended(end) => {
                    ended(end, context, pending);
                    return Ok(None);
                }
                Visit::Root { .. } | Visit::Dropped { .. } | Visit::Storage { .. } => continue,
            };
            match self.admission(&entry, context) {
                Admission::Counted => return Ok(Some(entry.chain)),
                Admission::Skipped => {}
                Admission::Stopped => return Ok(None),
            }
        }
        Ok(None)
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
    fn next_entry_of_a_folder(&mut self, context: &ModuleContext) -> Option<Entry> {
        if context.last_part() == Some(PartOutcome::Refused(Limit::MostFiles)) {
            return None;
        }
        self.scan.next().map(|output| match output {
            FolderOutput::Stream(chain) => Entry::StreamInAFolder(chain),
            FolderOutput::ProjectText { dir, folder } => Entry::ProjectText { dir, folder },
        })
    }

    fn project_settled(
        &self,
        dir: StreamChain,
        folder: FolderId,
        context: &mut ModuleContext,
    ) -> Result<Settled<'o>, ModuleError> {
        let work = context.work();
        let located = match self.located_project(dir, folder, context)? {
            ProjectLocation::Located(located) => located,
            ProjectLocation::LeftOutAndNamed(named) => {
                return Ok(Settled::named(named, Covered::Nothing));
            }
            ProjectLocation::NotAProject => {
                return Ok(Settled::holds_nothing(HoldsNothing::NoStepReadsIt));
            }
            ProjectLocation::WithoutUnicodeModuleNames => {
                let fact = Fact::Unsupported(Unsupported::VbaProjectWithoutUnicodeModuleNames);
                return Ok(Settled::named(
                    Named::as_fact(fact, context),
                    Covered::Nothing,
                ));
            }
            ProjectLocation::Damaged => {
                return Ok(Settled::named(
                    Named::under(Limit::DamagedStructure, context),
                    Covered::Nothing,
                ));
            }
        };
        let checked = checked_text(&self.sectors, located, context.largest_vba_module(), &work)?;
        if checked.cut_by_the_module_size {
            context.reached_silently(Limit::LargestVbaModule);
        }
        let mut reading = ProjectTextReading::new(Rc::clone(&self.sectors), checked.segments, work);
        let mut production = context.produce()?;
        let length = pull_into(
            &mut reading,
            production.as_mut(),
            context.most_written_before_admission(),
        )?;
        if let Err(limit) = context.admit_a_view(length) {
            return Ok(Settled::named(
                Named::by_the_context(limit),
                Covered::Nothing,
            ));
        }
        Ok(Settled::handed_on(
            Part {
                bytes: PartBytes::Kept(production.finished()),
                role: PartRole::View {
                    matched_as: ObjectKind::Script,
                },
            },
            Covered::Nothing,
        ))
    }

    fn located_project(
        &self,
        dir: StreamChain,
        folder: FolderId,
        context: &mut ModuleContext,
    ) -> Result<ProjectLocation, InputError> {
        let Some(dir_stream) = ChainedStream::measured(Rc::clone(&self.sectors), dir)? else {
            return Ok(ProjectLocation::LeftOutAndNamed(Named::under(
                Limit::RegeneratedReadingMemory,
                context,
            )));
        };
        let _room_for_the_compressed = match context.charge_or_name_the_limit(dir_stream.length()) {
            Ok(charged) => charged,
            Err(limit) => {
                return Ok(ProjectLocation::LeftOutAndNamed(Named::by_the_context(
                    limit,
                )));
            }
        };
        let Ok(compressed_length) = usize::try_from(dir_stream.length()) else {
            return Ok(ProjectLocation::LeftOutAndNamed(Named::under(
                Limit::MostProducedBytesHeld,
                context,
            )));
        };
        let mut compressed = vec![0u8; compressed_length];
        dir_stream.read_at(0, &mut compressed)?;
        let work = context.work();
        let unread = if starts_as_a_container(&compressed) {
            ProjectLocation::Damaged
        } else {
            ProjectLocation::NotAProject
        };
        let mut room_for_the_records = Vec::new();
        let records = match decompressed(&compressed, work, &mut |bytes| {
            context
                .charge_or_name_the_limit(bytes)
                .map(|charged| room_for_the_records.push(charged))
        })? {
            Records::Written(records) => records,
            Records::Unreadable => return Ok(unread),
            Records::LeftOutUnder(limit) => {
                return Ok(ProjectLocation::LeftOutAndNamed(Named::by_the_context(
                    limit,
                )));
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

fn carries_the_compressed_stream_mark(stream: &ChainedStream<'_>) -> Result<bool, InputError> {
    let mark_end = COMPRESSED_STREAM_MARK_AT.saturating_add(COMPRESSED_STREAM_MARK.length());
    if stream.length() < mark_end {
        return Ok(false);
    }
    let mut mark = [0u8; 2];
    stream.read_at(COMPRESSED_STREAM_MARK_AT, &mut mark)?;
    Ok(mark == COMPRESSED_STREAM_MARK)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressedStreams {
    Inflated,
    AsStored,
}

const fn inflating_unless(is_hangul: bool) -> CompressedStreams {
    if is_hangul {
        CompressedStreams::AsStored
    } else {
        CompressedStreams::Inflated
    }
}

fn stream_settled<'o>(
    sectors: &Rc<Sectors<'o>>,
    chain: StreamChain,
    compressed_streams: CompressedStreams,
    context: &mut ModuleContext,
) -> Result<Settled<'o>, ModuleError> {
    let Some(mut stream) = ChainedStream::measured(Rc::clone(sectors), chain)? else {
        return Ok(Settled::named(
            Named::under(Limit::RegeneratedReadingMemory, context),
            Covered::Nothing,
        ));
    };
    let lies_in = Covered::Each(stream.windows_it_lies_in());
    let after_its_end = stream.rest_of_its_last_unit();
    let given = stream.length();
    let declared = u64::from(chain.declared_size);
    let settled = if compressed_streams == CompressedStreams::Inflated
        && carries_the_compressed_stream_mark(&stream)?
    {
        inflated_stream_settled(stream, lies_in, context)?
    } else {
        Settled::handed_on(child(PartBytes::Regenerable(Box::new(stream))), lies_in)
    };
    let settled = settled.against_its_declared_size(declared, given, context);
    Ok(settled.beside(StructureBeside {
        before: None,
        after: after_its_end,
    }))
}

fn inflated_stream_settled<'o>(
    stream: ChainedStream<'o>,
    lies_in: Covered,
    context: &mut ModuleContext,
) -> Result<Settled<'o>, ModuleError> {
    let Some(reading_charged) =
        context.regenerated_reading_charged(stream.most_reading_state_bytes())
    else {
        return Ok(Settled::named(
            Named::by_the_context(Limit::RegeneratedReadingMemory),
            lies_in,
        ));
    };
    let stored = Object::regenerable(Box::new(stream), context.work(), reading_charged);
    let Some(compressed) = stored.onward_from(COMPRESSED_STREAM_MARK_AT) else {
        return Ok(Settled::holds_nothing(HoldsNothing::StoresNoBytes));
    };
    let left = context.scan_bytes_left();
    let cut = match (context.largest_file(), left) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    };
    let mut production = context.produce()?;
    let (inflation, extent) = inflate(&compressed, cut, production.as_mut())?;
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
    let damage = match inflation {
        Inflation::Failed => {
            return Ok(Settled::named(
                Named::under(Limit::DamagedStructure, context),
                lies_in,
            ));
        }
        Inflation::InPart => Some(Named::under(Limit::DamagedStructure, context)),
        Inflation::Whole => None,
    };
    let settled = Settled::handed_on(child(PartBytes::Kept(production.finished())), lies_in);
    Ok(match damage {
        Some(damage) => settled.and_named(damage),
        None => settled,
    })
}

const fn child(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }
}
