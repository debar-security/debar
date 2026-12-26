use std::collections::VecDeque;
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::byte_store::StoreError;
use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{EncryptedContent, Fact, MacroLanguage, Unsupported};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, PartBytes, PartSource};
use crate::object::{Object, Regenerable};
use crate::ole2::beside_the_reference::{BesideTheReference, DamageBeside, ModulesReadBeside};
use crate::ole2::codepages::Decoding;
use crate::ole2::directory::DirectoryEntry;
use crate::ole2::distributed_stream::starts_as_a_distributed_stream;
use crate::ole2::findings::Findings;
use crate::ole2::folders::{FolderOutput, FolderScan, FolderSteps, Folders};
use crate::ole2::hangul_document_information::ItemsNeverCompressed;
use crate::ole2::hangul_documents::{HangulHeader, StreamsBeginning, number_of_a_binary_item};
use crate::ole2::header::{Header, header_of};
use crate::ole2::macros_looked_for::MacrosLookedFor;
use crate::ole2::modules_as_written::ModulesAsWritten;
use crate::ole2::powerpoint_storages::StoragesTheReferenceReads;
use crate::ole2::project_text::ModuleSource;
use crate::ole2::project_text_reading::{ModuleStreams, ReadAs, StreamsOfAModule};
use crate::ole2::sectors::Sectors;
use crate::ole2::source_decompression::SourceReading;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::stream_decoding::{
    AsciiInTheText, Compressed, CompressedAs, InflatedUpTo, NotWhole, child, file_of_the_package,
    found_by_debar_alone, inflated_stream, listing_and_pictures_of, project_text_of,
    project_texts_as_the_format_defines,
};
use crate::ole2::streams_left_out::{
    LeftOutStep, NotLookedFor, RawStreamsInflated, ReadByTheReference, StoragesHandedOver,
    StreamsHandedOver, StreamsLeftOut,
};
use crate::ole2::walk::{FolderId, Visit, Walk, WalkEnd};
use crate::ole2::word_basic_macros::WordBasicMacros;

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
    LeftOut(Box<StreamsLeftOut<'o>>),
    Finished,
}

struct Pass<'o> {
    sectors: Rc<Sectors<'o>>,
    findings: Findings,
    walk: Walk,
    counted: u64,
    scan_budget: u64,
    items_never_compressed: Option<ItemsNeverCompressed>,
    raw_streams: Option<RawStreamsInflated>,
}

struct FolderPass<'o> {
    sectors: Rc<Sectors<'o>>,
    findings: Findings,
    beside_the_reference: BesideTheReference<'o>,
    storages: Option<(StreamChain, Box<StoragesTheReferenceReads<'o>>)>,
    macros: Option<Macros<'o>>,
    macros_looked_for: Box<MacrosLookedFor>,
    storages_handed_over: Option<StoragesHandedOver>,
    a_project_leaves_a_stream_out: bool,
    a_projects_ascii_reads_otherwise: bool,
    scan: FolderScan,
}

enum Macros<'o> {
    OfACompiledProject(Box<ModulesAsWritten<'o>>),
    OfWordBasic(Box<WordBasicMacros<'o>>),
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
                    self.report_encryption(pass.findings, context);
                    let read = ReadByTheReference {
                        raw_streams: pass.raw_streams,
                        ..ReadByTheReference::with(pass.findings, StreamsHandedOver::AsRead)
                    };
                    self.phase = self.streams_left_out(read, context)?;
                }
            }
            Phase::Folders(mut pass) => {
                if pass.next_stream_in_a_folder(context, &mut self.pending)? {
                    self.phase = Phase::Folders(pass);
                } else {
                    let handed_over = if pass.findings.the_reference_scans_the_streams() {
                        StreamsHandedOver::AsStored
                    } else {
                        StreamsHandedOver::NotAtAll
                    };
                    self.report_encryption(pass.findings, context);
                    let read = ReadByTheReference {
                        storages: pass.storages_handed_over,
                        a_project_leaves_a_stream_out: pass.a_project_leaves_a_stream_out,
                        a_projects_ascii_reads_otherwise: pass.a_projects_ascii_reads_otherwise,
                        ..ReadByTheReference::with(pass.findings, handed_over)
                    };
                    self.phase = self.streams_left_out(read, context)?;
                }
            }
            Phase::LeftOut(left) => self.step_through_what_was_left_out(left, context)?,
            Phase::Finished => return Ok(Stepped::Finished),
        }
        Ok(Stepped::On)
    }

    fn step_through_what_was_left_out(
        &mut self,
        mut left: Box<StreamsLeftOut<'o>>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(());
        };
        let mut found = VecDeque::new();
        let stepped = left.step(&mut beyond, &mut found);
        context.name_what_was_left_out_of(beyond);
        self.pending
            .extend(found.into_iter().map(found_by_debar_alone));
        match stepped {
            Ok(LeftOutStep::On) => self.phase = Phase::LeftOut(left),
            Ok(LeftOutStep::Ended) => {
                let (findings, by_the_reference) = left.findings();
                self.report_encryption(findings, context);
                self.report_facts(findings, by_the_reference, context);
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached_beyond_the_reference(limit);
                self.phase = Phase::LeftOut(left);
            }
            Err(error) => context.left_out_for_want_of_work(error)?,
        }
        Ok(())
    }

    fn streams_left_out(
        &mut self,
        by_the_reference: ReadByTheReference,
        context: &mut ModuleContext,
    ) -> Result<Phase<'o>, ModuleError> {
        let (Some(sectors), Some(mut beyond)) = (&self.sectors, context.beyond_the_reference())
        else {
            return Ok(Phase::Finished);
        };
        let protected = Findings {
            encrypted: by_the_reference
                .findings
                .hangul
                .is_some_and(HangulHeader::says_encrypted),
            ..Findings::default()
        };
        let left = StreamsLeftOut::of(
            sectors,
            by_the_reference,
            most_storage_levels(context),
            &beyond,
        );
        if let Ok(Err(NotLookedFor::WithoutMemory)) = &left {
            beyond.reached_silently(Limit::ExtraSize);
        }
        context.name_what_was_left_out_of(beyond);
        self.report_encryption(protected, context);
        match left {
            Ok(Ok(left)) => return Ok(Phase::LeftOut(Box::new(left))),
            Ok(Err(NotLookedFor::PastTheDeepestStorage | NotLookedFor::WithoutMemory)) => {}
            Err(error) => context.left_out_for_want_of_work(error.into())?,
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
            let read = ReadByTheReference::with(first.findings, StreamsHandedOver::NotAtAll);
            return self.streams_left_out(read, context);
        }
        let findings = first.findings;
        drop(first);
        self.report_facts(findings, Findings::default(), context);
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

    fn report_facts(&mut self, found: Findings, reported: Findings, context: &ModuleContext) {
        let facts_wanted = context.facts_wanted();
        let records_wanted = context.records_wanted() || facts_wanted;
        let facts = [
            (
                facts_wanted
                    && found.project.holds_a_vba_project
                    && !reported.project.holds_a_vba_project,
                Fact::Macros(MacroLanguage::VisualBasic),
            ),
            (
                facts_wanted
                    && found.workbook.has_macro_sheets
                    && !reported.workbook.has_macro_sheets,
                Fact::Macros(MacroLanguage::SpreadsheetFormulas),
            ),
            (
                records_wanted
                    && found.workbook.has_macro_sheets_left_unlisted
                    && !reported.workbook.has_macro_sheets_left_unlisted,
                Fact::Unsupported(Unsupported::MacroSheetInABookStream),
            ),
        ];
        self.pending.extend(
            facts
                .into_iter()
                .filter(|(wanted, _)| *wanted)
                .map(|(_, fact)| ModuleOutput::Fact(fact)),
        );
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
            items_never_compressed: None,
            raw_streams: None,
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
        let storages_handed_over = context
            .beyond_the_reference()
            .map(|beyond| StoragesHandedOver::within(beyond.regenerated_reading()));
        Ok(Phase::Folders(FolderPass {
            beside_the_reference: BesideTheReference::of(&self.sectors),
            macros_looked_for: Box::new(MacrosLookedFor::within(self.sectors.memory())),
            sectors: self.sectors,
            findings: self.findings,
            storages: None,
            macros: None,
            storages_handed_over,
            a_project_leaves_a_stream_out: false,
            a_projects_ascii_reads_otherwise: false,
            scan: folders.scan_order(FolderSteps {
                projects_are_read: self.findings.project.names_a_macro_stream,
                workbooks_are_listed: self.findings.lists_a_workbook(),
                streams_are_scanned: self.findings.the_reference_scans_the_streams(),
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
                    self.stream_as_read(&entry, context, pending)?;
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
        &mut self,
        entry: &DirectoryEntry,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        let sectors = Rc::clone(&self.sectors);
        let Some(stream) = ChainedStream::to_hand_on(sectors, entry.chain, context.accounts())?
        else {
            return Ok(());
        };
        let method = self
            .findings
            .compressed_to_the_reference(entry.name.as_deref(), &stream)?;
        if let Some(method) = method {
            let beginning = StreamsBeginning::of(&stream)?;
            let is_raw = matches!(method, CompressedAs::RawDeflate(_));
            let is_distributed = is_raw && starts_as_a_distributed_stream(&beginning);
            let mut not_whole = |context: &mut ModuleContext| {
                Ok(
                    if is_distributed && context.beyond_the_reference().is_some()
                        || self.is_never_compressed(entry, &beginning, context)?
                    {
                        NotWhole::NeverCompressed
                    } else {
                        NotWhole::Damaged
                    },
                )
            };
            let compressed = Compressed::from_its_start(method, &mut not_whole);
            let up_to = inflated_stream(Box::new(stream), compressed, context, pending)?;
            if is_raw
                && let Some(up_to) = up_to
                && context.beyond_the_reference().is_some()
            {
                let memory = context.regenerated_reading();
                if !self
                    .raw_streams
                    .get_or_insert_with(|| RawStreamsInflated::within(memory))
                    .noted(entry.chain, up_to)
                    && up_to == InflatedUpTo::ByteTheReferenceStopsAt
                {
                    self.sectors.note_reading_refused();
                }
            }
            return Ok(());
        }
        pending.push_back(child(PartBytes::Regenerable(Box::new(stream))));
        Ok(())
    }

    fn is_never_compressed(
        &mut self,
        entry: &DirectoryEntry,
        beginning: &StreamsBeginning,
        context: &ModuleContext,
    ) -> Result<bool, ModuleError> {
        let Some(item) = entry
            .name
            .as_deref()
            .filter(|_| self.findings.hangul.is_some())
            .and_then(number_of_a_binary_item)
        else {
            return Ok(false);
        };
        if beginning.is_that_of_a_file() {
            return Ok(true);
        }
        let items = match self.items_never_compressed.take() {
            Some(items) => Some(items),
            None => ItemsNeverCompressed::listed_in(
                self.findings.document_information,
                &self.sectors,
                context,
            )?,
        };
        Ok(items.is_none_or(|items| self.items_never_compressed.insert(items).list(item)))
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

struct ModulesOfAFolder<'s> {
    scan: &'s FolderScan,
    folder: FolderId,
    a_stream_is_left_out: bool,
}

impl ModuleStreams for ModulesOfAFolder<'_> {
    fn of(&mut self, source: &ModuleSource) -> Result<StreamsOfAModule, InputError> {
        let streams = self.scan.streams_named(self.folder, &source.stream_name);
        self.a_stream_is_left_out |= streams.len() != 1;
        Ok(StreamsOfAModule::FirstThatConverts(streams))
    }

    fn may_be_read(&mut self, _chain: StreamChain, _bytes: u64, _sources: SourceReading) -> bool {
        true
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
        if self.next_storage(context, pending)? || self.next_macro(context, pending)? {
            return Ok(true);
        }
        while let Some(output) = self.scan.next() {
            match output {
                FolderOutput::Stream(chain) => {
                    let sectors = Rc::clone(&self.sectors);
                    if let Some(stream) =
                        ChainedStream::to_hand_on(sectors, chain, context.accounts())?
                    {
                        pending.push_back(child(PartBytes::Regenerable(Box::new(stream))));
                    }
                }
                FolderOutput::Package(chain) => {
                    if let Some(package) = self.measured(chain)? {
                        file_of_the_package(package, context, pending)?;
                    }
                }
                FolderOutput::Presentation(chain) => {
                    self.storages = self.presentation(chain, context)?;
                    self.next_storage(context, pending)?;
                }
                FolderOutput::CompiledProject { project, folder } => {
                    if self
                        .macros_looked_for
                        .a_project_for_the_first_time_in(folder, project)
                    {
                        self.macros = ModulesAsWritten::of_a_project(
                            &self.sectors,
                            (project, folder),
                            &self.scan,
                            &mut self.macros_looked_for,
                            context,
                        )?
                        .map(|modules| Macros::OfACompiledProject(Box::new(modules)));
                        self.next_macro(context, pending)?;
                    }
                }
                FolderOutput::WordDocument(chain) => {
                    let longest = self.scan.longest_word_document_from(
                        chain,
                        self.sectors.geometry().mini_stream_cutoff,
                    );
                    if self
                        .macros_looked_for
                        .a_word_document_for_the_first_time(longest)
                    {
                        self.macros = match self.measured(longest)? {
                            Some(document) => WordBasicMacros::of(document, context)?,
                            None => None,
                        }
                        .map(|macros| Macros::OfWordBasic(Box::new(macros)));
                        self.next_macro(context, pending)?;
                    }
                }
                FolderOutput::Workbook(chain) => {
                    if let Some(workbook) = self.measured(chain)? {
                        listing_and_pictures_of(&workbook, context, pending)?;
                    }
                }
                FolderOutput::ProjectText { dir, folder } => {
                    self.texts_of_a_project(dir, folder, context, pending)?;
                }
            }
            if !pending.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn texts_of_a_project(
        &mut self,
        dir: StreamChain,
        folder: FolderId,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<(), ModuleError> {
        let mut beside_it = ModulesOfAFolder {
            scan: &self.scan,
            folder,
            a_stream_is_left_out: false,
        };
        let read = project_text_of(
            &self.sectors,
            &[dir],
            &mut beside_it,
            ReadAs {
                decoding: Decoding::AsTheReference,
                sources: SourceReading::AsTheReference,
            },
            context,
            pending,
        )?;
        if read.is_read_otherwise && BesideTheReference::takes_a_second_reading(context) {
            let mut beside = DamageBeside::left_open_by(read.is_damaged, context);
            self.beside_the_reference.read(
                &self.sectors,
                context,
                pending,
                |sectors, streams_read, beyond, found| {
                    let mut beside_it = ModulesReadBeside {
                        modules: &mut beside_it,
                        streams_read,
                    };
                    let read = project_texts_as_the_format_defines(&mut |read_as| {
                        project_text_of(sectors, &[dir], &mut beside_it, read_as, beyond, found)
                    })?;
                    beside.note(read.is_damaged, beyond);
                    Ok(())
                },
            )?;
            beside.settle(context);
        } else if read.is_damaged {
            context.reached_silently(Limit::DamagedStructure);
        }
        self.a_project_leaves_a_stream_out |= beside_it.a_stream_is_left_out;
        self.a_projects_ascii_reads_otherwise |= read.ascii == AsciiInTheText::ReadOtherwise;
        Ok(())
    }

    fn measured(&self, chain: StreamChain) -> Result<Option<ChainedStream<'o>>, InputError> {
        ChainedStream::measured(Rc::clone(&self.sectors), chain)
    }

    fn presentation(
        &self,
        chain: StreamChain,
        context: &mut ModuleContext,
    ) -> Result<Option<(StreamChain, Box<StoragesTheReferenceReads<'o>>)>, ModuleError> {
        let Some(stream) = self.measured(chain)? else {
            return Ok(None);
        };
        let Some(reading_charged) =
            context.regenerated_reading_charged(stream.most_reading_state_bytes())
        else {
            return Ok(None);
        };
        let document = Object::regenerable(Box::new(stream), context.work(), reading_charged);
        let storages = StoragesTheReferenceReads::of(document, context)?;
        Ok(Some((chain, Box::new(storages))))
    }

    fn next_macro(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, ModuleError> {
        match &mut self.macros {
            Some(Macros::OfACompiledProject(modules)) => modules.next(
                &self.scan,
                &mut self.macros_looked_for,
                &mut self.beside_the_reference,
                context,
                pending,
            )?,
            Some(Macros::OfWordBasic(macros)) => pending.extend(macros.next(context)?),
            None => {}
        }
        if pending.is_empty() {
            self.macros = None;
        }
        Ok(!pending.is_empty())
    }

    fn next_storage(
        &mut self,
        context: &mut ModuleContext,
        pending: &mut VecDeque<ModuleOutput<'o>>,
    ) -> Result<bool, ModuleError> {
        while let Some((chain, storages)) = &mut self.storages {
            let Some(storage) = storages.next(context)? else {
                self.storages = None;
                break;
            };
            if let Some(handed_over) = &mut self.storages_handed_over {
                handed_over.note(*chain, storage.at);
            }
            if let Some(bytes) = storage.bytes {
                pending.push_back(child(bytes));
                return Ok(true);
            }
        }
        Ok(false)
    }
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
