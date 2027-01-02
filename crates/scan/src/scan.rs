use debar_formats::{
    Accounts, AccountsForItself, Admitted, AfterTheEntry, AfterTheWindow, AlreadyRead,
    AuxiliaryContentKept, BoundedMemory, ByteStore, CharacterReferences, ChargedList, ChargedRoom,
    ContainerEntry, ContentBeingScanned, ContentSwitches, ContextOfTheObject, Decoded,
    DecoderHistoryHeld, DocumentAtAHookPoint, DocumentHookPoint, DocumentPhase,
    DocumentPointReached, EncodedDataInAText, EncodedText, ExecutableFacts, ExtentFound, Fact,
    FileInfector, FileSystemVolume, FormatModule, GlobalsBetweenRuns, GrowingRoom, HandedBack,
    HeaderCheck, HookPoints, ImportsDigested, ImportsWanted, InfectorLookedFor, ItsMember,
    JudgedBytesInNoMember, LeftByASwitch, LeftOutOfAFind, Limit, LinesRead, LinksInAText,
    ListedMember, LzwStreams, MagistrBody, MembersReadInside, MessagesOpened, ModuleContext,
    ModuleError, ModuleOutput, NamesOfMailParts, NormalisedText, Object, ObjectExtracted,
    ObjectOrigin, ObjectWindow, ObjectWindows, PageScripts, Part, PartBytes, PartOutcome, PartRole,
    PartSource, PartitionTablesOpened, PictureFingerprint, PlacesHandedOn, PlacesOnceDecoded,
    ProducedBytesHeld, Production, ProgramBounds, ProgramContent, ProgramHost, ProgramLimit,
    Reached, ReadApart, ReadBecause, ReadBy, ReadFrom, ReadingCharged, Regenerable, RoomAsked,
    RoomForVersionInformation, RoomToMatchAlone, RunEnd, RunFailure, RunsOn, SUBSIGNATURE_FACTS,
    ScanEnded, ScanRoom, ScanTimeCharge, ScannedFor, Settled, Settlement, SignatureTrust,
    SolidBlocksKept, SoughtInAText, Stage, StoreError, TablesRead, TakenByTheScan, TextInMail,
    TextsFoundToBePages, TextsInMail, TriggerFacts, TrustJudged, TrustJudgement, TrustMemory,
    UnopenedFormat, Unpacker, UnpackersSwitchedOn, UnprovedExtraContent, ViewOf, WhereAProgramRuns,
    WhereAVolumeIsSought, WhyNoFingerprint, bytes_held_by, disk_layouts_of,
    ends_told_by_the_format_of, executable_icons, fingerprint_picture,
    formats_marked_away_from_the_first_byte, holds_an_mbr_partition_table, office_document_in_xml,
    program_executable_facts, recognised_picture, released_unfinished, run_program_charged,
    stands_unopened, unopened_format,
};
use debar_image::{
    ContentScannedAs, EngineAlert, EngineFeature, EngineFeatures, FoundBy, IconGroups, Image,
    ImageError, IndexedProgram, Indicator, KindView, LogicalOutcome, NameClasses, NameId,
    NormalisedTextTrusted, ObjectKind, OffsetAction, OwnBytes, ProgramCode, ProgramIndex,
    ProgramKind, ProgramRules, SecondsSinceTheEpoch, SectionKind, SignatureProgramId, TypingRules,
};
use debar_matching::{
    AdmitsBeyondTheReference, BacktrackingBound, BlockedCertificates, BlockingRules,
    ContainerSignatureTests, DigestNeed, ExecutableSection, GroupSelection, IconLikeness,
    LinkFinding, LinkRules, LogicalEvent, LogicalFindings, MatchedGroups, MeasuredIcon,
    ObjectContext, ObjectDigests, PatternDetection, PatternOutcomes, PatternRequest,
    PatternSettings, ProgramTrigger, Recording, ScanStop, SetupWork, SignatureOutcome, StopReason,
    Trust, TrustingRules, TypeFindsHeld, TypeFound, WholeObjectDigestNeeds, WorkMeter,
    executable_import_detections, executable_import_digest_need, executable_section_detections,
    executable_section_digest_need, selection_tests_picture_fingerprints, whole_object_detections,
    whole_object_digest_needs, whole_object_trust, whole_object_trust_digest_need,
};

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::VecDeque;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use debar_platform::clock;
use debar_platform::input::{FileChange, InputError};

use crate::account_of_an_object::{
    AccountOfAnObject, Gap, ItsPartsLie, PartInTheAccount, ROOM_FOR_THE_ACCOUNTS,
    left_beside_every_run, what_is_in,
};
use crate::archives_ending_the_object::{
    EndingArchiveSearch, MarkLeftUnopened, MarksNamedIn, admitting_only_archives_ending,
    admitting_only_kinds_acting_in, holds_encoded_data,
};
use crate::behind_the_end::Recognised;
use crate::byte_store::{KeptBytes, KeptBytesMeteredBy, KeptBytesSettings, WhenMemoryIsFull};
use crate::bytes_holding_nothing::{
    AsASignatureSeesThem, BytesHoldingNothing, UNITS_TO_LOOK_UP, UNITS_TO_PASS_OVER,
};
use crate::carried_bytes::{
    ArchivesSought, BytesPartsCarry, CarriedStretch, EmbeddedObjectFound, LastPart, OwnBytesSearch,
    PartSearched, ScannedInAPart, stretches_of, where_the_carrier_holds,
};
use crate::evidence::{Alerting, Evidence, Repeats};
use crate::extra_work::ExtraWork;
use crate::finds_kept::{ActedOn, FindsKept, room_for_finds_past_the_count};
use crate::format_modules::FormatModules;
use crate::layers::{
    Arrival, Begins, BrokenUnlessOpenedAs, Embedding, FoundByItsBeginning, FoundChild,
    FoundThrough, Layer, LayerOfAFind, Layers, LedTo, Naming, OwnBytesPass, PlaceInTheTree,
    ProgramExecutable, WorkAtDocumentPoints,
};
use crate::ledger::{Ledger, RoomOfAModuleRun};
use crate::names_held_back::{MetIn, Name, NamesHeldBack};
use crate::not_scanned::{
    ACCOUNT_NOT_CHECKED, ASKED_FOR_PAST_THE_ROOM, BINHEX_FILE_NOT_OPENED, BYTES_IN_USE,
    ContentNotScanned, LONGEST_START_TESTED, LeftUnscanned, NotScannedCause,
    OBJECT_FOUND_PAST_THE_RECORDED_COUNT, Structure, SwitchedOff, WhatWasNotScanned,
    format_left_unopened, kind_left_unopened, left_by_a_switch, left_unscanned_by,
    opened_only_with, volume_left_unopened, xml_document_left_unopened,
};
use crate::object_bytes::{ObjectBytes, digests_of};
use crate::opened_stretches::{FirstFind, ItsEnd, OpenedInOrder, OpenedStretches};
use crate::own_bytes::{DigestsWhileRead, MatchingAllowance, OwnBytesEnd, match_own_bytes};
use crate::peak_memory::{ROOM_A_GROWN_LIST_TAKES, widened};
use crate::program_runs::{
    BlocksRead, ReadByBlocks, RunAllowance, TriggerFactsHeld, run_allowance,
};
use crate::readings_of_other_parts::{
    ObjectBegun, ObjectHeldWhole, ObjectMarked, PartRead, PlaceInAContainer, ReadFromAContainer,
    ReadingId, WhereAPartBegins,
};
use crate::report::{
    Completion, FailureOfTheTableExamination, LayerId, LimitEvent, MadeOrder, ObjectFact,
    OmittedContent, ScanFailure, ScanReport, Verdict,
};
use crate::results_held::{MadeAt, Results, ResultsHeld};
use crate::scan_end::completion_of;
use crate::scan_time::{SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK, ScanTime, work_meter_for};
use crate::section_digests::{SectionWindow, WindowsToHash};
use crate::settings::{
    CertificateTrust, Facts, Matching, NotScannedRecords, ObjectSteps, PictureHashes, ScanSettings,
    SignaturePrograms, UnsignedPrograms, ValidityMoment,
};
use crate::sightings::{AlertClass, EntrySeen, ReadsWatched, Sight, Sighting};
use crate::texts_read::{MessageOpen, Place, PlaceOfAName, TextId, Within};
use crate::typing::{
    TypedFromFirstBytes, TypingError, kind_after_full_scan, kind_from_first_bytes_and_structure,
};
use debar_formats::WorkBeyondTheReference as _;

pub use debar_formats::LARGEST_OBJECT_LEFT_UNSCANNED;

pub struct FinishedObject<'o> {
    pub layer: LayerId,
    pub parent: Option<LayerId>,
    pub depth: u32,
    pub kind: Option<ObjectKind>,
    pub is_an_object_of_its_own: bool,
    pub found_by: FoundBy,
    pub cacheable: bool,
    pub only_examined_before_trust: bool,
    pub bytes: &'o dyn ObjectBytes,
}

pub trait ObjectObserver {
    fn object_finished(&mut self, object: &FinishedObject<'_>);

    fn view_pushed(&mut self, view: LayerId, of: LayerId) {
        let _ = (view, of);
    }

    fn records_sightings(&self) -> bool {
        false
    }

    fn sighted(&mut self, sighting: Sighting) {
        let _ = sighting;
    }

    fn extra_content_waiting(&mut self, waiting: usize) {
        let _ = waiting;
    }
}

pub struct Unobserved;

impl ObjectObserver for Unobserved {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}
}

pub fn scan(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_with_modules(image, object, settings, FormatModules::built_in(), observer)
}

pub fn scan_with_modules(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    modules: FormatModules<'_>,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_stopped_by(
        image,
        object,
        settings,
        modules,
        None,
        ScannedFor::NativeMode,
        observer,
    )
}

pub fn scan_unless_stopped(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    stop: &ScanStop,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_stopped_by(
        image,
        object,
        settings,
        FormatModules::built_in(),
        Some(stop),
        ScannedFor::NativeMode,
        observer,
    )
}

pub fn scan_with_modules_unless_stopped(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    modules: FormatModules<'_>,
    stop: &ScanStop,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_stopped_by(
        image,
        object,
        settings,
        modules,
        Some(stop),
        ScannedFor::NativeMode,
        observer,
    )
}

pub fn scan_for_a_comparison_report(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    unproved_extra_content: UnprovedExtraContent,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    scan_stopped_by(
        image,
        object,
        settings,
        FormatModules::built_in(),
        None,
        ScannedFor::AComparisonReport(unproved_extra_content),
        observer,
    )
}

fn arrival_beyond_the_reference(role: PartRole) -> Option<(Arrival, Option<ObjectKind>)> {
    match role {
        PartRole::Child {
            kind,
            found_by: FoundBy::DebarAlone,
        } => Some((Arrival::Part, kind)),
        PartRole::OwnBytesOnlyBeyondTheReference => {
            Some((Arrival::OwnBytesOnly, Some(ObjectKind::BinaryData)))
        }
        PartRole::Child {
            found_by: FoundBy::TheReference,
            ..
        }
        | PartRole::RawDataOfTheObject
        | PartRole::ChildAnotherPartOpensAs { .. }
        | PartRole::ReadingOfOtherParts { .. }
        | PartRole::NormalisedChild
        | PartRole::View { .. }
        | PartRole::MatchedAlone { .. }
        | PartRole::AnotherForm { .. } => None,
    }
}

fn accounts_kept_apart(settings: &ScanSettings<'_>, stop: Option<&ScanStop>) -> Accounts {
    Accounts::kept_apart(
        BoundedMemory::bounded_by(Some(ROOM_FOR_THE_ACCOUNTS)),
        work_meter_for(
            settings
                .limits
                .longest_scan
                .map(ScanTime::share_for_the_accounts),
            stop,
        ),
    )
}

fn extra_content_memory(settings: &ScanSettings<'_>, held: &ProducedBytesHeld) -> BoundedMemory {
    BoundedMemory::sharing(held, settings.limits.extra_content.most_bytes_held)
}

fn scan_stopped_by(
    image: &Image<'_>,
    object: &dyn ObjectBytes,
    settings: &ScanSettings<'_>,
    modules: FormatModules<'_>,
    stop: Option<&ScanStop>,
    scanned_for: ScannedFor,
    observer: &mut dyn ObjectObserver,
) -> ScanReport {
    let ledger = Ledger::new(&settings.limits, stop);
    let layers = Layers::with_top_level(object, ledger.shared_work());
    let held_by_modules = ProducedBytesHeld::default();
    let held_beyond_the_reference = ProducedBytesHeld::default();
    let solid_blocks_kept = SolidBlocksKept::within(settings.limits.largest_solid_blocks);
    let regenerated_reading =
        BoundedMemory::bounded_by(settings.limits.most_regenerated_reading_memory);
    let messages_opened = MessagesOpened::within(&regenerated_reading);
    let auxiliary_content_kept = AuxiliaryContentKept::within(settings.limits.largest_scan);
    let kept = KeptBytes::new(
        WhenMemoryIsFull::Spill(Arc::clone(settings.spill.0)),
        settings.kept_bytes_settings(),
        &held_by_modules,
        ledger.shared_work(),
    );
    let matched_alone = Ledger::for_what_is_matched_alone(&settings.limits, stop);
    let kept_to_match_alone = KeptBytesMeteredBy {
        kept: &kept,
        work: matched_alone.shared_work(),
    };
    let extra_work = ExtraWork::allowing(
        settings.limits.extra_content.longest_added_scan,
        stop.cloned(),
    );
    let extra_kept = KeptBytes::new(
        WhenMemoryIsFull::Refuse(Limit::ExtraSize),
        how_extra_content_is_kept(settings),
        &held_beyond_the_reference,
        extra_work.meter(),
    );
    let accounts = accounts_kept_apart(settings, stop);
    let mut scan = Scan {
        names_held_back: NamesHeldBack::kept_in(
            &accounts,
            &extra_content_memory(settings, &held_beyond_the_reference),
            &regenerated_reading,
        ),
        bytes_holding_nothing: BytesHoldingNothing::default(),
        damage_in_the_lines_at: None,
        lines_handed_on: None,
        accounts,
        image,
        engine_features: OnceCell::new(),
        settings,
        modules,
        ledger,
        matched_alone,
        kept_to_match_alone: &kept_to_match_alone,
        extra_ledger: None,
        extra_work: &extra_work,
        scanned_for,
        content: Content::Required,
        required_content: RequiredContent::BeingScanned,
        waiting: VecDeque::new(),
        layers,
        scanned: object,
        hash_trust_granted: Vec::new(),
        results: ResultsHeld::within(settings.limits.most_held_for_results, settings.matching),
        strong_made: StrongMade::default(),
        alerts_waiting_for_required_content: AlertsWaitingForRequiredContent::default(),
        detections_made: 0,
        limit_alerted: false,
        held_by_modules,
        held_beyond_the_reference,
        decoder_history_held: DecoderHistoryHeld::default(),
        regenerated_reading,
        finds_past_the_count: room_for_finds_past_the_count(&settings.limits.matching),
        solid_blocks_kept: &solid_blocks_kept,
        auxiliary_content_kept: &auxiliary_content_kept,
        messages_opened: &messages_opened,
        kept: &kept,
        extra_kept: &extra_kept,
        required_outputs: UncountedOutputs::allowing(settings.limits.most_uncounted_module_outputs),
        extra_outputs: UncountedOutputs::allowing(0),
        observer,
        blocking_rules: None,
        link_rules: None,
        signature_trust: TrustingRulesLoaded::NotYet,
        signature_trust_declined_in_this_run: false,
        examining_a_certificate_table: false,
        last_part_scanned: None,
        state_held_by_waiting_programs: 0,
        last_popped: LastPopped::NotScanned,
        container_signature_tests: ContainerSignatureTests::of(image),
        names_of_mail_parts: None,
    };
    let ended = scan.scan_top_level();
    scan.give_the_names_never_answered();
    let ended = scan.ended_unless_the_scanned_file_changed(ended);
    let completion = completion_of(
        ended.map(|_| ()),
        scan.stop_seen(),
        scan.results
            .limits()
            .any(|event| !event.declined_trust_only && leaves_the_scan_short(event.limit)),
    );
    scan.report(completion)
}

fn how_extra_content_is_kept(settings: &ScanSettings<'_>) -> KeptBytesSettings {
    KeptBytesSettings {
        most_held: Some(settings.limits.extra_content.most_bytes_held),
        kept_bound: None,
        refused_past: None,
        most_chunks_spilled: None,
        most_buffer_bytes: Some(0),
        largest_buffer: Some(0),
        pages_kept_open: settings.limits.read_ahead.pages(),
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct StrongMade {
    count: usize,
    latest_layer: Option<LayerId>,
}

impl StrongMade {
    fn made_in(&mut self, layer: LayerId) {
        self.count = self.count.saturating_add(1);
        self.latest_layer = self.latest_layer.max(Some(layer));
    }

    const fn any(self) -> bool {
        self.count > 0
    }

    fn in_a_layer_from(self, first: LayerId) -> bool {
        self.latest_layer.is_some_and(|latest| latest >= first)
    }

    fn and(self, other: Self) -> Self {
        Self {
            count: self.count.saturating_add(other.count),
            latest_layer: self.latest_layer.max(other.latest_layer),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AlertsWaitingForRequiredContent {
    evidence: Evidence,
    strong_made: StrongMade,
}

impl AlertsWaitingForRequiredContent {
    fn add(&mut self, evidence: Evidence, strong_made: StrongMade) {
        self.evidence.merge(evidence);
        self.strong_made = self.strong_made.and(strong_made);
    }

    const fn hold_a_detection(&self) -> bool {
        self.strong_made.any()
    }
}

struct HashTrustGranted<'o> {
    layer: LayerId,
    bytes: Object<'o>,
    need: DigestNeed,
    digests: ObjectDigests,
}

pub(crate) const HASH_TRUST_GRANTED_BYTES: u64 =
    ROOM_A_GROWN_LIST_TAKES * widened(size_of::<HashTrustGranted<'_>>());

struct UncountedOutputs {
    counted: u64,
    allowed: u64,
}

impl UncountedOutputs {
    const fn allowing(allowed: u64) -> Self {
        Self {
            counted: 0,
            allowed,
        }
    }

    const fn allow_for_an_object_of(&mut self, length: u64) {
        self.allowed = self.allowed.saturating_add(length);
    }

    const fn counted_and_allowed(&self) -> (u64, u64) {
        (self.counted, self.allowed)
    }

    const fn restore(&mut self, (counted, allowed): (u64, u64)) {
        self.counted = counted;
        self.allowed = allowed;
    }

    const fn counted_one_more(&mut self) -> Result<(), ScanFailure> {
        self.counted = self.counted.saturating_add(1);
        if self.counted > self.allowed {
            return Err(ScanFailure::ModuleOutputsBeyondBound { most: self.allowed });
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
enum TrustingRulesLoaded {
    NotYet,
    Loaded(Option<Rc<SignatureTrust>>),
}

impl TrustingRulesLoaded {
    fn loaded(&self) -> Option<&Rc<SignatureTrust>> {
        match self {
            Self::NotYet | Self::Loaded(None) => None,
            Self::Loaded(Some(trust)) => Some(trust),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustsWork {
    Continues,
    Ended,
}

enum Stepped<T> {
    On(T),
    Ended(Flow),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModuleRunFor {
    Scanning,
    SignatureTrustAlone,
}

struct ModuleRun {
    last_part: Option<PartOutcome>,
    blocked: BlockedCertificates,
    trust: Option<Rc<SignatureTrust>>,
    handed_on: Option<PlacesHandedOn>,
    origin_of_its_parts: Option<ObjectOrigin>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustWork {
    UnstoppedForADetection,
    Charged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Continue,
    Abort,
}

#[derive(Debug, Clone, Copy)]
enum DetectedName<'n> {
    OfTheImage(NameId),
    Text(&'n str),
    LeftUnlisted,
}

struct EventsHeld {
    events: Vec<LogicalEvent>,
    _room: ChargedRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupsKept {
    ForAnotherPass,
    Not,
}

#[derive(Default)]
struct GroupsHeld {
    groups: MatchedGroups,
    _room: Option<ChargedRoom>,
}

enum BytesMatched {
    Finished {
        events: EventsHeld,
        types_found: Vec<TypeFound>,
        matched_groups: GroupsHeld,
    },
    Aborted,
}

enum EventsSettled {
    EachScanned,
    ARescanWasRefused,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LastPopped {
    NotScanned,
    ScannedOrTrusted { kind: Option<ObjectKind> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Child {
    Scanned,
    Trusted,
    Refused(Limit),
    Queued,
    LeftOutOfTheQueue,
    FailedOnItsOwn,
    Aborted,
}

enum OwnBytesPassed {
    Finished {
        matched_groups: GroupsHeld,
        waiting: Box<FindsWaitingForTheParts>,
    },
    Aborted,
}

struct FindsWaitingForTheParts {
    passed_as: ObjectKind,
    sought: TypesSought,
    finds: Vec<TypeFound>,
    opened: OpenedStretches,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EmbeddedFind {
    found_by: FoundBy,
    found_kind: ObjectKind,
    found_in: ObjectKind,
    scanned_as: ObjectKind,
    starts_at: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct LastTaken {
    up_to: u64,
    read_in: Option<ReadingId>,
}

impl LastTaken {
    const fn at(offset: u64) -> Self {
        Self {
            up_to: offset,
            read_in: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MayBeOpened {
    AsABinHexFileAt(u64),
    AsABlockAt(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypesSought {
    Every,
    BeyondTheReferenceEndingTheObject,
    NotAny,
}

impl TypesSought {
    const fn of(recognising_types: bool, arrival: Arrival) -> Self {
        match (recognising_types, arrival) {
            (_, Arrival::Embedded(_) | Arrival::OwnBytesOnly) => Self::NotAny,
            (true, _) => Self::Every,
            (false, _) => Self::BeyondTheReferenceEndingTheObject,
        }
    }

    const fn selection(self, kind: ObjectKind) -> GroupSelection {
        match self {
            Self::Every => GroupSelection::ForKindRecognisingTypes(kind),
            Self::BeyondTheReferenceEndingTheObject => {
                GroupSelection::ForKindRecognisingKindsBeyondTheReference(kind)
            }
            Self::NotAny => GroupSelection::ForKind(kind),
        }
    }
}

struct MembersNotRead {
    listed: ChargedList<ListedMember>,
    starts_at: ChargedList<u64>,
    most: usize,
    one_holds_something: bool,
    more_were_listed: bool,
    some_found_no_room: bool,
}

impl MembersNotRead {
    fn within(memory: &BoundedMemory, most: usize) -> Self {
        Self {
            listed: ChargedList::within(memory),
            starts_at: ChargedList::within(memory),
            most,
            one_holds_something: false,
            more_were_listed: false,
            some_found_no_room: false,
        }
    }

    fn add(&mut self, member: ListedMember) {
        self.one_holds_something |= !member.holds_nothing();
        if self.listed.len() >= self.most {
            self.more_were_listed = true;
            return;
        }
        let is_listed = self.starts_at.room_for_one_more()
            && self.listed.pushed(member)
            && self.starts_at.pushed(member.starts_at);
        self.some_found_no_room |= !is_listed;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableExamination {
    WholeAndClean,
    NotWholeOrNotClean,
    Aborted,
}

impl Child {
    const fn is_scanned_or_answered_for_by_the_queue(self) -> bool {
        match self {
            Self::Scanned | Self::Trusted | Self::Queued | Self::LeftOutOfTheQueue => true,
            Self::Refused(_) | Self::FailedOnItsOwn | Self::Aborted => false,
        }
    }

    const fn taken_by_the_scan(self) -> Option<TakenByTheScan> {
        match self {
            Self::Scanned | Self::Trusted => Some(TakenByTheScan::Scanned),
            Self::Queued => Some(TakenByTheScan::WaitsAsExtraContent),
            Self::Refused(_) | Self::LeftOutOfTheQueue | Self::FailedOnItsOwn | Self::Aborted => {
                None
            }
        }
    }

    const fn of_part_in(self, object: &Layer<'_>) -> Option<PartOutcome> {
        match self {
            Self::Trusted if object.trusted => Some(PartOutcome::TrustedWithItsObject),
            Self::Scanned | Self::Trusted => Some(PartOutcome::Scanned),
            Self::Refused(limit) => Some(PartOutcome::Refused(limit)),
            Self::Queued | Self::LeftOutOfTheQueue => Some(PartOutcome::Queued),
            Self::FailedOnItsOwn => Some(PartOutcome::FailedOnItsOwn),
            Self::Aborted => None,
        }
    }
}

fn nothing_waits_for_the_parts_of(kind: ObjectKind, opened: OpenedStretches) -> OwnBytesPassed {
    OwnBytesPassed::Finished {
        matched_groups: GroupsHeld::default(),
        waiting: Box::new(FindsWaitingForTheParts {
            passed_as: kind,
            sought: TypesSought::NotAny,
            finds: Vec::new(),
            opened,
        }),
    }
}

const FOUND_AS_ONE_MEMBER: ObjectKind = ObjectKind::Zip;
const SHORTEST_MARK: u64 = 4;
const MAIL_MESSAGE_KINDS: [ObjectKind; 2] = [ObjectKind::Mail, ObjectKind::Mhtml];
const NO_COMPARISON_PROVES_AN_ARCHIVE_ENDING: [ObjectKind; 1] = [ObjectKind::AnyPartition];

const fn ends_the_scan(content: Content, limit: Limit) -> bool {
    match limit {
        Limit::ScanTime => true,
        Limit::AddedScanTime => match content {
            Content::Extra => true,
            Content::Required => false,
        },
        Limit::LargestFile
        | Limit::LargestScan
        | Limit::MostFiles
        | Limit::DeepestLevel
        | Limit::LargestVbaModule
        | Limit::MostDecodedScriptBytes
        | Limit::LargestNormalisedPage
        | Limit::LargestPageWithoutTags
        | Limit::LargestNormalisedText
        | Limit::MostProducedBytesHeld
        | Limit::RegeneratedReadingMemory
        | Limit::SpillSpace
        | Limit::LargestDecoderHistory
        | Limit::LargestDecodedFolder
        | Limit::LargestSolidBlocks
        | Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::ExtraSize
        | Limit::ExtraFiles
        | Limit::ExtraContentFailed
        | Limit::ExtraDepth
        | Limit::EncryptedExtraContent
        | Limit::SectionHashBytesPerObjectByte
        | Limit::LargestHashedSection
        | Limit::IconGroupEntries
        | Limit::ExecutableImports
        | Limit::RtfObjectDataDepth
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::LargestRegularExpressionObject
        | Limit::RegularExpressionSteps
        | Limit::RegularExpressionChoices
        | Limit::RegularExpressionStack
        | Limit::WaitingCandidates
        | Limit::HeldTypeFinds
        | Limit::ResultsMemory
        | Limit::TypeFindsLeftOut
        | Limit::SignatureTrustMemory
        | Limit::ProgramWork
        | Limit::ProgramTime
        | Limit::ProgramState
        | Limit::ProgramBuffers
        | Limit::PictureMemory
        | Limit::ScriptMemory
        | Limit::LargestEmbeddedExecutable => false,
    }
}

enum WaitingBytes<'o> {
    Found(Object<'o>),
    Produced(Vec<u8>),
}

impl WaitingBytes<'_> {
    fn length(&self) -> u64 {
        match self {
            Self::Found(found) => found.length(),
            Self::Produced(produced) => ObjectBytes::length(produced.as_slice()),
        }
    }
}

enum HeldWhileItWaits<'o> {
    InPlace(Object<'o>),
    Held {
        bytes: Object<'o>,
        room: ChargedRoom,
    },
    LeftOut(Limit),
}

fn produced_held_while_it_waits<'o>(
    produced: Vec<u8>,
    held_beyond_the_reference: &ProducedBytesHeld,
    most_bytes_held: u64,
    work: &WorkMeter,
) -> HeldWhileItWaits<'o> {
    let held = bytes_held_by(&produced);
    match room_beyond_the_reference(held_beyond_the_reference, most_bytes_held, held) {
        Some(room) => HeldWhileItWaits::Held {
            bytes: Object::held(produced, work.clone()),
            room,
        },
        None => HeldWhileItWaits::LeftOut(Limit::ExtraSize),
    }
}

fn room_beyond_the_reference(
    held_beyond_the_reference: &ProducedBytesHeld,
    most_bytes_held: u64,
    length: u64,
) -> Option<ChargedRoom> {
    let room = most_bytes_held.saturating_sub(held_beyond_the_reference.bytes());
    (length <= room).then(|| ChargedRoom::charged_to(held_beyond_the_reference, length))
}

pub(crate) fn kind_described<'m>(
    image: &Image<'m>,
    kind: ObjectKind,
) -> Result<KindView<'m>, ScanFailure> {
    let kinds = image.object_kinds()?.ok_or(TypingError::NoKinds)?;
    kinds
        .describe(kind)
        .map_err(TypingError::Kinds)?
        .ok_or(ScanFailure::KindNotDescribed(kind))
}

pub(crate) fn extra_content_left_out_by(failure: ScanFailure) -> Result<Limit, ScanFailure> {
    if failure.is_work_spent() {
        Ok(Limit::AddedScanTime)
    } else if failure.ends_only_the_object_it_came_from() {
        Ok(Limit::ExtraContentFailed)
    } else {
        Err(failure)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    Required,
    Extra,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequiredContent {
    BeingScanned,
    Scanned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreInUse {
    OfTheScan,
    BesideRequiredContent,
}

impl Content {
    const fn being_scanned(self) -> ContentBeingScanned {
        match self {
            Self::Required => ContentBeingScanned::Required,
            Self::Extra => ContentBeingScanned::Extra,
        }
    }
}

#[derive(Clone, Default)]
struct PlacesOfAPart {
    read_from: ReadFromAContainer,
    begins: Begins,
}

struct FoundBeyondTheReference<'o> {
    arrival: Arrival,
    kind: Option<ObjectKind>,
    bytes: WaitingBytes<'o>,
    held: Option<ChargedRoom>,
    begins: Begins,
    read_from: ReadFromAContainer,
    lies_in: ObjectWindows,
}

struct WaitingObject<'o> {
    arrival: Arrival,
    kind: Option<ObjectKind>,
    bytes: Object<'o>,
    room: Option<ChargedRoom>,
    tables_read: TablesRead,
    place: Rc<PlaceInTheTree>,
    read_from: ReadFromAContainer,
    text: Option<TextId>,
}

const COUNTS_OF_ITS_SHARERS_BYTES: usize = 2 * size_of::<usize>();

pub(crate) const WAITING_OBJECT_BYTES: u64 = ROOM_A_GROWN_LIST_TAKES
    * widened(size_of::<WaitingObject<'_>>())
    + widened(
        size_of::<PlaceInTheTree>()
            + size_of::<Rc<dyn ObjectBytes>>()
            + 2 * COUNTS_OF_ITS_SHARERS_BYTES,
    );

struct Scan<'i, 'm, 's, 'r, 'o, 'b> {
    image: &'i Image<'m>,
    engine_features: OnceCell<Option<EngineFeatures>>,
    settings: &'s ScanSettings<'s>,
    modules: FormatModules<'r>,
    ledger: Ledger,
    matched_alone: Ledger,
    kept_to_match_alone: &'b KeptBytesMeteredBy<'b>,
    extra_ledger: Option<Ledger>,
    extra_work: &'b ExtraWork,
    scanned_for: ScannedFor,
    content: Content,
    required_content: RequiredContent,
    waiting: VecDeque<WaitingObject<'o>>,
    layers: Layers<'o>,
    scanned: &'o dyn ObjectBytes,
    hash_trust_granted: Vec<HashTrustGranted<'o>>,
    results: ResultsHeld,
    strong_made: StrongMade,
    alerts_waiting_for_required_content: AlertsWaitingForRequiredContent,
    detections_made: usize,
    limit_alerted: bool,
    held_by_modules: ProducedBytesHeld,
    held_beyond_the_reference: ProducedBytesHeld,
    decoder_history_held: DecoderHistoryHeld,
    regenerated_reading: BoundedMemory,
    finds_past_the_count: BoundedMemory,
    solid_blocks_kept: &'b SolidBlocksKept,
    auxiliary_content_kept: &'b AuxiliaryContentKept,
    messages_opened: &'b MessagesOpened,
    kept: &'b KeptBytes,
    extra_kept: &'b KeptBytes,
    required_outputs: UncountedOutputs,
    extra_outputs: UncountedOutputs,
    observer: &'b mut dyn ObjectObserver,
    blocking_rules: Option<BlockingRules>,
    link_rules: Option<LinkRules<'i, 'm>>,
    signature_trust: TrustingRulesLoaded,
    signature_trust_declined_in_this_run: bool,
    examining_a_certificate_table: bool,
    accounts: Accounts,
    names_held_back: NamesHeldBack,
    bytes_holding_nothing: BytesHoldingNothing,
    damage_in_the_lines_at: Option<u64>,
    lines_handed_on: Option<LinesRead>,
    last_part_scanned: Option<LastPart<'o>>,
    state_held_by_waiting_programs: u64,
    last_popped: LastPopped,
    container_signature_tests: ContainerSignatureTests<'i, 'm>,
    names_of_mail_parts: Option<NamesOfMailParts>,
}

impl<'i, 'm, 's, 'r, 'o, 'b> Scan<'i, 'm, 's, 'r, 'o, 'b> {
    fn scan_top_level(&mut self) -> Result<Flow, ScanFailure> {
        let flow = self.top_level_steps();
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.waiting_alerts_made_known();
        let flow = match flow {
            Ok(Flow::Abort) => Ok(Flow::Abort),
            Ok(required) if self.required_content_answers_the_first_match() => Ok(required),
            Ok(required) if self.ledger.scan_time_spent() => {
                self.extra_content_left_for_the_spent_scan_time();
                Ok(required)
            }
            Ok(required) => self.extra_content_scanned().map(|extra| match extra {
                Flow::Abort => Flow::Abort,
                Flow::Continue => required,
            }),
            Err(failure) => Err(failure),
        };
        let flow = flow.and_then(|flow| self.trust_resolved_before_the_verdict().map(|()| flow));
        let not_kept = self
            .kept
            .take_fault()
            .or_else(|| self.extra_kept.take_fault());
        let flow = match not_kept {
            Some(not_kept) => Err(ScanFailure::Store(not_kept)),
            None => flow,
        };
        self.finish_layer_after(&flow);
        flow
    }

    fn waiting_alerts_made_known(&mut self) {
        let waiting = std::mem::take(&mut self.alerts_waiting_for_required_content);
        if self.required_content_answers_the_first_match() || self.layers.top_level().trusted {
            self.results.forget_those_waiting();
            return;
        }
        self.current_mut().evidence.merge(waiting.evidence);
        self.strong_made = self.strong_made.and(waiting.strong_made);
        self.results.make_those_waiting_known();
    }

    fn required_content_answers_the_first_match(&self) -> bool {
        self.settings.matching == Matching::FirstMatch
            && (self.strong_made.any()
                || self.layers.top_level().verdict() != Verdict::NothingFound)
    }

    const fn a_first_match_was_made(&self) -> bool {
        matches!(self.settings.matching, Matching::FirstMatch) && self.strong_made.any()
    }

    fn extra_content_left_for_the_spent_scan_time(&mut self) {
        self.extra_content_left_waiting_named(Limit::ScanTime);
    }

    fn extra_content_left_waiting_named(&mut self, limit: Limit) {
        while let Some(waiting) = self.waiting.pop_front() {
            self.omission_recorded_at(limit, waiting.place.parent(), OmittedContent::Extra);
        }
    }

    fn extra_content_scanned(&mut self) -> Result<Flow, ScanFailure> {
        if self.waiting.is_empty() {
            return Ok(Flow::Continue);
        }
        self.required_content = RequiredContent::Scanned;
        let the_scans_work = self.kept.charge_to(self.extra_work.meter());
        let flow = self.as_extra_content(Self::each_waiting_object_scanned);
        self.kept.charge_to(the_scans_work);
        self.waiting.clear();
        flow
    }

    fn as_extra_content<T>(&mut self, scanning: impl FnOnce(&mut Self) -> T) -> T {
        let ledger = &self.ledger;
        let extra_work = self.extra_work;
        let extra_ledger = self
            .extra_ledger
            .get_or_insert_with(|| ledger.for_extra_content(extra_work.meter()));
        std::mem::swap(&mut self.ledger, extra_ledger);
        self.content = Content::Extra;
        let scanned = scanning(self);
        self.content = Content::Required;
        if let Some(extra_ledger) = self.extra_ledger.as_mut() {
            std::mem::swap(&mut self.ledger, extra_ledger);
        }
        scanned
    }

    fn each_waiting_object_scanned(&mut self) -> Result<Flow, ScanFailure> {
        while let Some(mut waiting) = self.waiting.pop_front() {
            if self.ledger.scan_time_spent() {
                self.waiting.push_front(waiting);
                self.extra_content_left_waiting_named(Limit::AddedScanTime);
                return Ok(Flow::Abort);
            }
            let held_while_scanned = waiting.room.take();
            let parent = waiting.place.parent();
            let scanned = self.waiting_object_scanned(waiting);
            let scanned = self.stopped_if_the_work_was_spent(scanned);
            drop(held_while_scanned);
            match scanned {
                Ok(Flow::Abort) => {
                    if self.ledger.scan_time_spent() {
                        self.extra_content_left_waiting_named(Limit::AddedScanTime);
                    }
                    return Ok(Flow::Abort);
                }
                Ok(Flow::Continue) => {}
                Err(failure) if failure.leaves_out_only_what_was_to_be_kept() => {
                    drop(self.kept.take_fault());
                    self.record_the_limit_at(Limit::ExtraContentFailed, parent);
                }
                Err(failure) if failure.ends_only_the_object_it_came_from() => {
                    self.record_the_limit_at(Limit::ExtraContentFailed, parent);
                }
                Err(failure) => return Err(failure),
            }
        }
        Ok(Flow::Continue)
    }

    fn waiting_object_scanned(&mut self, waiting: WaitingObject<'o>) -> Result<Flow, ScanFailure> {
        let WaitingObject {
            arrival,
            kind,
            bytes,
            tables_read,
            place,
            read_from,
            text,
            ..
        } = waiting;
        if let (Arrival::ReadAgain, Some(kind)) = (arrival, kind) {
            let of = place.parent();
            self.layers
                .push_in_its_place(arrival, bytes, place, self.ledger.work());
            return self.opened_as_what_it_is_read_again_as(kind, of);
        }
        if let Err(limit) = self
            .admission(bytes.length())
            .and_then(|()| self.ledger.admits_a_level_below(place.parent_depth))
        {
            let limit = self.as_reached(limit);
            self.record_the_limit_at(limit, place.parent());
            return Ok(if ends_the_scan(self.content, limit) {
                Flow::Abort
            } else {
                Flow::Continue
            });
        }
        self.layers
            .push_in_its_place(arrival, bytes, place, self.ledger.work());
        self.the_current_is(text);
        self.current_mut().tables_read = tables_read;
        let flow = self.object_steps(kind);
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.finish_layer_after(&flow);
        Ok(match self.popped_after(flow)? {
            Child::Aborted => Flow::Abort,
            Child::Scanned | Child::Trusted => {
                let last_part = self.last_part_scanned.take();
                self.note_scanned_by_itself(read_from, text, last_part.as_ref());
                Flow::Continue
            }
            Child::Refused(_)
            | Child::Queued
            | Child::LeftOutOfTheQueue
            | Child::FailedOnItsOwn => Flow::Continue,
        })
    }

    fn note_scanned_by_itself(
        &mut self,
        read_from: ReadFromAContainer,
        text: Option<TextId>,
        last_part: Option<&LastPart<'o>>,
    ) {
        let LastPopped::ScannedOrTrusted { kind } = self.last_popped else {
            return;
        };
        if let Some(place) = read_from.place() {
            self.names_held_back.readings.scanned_by_itself(place);
        }
        if let Some((begins, read_by)) = read_from.begins() {
            let part = PartRead { begins, read_by };
            if kind.is_some() {
                self.names_held_back.readings.a_part_was_scanned(part);
            }
            if let (Some(kind), Some(last_part)) = (kind, last_part) {
                self.note_the_objects_held_whole(part, kind, last_part);
            }
        }
        if let Some(text) = text {
            self.names_held_back.texts.was_scanned(text);
        }
    }

    fn note_the_objects_held_whole(
        &mut self,
        part: PartRead,
        kind: ObjectKind,
        last_part: &LastPart<'o>,
    ) {
        let read_apart = self.accounts.read_apart(&last_part.scanned_in_it.part);
        if !self
            .names_held_back
            .readings
            .reads_as_many_bytes_as(part, read_apart.length())
        {
            return;
        }
        let its_own = ObjectHeldWhole { starts_at: 0, kind };
        let found = last_part.searched.objects_found.iter().map(|found| {
            let EmbeddedObjectFound {
                starts_at,
                scanned_as: kind,
            } = *found;
            ObjectHeldWhole { starts_at, kind }
        });
        for object in std::iter::once(its_own).chain(found) {
            let held = read_apart.onward_from(object.starts_at).and_then(|onward| {
                self.modules
                    .holds_all_it_states(object.kind, &onward)
                    .ok()?
            });
            if let Some(length) = held {
                self.names_held_back
                    .readings
                    .holds_whole(part, object, length, &self.accounts);
            }
        }
    }

    fn the_current_is(&mut self, text: Option<TextId>) {
        if let Some(text) = text {
            self.current_mut().within = Within::TheText(text);
        }
    }

    fn text_of_the_current(&mut self) -> Option<TextId> {
        let within = self.current().within;
        if let Some(text) = within.the_text() {
            return Some(text);
        }
        let text = self
            .names_held_back
            .texts
            .message_within(within.nearest(), &self.accounts)?;
        self.the_current_is(Some(text));
        Some(text)
    }

    fn text_read_in(&mut self, part: &Part<'_>) -> Option<TextId> {
        let handed_on = self.lines_handed_on.take();
        let lines = match (&part.bytes, part.role) {
            (PartBytes::Regenerable(producer), _) => producer.lines_read()?,
            (
                PartBytes::Window { offset, length },
                PartRole::Child {
                    found_by: FoundBy::DebarAlone,
                    ..
                },
            ) if matches!(self.current_kind(), ObjectKind::Mail | ObjectKind::Mhtml) => LinesRead {
                from: *offset,
                to: offset.saturating_add(*length),
                decoded: Decoded::AsWritten,
                put_before: 0,
                because: ReadBecause::ItMayBeReadSoToo,
            },
            _ => handed_on?,
        };
        let container = self.text_of_the_current()?;
        let mut message = self.the_message_open();
        let text =
            self.names_held_back
                .texts
                .lines_of(container, lines, &mut message, &self.accounts);
        self.current_mut().places_once_decoded = Some(message.places);
        let text = text?;
        if part.bytes.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
            self.names_held_back.texts.was_scanned(text);
        }
        Some(text)
    }

    fn the_message_open(&mut self) -> MessageOpen<'o> {
        let work = self.accounts.work().clone();
        let places = self.current_mut().places_once_decoded.take();
        MessageOpen {
            object: self.current().bytes.clone().read_again_and_metered_by(work),
            places: places.unwrap_or_else(|| PlacesOnceDecoded::within(&self.regenerated_reading)),
        }
    }

    fn name_met_in(&mut self, text: TextId, at: Option<u64>) -> PlaceOfAName {
        let place = at.map(|at| {
            let mut message = self.the_message_open();
            let after = message.bytes_before(at);
            self.current_mut().places_once_decoded = Some(message.places);
            Place { at, after }
        });
        PlaceOfAName {
            text,
            place,
            in_what_was_made_from_it: self.current().within.the_text().is_none(),
        }
    }

    fn note_what_was_already_read(&mut self, already_read: Vec<AlreadyRead>) {
        if already_read.is_empty() {
            return;
        }
        let mut binhex_files_start_at = Vec::new();
        let mut message = self.the_message_open();
        for read in already_read {
            if let AlreadyRead::ABinHexFileStartsAt(at) = read {
                binhex_files_start_at.push(at);
                continue;
            }
            let Some(container) = self.text_of_the_current() else {
                if let AlreadyRead::TheSameMessage { before } = read {
                    self.names_held_back
                        .texts
                        .misses_a_text_in(TextId::opened_as(before.opening));
                }
                continue;
            };
            match read {
                AlreadyRead::ABinHexFileStartsAt(_) => {}
                AlreadyRead::LinesScannedInAPart(lines) => {
                    if let Some(text) = self.names_held_back.texts.lines_of(
                        container,
                        lines,
                        &mut message,
                        &self.accounts,
                    ) {
                        self.names_held_back.texts.was_scanned(text);
                    }
                }
                AlreadyRead::TheSameMessage { before } => self
                    .names_held_back
                    .texts
                    .was_opened_before(container, before),
                AlreadyRead::APartEndsAtItsDelimiter { from, to } => {
                    self.names_held_back.texts.a_part_ends_at_its_delimiter(
                        container,
                        (from, to),
                        &mut message,
                        &self.accounts,
                    );
                }
                AlreadyRead::ContentStartsAt(at) => {
                    self.names_held_back.texts.content_starts_at(
                        container,
                        at,
                        &mut message,
                        &self.accounts,
                    );
                }
            }
        }
        self.current_mut().places_once_decoded = Some(message.places);
        for at in binhex_files_start_at {
            self.record_not_scanned(
                WhatWasNotScanned::Content(BINHEX_FILE_NOT_OPENED.what),
                BINHEX_FILE_NOT_OPENED.cause,
                Some(MayBeOpened::AsABinHexFileAt(at)),
            );
        }
    }

    fn named(&mut self, name: Name) {
        match name {
            Name::LeftOut(reached) => self.limit_event_pushed(reached),
            Name::NotScanned(left) | Name::ABinHexFileNotOpened(left) => {
                self.results.list_content_not_scanned(left);
            }
        }
    }

    fn give_the_names_never_answered(&mut self) {
        for name in self.names_held_back.never_answered() {
            self.named(name);
        }
    }

    fn top_level_steps(&mut self) -> Result<Flow, ScanFailure> {
        let length = self.current().bytes.length();
        if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Flow::Continue);
        }
        if self
            .settings
            .limits
            .largest_file
            .is_some_and(|largest| length > largest)
        {
            return self.limit_reached(Limit::LargestFile);
        }
        self.object_steps(None)
    }

    fn scan_child(
        &mut self,
        arrival: Arrival,
        given_kind: Option<ObjectKind>,
        bytes: Object<'o>,
        begins: Begins,
    ) -> Result<Child, ScanFailure> {
        if self.nested_in_a_certificate_table() {
            return Ok(Child::Aborted);
        }
        if bytes.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Child::Scanned);
        }
        if let Some(refused) = self.refused_at_the_push(bytes.length())? {
            return Ok(refused);
        }
        self.scanned_once_admitted(arrival, given_kind, bytes, begins)
    }

    fn nested_in_a_certificate_table(&mut self) -> bool {
        if !self.ledger.charges_signature_trust() {
            return false;
        }
        self.end_signature_trusts_work();
        true
    }

    fn rescanned(&mut self, kind: ObjectKind, bytes: Object<'o>) -> Result<Child, ScanFailure> {
        if self.nested_in_a_certificate_table() {
            return Ok(Child::Aborted);
        }
        if bytes.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Child::Scanned);
        }
        let admitted = if self.ledger.scan_time_spent() {
            Err(Limit::ScanTime)
        } else {
            self.admission_a_level_below(bytes.length())
        };
        if let Err(limit) = admitted {
            self.record_the_limit(limit);
            return Ok(match self.alert_the_limit(limit)? {
                Flow::Continue => Child::Refused(limit),
                Flow::Abort => Child::Aborted,
            });
        }
        let begins = Begins {
            tables_read: self.current().tables_read.clone(),
            ..Begins::default()
        };
        self.scanned_once_admitted(Arrival::Retyped, Some(kind), bytes, begins)
    }

    fn scanned_once_admitted(
        &mut self,
        arrival: Arrival,
        given_kind: Option<ObjectKind>,
        bytes: Object<'o>,
        begins: Begins,
    ) -> Result<Child, ScanFailure> {
        self.layers.push(arrival, bytes, self.ledger.work());
        self.current_mut().tables_read = begins.tables_read;
        if begins.reading_of_other_parts.is_some() {
            self.current_mut().reading_of_other_parts = begins.reading_of_other_parts;
        }
        if let Some(origin) = begins.origin {
            self.current_mut().origin = origin;
        }
        self.the_current_is(begins.text);
        let flow = self.object_steps(given_kind);
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.finish_layer_after(&flow);
        self.popped_after(flow)
    }

    fn scan_view(
        &mut self,
        matched_as: ObjectKind,
        view_of: ViewOf,
        bytes: Object<'o>,
        room: &RoomOfAModuleRun,
    ) -> Result<Child, ScanFailure> {
        if bytes.length() == 0 {
            return Ok(Child::Scanned);
        }
        if let Some(refused) = self.view_refused_at_the_push(bytes.length(), room)? {
            return Ok(refused);
        }
        let of = self.current().id;
        let hooks_the_owner_reaches = self.current().hooks_reached_as;
        self.layers
            .push(Arrival::View(view_of), bytes, self.ledger.work());
        self.current_mut().kind = Some(matched_as);
        self.current_mut().hooks_reached_as = hooks_the_owner_reaches;
        self.observer.view_pushed(self.current().id, of);
        let flow = self.pass(GroupSelection::ForKind(matched_as), GroupsHeld::default());
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.popped_after(flow)
    }

    fn scan_in_another_form(
        &mut self,
        read_as: ObjectKind,
        bytes: Object<'o>,
    ) -> Result<Child, ScanFailure> {
        if bytes.length() == 0 {
            return Ok(Child::Scanned);
        }
        let of = self.current().id;
        let hooks_the_owner_reaches = self.current().hooks_reached_as;
        self.layers
            .push(Arrival::View(ViewOf::TheObject), bytes, self.ledger.work());
        self.current_mut().kind = Some(read_as);
        self.current_mut().hooks_reached_as = hooks_the_owner_reaches;
        self.observer.view_pushed(self.current().id, of);
        let flow = self.run_those_for(
            read_as,
            self.modules.for_kind(read_as, Stage::BeforeOwnBytes),
        );
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.popped_after(flow)
    }

    fn on_the_ledger_of_what_is_matched_alone(
        &mut self,
        scanned: impl FnOnce(&mut Self) -> Result<Child, ScanFailure>,
    ) -> Result<Child, ScanFailure> {
        std::mem::swap(&mut self.ledger, &mut self.matched_alone);
        let the_scans_work = self.kept.charge_to(self.ledger.shared_work());
        let child = scanned(self);
        self.kept.charge_to(the_scans_work);
        let only_its_own_work_ended_it = self.ledger.scan_time_spent()
            && !self.ledger.asked_to_stop()
            && !self.a_first_match_was_made();
        std::mem::swap(&mut self.ledger, &mut self.matched_alone);
        Ok(match child? {
            Child::Aborted if only_its_own_work_ended_it => Child::Refused(Limit::ScanTime),
            child => child,
        })
    }

    const fn ledger_of_what_is_matched_alone(&self) -> &Ledger {
        if self.ledger.is_of_what_is_matched_alone() {
            &self.ledger
        } else {
            &self.matched_alone
        }
    }

    fn scan_alone(&mut self, kind: ObjectKind, bytes: Object<'o>) -> Result<Child, ScanFailure> {
        if bytes.length() == 0 {
            return Ok(Child::Scanned);
        }
        if let Err(limit) = self.ledger.count(bytes.length()) {
            return self
                .refused_unless(Err(limit))
                .map(|refused| refused.unwrap_or(Child::Refused(limit)));
        }
        let seen = self.as_a_signature_sees(&bytes, kind);
        if seen
            .as_ref()
            .is_some_and(|seen| self.bytes_holding_nothing.include(seen))
            && self
                .ledger
                .shared_work()
                .charge_within_the_budget(UNITS_TO_PASS_OVER)
                .is_ok()
        {
            return Ok(Child::Scanned);
        }
        let of = self.current().id;
        let hooks_the_owner_reaches = self.current().hooks_reached_as;
        self.layers
            .push(Arrival::MatchedAlone, bytes, self.ledger.work());
        self.current_mut().kind = Some(kind);
        self.current_mut().hooks_reached_as = hooks_the_owner_reaches;
        self.observer.view_pushed(self.current().id, of);
        let flow = self.pass(
            GroupSelection::ForKindPlacedFromTheStartAlone(kind),
            GroupsHeld::default(),
        );
        let flow = self.stopped_if_the_work_was_spent(flow);
        if let (Ok(Flow::Continue), Some(seen)) = (&flow, seen)
            && self.current().its_last_pass_led_to == LedTo::Nothing
        {
            self.bytes_holding_nothing.remember(seen);
        }
        self.popped_after(flow)
    }

    fn as_a_signature_sees(
        &self,
        bytes: &Object<'_>,
        kind: ObjectKind,
    ) -> Option<AsASignatureSeesThem> {
        const NEED: DigestNeed = DigestNeed {
            md5: false,
            sha1: false,
            sha256: true,
        };
        if self.observer.records_sightings() {
            return None;
        }
        let work = self.ledger.shared_work();
        work.charge_within_the_budget(UNITS_TO_LOOK_UP).ok()?;
        Some(AsASignatureSeesThem {
            sha256: digests_of(bytes, NEED, work).ok()?.sha256?,
            length: bytes.length(),
            kind,
            kinds_around: self.layers.kinds_around_a_part(),
            hooks_reached_as: self.current().hooks_reached_as,
            is_extra_content: self.content == Content::Extra,
        })
    }

    fn admission(&self, length: u64) -> Result<(), Limit> {
        self.ledger.admit(length)
    }

    fn admission_a_level_below(&self, length: u64) -> Result<(), Limit> {
        self.admission(length)
            .and_then(|()| self.ledger.admits_a_level_below(self.current().depth))
    }

    fn refused_at_the_push(&mut self, length: u64) -> Result<Option<Child>, ScanFailure> {
        self.refused_unless(self.admission_a_level_below(length))
    }

    fn view_refused_at_the_push(
        &mut self,
        length: u64,
        room: &RoomOfAModuleRun,
    ) -> Result<Option<Child>, ScanFailure> {
        let admitted = room
            .room()
            .admit(length)
            .and_then(|()| self.ledger.admits_a_level_below(self.current().depth));
        self.refused_unless(admitted)
    }

    fn refused_unless(
        &mut self,
        admitted: Result<(), Limit>,
    ) -> Result<Option<Child>, ScanFailure> {
        let Err(limit) = admitted else {
            return Ok(None);
        };
        Ok(Some(match self.limit_reached(limit)? {
            Flow::Continue => Child::Refused(limit),
            Flow::Abort => Child::Aborted,
        }))
    }

    fn layer_popped(&mut self) -> Option<Layer<'o>> {
        let popped = self.layers.pop()?;
        self.results
            .popped(popped.id, popped.trusted, self.current().id);
        Some(popped)
    }

    fn popped_after(&mut self, flow: Result<Flow, ScanFailure>) -> Result<Child, ScanFailure> {
        let popped = self.layer_popped();
        let trusted = popped.as_ref().is_some_and(|popped| popped.trusted);
        self.last_popped = match &popped {
            Some(popped) if popped.trusted || popped.own_bytes_pass.is_over() => {
                LastPopped::ScannedOrTrusted { kind: popped.kind }
            }
            Some(_) | None => LastPopped::NotScanned,
        };
        self.last_part_scanned = popped.and_then(|popped| {
            let search = (matches!(
                popped.arrival,
                Arrival::Part | Arrival::RawDataOfItsParent | Arrival::PartAnotherOpensAs(_)
            ) && popped.own_bytes_pass == OwnBytesPass::Finished)
                .then_some(popped.own_bytes_search)
                .flatten()?;
            Some(LastPart {
                searched: PartSearched {
                    search,
                    objects_found: popped.objects_its_search_found,
                },
                scanned_in_it: ScannedInAPart {
                    members: popped.members_scanned_where_they_start,
                    part: popped.bytes,
                },
            })
        });
        Ok(match flow? {
            Flow::Abort => Child::Aborted,
            Flow::Continue if trusted => Child::Trusted,
            Flow::Continue => Child::Scanned,
        })
    }

    fn found_child(
        &mut self,
        found_by: FoundBy,
        child: FoundChild<'o>,
    ) -> Result<Child, ScanFailure> {
        if self.nested_in_a_certificate_table() {
            return Ok(Child::Aborted);
        }
        match (self.content, found_by) {
            (Content::Required, FoundBy::TheReference) | (Content::Extra, _) => {
                self.scan_found_child(child)
            }
            (Content::Required, FoundBy::DebarAlone) => {
                let FoundChild {
                    arrival,
                    kind,
                    bytes,
                    held,
                    begins,
                } = child;
                self.left_waiting(FoundBeyondTheReference {
                    arrival,
                    kind,
                    bytes: WaitingBytes::Found(bytes),
                    held,
                    begins,
                    read_from: ReadFromAContainer::default(),
                    lies_in: ObjectWindows::none(),
                })
            }
        }
    }

    fn left_waiting(&mut self, found: FoundBeyondTheReference<'o>) -> Result<Child, ScanFailure> {
        let FoundBeyondTheReference {
            arrival,
            kind,
            bytes,
            held,
            begins,
            read_from,
            lies_in,
        } = found;
        if bytes.length() <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Child::Queued);
        }
        let parent = self.current().id;
        if let Some(limit) = self.no_place_in_the_queue() {
            self.left_out_of_the_queue(limit, parent);
            return Ok(Child::LeftOutOfTheQueue);
        }
        let work = self.work_beyond_the_reference();
        match self.trusted_above_without_charge_to_required_content(&work) {
            Ok(false) => {}
            Ok(true) => return Ok(Child::Queued),
            Err(failure) => {
                self.left_out_of_the_queue(extra_content_left_out_by(failure)?, parent);
                return Ok(Child::LeftOutOfTheQueue);
            }
        }
        let held_while_it_waits = match bytes {
            WaitingBytes::Found(found) => self.found_held_while_it_waits(found, &work)?,
            WaitingBytes::Produced(produced) => produced_held_while_it_waits(
                produced,
                &self.held_beyond_the_reference,
                self.settings.limits.extra_content.most_bytes_held,
                &work,
            ),
        };
        let (bytes, room) = match held_while_it_waits {
            HeldWhileItWaits::InPlace(bytes) => (bytes, None),
            HeldWhileItWaits::Held { bytes, room } => (bytes, Some(room)),
            HeldWhileItWaits::LeftOut(limit) => {
                match begins.text {
                    Some(text) => self.text_left_out_of_the_queue(limit, parent, text),
                    None => self.left_out_of_the_queue(limit, parent),
                }
                return Ok(Child::LeftOutOfTheQueue);
            }
        };
        drop(held);
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        self.waiting.push_back(WaitingObject {
            arrival,
            kind,
            bytes,
            room,
            tables_read: begins.tables_read,
            place: Rc::new(self.layers.place_of_a_child(begins.origin)),
            read_from,
            text: begins.text,
        });
        let memory = self.regenerated_reading.clone();
        self.current_mut()
            .a_part_waits_in(lies_in.as_slice(), &memory);
        self.observer.extra_content_waiting(self.waiting.len());
        Ok(Child::Queued)
    }

    fn no_place_in_the_queue(&self) -> Option<Limit> {
        if self
            .ledger
            .admits_a_level_below(self.current().depth)
            .is_err()
        {
            return Some(Limit::ExtraDepth);
        }
        let waiting = u64::try_from(self.waiting.len()).unwrap_or(u64::MAX);
        (waiting >= self.settings.limits.extra_content.most_files).then_some(Limit::ExtraFiles)
    }

    fn left_out_of_the_queue(&mut self, limit: Limit, parent: LayerId) {
        self.omission_recorded_at(limit, parent, OmittedContent::Extra);
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
    }

    fn text_left_out_of_the_queue(&mut self, limit: Limit, parent: LayerId, text: TextId) {
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        if self.is_past_recording(limit) {
            return;
        }
        let left_out = PlaceOfAName {
            text,
            place: None,
            in_what_was_made_from_it: false,
        };
        self.named_unless_held_back(
            Some(MetIn::a_text_of_a_message(left_out)),
            Name::LeftOut(LimitEvent {
                limit,
                layer: parent,
                declined_trust_only: false,
                omitted: OmittedContent::Extra,
            }),
        );
    }

    fn found_held_while_it_waits(
        &self,
        found: Object<'o>,
        work: &WorkMeter,
    ) -> Result<HeldWhileItWaits<'o>, ScanFailure> {
        let found = found.read_again_and_metered_by(work.clone());
        if found.waits_holding_only_its_place() {
            return Ok(HeldWhileItWaits::InPlace(found));
        }
        if found.is_a_whole_kept_unit() {
            return Ok(
                match room_beyond_the_reference(
                    &self.held_beyond_the_reference,
                    self.settings.limits.extra_content.most_bytes_held,
                    found.bytes_held_to_join_it(),
                ) {
                    Some(room) => HeldWhileItWaits::Held { bytes: found, room },
                    None => HeldWhileItWaits::LeftOut(Limit::ExtraSize),
                },
            );
        }
        let length = found.length();
        let Some(size) = usize::try_from(length).ok() else {
            return Ok(HeldWhileItWaits::LeftOut(Limit::ExtraSize));
        };
        let Some(room) = room_beyond_the_reference(
            &self.held_beyond_the_reference,
            self.settings.limits.extra_content.most_bytes_held,
            length,
        ) else {
            return Ok(HeldWhileItWaits::LeftOut(Limit::ExtraSize));
        };
        let mut copy = vec![0u8; size];
        match found.read_at(0, &mut copy) {
            Ok(()) => Ok(HeldWhileItWaits::Held {
                bytes: Object::held(copy, work.clone()),
                room,
            }),
            Err(error) => extra_content_left_out_by(error.into()).map(HeldWhileItWaits::LeftOut),
        }
    }

    fn trusted_above_without_charge_to_required_content(
        &mut self,
        work: &WorkMeter,
    ) -> Result<bool, ScanFailure> {
        let image = self.image;
        for layer in self.layers.each_from_the_current_up() {
            if layer.trusted {
                return Ok(true);
            }
            let length = layer.bytes.length();
            let need = whole_object_trust_digest_need(image, length);
            let known = layer
                .digests
                .joined_with(layer.digests_paid_beyond_the_reference);
            let missing = known.missing_from(need);
            if !missing.is_empty() {
                let read_apart = layer.bytes.clone().read_again_and_metered_by(work.clone());
                layer.digests_paid_beyond_the_reference = layer
                    .digests_paid_beyond_the_reference
                    .joined_with(digests_of(&read_apart, missing, work.clone())?);
            }
            let known = layer
                .digests
                .joined_with(layer.digests_paid_beyond_the_reference);
            if !need.is_empty() && whole_object_trust(image, length, &known)? == Trust::Trusted {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn scan_found_child(&mut self, child: FoundChild<'o>) -> Result<Child, ScanFailure> {
        let FoundChild {
            arrival,
            kind,
            bytes,
            held,
            begins,
        } = child;
        let scanned = self.scan_child(arrival, kind, bytes, begins);
        drop(held);
        scanned
    }

    fn object_steps(&mut self, given_kind: Option<ObjectKind>) -> Result<Flow, ScanFailure> {
        let flow = self.steps_of_the_object(given_kind)?;
        if flow == Flow::Continue && !self.current().trusted_by_its_signature {
            self.archives_inside_settled()?;
        }
        if flow == Flow::Continue {
            self.name_what_lies_beside_every_run()?;
            self.name_the_disks_laid_out_and_not_opened()?;
        }
        self.name_the_members_left_out();
        Ok(flow)
    }

    fn steps_of_the_object(&mut self, given_kind: Option<ObjectKind>) -> Result<Flow, ScanFailure> {
        let length = self.current().bytes.length();
        if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(Flow::Continue);
        }
        if self.current().arrival.is_an_object_of_its_own()
            && let Err(limit) = self.ledger.count(length)
        {
            return self.limit_reached(limit);
        }
        let (kind, first_bytes) = if let Some(kind) = given_kind {
            (kind, None)
        } else {
            let first_bytes = self.first_bytes()?;
            let kind = self.kind_of_the_object(&first_bytes)?;
            if self.ledger.scan_time_spent() {
                return self.limit_reached(Limit::ScanTime);
            }
            (kind, Some(first_bytes))
        };
        self.current_mut().kind = Some(kind);
        if self.settings.object_steps == ObjectSteps::RawOnly {
            return self.raw_only_pass();
        }
        self.current_mut().hooks_reached_as = Some(kind);
        let volume = self.note_the_disk_its_bytes_lay_out(kind)?;
        let is_the_mark_of_a_volume = kind == ObjectKind::MasterBootRecord && volume.is_some();
        if !is_the_mark_of_a_volume {
            self.note_a_kind_left_unopened(kind, first_bytes)?;
        }
        if self.content == Content::Extra
            && self.run_the_modules_its_marks_alone_ask_for()? == Flow::Abort
        {
            return Ok(Flow::Abort);
        }
        let modules = self.modules.starting_with_the_first_for(kind);
        if self.run_those_for(kind, modules.for_kind(kind, Stage::BeforeOwnBytes))? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        if self.current().trusted_by_its_signature {
            return Ok(Flow::Continue);
        }
        let OwnBytesPassed::Finished {
            matched_groups,
            mut waiting,
        } = self.own_bytes(kind)?
        else {
            return Ok(Flow::Abort);
        };
        if self.steps_after_own_bytes(kind, modules, matched_groups)? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        if self.found_at_offsets(
            waiting.passed_as,
            waiting.sought,
            &waiting.finds,
            &mut waiting.opened,
        )? == Flow::Abort
        {
            return Ok(Flow::Abort);
        }
        if self.the_formats_its_first_bytes_hide_handed_on()? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        let opened = waiting.opened.in_order();
        let flow = self.what_stands_behind_its_end_handed_on(&opened)?;
        self.note_an_installer_its_search_left(&opened)?;
        self.note_what_nothing_opened(opened)?;
        if flow == Flow::Abort || self.current().trusted_by_its_signature {
            return Ok(flow);
        }
        match self.current().found_by_its_beginning {
            FoundByItsBeginning::AsNothingElse => Ok(Flow::Continue),
            FoundByItsBeginning::PerhapsAsAnotherKind => self.read_again_beyond_the_reference(),
        }
    }

    fn read_again_beyond_the_reference(&mut self) -> Result<Flow, ScanFailure> {
        let object = self
            .current()
            .bytes
            .clone()
            .read_again_and_metered_by(self.work_beyond_the_reference());
        let found = self
            .modules
            .found_by_its_beginning_beyond_the_reference(self.current_kind(), &object);
        let found = match (self.content, found) {
            (_, Ok(found)) => found,
            (Content::Required, Err(ModuleError::Input(error))) => {
                let limit = extra_content_left_out_by(ScanFailure::Input(error))?;
                let parent = self.current().id;
                self.left_out_of_the_queue(limit, parent);
                None
            }
            (Content::Required | Content::Extra, Err(error)) => return self.module_stopped(error),
        };
        let Some((found, bytes)) =
            found.and_then(|found| Some((found, object.onward_from(found.starts_at)?)))
        else {
            return Ok(Flow::Continue);
        };
        match self.content {
            Content::Required => {
                let bytes = WaitingBytes::Found(bytes);
                self.left_waiting(FoundBeyondTheReference {
                    arrival: Arrival::ReadAgain,
                    kind: Some(found.kind),
                    bytes,
                    held: None,
                    begins: Begins::default(),
                    read_from: ReadFromAContainer::default(),
                    lies_in: ObjectWindows::none(),
                })?;
                Ok(Flow::Continue)
            }
            Content::Extra => {
                let of = self.current().id;
                self.layers.push_read_again(bytes, self.ledger.work());
                self.opened_as_what_it_is_read_again_as(found.kind, of)
            }
        }
    }

    fn opened_as_what_it_is_read_again_as(
        &mut self,
        kind: ObjectKind,
        of: LayerId,
    ) -> Result<Flow, ScanFailure> {
        self.current_mut().kind = Some(kind);
        self.observer.view_pushed(self.current().id, of);
        let flow = match self.switch_leaving_unopened(kind) {
            Ok(None) => {
                self.run_those_for(kind, self.modules.for_kind(kind, Stage::BeforeOwnBytes))
            }
            Ok(Some(_)) => self.named_if_it_would_be_opened_as(kind),
            Err(failure) => Err(failure),
        };
        let flow = self.stopped_if_the_work_was_spent(flow);
        Ok(match self.popped_after(flow)? {
            Child::Aborted => Flow::Abort,
            Child::Scanned
            | Child::Trusted
            | Child::Refused(_)
            | Child::Queued
            | Child::LeftOutOfTheQueue
            | Child::FailedOnItsOwn => Flow::Continue,
        })
    }

    fn asks_for_what_the_reference_passes_over(&self) -> bool {
        self.scanned_for
            .content_the_reference_passes_over_is_scanned()
            && !self.ledger.charges_signature_trust()
            && !self.current().trusted_by_its_signature
    }

    fn the_formats_its_first_bytes_hide_handed_on(&mut self) -> Result<Flow, ScanFailure> {
        if !self.asks_for_what_the_reference_passes_over()
            || self.current().arrival == Arrival::Embedded(Embedding::TheObjectAsAnotherFormat)
        {
            return Ok(Flow::Continue);
        }
        for (kinds, kind_shown_in) in formats_marked_away_from_the_first_byte() {
            let current = self.current();
            let was_opened = current
                .hooks_reached_as
                .iter()
                .chain(&current.kind)
                .chain(&current.opened_at_a_mark_as)
                .any(|opened| kinds.contains(opened));
            if was_opened {
                continue;
            }
            let parent = current.id;
            let bytes = current.bytes.clone();
            let kind = match kind_shown_in(&bytes) {
                Ok(Some(kind)) => kind,
                Ok(None) => continue,
                Err(failure) => {
                    let limit = extra_content_left_out_by(failure.into())?;
                    self.left_out_of_the_queue(limit, parent);
                    continue;
                }
            };
            let whole = FoundChild {
                kind: Some(kind),
                ..handed_on_by_debar_alone(bytes, Embedding::TheObjectAsAnotherFormat)
            };
            if self.handed_on_by_debar_alone(whole)? == Flow::Abort {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn handed_on_by_debar_alone(&mut self, child: FoundChild<'o>) -> Result<Flow, ScanFailure> {
        Ok(match self.found_child(FoundBy::DebarAlone, child)? {
            Child::Aborted => Flow::Abort,
            Child::Scanned
            | Child::Trusted
            | Child::Refused(_)
            | Child::Queued
            | Child::LeftOutOfTheQueue
            | Child::FailedOnItsOwn => Flow::Continue,
        })
    }

    fn named_if_it_would_be_opened_as(&mut self, kind: ObjectKind) -> Result<Flow, ScanFailure> {
        if !self.content_left_unscanned_matters() {
            return Ok(Flow::Continue);
        }
        for module in self.modules.for_kind(kind, Stage::BeforeOwnBytes) {
            let room = self.ledger.room_of_a_module_run();
            let object = self.current().bytes.clone();
            let context = self.module_context(None, None, &room)?;
            let mut parts = match self.module_opened(module, object, context)? {
                Stepped::On(parts) => parts,
                Stepped::Ended(flow) => return Ok(flow),
            };
            loop {
                let output = match self.next_module_output(&mut *parts, None, None, &room)? {
                    Stepped::On(output) => output,
                    Stepped::Ended(flow) => return Ok(flow),
                };
                if self.added_scan_time_spent() {
                    return self.added_scan_time_named_beside(output);
                }
                match output {
                    Ok(Some(ModuleOutput::Part(_))) => {
                        self.found_kind_a_switch_leaves_unopened(kind)?;
                        return Ok(Flow::Continue);
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(error) => return self.module_stopped(error),
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn what_stands_behind_its_end_handed_on(
        &mut self,
        opened: &OpenedInOrder,
    ) -> Result<Flow, ScanFailure> {
        if !self.asks_for_what_the_reference_passes_over() {
            return Ok(Flow::Continue);
        }
        let kind = self.current_kind();
        let Some(ends_of_the_first) = ends_told_by_the_format_of(kind) else {
            return Ok(Flow::Continue);
        };
        if !self.modules.claim(kind) || self.switch_leaving_unopened(kind)?.is_some() {
            return Ok(Flow::Continue);
        }
        let parent = self.current().id;
        let work = self.work_beyond_the_reference();
        let bytes = self.current().bytes.clone();
        let memory = BoundedMemory::sharing(
            &self.held_beyond_the_reference,
            self.settings.limits.extra_content.most_bytes_held,
        );
        let recognised = Recognised {
            image: self.image,
            modules: self.modules,
            matching: &self.settings.limits.matching,
            memory: &memory,
            work: &work,
        };
        let windows = match recognised.behind_the_ends_of(kind, ends_of_the_first, &bytes, opened) {
            Ok(windows) => windows,
            Err(failure) => {
                self.left_out_of_the_queue(extra_content_left_out_by(failure)?, parent);
                return Ok(Flow::Continue);
            }
        };
        let found_at = self.where_a_search_still_running_found_the_current();
        let mut left_to_the_search_around = Vec::new();
        let holds_an_installer = if self.content_left_unscanned_matters() {
            let read_apart = bytes.read_again_and_metered_by(work.clone());
            recognised.a_program_holds_an_unopened_installer(&read_apart, &windows, |starts_at| {
                if opened.end_of_the_one_opened_at(starts_at).is_some() {
                    return true;
                }
                let Some(found_at) = found_at else {
                    return false;
                };
                let has_room = left_to_the_search_around.len() < MOST_INSTALLERS_LEFT_TO_A_SEARCH;
                if has_room {
                    left_to_the_search_around.push(found_at.saturating_add(starts_at));
                }
                has_room
            })
        } else {
            Ok(false)
        };
        match holds_an_installer {
            Ok(false) => {}
            Ok(true) => self.note_an_unopened_kind(ObjectKind::NullsoftInstaller)?,
            Err(failure) => {
                self.left_out_of_the_queue(extra_content_left_out_by(failure)?, parent);
            }
        }
        self.leave_installers_to_the_search_around(&left_to_the_search_around)?;
        for window in windows {
            let Some(bytes) = self.current().bytes.window(window.offset, window.length) else {
                continue;
            };
            let behind = handed_on_by_debar_alone(bytes, Embedding::WhatStandsBehindAnEnd);
            if self.handed_on_by_debar_alone(behind)? == Flow::Abort {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn leave_installers_to_the_search_around(&mut self, starts: &[u64]) -> Result<(), ScanFailure> {
        let memory = self.regenerated_reading.clone();
        let Some(around) = self.layers.each_from_the_current_up().nth(1) else {
            return Ok(());
        };
        let answers_for = &mut around.installers_its_search_answers_for;
        let each_has_room = starts
            .iter()
            .all(|starts_at| answers_for.note(*starts_at, (), &memory));
        if each_has_room {
            return Ok(());
        }
        self.note_an_unopened_kind(ObjectKind::NullsoftInstaller)
    }

    fn where_a_search_still_running_found_the_current(&self) -> Option<u64> {
        let current = self.current();
        let is_scanned_while_the_search_waits =
            self.content == Content::Required && matches!(current.arrival, Arrival::Embedded(_));
        if !is_scanned_while_the_search_waits {
            return None;
        }
        let ahead = current.bytes.bytes_ahead_where_it_was_found()?;
        Some(ahead.length())
    }

    fn note_an_installer_its_search_left(
        &mut self,
        opened: &OpenedInOrder,
    ) -> Result<(), ScanFailure> {
        let answers_for = std::mem::take(&mut self.current_mut().installers_its_search_answers_for);
        let is_opened = |starts_at| opened.end_of_the_one_opened_at(starts_at).is_some();
        if answers_for.offsets().all(is_opened) {
            return Ok(());
        }
        self.note_an_unopened_kind(ObjectKind::NullsoftInstaller)
    }

    fn archives_inside_settled(&mut self) -> Result<(), ScanFailure> {
        let unread_is_scanned = self
            .scanned_for
            .content_the_reference_passes_over_is_scanned();
        let named = self.content_left_unscanned_matters();
        if !self.may_hold_archives_to_settle() || self.ledger.charges_signature_trust() {
            return Ok(());
        }
        if !named && self.scanned_for.unproved_extra_content() == UnprovedExtraContent::LeftOut {
            return Ok(());
        }
        let opened_at = self
            .current()
            .objects_its_search_opened_as(FOUND_AS_ONE_MEMBER);
        let left_out_by_name_at = self.current().members_left_out_by_name_at();
        let apart = self.accounts.read_apart(&self.current().bytes);
        let modules = self.modules;
        let most_files = usize::try_from(self.settings.limits.extra_content.most_files)
            .unwrap_or(usize::MAX)
            .max(1);
        let mut not_read = MembersNotRead::within(&self.regenerated_reading, most_files);
        let memory = BoundedMemory::sharing(
            &self.held_beyond_the_reference,
            self.settings.limits.extra_content.most_bytes_held,
        );
        let in_no_member = Cell::new(Ok(None));
        let scan = RefCell::new(&mut *self);
        let settled = modules.archives_inside_settled(
            &apart,
            &MembersReadInside {
                opened_at: &opened_at,
                left_out_by_name_at: &left_out_by_name_at,
                scanned_apart_around: &|record| {
                    let mut scan = scan.borrow_mut();
                    scan.current()
                        .the_part_waiting_around(record)
                        .or_else(|| scan.the_part_searched_around(FOUND_AS_ONE_MEMBER, record))
                },
                bytes_in_no_member: JudgedBytesInNoMember {
                    memory: &memory,
                    each: &|window| match what_is_in(&apart, window) {
                        Ok(Gap::Padding) => AfterTheWindow::GoOn,
                        Ok(Gap::Content) => {
                            in_no_member.set(Ok(Some(BYTES_IN_USE)));
                            AfterTheWindow::Stop
                        }
                        Err(failure) => {
                            in_no_member.set(Err(failure));
                            AfterTheWindow::Stop
                        }
                    },
                    not_learned: &|| in_no_member.set(Ok(Some(ACCOUNT_NOT_CHECKED))),
                },
            },
            &mut |member| not_read.add(member),
        );
        if named {
            self.name_what_the_account_shows(in_no_member.into_inner())?;
        }
        self.name_what_settling_shows(settled, named)?;
        if !unread_is_scanned {
            if not_read.one_holds_something {
                self.damage_named_where_it_matters();
            }
            return Ok(());
        }
        self.listed_members_scanned(not_read)
    }

    fn listed_members_scanned(&mut self, mut members: MembersNotRead) -> Result<(), ScanFailure> {
        if members.more_were_listed {
            let parent = self.current().id;
            self.left_out_of_the_queue(Limit::ExtraFiles, parent);
        }
        if members.some_found_no_room {
            let parent = self.current().id;
            self.left_out_of_the_queue(Limit::RegeneratedReadingMemory, parent);
        }
        members.starts_at.sort_unstable();
        self.current_mut()
            .members_left_out
            .retain(|(starts_at, _)| {
                members
                    .starts_at
                    .as_slice()
                    .binary_search(starts_at)
                    .is_err()
            });
        for member in members.listed.into_items() {
            self.listed_member_scanned(member)?;
        }
        Ok(())
    }

    fn name_what_settling_shows(
        &mut self,
        settled: Result<Settled, ModuleError>,
        named: bool,
    ) -> Result<(), ScanFailure> {
        match settled {
            Ok(Settled::EveryListedMemberIsAccountedFor) => {}
            Ok(
                Settled::Contradicted { .. }
                | Settled::BytesAreListedTwice { .. }
                | Settled::SomeReadingIsLeftOut { .. }
                | Settled::ItsFirstHeaderMayBePassedOver { .. },
            )
            | Err(ModuleError::Damaged { .. } | ModuleError::Store(StoreError::Refused(_))) => {
                self.damage_named_where_it_matters();
            }
            Err(ModuleError::Input(InputError::WorkSpent)) => {
                if named {
                    self.record_left_unscanned(ACCOUNT_NOT_CHECKED);
                }
            }
            Err(ModuleError::Input(failure)) => return Err(failure.into()),
            Err(ModuleError::Store(StoreError::Fault(fault))) => {
                return Err(ScanFailure::Store(fault));
            }
        }
        Ok(())
    }

    fn may_hold_archives_to_settle(&self) -> bool {
        let current = self.current();
        let its_own_module_settles_them = current.kind.is_some_and(|kind| {
            self.modules
                .claiming(FOUND_AS_ONE_MEMBER)
                .any(|module| module.kinds().contains(&kind))
        });
        current.arrival.brings_bytes_no_other_layer_searches()
            && !its_own_module_settles_them
            && (current.holds_the_mark_ending_archives != Some(false)
                || current.its_search_opened_any_as(FOUND_AS_ONE_MEMBER))
    }

    fn damage_named_where_it_matters(&mut self) {
        if self.content_left_unscanned_matters() {
            self.limit_reached_silently(Limit::DamagedStructure);
        }
    }

    fn listed_member_scanned(&mut self, member: ListedMember) -> Result<Flow, ScanFailure> {
        if member.holds_nothing() {
            return Ok(Flow::Continue);
        }
        let Some(from) = self.current().bytes.onward_from(member.starts_at) else {
            return Ok(Flow::Continue);
        };
        let (mut bytes, _) = checked_extent(from, member.length);
        bytes.note_the_object_it_was_found_in(&self.current().bytes);
        let child = FoundChild {
            arrival: Arrival::Embedded(Embedding::MemberToldOfByItsListing(member.told)),
            kind: Some(FOUND_AS_ONE_MEMBER),
            bytes,
            held: None,
            begins: Begins::default(),
        };
        Ok(flow_after_a_part(
            self.found_child(FoundBy::DebarAlone, child)?,
        ))
    }

    fn name_the_members_left_out(&mut self) {
        for (_, left_out) in std::mem::take(&mut self.current_mut().members_left_out) {
            self.name_what_was_left_out(left_out);
        }
    }

    fn steps_after_own_bytes(
        &mut self,
        kind: ObjectKind,
        modules: FormatModules<'r>,
        matched_groups: GroupsHeld,
    ) -> Result<Flow, ScanFailure> {
        if self.current().trusted_by_its_signature {
            return Ok(Flow::Continue);
        }
        self.record_triggerless_hooks_left_unrun();
        if self.extra_pass(kind, matched_groups)? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        if self.run_those_for(kind, modules.for_kind(kind, Stage::AfterOwnBytes))? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        for hook in HOOK_POINTS_AFTER_AN_OBJECT {
            if self.hook_point_reached(&PointReached::OfAnExecutable {
                kind: hook,
                executable: None,
            })? == HookPassed::ScanEnded
            {
                return Ok(Flow::Abort);
            }
        }
        match self.content {
            Content::Required => self.run_the_modules_its_marks_alone_ask_for(),
            Content::Extra => Ok(Flow::Continue),
        }
    }

    fn raw_only_pass(&mut self) -> Result<Flow, ScanFailure> {
        self.pass(
            GroupSelection::ForKind(ObjectKind::Untyped),
            GroupsHeld::default(),
        )
    }

    fn run_those_for(
        &mut self,
        kind: ObjectKind,
        modules: impl Iterator<Item = &'r dyn FormatModule>,
    ) -> Result<Flow, ScanFailure> {
        if self.switch_leaving_unopened(kind)?.is_some() {
            return Ok(Flow::Continue);
        }
        self.run_those(modules)
    }

    fn run_those(
        &mut self,
        modules: impl Iterator<Item = &'r dyn FormatModule>,
    ) -> Result<Flow, ScanFailure> {
        for module in modules {
            let run_for = if self.module_runs(module)? {
                ModuleRunFor::Scanning
            } else {
                self.note_what_a_switched_off_module_leaves_unopened(module)?;
                ModuleRunFor::SignatureTrustAlone
            };
            if self.run_module(module, run_for)? == Flow::Abort {
                return Ok(Flow::Abort);
            }
            if self.current().trusted_by_its_signature {
                break;
            }
        }
        Ok(Flow::Continue)
    }

    fn run_the_modules_its_marks_alone_ask_for(&mut self) -> Result<Flow, ScanFailure> {
        if !self
            .scanned_for
            .content_the_reference_passes_over_is_scanned()
        {
            return Ok(Flow::Continue);
        }
        for marked in self.modules.opened_by_a_mark_alone() {
            let module: &dyn FormatModule = marked;
            if self.current().trusted_by_its_signature {
                break;
            }
            if marked.is_marked(&self.current().bytes)?
                && self.run_those(std::iter::once(module))? == Flow::Abort
            {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn run_module(
        &mut self,
        module: &'r dyn FormatModule,
        run_for: ModuleRunFor,
    ) -> Result<Flow, ScanFailure> {
        if self.ledger.charges_signature_trust() {
            return self.module_run(module, run_for);
        }
        let declined_around_this_run =
            std::mem::replace(&mut self.signature_trust_declined_in_this_run, false);
        let flow = self.module_run(module, run_for);
        self.signature_trust_declined_in_this_run = declined_around_this_run;
        flow
    }

    fn module_run(
        &mut self,
        module: &'r dyn FormatModule,
        run_for: ModuleRunFor,
    ) -> Result<Flow, ScanFailure> {
        match run_for {
            ModuleRunFor::Scanning => self.module_scanned(module),
            ModuleRunFor::SignatureTrustAlone => self.listed_and_judged_for_trust_alone(module),
        }
    }

    fn module_scanned(&mut self, module: &'r dyn FormatModule) -> Result<Flow, ScanFailure> {
        let room = self.ledger.room_of_a_module_run();
        let trust = self.trust_the_module_judges(module)?;
        let object = self.current().bytes.clone();
        self.uncounted_outputs()
            .allow_for_an_object_of(object.length());
        let trust_work = trust.as_ref().map(|trust| trust.work.clone());
        self.start_an_account_of_the_current(module);
        if MAIL_MESSAGE_KINDS.contains(&self.current_kind()) {
            self.find_whether_names_of_mail_parts_are_tested()?;
            if self.current().within.nearest().is_some() {
                self.text_of_the_current();
            }
        }
        let context = self.module_context(None, trust.as_ref(), &room)?;
        let opened = self.module_opened(module, object, context);
        self.stop_seen_by_trust_carried_to_the_scan(trust_work.as_ref());
        let mut parts = match opened? {
            Stepped::On(parts) => parts,
            Stepped::Ended(flow) => return Ok(flow),
        };
        let mut run = ModuleRun {
            last_part: None,
            blocked: BlockedCertificates::default(),
            trust,
            handed_on: None,
            origin_of_its_parts: module.origin_of_its_parts(),
        };
        loop {
            let handled = self.module_output_handled(&mut *parts, &mut run, &room);
            let handled = self.gone_on_with_what_was_set_aside(handled, &mut run, &room);
            self.stop_seen_by_trust_carried_to_the_scan(trust_work.as_ref());
            if let Stepped::Ended(flow) = handled? {
                drop(parts);
                if flow == Flow::Continue {
                    self.close_the_account_with(module)?;
                }
                if let Some(places) = run.handed_on {
                    self.current_mut().bytes.note_a_run_that_handed_on(places);
                }
                return Ok(flow);
            }
        }
    }

    fn gone_on_with_what_was_set_aside(
        &self,
        handled: Result<Stepped<()>, ScanFailure>,
        run: &mut ModuleRun,
        room: &RoomOfAModuleRun,
    ) -> Result<Stepped<()>, ScanFailure> {
        let ended = matches!(handled, Ok(Stepped::Ended(Flow::Abort)));
        if ended && room.only_what_is_set_aside_is_left() && !self.a_first_match_was_made() {
            run.last_part = Some(PartOutcome::StoppedByWhatIsSetAside);
            return Ok(Stepped::On(()));
        }
        handled
    }

    fn added_scan_time_named_beside(
        &mut self,
        pulled: Result<Option<ModuleOutput<'o>>, ModuleError>,
    ) -> Result<Flow, ScanFailure> {
        let flow = self.limit_reached(Limit::ScanTime)?;
        self.error_kept_beside(pulled, flow)
    }

    fn error_kept_beside<T>(
        &mut self,
        returned: Result<T, ModuleError>,
        flow: Flow,
    ) -> Result<Flow, ScanFailure> {
        let Err(error) = returned else {
            return Ok(flow);
        };
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return Ok(flow);
        }
        match error {
            ModuleError::Input(InputError::WorkSpent) => Ok(flow),
            error => self.module_stopped(error).map(|_| flow),
        }
    }

    fn added_scan_time_spent(&self) -> bool {
        self.content == Content::Extra && self.ledger.scan_time_spent()
    }

    fn stop_seen_by_trust_carried_to_the_scan(&mut self, trust_work: Option<&WorkMeter>) {
        if let Some(trust_work) = trust_work {
            self.ledger.work().stopped_as(trust_work);
        }
    }

    fn module_opened(
        &mut self,
        module: &'r dyn FormatModule,
        object: Object<'o>,
        mut context: ModuleContext,
    ) -> Result<Stepped<Box<dyn PartSource<'o> + 'o>>, ScanFailure> {
        let opened =
            match self.returned_before_its_refusals(module.open(object, &mut context), context)? {
                Stepped::On(opened) => opened,
                Stepped::Ended(flow) => return Ok(Stepped::Ended(flow)),
            };
        match opened {
            Ok(parts) => {
                if self.current_kind() == ObjectKind::BinHex
                    && let Some(text) = self.current().within.the_text()
                {
                    self.names_held_back
                        .texts
                        .was_opened_as_a_binhex_file(text, &self.accounts);
                }
                Ok(Stepped::On(parts))
            }
            Err(error) => Ok(Stepped::Ended(self.module_stopped(error)?)),
        }
    }

    fn module_output_handled(
        &mut self,
        parts: &mut dyn PartSource<'o>,
        run: &mut ModuleRun,
        room: &RoomOfAModuleRun,
    ) -> Result<Stepped<()>, ScanFailure> {
        let output =
            match self.next_module_output(parts, run.last_part, run.trust.as_ref(), room)? {
                Stepped::On(output) => output,
                Stepped::Ended(flow) => return Ok(Stepped::Ended(flow)),
            };
        if self.added_scan_time_spent() {
            return self
                .added_scan_time_named_beside(output)
                .map(Stepped::Ended);
        }
        if let Ok(Some(output)) = &output {
            if self.content_output_refused(output) {
                return self.limit_reached(Limit::ScanTime).map(Stepped::Ended);
            }
            self.count_uncounted(output)?;
        }
        let flow = match output {
            Ok(None) => return Ok(Stepped::Ended(Flow::Continue)),
            Err(error) => return Ok(Stepped::Ended(self.module_stopped(error)?)),
            Ok(Some(ModuleOutput::Part(part))) => {
                flow_after_a_part(self.part_of_a_module_scanned(part, run, room)?)
            }
            Ok(Some(ModuleOutput::Settling { owed, settlement })) => match settlement {
                Settlement::Part(part) => {
                    let speaks_for_its_place = part.is_read_as_any_other_reading_of_its_place();
                    let child = self.part_of_a_module_scanned(part, run, room)?;
                    if child.is_scanned_or_answered_for_by_the_queue()
                        && let Some(place) = owed.settled_by_a_part_the_scan_took()
                        && speaks_for_its_place
                        && let Some(taken) = child.taken_by_the_scan()
                    {
                        run.handed_on
                            .get_or_insert_with(|| {
                                PlacesHandedOn::within(&self.regenerated_reading)
                            })
                            .note(place, taken, self.ledger.work());
                    }
                    flow_after_a_part(child)
                }
                Settlement::Fact(fact) => {
                    if left_unscanned_by(fact).is_some() {
                        owed.settled_by_the_scan();
                    }
                    self.module_fact(fact)?
                }
            },
            Ok(Some(ModuleOutput::Entry(entry))) => {
                self.container_entry(self.current_kind(), &entry)?
            }
            Ok(Some(ModuleOutput::Fact(fact))) => self.module_fact(fact)?,
            Ok(Some(ModuleOutput::SwitchedOff(unopened))) => {
                self.note_content_a_switch_leaves_unopened(unopened);
                Flow::Continue
            }
            Ok(Some(ModuleOutput::ListedMember(member))) => self.listed_member_scanned(member)?,
            Ok(Some(ModuleOutput::HookPoint { kind, executable })) => {
                run.goes_on_past(self.hook_point_reached(&PointReached::OfAnExecutable {
                    kind,
                    executable: Some(&executable),
                })?)
            }
            Ok(Some(ModuleOutput::DocumentHookPoint { reached, document })) => {
                self.document_hook_point_reached(run, &reached, &*document)?
            }
            Ok(Some(ModuleOutput::MemberHandedOnFrom { starts_at })) => {
                self.note_a_member_scanned_where_it_starts(starts_at);
                Flow::Continue
            }
            Ok(Some(ModuleOutput::ExecutableSections(sections))) => {
                self.executable_sections(&sections)?
            }
            Ok(Some(ModuleOutput::ExecutableImports(imports))) => {
                self.executable_imports(&imports)?
            }
            Ok(Some(ModuleOutput::TextReadAsAPage(text))) => self.text_in_mail(text, run, room)?,
            Ok(Some(ModuleOutput::Links(links))) => self.links_checked(links)?,
            Ok(Some(ModuleOutput::EmbeddedCertificate(certificate))) => {
                run.blocked.saw(self.blocking_rules()?, &certificate);
                Flow::Continue
            }
            Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead { trust_judgement })) => {
                self.every_embedded_certificate_read(run, trust_judgement)?
            }
            Ok(Some(ModuleOutput::EmbeddedCertificatesUnreadable { at })) => {
                self.record_fact(Fact::BrokenStructure { at });
                Flow::Continue
            }
        };
        Ok(match flow {
            Flow::Abort => Stepped::Ended(Flow::Abort),
            Flow::Continue if self.current().trusted_by_its_signature => {
                Stepped::Ended(Flow::Continue)
            }
            Flow::Continue => Stepped::On(()),
        })
    }

    fn document_hook_point_reached(
        &mut self,
        run: &mut ModuleRun,
        reached: &DocumentPointReached,
        document: &dyn DocumentAtAHookPoint,
    ) -> Result<Flow, ScanFailure> {
        let extracted = match reached {
            DocumentPointReached::AnObjectIsExtracted(extracted) => {
                if !matches!(
                    run.last_part,
                    Some(PartOutcome::Scanned | PartOutcome::TrustedWithItsObject)
                ) {
                    return Ok(Flow::Continue);
                }
                Some(self.object_extracted(extracted)?)
            }
            DocumentPointReached::BeforeItsObjectsAreFound
            | DocumentPointReached::ItsObjectsAreFound
            | DocumentPointReached::ItsExtractionEnded => None,
        };
        if self.current().work_at_its_document_points
            == WorkAtDocumentPoints::NoProgramWaitingCanDoAny
        {
            return Ok(run.goes_on_past(HookPassed::On));
        }
        let point = PointReached::OfADocument {
            point: DocumentHookPoint {
                phase: reached.phase(),
                document,
            },
            extracted: extracted.as_ref(),
        };
        let done_before = self.ledger.program_work_spent();
        let flow = run.goes_on_past(self.hook_point_reached(&point)?);
        if self.ledger.program_work_spent() == done_before {
            self.current_mut().work_at_its_document_points =
                WorkAtDocumentPoints::NoProgramWaitingCanDoAny;
        }
        Ok(flow)
    }

    fn object_extracted(&self, extracted: &ObjectExtracted) -> Result<Object<'o>, ScanFailure> {
        match extracted {
            ObjectExtracted::WhereItLies { offset, length } => {
                self.window_of_the_current(*offset, *length)
            }
            ObjectExtracted::Kept(kept) => {
                Ok(Object::kept(Rc::clone(kept), self.ledger.shared_work()))
            }
        }
    }

    fn text_in_mail(
        &mut self,
        text: Vec<u8>,
        run: &mut ModuleRun,
        room: &RoomOfAModuleRun,
    ) -> Result<Flow, ScanFailure> {
        let last_part_of_the_message = run.last_part;
        let mut text = TextInMail::unread(text);
        let ended = loop {
            if let Stepped::Ended(flow) = self.module_output_handled(&mut text, run, room)? {
                break flow;
            }
        };
        run.last_part = last_part_of_the_message;
        Ok(ended)
    }

    fn texts_in_mail(&self) -> Result<TextsInMail, ScanFailure> {
        if self.feature_switched_off(EngineFeature::PhishingEngine)? {
            return Ok(TextsInMail::NotReadAsPages);
        }
        Ok(TextsInMail::ReadAsPagesFor(
            if self.image.monitors_addresses()? {
                SoughtInAText::StyleImagesAndLinks
            } else {
                SoughtInAText::StyleImages
            },
        ))
    }

    fn part_of_a_module_scanned(
        &mut self,
        part: Part<'o>,
        run: &mut ModuleRun,
        room: &RoomOfAModuleRun,
    ) -> Result<Child, ScanFailure> {
        let child = if matches!(
            part.role,
            PartRole::Child { .. }
                | PartRole::RawDataOfTheObject
                | PartRole::OwnBytesOnlyBeyondTheReference
                | PartRole::ChildAnotherPartOpensAs { .. }
                | PartRole::ReadingOfOtherParts { .. }
                | PartRole::NormalisedChild
                | PartRole::MatchedAlone { .. }
        ) && self.nested_in_a_certificate_table()
        {
            Child::Aborted
        } else {
            self.part_scanned_or_contained(part, run.origin_of_its_parts, room)?
        };
        run.last_part = child.of_part_in(self.current());
        if !child.is_scanned_or_answered_for_by_the_queue() {
            self.the_module_named_what_it_left_out();
        }
        Ok(child)
    }

    fn content_output_refused(&mut self, output: &ModuleOutput<'o>) -> bool {
        match output {
            ModuleOutput::Part(part)
            | ModuleOutput::Settling {
                settlement: Settlement::Part(part),
                ..
            } if self.waits_as_extra_content(part) => {
                self.extra_work
                    .meter()
                    .charge_setup(SetupWork::ContentOutput);
                false
            }
            ModuleOutput::Part(part)
            | ModuleOutput::Settling {
                settlement: Settlement::Part(part),
                ..
            } if matches!(part.role, PartRole::MatchedAlone { .. }) => {
                self.ledger_of_what_is_matched_alone()
                    .shared_work()
                    .charge_setup(SetupWork::ContentOutput);
                false
            }
            ModuleOutput::Part(_)
            | ModuleOutput::Entry(_)
            | ModuleOutput::Fact(_)
            | ModuleOutput::Settling { .. }
            | ModuleOutput::TextReadAsAPage(_)
            | ModuleOutput::Links(_)
            | ModuleOutput::EmbeddedCertificate(_) => self
                .ledger
                .work()
                .charge_setup_within_the_budget(SetupWork::ContentOutput)
                .is_err(),
            ModuleOutput::SwitchedOff(_)
            | ModuleOutput::ExecutableSections(_)
            | ModuleOutput::ExecutableImports(_)
            | ModuleOutput::EveryEmbeddedCertificateRead { .. }
            | ModuleOutput::EmbeddedCertificatesUnreadable { .. }
            | ModuleOutput::ListedMember(_)
            | ModuleOutput::HookPoint { .. }
            | ModuleOutput::DocumentHookPoint { .. }
            | ModuleOutput::MemberHandedOnFrom { .. } => false,
        }
    }

    fn work_of_content_found_by(&self, found_by: FoundBy) -> WorkMeter {
        match (self.content, found_by) {
            (Content::Required, FoundBy::DebarAlone) => self.extra_work.meter(),
            (Content::Required, FoundBy::TheReference) | (Content::Extra, _) => {
                self.ledger.shared_work()
            }
        }
    }

    fn waits_as_extra_content(&self, part: &Part<'o>) -> bool {
        self.content == Content::Required
            && !self.ledger.charges_signature_trust()
            && matches!(
                part.role,
                PartRole::Child {
                    found_by: FoundBy::DebarAlone,
                    ..
                } | PartRole::OwnBytesOnlyBeyondTheReference
            )
    }

    fn every_embedded_certificate_read(
        &mut self,
        run: &mut ModuleRun,
        trust_judgement: Option<Box<dyn TrustJudgement<'o> + 'o>>,
    ) -> Result<Flow, ScanFailure> {
        let none_blocked = run.blocked.is_empty();
        let trust = run.trust.take();
        if self.certificates_blocked(std::mem::take(&mut run.blocked))? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        match (trust, trust_judgement) {
            (Some(trust), Some(judgement))
                if none_blocked && self.signature_trust_still_offered() =>
            {
                self.signature_trust_judged_on_its_ledger(&trust, judgement)
            }
            (Some(_) | None, Some(_) | None) => Ok(Flow::Continue),
        }
    }

    fn signature_trust_judged_on_its_ledger(
        &mut self,
        trust: &Rc<SignatureTrust>,
        judgement: Box<dyn TrustJudgement<'o> + 'o>,
    ) -> Result<Flow, ScanFailure> {
        self.trusts_own_step(trust, |scan| {
            let room = scan.ledger.room_of_a_module_run();
            scan.signature_trust_judged(trust, judgement, &room)
        })
    }

    fn listed_and_judged_for_trust_alone(
        &mut self,
        module: &'r dyn FormatModule,
    ) -> Result<Flow, ScanFailure> {
        let Some(trust) = self.trust_judged_alone_by(module)? else {
            return Ok(Flow::Continue);
        };
        let object = self.current().bytes.read_again_on(trust.work.clone());
        let outputs = self.uncounted_outputs();
        let listings_allowed = outputs
            .allowed
            .saturating_sub(outputs.counted)
            .saturating_add(object.length());
        self.trusts_own_step(&trust, |scan| {
            let room = scan.ledger.room_of_a_module_run();
            let mut context = scan.module_context(None, Some(&trust), &room)?;
            let opened = module.open(object, &mut context);
            let Some(mut parts) = scan.trusts_own_pull(opened, context)? else {
                return Ok(Flow::Continue);
            };
            for slots_left in (0..=listings_allowed).rev() {
                let mut context = scan.module_context(None, Some(&trust), &room)?;
                let pulled = parts.next(&mut context);
                let Some(Some(output)) = scan.trusts_own_pull(pulled, context)? else {
                    break;
                };
                if slots_left == 0 {
                    break;
                }
                if scan.content_output_refused(&output) {
                    scan.limit_reached(Limit::ScanTime)?;
                    break;
                }
                match output {
                    ModuleOutput::EmbeddedCertificate(_) => {}
                    ModuleOutput::EveryEmbeddedCertificateRead {
                        trust_judgement: Some(judgement),
                    } => return scan.signature_trust_judged(&trust, judgement, &room),
                    ModuleOutput::EveryEmbeddedCertificateRead {
                        trust_judgement: None,
                    }
                    | ModuleOutput::EmbeddedCertificatesUnreadable { .. }
                    | ModuleOutput::Part(_)
                    | ModuleOutput::Entry(_)
                    | ModuleOutput::Fact(_)
                    | ModuleOutput::Settling { .. }
                    | ModuleOutput::SwitchedOff(_)
                    | ModuleOutput::ExecutableSections(_)
                    | ModuleOutput::ExecutableImports(_)
                    | ModuleOutput::HookPoint { .. }
                    | ModuleOutput::DocumentHookPoint { .. }
                    | ModuleOutput::TextReadAsAPage(_)
                    | ModuleOutput::Links(_)
                    | ModuleOutput::ListedMember(_)
                    | ModuleOutput::MemberHandedOnFrom { .. } => break,
                }
            }
            scan.end_signature_trusts_work();
            Ok(Flow::Continue)
        })
    }

    fn trusts_own_pull<T>(
        &mut self,
        pulled: Result<T, ModuleError>,
        context: ModuleContext,
    ) -> Result<Option<T>, ScanFailure> {
        let pulled = match self.returned_before_its_refusals(pulled, context)? {
            Stepped::On(pulled) => pulled,
            Stepped::Ended(_) => return Ok(None),
        };
        match pulled {
            Ok(pulled) => Ok(Some(pulled)),
            Err(ModuleError::Store(StoreError::Fault(fault))) => Err(ScanFailure::Store(fault)),
            Err(
                ModuleError::Input(_)
                | ModuleError::Damaged { .. }
                | ModuleError::Store(StoreError::Refused(_)),
            ) => Ok(None),
        }
    }

    fn signature_trust_judged(
        &mut self,
        trust: &Rc<SignatureTrust>,
        judgement: Box<dyn TrustJudgement<'o> + 'o>,
        room: &RoomOfAModuleRun,
    ) -> Result<Flow, ScanFailure> {
        if self.ledger.signature_trusts_work_ended() || !self.signature_trust_still_offered() {
            return Ok(Flow::Continue);
        }
        let mut context = self.module_context(None, Some(trust), room)?;
        let judged = judgement.judged(&mut context).map_err(ScanFailure::Store)?;
        if self.limits_the_module_reached(context)? == Flow::Abort {
            return Ok(Flow::Continue);
        }
        match judged {
            TrustJudged::Trusted { certificate_table } => {
                self.trusted_if_its_certificate_table_is_clean(certificate_table)
            }
            TrustJudged::NotTrusted => Ok(Flow::Continue),
        }
    }

    fn trusts_own_step(
        &mut self,
        trust: &Rc<SignatureTrust>,
        step: impl FnOnce(&mut Self) -> Result<Flow, ScanFailure>,
    ) -> Result<Flow, ScanFailure> {
        let stepped = self.on_signature_trusts_ledger(&trust.work, step);
        self.stop_seen_by_trust_carried_to_the_scan(Some(&trust.work));
        Ok(match stepped? {
            (_, TrustsWork::Ended) => Flow::Continue,
            (flow, TrustsWork::Continues) => flow,
        })
    }

    fn on_signature_trusts_ledger<T>(
        &mut self,
        trust_work: &WorkMeter,
        work: impl FnOnce(&mut Self) -> Result<T, ScanFailure>,
    ) -> Result<(T, TrustsWork), ScanFailure> {
        let the_scans_ledger = self.ledger.charging_trust_instead(trust_work.clone());
        let the_scans_store_work = self.store().charge_to(trust_work.clone());
        let outputs_before = self.uncounted_outputs().counted_and_allowed();
        let done = work(self);
        self.store().charge_to(the_scans_store_work);
        let ended_or_not = if self.ledger.signature_trusts_work_ended() {
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
            TrustsWork::Ended
        } else {
            TrustsWork::Continues
        };
        self.ledger = the_scans_ledger;
        self.uncounted_outputs().restore(outputs_before);
        Ok((done?, ended_or_not))
    }

    fn next_module_output(
        &mut self,
        parts: &mut dyn PartSource<'o>,
        last_part: Option<PartOutcome>,
        trust: Option<&Rc<SignatureTrust>>,
        room: &RoomOfAModuleRun,
    ) -> Result<Stepped<Result<Option<ModuleOutput<'o>>, ModuleError>>, ScanFailure> {
        let mut context = self.module_context(last_part, trust, room)?;
        self.returned_before_its_refusals(parts.next(&mut context), context)
    }

    fn trusted_if_its_certificate_table_is_clean(
        &mut self,
        certificate_table: Part<'o>,
    ) -> Result<Flow, ScanFailure> {
        let examined = match self.certificate_table_examined(certificate_table) {
            Ok(examined) => examined,
            Err(failure) => match failure.reached_examining_the_certificate_table() {
                FailureOfTheTableExamination::DeclinesTrust => {
                    self.end_signature_trusts_work();
                    TableExamination::NotWholeOrNotClean
                }
                FailureOfTheTableExamination::ReachesTheCaller => return Err(failure),
            },
        };
        Ok(match examined {
            TableExamination::Aborted => Flow::Abort,
            TableExamination::WholeAndClean
                if !self.ledger.signature_trusts_work_ended()
                    && self.signature_trust_still_offered() =>
            {
                self.trust_the_current_by_its_signature()?;
                Flow::Continue
            }
            TableExamination::WholeAndClean | TableExamination::NotWholeOrNotClean => {
                Flow::Continue
            }
        })
    }

    fn certificate_table_examined(
        &mut self,
        certificate_table: Part<'o>,
    ) -> Result<TableExamination, ScanFailure> {
        let PartRole::Child { kind, .. } = certificate_table.role else {
            return Ok(TableExamination::NotWholeOrNotClean);
        };
        if !self.ledger.charges_signature_trust() || self.ledger.signature_trusts_work_ended() {
            return Ok(TableExamination::NotWholeOrNotClean);
        }
        let examined = self.table_examined(kind, certificate_table.bytes)?;
        Ok(if self.ledger.signature_trusts_work_ended() {
            TableExamination::NotWholeOrNotClean
        } else {
            examined
        })
    }

    fn table_examined(
        &mut self,
        kind: Option<ObjectKind>,
        table_bytes: PartBytes<'o>,
    ) -> Result<TableExamination, ScanFailure> {
        let length = table_bytes.length();
        if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(TableExamination::NotWholeOrNotClean);
        }
        match self.refused_at_the_push(length)? {
            Some(Child::Aborted) => return Ok(TableExamination::Aborted),
            Some(_) => return Ok(TableExamination::NotWholeOrNotClean),
            None => {}
        }
        let (bytes, produced) = match self.certificate_table_bytes(table_bytes)? {
            Ok(made) => made,
            Err(limit) => {
                self.limit_reached_silently(limit);
                return Ok(TableExamination::NotWholeOrNotClean);
            }
        };
        let _held_while_examined =
            (produced > 0).then(|| ChargedRoom::charged_to(self.held(), produced));
        self.table_scanned(kind, bytes)
    }

    fn table_scanned(
        &mut self,
        kind: Option<ObjectKind>,
        bytes: Object<'o>,
    ) -> Result<TableExamination, ScanFailure> {
        let strong_made_before = self.strong_made;
        self.layers.push(Arrival::Part, bytes, self.ledger.work());
        let examining_around_this_table =
            std::mem::replace(&mut self.examining_a_certificate_table, true);
        let flow = self.object_steps(kind);
        let flow = self.stopped_if_the_work_was_spent(flow);
        self.finish_layer_after(&flow);
        self.examining_a_certificate_table = examining_around_this_table;
        let table = self.layer_popped();
        if flow? == Flow::Abort {
            return Ok(TableExamination::Aborted);
        }
        let examined_whole_and_clean = table.is_some_and(|table| {
            table.own_bytes_pass == OwnBytesPass::Finished
                && !table.trusted
                && !table.evidence.holds_any()
        });
        Ok(
            if examined_whole_and_clean && self.strong_made == strong_made_before {
                TableExamination::WholeAndClean
            } else {
                TableExamination::NotWholeOrNotClean
            },
        )
    }

    fn certificate_table_bytes(
        &self,
        bytes: PartBytes<'o>,
    ) -> Result<Result<(Object<'o>, u64), Limit>, ScanFailure> {
        match bytes {
            PartBytes::Window { offset, length } => Ok(Ok((
                self.window_of_the_current(offset, length)?
                    .read_again_on(self.ledger.shared_work()),
                0,
            ))),
            PartBytes::Produced(produced) => {
                let held = bytes_held_by(&produced);
                if held > self.room_made_for(held) {
                    return Ok(Err(Limit::MostProducedBytesHeld));
                }
                Ok(Ok((
                    Object::held(produced, self.ledger.shared_work()),
                    held,
                )))
            }
            bytes @ (PartBytes::HeldElsewhere { .. }
            | PartBytes::Regenerable(_)
            | PartBytes::Kept(_)
            | PartBytes::KeptCopy { .. }
            | PartBytes::Decoded { .. }) => self.part_bytes(bytes),
        }
    }

    fn trust_the_current_by_its_signature(&mut self) -> Result<(), ScanFailure> {
        if self.detected_in_the_current() {
            return Ok(());
        }
        self.scanned.as_stated_when_opened()?;
        self.layers.trust_the_current_by_its_signature();
        Ok(())
    }

    fn detected_in_the_current(&self) -> bool {
        let current = self.current();
        current.evidence.holds_any() || self.strong_made.in_a_layer_from(current.id)
    }

    fn count_uncounted(&mut self, output: &ModuleOutput<'_>) -> Result<(), ScanFailure> {
        if let ModuleOutput::Part(part)
        | ModuleOutput::Settling {
            settlement: Settlement::Part(part),
            ..
        } = output
            && matches!(
                part.role,
                PartRole::Child { .. }
                    | PartRole::RawDataOfTheObject
                    | PartRole::OwnBytesOnlyBeyondTheReference
                    | PartRole::ChildAnotherPartOpensAs { .. }
                    | PartRole::ReadingOfOtherParts { .. }
                    | PartRole::NormalisedChild
                    | PartRole::MatchedAlone { .. }
            )
        {
            return Ok(());
        }
        self.uncounted_outputs().counted_one_more()
    }

    const fn uncounted_outputs(&mut self) -> &mut UncountedOutputs {
        match self.content {
            Content::Required => &mut self.required_outputs,
            Content::Extra => &mut self.extra_outputs,
        }
    }

    fn trust_the_module_judges(
        &mut self,
        module: &dyn FormatModule,
    ) -> Result<Option<Rc<SignatureTrust>>, ScanFailure> {
        if module
            .feature_switch()
            .is_none_or(|switch| switch.feature != EngineFeature::ExecutableCertificates)
        {
            return Ok(None);
        }
        Ok(self.signature_trust_for_the_current()?.cloned())
    }

    fn signature_trust_for_the_current(
        &mut self,
    ) -> Result<Option<&Rc<SignatureTrust>>, ScanFailure> {
        if self.current().bytes.is_regenerated()
            || self.ledger.charges_signature_trust()
            || !self.signature_trust_still_offered()
        {
            return Ok(None);
        }
        self.signature_trust()
    }

    fn find_whether_names_of_mail_parts_are_tested(&mut self) -> Result<(), ScanFailure> {
        if self.names_of_mail_parts.is_some() {
            return Ok(());
        }
        let work = self.ledger.shared_work();
        let tested = self.observer.records_sightings()
            || self
                .container_signature_tests
                .test_a_name_in(&MAIL_MESSAGE_KINDS, &work)?;
        self.names_of_mail_parts = Some(if tested {
            NamesOfMailParts::Tested
        } else {
            NamesOfMailParts::NotTested
        });
        Ok(())
    }

    fn messages_opened_here(&self) -> Option<&'b MessagesOpened> {
        let may_be_answered_for = self.current().reading_of_other_parts.is_some();
        (!may_be_answered_for).then_some(self.messages_opened)
    }

    fn module_context<'c>(
        &self,
        last_part: Option<PartOutcome>,
        trust: Option<&Rc<SignatureTrust>>,
        room: &'c RoomOfAModuleRun,
    ) -> Result<ModuleContext<'c>, ScanFailure>
    where
        'b: 'c,
        'm: 'c,
    {
        let text_normalised_in_pieces_of = self
            .image
            .object_kinds()?
            .and_then(|kinds| kinds.text_normalisation())
            .map(|text| u64::from(text.normalised_in_pieces_of));
        let texts_in_mail = self.texts_in_mail()?;
        let type_magic = self.image.type_magic()?;
        let unpackers_switched_on = self.unpackers_switched_on()?;
        let imports_wanted = self.imports_wanted()?;
        let content_switches = self.content_switches()?;
        let accounts = self.accounts_of_the_current();
        let tables_read = self.current().tables_read.clone();
        let hook_points = self.hook_points_given();
        let no_place_beyond_the_reference = self.no_place_beyond_the_reference();
        let room_for_a_script = self.room_asked_for(self.settings.limits.most_held_for_a_script);
        let context = ModuleContext::new(
            ContextOfTheObject {
                room: self.ledger.room(),
                room_to_produce: self.room_beside_what_modules_hold(),
                largest_decoder_history: self.settings.limits.largest_decoder_history,
                most_files: self.ledger.most_files(),
                deepest_level: self.settings.limits.deepest_level.level(),
                most_decoded_script_bytes: self.settings.limits.most_decoded_script_bytes,
                largest_page_normalised: self.settings.limits.largest_page_normalised,
                largest_page_without_tags: self.settings.limits.largest_page_without_tags,
                largest_text_normalised: self.settings.limits.largest_text_normalised,
                largest_vba_module: self.settings.limits.largest_vba_module,
                deepest_rtf_object_data: self.settings.limits.deepest_rtf_object_data,
                found_inside_another: matches!(
                    self.current().arrival,
                    Arrival::Embedded(embedding) if embedding.was_found_by_marks_inside_another()
                ),
                facts_wanted: self.settings.facts == Facts::Gathered
                    || self.examining_a_certificate_table,
                records_wanted: self.content_left_unscanned_matters(),
                current_kind: self.current().kind.unwrap_or(ObjectKind::Untyped),
                text_normalised_in_pieces_of,
            },
            last_part,
            self.ledger.shared_work(),
            self.held(),
            &self.decoder_history_held,
            &self.regenerated_reading,
        )
        .reading_texts_in_mail(texts_in_mail)
        .testing_the_names_of_mail_parts(
            self.names_of_mail_parts
                .unwrap_or(NamesOfMailParts::NotTested),
        )
        .keeping_produced_bytes_in(self.store());
        let context = if self.ledger.charges_signature_trust() {
            context
        } else {
            context
                .matching_alone_within(RoomToMatchAlone {
                    room: self.ledger_of_what_is_matched_alone().room(),
                    work: self.ledger_of_what_is_matched_alone().shared_work(),
                    store: self.kept_to_match_alone,
                })
                .keeping_bytes_beyond_the_reference_in(self.store_beyond_the_reference())
                .metering_work_beyond_the_reference_by(self.extra_work)
                .reading_beyond_the_reference_within(BoundedMemory::sharing(
                    &self.held_beyond_the_reference,
                    self.settings.limits.extra_content.most_bytes_held,
                ))
        };
        let mut context = context
            .leaving_no_place_beyond_the_reference(no_place_beyond_the_reference)
            .scanned_for(self.scanned_for)
            .scanning(self.content.being_scanned())
            .read_as_told_by(self.current().arrival.listing())
            .holding_a_script_within(room_for_a_script)
            .whose_member_is(if self.layers.current_is_a_fragment() {
                ItsMember::ScannedInAPart
            } else {
                ItsMember::OnlyHere
            })
            .keeping_solid_blocks_within(self.solid_blocks_kept)
            .keeping_auxiliary_content_within(self.auxiliary_content_kept)
            .noting_messages_opened_in(self.messages_opened_here())
            .opening_it_as(self.current().within.the_text().map(TextId::as_an_opening))
            .watching_the_room_of(room)
            .typing_by(type_magic)
            .unpacking_with(unpackers_switched_on)
            .keeping_accounts(accounts)
            .where_the_tables_read_are(tables_read)
            .giving_its_hook_points(hook_points)
            .digesting_imports(imports_wanted)
            .following(content_switches);
        if self.current().arrival == Arrival::ReadAgain {
            context.opens_it_as_its_beginning_shows();
        }
        if let Some(trust) = trust {
            context.judging_trust_with(Rc::clone(trust));
        }
        Ok(context)
    }

    const fn store_in_use(&self) -> StoreInUse {
        match (self.content, self.required_content) {
            (Content::Required, _) | (Content::Extra, RequiredContent::Scanned) => {
                StoreInUse::OfTheScan
            }
            (Content::Extra, RequiredContent::BeingScanned) => StoreInUse::BesideRequiredContent,
        }
    }

    fn store(&self) -> &'b KeptBytes {
        match self.store_in_use() {
            StoreInUse::OfTheScan => self.kept,
            StoreInUse::BesideRequiredContent => self.extra_kept,
        }
    }

    const fn store_beyond_the_reference(&self) -> &'b KeptBytes {
        match self.required_content {
            RequiredContent::BeingScanned => self.extra_kept,
            RequiredContent::Scanned => self.kept,
        }
    }

    const fn held(&self) -> &ProducedBytesHeld {
        match self.store_in_use() {
            StoreInUse::OfTheScan => &self.held_by_modules,
            StoreInUse::BesideRequiredContent => &self.held_beyond_the_reference,
        }
    }

    fn no_place_beyond_the_reference(&self) -> Option<Limit> {
        if self.ledger.charges_signature_trust() {
            return Some(Limit::ExtraFiles);
        }
        match self.content {
            Content::Required => self.no_place_in_the_queue(),
            Content::Extra => self
                .admission_a_level_below(0)
                .err()
                .map(|limit| self.as_reached(limit)),
        }
    }

    fn room_to_produce(&self) -> u64 {
        self.room_free_now()
            .saturating_add(self.store().memory_it_can_give_back())
    }

    fn room_free_now(&self) -> u64 {
        self.room_beside_what_modules_hold()
            .saturating_sub(self.held().bytes())
    }

    fn room_made_for(&self, bytes: u64) -> u64 {
        let free = self.room_free_now();
        if bytes > free {
            self.store().give_back_memory(bytes.saturating_sub(free));
        }
        self.room_free_now()
    }

    fn room_made_for_admitted(&self, bytes: u64) -> Result<u64, ScanFailure> {
        let free = self.room_free_now();
        if bytes > free {
            self.store()
                .make_room_for_admitted(bytes.saturating_sub(free))
                .map_err(ScanFailure::Store)?;
        }
        Ok(self.room_free_now())
    }

    fn room_beside_what_modules_hold(&self) -> u64 {
        match self.store_in_use() {
            StoreInUse::OfTheScan => self
                .settings
                .limits
                .most_produced_bytes_held
                .unwrap_or(u64::MAX),
            StoreInUse::BesideRequiredContent => self.settings.limits.extra_content.most_bytes_held,
        }
    }

    fn returned_before_its_refusals<T>(
        &mut self,
        returned: Result<T, ModuleError>,
        context: ModuleContext,
    ) -> Result<Stepped<Result<T, ModuleError>>, ScanFailure> {
        if let Err(ModuleError::Store(StoreError::Fault(fault))) = returned {
            return Err(ScanFailure::Store(fault));
        }
        if self.limits_the_module_reached(context)? == Flow::Abort {
            return self
                .error_kept_beside(returned, Flow::Abort)
                .map(Stepped::Ended);
        }
        Ok(Stepped::On(returned))
    }

    fn limits_the_module_reached(
        &mut self,
        mut context: ModuleContext,
    ) -> Result<Flow, ScanFailure> {
        if let Some(fault) = self.store().take_fault().or_else(|| self.kept.take_fault()) {
            return Err(ScanFailure::Store(fault));
        }
        self.note_what_was_already_read(context.take_already_read());
        self.lines_handed_on = context.take_lines_handed_on();
        let mut flow = Flow::Continue;
        for reached in context.into_refusals() {
            if !matches!(
                reached,
                Reached::DecliningTrust(_) | Reached::ByTheReferenceAlone(_)
            ) {
                self.the_module_named_what_it_left_out();
            }
            flow = match (flow, reached) {
                (_, Reached::DecliningTrust(limit)) => {
                    self.trust_declined_for(limit);
                    flow
                }
                (
                    Flow::Abort,
                    Reached::Alerting(_)
                    | Reached::Silently(_)
                    | Reached::InTheLinesAt { .. }
                    | Reached::CuttingShort(_)
                    | Reached::BeyondTheReference(_)
                    | Reached::ByTheReferenceAlone(_),
                ) => Flow::Abort,
                (Flow::Continue, Reached::Alerting(limit)) => self.limit_reached(limit)?,
                (Flow::Continue, Reached::Silently(limit)) => self.limit_reached_silently(limit),
                (Flow::Continue, Reached::InTheLinesAt { limit, place }) => {
                    self.damage_in_the_lines_at = Some(place);
                    let flow = self.limit_reached_silently(limit);
                    self.damage_in_the_lines_at = None;
                    flow
                }
                (Flow::Continue, Reached::CuttingShort(limit)) => {
                    self.record_the_limit(self.as_reached(limit));
                    Flow::Continue
                }
                (Flow::Continue, Reached::ByTheReferenceAlone(limit)) => {
                    self.alert_the_limit(limit)?
                }
                (Flow::Continue, Reached::BeyondTheReference(limit)) => {
                    self.limit_reached_beyond_the_reference(limit)
                }
            };
        }
        Ok(flow)
    }

    fn stopped_if_the_work_was_spent(
        &mut self,
        flow: Result<Flow, ScanFailure>,
    ) -> Result<Flow, ScanFailure> {
        match flow {
            Err(failure) if failure.is_work_spent() => self.limit_reached(Limit::ScanTime),
            flow => flow,
        }
    }

    fn the_module_named_what_it_left_out(&mut self) {
        self.current_mut().naming = Naming::SomethingLeftOut;
    }

    fn module_stopped(&mut self, error: ModuleError) -> Result<Flow, ScanFailure> {
        self.the_module_named_what_it_left_out();
        match error {
            ModuleError::Input(InputError::WorkSpent) => self.limit_reached(Limit::ScanTime),
            ModuleError::Input(error) => Err(ScanFailure::Input(error)),
            ModuleError::Damaged { at } => self.module_fact(Fact::BrokenStructure { at }),
            ModuleError::Store(StoreError::Refused(limit)) => self.limit_reached(limit),
            ModuleError::Store(StoreError::Fault(fault)) => Err(ScanFailure::Store(fault)),
        }
    }

    fn part_scanned_or_contained(
        &mut self,
        part: Part<'o>,
        origin: Option<ObjectOrigin>,
        room: &RoomOfAModuleRun,
    ) -> Result<Child, ScanFailure> {
        match (self.content, self.scan_part(part, origin, room)) {
            (Content::Extra, Err(failure)) if failure.ends_only_the_object_it_came_from() => {
                self.record_the_limit(Limit::ExtraContentFailed);
                Ok(Child::FailedOnItsOwn)
            }
            (Content::Required | Content::Extra, scanned) => scanned,
        }
    }

    fn scan_part(
        &mut self,
        mut part: Part<'o>,
        origin: Option<ObjectOrigin>,
        room: &RoomOfAModuleRun,
    ) -> Result<Child, ScanFailure> {
        let its_own_windows = windows_a_part_names(&part.bytes);
        let carried = match part.role {
            PartRole::Child { .. }
            | PartRole::RawDataOfTheObject
            | PartRole::ChildAnotherPartOpensAs { .. }
            | PartRole::ReadingOfOtherParts { .. } => its_own_windows.as_slice(),
            PartRole::OwnBytesOnlyBeyondTheReference
            | PartRole::NormalisedChild
            | PartRole::View { .. }
            | PartRole::MatchedAlone { .. }
            | PartRole::AnotherForm { .. } => &[],
        };
        let mut places = self.places_of(&part, its_own_windows.as_slice());
        places.begins.text = self.text_read_in(&part);
        places.begins.origin = origin;
        self.last_popped = LastPopped::NotScanned;
        let in_the_account = PartInTheAccount::taken_from(&mut part.bytes);
        if matches!(
            part.role,
            PartRole::Child { .. } | PartRole::RawDataOfTheObject
        ) {
            let begins = self.where_a_part_begins(&in_the_account);
            if let Some((begins, read_by)) = begins {
                self.names_held_back.readings.a_part_begins(
                    PartRead { begins, read_by },
                    in_the_account.lies_in(),
                    &self.accounts,
                );
            }
            places.read_from = ReadFromAContainer::read_from(places.read_from.place(), begins);
        }
        if let Some((begins, ReadBy::TheReferenceAlone)) = places.read_from.begins() {
            let inside = self.current().reading_of_other_parts;
            places.begins.reading_of_other_parts = self
                .names_held_back
                .readings
                .one_of_a_part_the_reference_alone_reads(begins, inside, &self.accounts);
        }
        self.last_part_scanned = None;
        let read_from = places.read_from;
        let text = places.begins.text;
        let child = self.part_scanned(part, places, room);
        let last_part = self.last_part_scanned.take();
        let child = child?;
        if matches!(child, Child::Scanned | Child::Trusted) {
            self.note_scanned_by_itself(read_from, text, last_part.as_ref());
        }
        if let Some((begins, read_by)) = read_from.begins()
            && child.is_scanned_or_answered_for_by_the_queue()
        {
            let part = PartRead { begins, read_by };
            let readings = &mut self.names_held_back.readings;
            if child == Child::Queued || readings.holds_an_object_whole(part) {
                readings.lies_in(part, in_the_account.lies_in(), &self.accounts);
            }
        }
        if child.is_scanned_or_answered_for_by_the_queue()
            && let Some(account) = &mut self.current_mut().account
        {
            account.add(in_the_account, its_own_windows.as_slice());
        }
        if matches!(child, Child::Scanned | Child::Trusted)
            && let Some(LastPart {
                searched,
                scanned_in_it,
            }) = last_part
        {
            let noted = self
                .note_the_fragments_of(scanned_in_it)
                .and_then(|()| match child {
                    Child::Scanned => self.carried_by_a_part(carried, &searched),
                    Child::Trusted
                    | Child::Refused(_)
                    | Child::Queued
                    | Child::LeftOutOfTheQueue
                    | Child::FailedOnItsOwn
                    | Child::Aborted => Ok(()),
                });
            match noted {
                Ok(()) => {}
                Err(InputError::WorkSpent) => {
                    if self.limit_reached(Limit::ScanTime)? == Flow::Abort {
                        return Ok(Child::Aborted);
                    }
                }
                Err(failure) => return Err(failure.into()),
            }
        }
        Ok(child)
    }

    fn places_of(&mut self, part: &Part<'_>, its_own_windows: &[ObjectWindow]) -> PlacesOfAPart {
        let mut places = PlacesOfAPart::default();
        if self.current().account.is_none() {
            return places;
        }
        let container = self.current().id;
        let windows = match &part.bytes {
            PartBytes::Decoded {
                from: ReadFrom::TheObject(lies),
                ..
            } => lies.in_the_order_read(),
            _ => its_own_windows,
        };
        match part.role {
            PartRole::Child { .. }
            | PartRole::RawDataOfTheObject
            | PartRole::ChildAnotherPartOpensAs { .. } => {
                let place = PlaceInAContainer::read_from(container, windows);
                places.read_from = ReadFromAContainer::read_from(place, None);
            }
            PartRole::ReadingOfOtherParts { .. } => {
                let inside = self.current().reading_of_other_parts;
                places.begins.reading_of_other_parts = self.names_held_back.readings.one_read_from(
                    container,
                    windows,
                    inside,
                    &self.accounts,
                );
            }
            PartRole::OwnBytesOnlyBeyondTheReference
            | PartRole::NormalisedChild
            | PartRole::View { .. }
            | PartRole::MatchedAlone { .. }
            | PartRole::AnotherForm { .. } => {}
        }
        places
    }

    fn start_an_account_of_the_current(&mut self, module: &dyn FormatModule) {
        if self.settings.not_scanned != NotScannedRecords::Kept
            || self.ledger.charges_signature_trust()
        {
            return;
        }
        let module = module.accounts_for_itself();
        let accounts = if matches!(
            module,
            AccountsForItself::ByItsPartsAndAllThatLiesBesideThem
        ) {
            let every_run = self
                .current()
                .account_of_every_run
                .clone()
                .unwrap_or_else(|| self.accounts.of_one_more_object());
            let of_this_run = every_run.of_one_more_run_on_the_object();
            self.current_mut().account_of_every_run = Some(every_run);
            of_this_run
        } else {
            self.accounts.of_one_more_object()
        };
        self.current_mut().account = Some(AccountOfAnObject::kept_in(accounts, &module));
    }

    fn accounts_of_the_current(&self) -> Option<Accounts> {
        let account = self.current().account.as_ref()?;
        Some(account.accounts.clone())
    }

    fn the_account_is_not_asked(&self) -> bool {
        self.current().naming == Naming::SomethingLeftOut
            || self.current().trusted_by_its_signature
            || self.layers.current_is_a_fragment()
            || self.current().arrival.brings_data_alone()
    }

    fn name_what_lies_beside_every_run(&mut self) -> Result<(), ScanFailure> {
        let Some(every_run) = self.current_mut().account_of_every_run.take() else {
            return Ok(());
        };
        if self.the_account_is_not_asked() {
            return Ok(());
        }
        let left = left_beside_every_run(&every_run, &self.current().bytes);
        self.name_what_the_account_shows(left)
    }

    fn settle_the_readings_of_its_parts(&mut self) {
        let container = self.current().id;
        let Some(account) = self.current_mut().account.take() else {
            return;
        };
        let alike = account.accounts.take_parts_read_as_the_format_states();
        for offset in alike.as_slice() {
            self.names_held_back
                .readings
                .the_format_reads_alike_what_begins_at(
                    WhereAPartBegins {
                        container,
                        offset: *offset,
                    },
                    &self.accounts,
                );
        }
        self.current_mut().account = Some(account);
    }

    fn close_the_account_with(&mut self, module: &dyn FormatModule) -> Result<(), ScanFailure> {
        self.settle_the_readings_of_its_parts();
        if self.the_account_is_not_asked() {
            return Ok(());
        }
        let Some(account) = self.current_mut().account.take() else {
            return Ok(());
        };
        let bytes = self.current().bytes.clone();
        let closed = account.closed_with(&module.accounts_for_itself(), &bytes);
        self.current_mut().account = Some(account);
        self.name_what_the_account_shows(closed)
    }

    fn name_what_the_account_shows(
        &mut self,
        shown: Result<Option<LeftUnscanned>, InputError>,
    ) -> Result<(), ScanFailure> {
        match shown {
            Ok(None) => {}
            Ok(Some(_)) if self.layers.current_lies_in_bytes_a_part_was_scanned_from() => {
                self.layers.mark_each_from_the_current_up_not_to_be_cached();
            }
            Ok(Some(left)) => self.record_left_unscanned(left),
            Err(InputError::WorkSpent) => self.record_left_unscanned(ACCOUNT_NOT_CHECKED),
            Err(failure) => return Err(failure.into()),
        }
        Ok(())
    }

    fn note_a_member_scanned_where_it_starts(&mut self, starts_at: u64) {
        self.current_mut()
            .members_scanned_where_they_start
            .push(starts_at);
    }

    fn note_the_fragments_of(&mut self, scanned: ScannedInAPart<'o>) -> Result<(), InputError> {
        let ScannedInAPart { mut members, part } = scanned;
        if members.is_empty() {
            return Ok(());
        }
        members.sort_unstable();
        members.dedup();
        let apart = ReadApart {
            work: self.work_beyond_the_reference(),
            memory: BoundedMemory::sharing(
                &self.held_beyond_the_reference,
                self.settings.limits.extra_content.most_bytes_held,
            ),
        };
        match part.fragments_in_its_container(&members, &apart) {
            Ok(fragments) => {
                let memory = self.regenerated_reading.clone();
                let noted = &mut self.current_mut().fragments_of_what_its_parts_scanned;
                for fragment in fragments {
                    noted.note(fragment, (), &memory);
                }
                Ok(())
            }
            Err(InputError::WorkSpent) => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    fn embedding_of(&mut self, find: &EmbeddedFind) -> Embedding {
        if find.scanned_as != FOUND_AS_ONE_MEMBER {
            return Embedding::ObjectOfItsOwn;
        }
        let fragments = &self.current().fragments_of_what_its_parts_scanned;
        if fragments.holds(find.starts_at) {
            Embedding::FragmentOfAMemberAPartScanned
        } else if self
            .the_part_searched_around(
                find.scanned_as,
                &(find.starts_at..find.starts_at.saturating_add(1)),
            )
            .is_some()
        {
            Embedding::InBytesAPartWasScannedFrom
        } else {
            Embedding::ObjectOfItsOwn
        }
    }

    fn carried_by_a_part(
        &mut self,
        windows: &[ObjectWindow],
        searched: &PartSearched,
    ) -> Result<(), InputError> {
        let stretches = stretches_of(windows, searched.search);
        let objects_found =
            where_the_carrier_holds(windows, &searched.objects_found, &self.ledger.shared_work())?;
        let count = widened(stretches.len().saturating_add(objects_found.len()));
        let bytes = BytesPartsCarry::held_once_added(&stretches, &objects_found);
        let room = if bytes <= self.room_made_for(bytes) {
            ChargedRoom::charged_to(self.held(), bytes)
        } else if let Some(room) = self.accounts.memory().room_for(bytes) {
            room
        } else {
            return Ok(());
        };
        self.ledger.shared_work().charge(count);
        self.current_mut()
            .bytes_its_parts_carry
            .add(stretches, objects_found, room);
        Ok(())
    }

    fn tables_read_of_a_part(&self, bytes: &PartBytes<'o>) -> TablesRead {
        let current = self.current();
        match bytes {
            PartBytes::Window { offset: 0, length } if *length < current.bytes.length() => {
                current.tables_read.of_a_part_from_the_start()
            }
            PartBytes::Window { offset: 0, .. } => current.tables_read.clone(),
            _ => TablesRead::default(),
        }
    }

    fn part_scanned(
        &mut self,
        part: Part<'o>,
        mut places: PlacesOfAPart,
        room: &RoomOfAModuleRun,
    ) -> Result<Child, ScanFailure> {
        if matches!(part.role, PartRole::MatchedAlone { .. })
            && !self.ledger.is_of_what_is_matched_alone()
        {
            return self.on_the_ledger_of_what_is_matched_alone(|scan| {
                scan.part_scanned(part, places, room)
            });
        }
        places.begins.tables_read = self.tables_read_of_a_part(&part.bytes);
        if let Some((arrival, kind)) = arrival_beyond_the_reference(part.role)
            && self.content == Content::Required
        {
            let lies_in = windows_a_part_names(&part.bytes);
            let bytes = match self.bytes_left_waiting(part.bytes)? {
                Ok(bytes) => bytes,
                Err(limit) => return Ok(self.refused_silently(limit)),
            };
            return self.left_waiting(FoundBeyondTheReference {
                arrival,
                kind,
                bytes,
                held: None,
                begins: places.begins,
                read_from: places.read_from,
                lies_in,
            });
        }
        if let Some(refused) =
            self.refused_before_its_bytes(part.role, part.bytes.length(), room)?
        {
            return Ok(refused);
        }
        let (bytes, produced) = match self.part_bytes(part.bytes)? {
            Ok(made) => made,
            Err(limit) => return Ok(self.refused_silently(limit)),
        };
        let held = (produced > 0).then(|| ChargedRoom::charged_to(self.held(), produced));
        let begins = places.begins;
        let (found_by, arrival, kind, begins) = match part.role {
            PartRole::Child { kind, found_by } => (found_by, Arrival::Part, kind, begins),
            PartRole::RawDataOfTheObject => (
                FoundBy::TheReference,
                Arrival::RawDataOfItsParent,
                Some(ObjectKind::Untyped),
                begins,
            ),
            PartRole::ReadingOfOtherParts { kind } => {
                (FoundBy::TheReference, Arrival::Part, kind, begins)
            }
            PartRole::OwnBytesOnlyBeyondTheReference => (
                FoundBy::DebarAlone,
                Arrival::OwnBytesOnly,
                Some(ObjectKind::BinaryData),
                begins.with_its_tables_alone(),
            ),
            PartRole::ChildAnotherPartOpensAs { format } => (
                FoundBy::TheReference,
                Arrival::PartAnotherOpensAs(format),
                None,
                begins.with_its_tables_alone(),
            ),
            PartRole::NormalisedChild => (
                FoundBy::TheReference,
                Arrival::NormalisedPart,
                None,
                begins.with_its_tables_alone(),
            ),
            PartRole::AnotherForm { read_as } => {
                let child = self.scan_in_another_form(read_as, bytes);
                drop(held);
                return child;
            }
            PartRole::View { matched_as, of } => {
                let child = self.scan_view(matched_as, of, bytes, room);
                drop(held);
                return child;
            }
            PartRole::MatchedAlone { kind } => return self.scan_alone(kind, bytes),
        };
        self.found_child(
            found_by,
            FoundChild {
                arrival,
                kind,
                bytes,
                held,
                begins,
            },
        )
    }

    fn refused_before_its_bytes(
        &mut self,
        role: PartRole,
        length: u64,
        room: &RoomOfAModuleRun,
    ) -> Result<Option<Child>, ScanFailure> {
        match role {
            PartRole::Child { .. }
            | PartRole::RawDataOfTheObject
            | PartRole::OwnBytesOnlyBeyondTheReference
            | PartRole::ChildAnotherPartOpensAs { .. }
            | PartRole::ReadingOfOtherParts { .. }
            | PartRole::NormalisedChild => {
                if self.nested_in_a_certificate_table() {
                    return Ok(Some(Child::Aborted));
                }
                if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
                    return Ok(None);
                }
                self.refused_at_the_push(length)
            }
            PartRole::View { .. }
            | PartRole::AnotherForm { .. }
            | PartRole::MatchedAlone { .. }
                if length == 0 =>
            {
                Ok(None)
            }
            PartRole::View { .. } | PartRole::AnotherForm { .. } => {
                self.view_refused_at_the_push(length, room)
            }
            PartRole::MatchedAlone { .. } => self.refused_at_the_push(length),
        }
    }

    fn refused_silently(&mut self, limit: Limit) -> Child {
        match self.limit_reached_silently(limit) {
            Flow::Continue => Child::Refused(limit),
            Flow::Abort => Child::Aborted,
        }
    }

    fn bytes_left_waiting(
        &self,
        bytes: PartBytes<'o>,
    ) -> Result<Result<WaitingBytes<'o>, Limit>, ScanFailure> {
        match bytes {
            PartBytes::Window { offset, length } => self
                .window_of_the_current(offset, length)
                .map(|window| Ok(WaitingBytes::Found(window))),
            PartBytes::Produced(produced) => Ok(Ok(WaitingBytes::Produced(produced))),
            PartBytes::HeldElsewhere { .. }
            | PartBytes::Regenerable(_)
            | PartBytes::Kept(_)
            | PartBytes::KeptCopy { .. }
            | PartBytes::Decoded { .. } => Ok(self
                .part_bytes(bytes)?
                .map(|(object, _)| WaitingBytes::Found(object))),
        }
    }

    fn window_of_the_current(&self, offset: u64, length: u64) -> Result<Object<'o>, ScanFailure> {
        let object = &self.current().bytes;
        object
            .window(offset, length)
            .ok_or(ScanFailure::PartOutsideItsObject {
                offset,
                length,
                object_length: object.length(),
            })
    }

    fn part_bytes(
        &self,
        bytes: PartBytes<'o>,
    ) -> Result<Result<(Object<'o>, u64), Limit>, ScanFailure> {
        match bytes {
            PartBytes::Window { offset, length } => {
                let window = self.window_of_the_current(offset, length)?;
                if self.current().bytes.is_regenerated() {
                    return self.held_if_it_fits(window).map(Ok);
                }
                Ok(Ok((window, 0)))
            }
            PartBytes::Produced(produced) => {
                let held = bytes_held_by(&produced);
                let room = self.room_made_for_admitted(held)?;
                if held > room {
                    return Err(ScanFailure::ProducedBeyondRoom { held, room });
                }
                Ok(Ok((
                    Object::held(produced, self.ledger.shared_work()),
                    held,
                )))
            }
            PartBytes::HeldElsewhere {
                bytes,
                offset,
                length,
            } => {
                let held = Object::shared(bytes, self.ledger.shared_work());
                let window =
                    held.window(offset, length)
                        .ok_or(ScanFailure::PartOutsideItsObject {
                            offset,
                            length,
                            object_length: held.length(),
                        })?;
                Ok(Ok((window, 0)))
            }
            PartBytes::Regenerable(producer) => {
                let Some(reading_charged) = ReadingCharged::within(
                    &self.regenerated_reading,
                    producer.most_reading_state_bytes(),
                ) else {
                    return Ok(Err(Limit::RegeneratedReadingMemory));
                };
                Ok(Ok((
                    Object::regenerable(producer, self.ledger.shared_work(), reading_charged),
                    0,
                )))
            }
            PartBytes::Kept(kept)
            | PartBytes::KeptCopy { kept, .. }
            | PartBytes::Decoded { kept, .. } => {
                Ok(Ok((Object::kept(kept, self.ledger.shared_work()), 0)))
            }
        }
    }

    fn held_if_it_fits(&self, window: Object<'o>) -> Result<(Object<'o>, u64), ScanFailure> {
        let length = window.length();
        let room = self
            .room_to_produce()
            .min(self.ledger.room().largest_admitted().unwrap_or(u64::MAX));
        if length > room || length > self.room_made_for(length) {
            return Ok((window, 0));
        }
        let Ok(fitting) = usize::try_from(length) else {
            return Ok((window, 0));
        };
        let mut held = vec![0u8; fitting];
        window.read_at(0, &mut held)?;
        Ok((Object::held(held, self.ledger.shared_work()), length))
    }

    fn current_kind(&self) -> ObjectKind {
        self.current().kind.unwrap_or(ObjectKind::Untyped)
    }

    fn container_entry(
        &mut self,
        container: ObjectKind,
        entry: &ContainerEntry,
    ) -> Result<Flow, ScanFailure> {
        let tested = debar_matching::ContainerEntry {
            container,
            container_size: self.current().bytes.length(),
            name: entry.name.as_deref(),
            compressed_size: entry.compressed_size,
            real_size: entry.real_size,
            encrypted: entry.encrypted,
            position: entry.position,
            stated_check: entry.stated_check,
        };
        if self.observer.records_sightings() {
            self.sighted(Sight::Entry(EntrySeen::of(&tested)));
        }
        let every_match = self.settings.matching == Matching::EveryMatch;
        let work = self.ledger.shared_work();
        let tested = self
            .container_signature_tests
            .of_entry(&tested, every_match, &work);
        for detection in tested.detections {
            if self.alert_once_until_the_next_pass(
                DetectedName::OfTheImage(detection.name),
                detection.indicator,
            )? == Flow::Abort
            {
                if matches!(
                    tested.ended,
                    Err(debar_matching::ContainerEntryError::Input(
                        InputError::WorkSpent
                    ))
                ) {
                    let limit = self.as_reached(Limit::ScanTime);
                    self.record_the_limit(limit);
                }
                return Ok(Flow::Abort);
            }
        }
        tested.ended?;
        Ok(Flow::Continue)
    }

    fn imports_wanted(&self) -> Result<ImportsWanted, ScanFailure> {
        if self.current().kind != Some(ObjectKind::WindowsExecutable)
            || !self.feature_switched_on(EngineFeature::ExecutableImportHashes)?
        {
            return Ok(ImportsWanted::NONE);
        }
        Ok(ImportsWanted {
            digests: executable_import_digest_need(self.image, self.settings.hashes()),
            most_functions: self.settings.limits.most_executable_imports,
        })
    }

    fn executable_imports(&mut self, imports: &ImportsDigested) -> Result<Flow, ScanFailure> {
        if self.observer.records_sightings() {
            self.sighted(Sight::ImportsHashed {
                text_length: imports.text_length,
                digests: imports.digests,
            });
        }
        let detections = executable_import_detections(
            self.image,
            imports.text_length,
            &imports.digests,
            self.settings.hashes(),
        )?;
        for detection in detections {
            if self.alert_once_until_the_next_pass(
                DetectedName::OfTheImage(detection.name),
                detection.indicator,
            )? == Flow::Abort
            {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn executable_sections(&mut self, sections: &[ExecutableSection]) -> Result<Flow, ScanFailure> {
        if !self.feature_switched_on(EngineFeature::ExecutableSectionHashes)? {
            return Ok(Flow::Continue);
        }
        let hashes = self.settings.hashes();
        let windows: Vec<(u64, SectionWindow)> = sections
            .iter()
            .filter_map(|section| {
                SectionWindow::of(*section).map(|window| (u64::from(section.length), window))
            })
            .collect();
        let mut to_hash = WindowsToHash::default();
        for &(length, window) in &windows {
            let need = executable_section_digest_need(self.image, length, hashes);
            if !need.is_empty() {
                to_hash.add(window, need);
            }
        }
        if self.ledger.scan_time_spent() {
            return self.limit_reached(Limit::ScanTime);
        }
        let layer = self.current();
        let hashed_before = layer.section_bytes_hashed;
        let bytes_left = self
            .settings
            .limits
            .section_hash_bytes_per_object_byte
            .saturating_mul(layer.bytes.length())
            .saturating_sub(hashed_before);
        let selected = to_hash.within(bytes_left);
        let work = self.ledger.shared_work();
        let hashed_windows = work.unstopped_while(|| selected.digests(&layer.bytes))?;
        self.current_mut().section_bytes_hashed = hashed_before.saturating_add(selected.bytes);
        if selected.cut_at_the_cap {
            self.limit_reached_silently(Limit::SectionHashBytesPerObjectByte);
        }
        let cut_by_the_scan_time = self.ledger.scan_time_spent();
        for &(length, window) in &windows {
            let Some(found) = hashed_windows.of(window) else {
                continue;
            };
            if self.observer.records_sightings() {
                self.sighted(Sight::SectionHashed {
                    start: window.start(),
                    length: window.length(),
                    digests: *found,
                });
            }
            for detection in executable_section_detections(self.image, length, found, hashes)? {
                if self.alert_once_until_the_next_pass(
                    DetectedName::OfTheImage(detection.name),
                    detection.indicator,
                )? == Flow::Abort
                {
                    if cut_by_the_scan_time {
                        self.record_the_limit(Limit::ScanTime);
                    }
                    return Ok(Flow::Abort);
                }
            }
        }
        if cut_by_the_scan_time {
            return self.limit_reached(Limit::ScanTime);
        }
        Ok(Flow::Continue)
    }

    fn blocking_rules(&mut self) -> Result<&BlockingRules, ScanFailure> {
        let rules = match self.blocking_rules.take() {
            Some(rules) => rules,
            None => BlockingRules::of(self.image)?,
        };
        Ok(self.blocking_rules.insert(rules))
    }

    fn signature_trust(&mut self) -> Result<Option<&Rc<SignatureTrust>>, ScanFailure> {
        if matches!(self.signature_trust, TrustingRulesLoaded::NotYet) {
            self.signature_trust =
                TrustingRulesLoaded::Loaded(self.signature_trust_to_load()?.map(Rc::new));
        }
        Ok(self.signature_trust.loaded())
    }

    fn signature_trust_to_load(&self) -> Result<Option<SignatureTrust>, ScanFailure> {
        if self.settings.certificate_trust == CertificateTrust::Never {
            return Ok(None);
        }
        let rules = TrustingRules::of(self.image)?;
        if rules.is_empty() {
            return Ok(None);
        }
        let moment = match self.settings.validity_moment {
            ValidityMoment::ScanTime => {
                Some(SecondsSinceTheEpoch(clock::seconds_since_the_epoch_now()))
            }
            ValidityMoment::DatabasesBuildTime => self.image.newest_signed_database_build_time()?,
            ValidityMoment::Fixed(moment) => Some(moment),
        };
        Ok(Some(SignatureTrust {
            rules: Rc::new(rules),
            moment,
            memory: TrustMemory::bounded_by(self.settings.limits.most_signature_trust_memory),
            work: self
                .ledger
                .meter_stopped_with_the_scan(self.settings.limits.longest_certificate_trust),
        }))
    }

    fn certificates_blocked(&mut self, blocked: BlockedCertificates) -> Result<Flow, ScanFailure> {
        let detections = blocked.detections(self.blocking_rules()?);
        for detection in detections {
            if self.alert(
                FoundThrough::AnythingElse,
                DetectedName::Text(&detection.name),
                detection.indicator,
            )? == Flow::Abort
            {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn module_runs(&mut self, module: &dyn FormatModule) -> Result<bool, ScanFailure> {
        let Some(switch) = module.feature_switch() else {
            return Ok(true);
        };
        if !self.feature_switched_on(switch.feature)? {
            return Ok(false);
        }
        Ok(switch.feature != EngineFeature::ExecutableCertificates
            || !self.blocking_rules()?.is_empty())
    }

    fn trust_judged_alone_by(
        &mut self,
        module: &dyn FormatModule,
    ) -> Result<Option<Rc<SignatureTrust>>, ScanFailure> {
        if !self.feature_switched_on(EngineFeature::ExecutableCertificates)? {
            return Ok(None);
        }
        self.trust_the_module_judges(module)
    }

    fn switch_leaving_unopened(
        &self,
        kind: ObjectKind,
    ) -> Result<Option<EngineFeature>, ScanFailure> {
        let Some(feature) = opened_only_with(kind) else {
            return Ok(None);
        };
        Ok(self.feature_switched_off(feature)?.then_some(feature))
    }

    fn why_unopened(&self, kind: ObjectKind) -> Result<NotScannedCause, ScanFailure> {
        Ok(match self.switch_leaving_unopened(kind)? {
            Some(feature) if self.modules.claim(kind) => {
                NotScannedCause::SwitchedOffByTheDatabases(feature)
            }
            Some(_) | None => NotScannedCause::NotBuilt,
        })
    }

    fn why_nothing_opened_it(
        &self,
        action: OffsetAction,
        found: ObjectKind,
    ) -> Result<NotScannedCause, ScanFailure> {
        let opened_as = match action {
            OffsetAction::Recorded | OffsetAction::RetypesTheObject => found,
            OffsetAction::Embedded(embedded) => embedded.scanned_as,
        };
        Ok(match self.why_unopened(opened_as)? {
            NotScannedCause::NotBuilt if self.modules.claim(opened_as) => NotScannedCause::Damage,
            cause => cause,
        })
    }

    fn note_what_a_switched_off_module_leaves_unopened(
        &mut self,
        module: &dyn FormatModule,
    ) -> Result<(), ScanFailure> {
        if !self.content_left_unscanned_matters() {
            return Ok(());
        }
        let Some(switch) = module.feature_switch() else {
            return Ok(());
        };
        let object = self.current().bytes.clone();
        if let Some(unopened) = (switch.left_unopened_when_off)(&object)? {
            self.note_content_a_switch_leaves_unopened(unopened);
        }
        Ok(())
    }

    fn note_content_a_switch_leaves_unopened(&mut self, unopened: LeftByASwitch) {
        if self.content_left_unscanned_matters() {
            self.the_module_named_what_it_left_out();
            self.record_left_unscanned(left_by_a_switch(unopened));
        }
    }

    fn content_switches(&self) -> Result<ContentSwitches, ScanFailure> {
        let mut switches = ContentSwitches::EVERY_ONE_ON;
        if self.feature_switched_off(EngineFeature::PhishingEntityConversion)? {
            switches.character_references = CharacterReferences::NumericAlone;
        }
        if self.feature_switched_off(EngineFeature::DocumentJavaScriptNormalisation)? {
            switches.page_scripts = PageScripts::LeftOut;
        }
        if self.feature_switched_off(EngineFeature::DocumentScript)? {
            switches.normalised_text = NormalisedText::LeftOut;
        } else if !self.normalised_text_is_trusted_by_its_own_hash()? {
            switches.normalised_text = NormalisedText::MatchedInItsText;
        }
        if self
            .image
            .object_kinds()?
            .and_then(|kinds| kinds.text_normalisation())
            .is_some_and(|text| text.of_texts_found_to_be_pages)
        {
            switches.texts_found_to_be_pages = TextsFoundToBePages::MatchedAsNormalisedTextToo;
        }
        if self.feature_switched_off(EngineFeature::OtherLzw)? {
            switches.lzw_streams = LzwStreams::LeftEncoded;
        }
        switches.partition_tables = PartitionTablesOpened {
            boot_records: !self.feature_switched_off(EngineFeature::ArchiveMbr)?,
            guid_tables: !self.feature_switched_off(EngineFeature::ArchiveGpt)?,
            apple_maps: !self.feature_switched_off(EngineFeature::ArchiveApm)?,
        };
        for (infector, feature) in [
            (
                InfectorLookedFor::Parite,
                EngineFeature::ExecutablePariteCheck,
            ),
            (InfectorLookedFor::Kriz, EngineFeature::ExecutableKrizCheck),
            (
                InfectorLookedFor::Magistr,
                EngineFeature::ExecutableMagistrCheck,
            ),
            (
                InfectorLookedFor::Polipos,
                EngineFeature::ExecutablePoliposCheck,
            ),
        ] {
            if self.feature_switched_off(feature)? {
                switches.infectors = switches.infectors.without(infector);
            }
        }
        Ok(switches)
    }

    fn normalised_text_is_trusted_by_its_own_hash(&self) -> Result<bool, ScanFailure> {
        let text = self
            .image
            .object_kinds()?
            .and_then(|kinds| kinds.text_normalisation());
        Ok(text.is_none_or(|text| match text.trusted {
            NormalisedTextTrusted::WithItsTextAlone => false,
            NormalisedTextTrusted::ByItsOwnHashToo => true,
            NormalisedTextTrusted::ByItsOwnHashTooWhereUnwantedSignaturesAreMatched => {
                self.settings.potentially_unwanted
            }
        }))
    }

    fn unpackers_switched_on(&self) -> Result<UnpackersSwitchedOn, ScanFailure> {
        if self.current().kind != Some(ObjectKind::WindowsExecutable) {
            return Ok(UnpackersSwitchedOn::EVERY_ONE);
        }
        let mut switched_on = UnpackersSwitchedOn::EVERY_ONE;
        for (unpacker, feature) in [
            (Unpacker::Upx, EngineFeature::UnpackUpx),
            (Unpacker::Upack, EngineFeature::UnpackUpack),
            (Unpacker::Fsg, EngineFeature::UnpackFsg),
            (Unpacker::Mew, EngineFeature::UnpackMew),
            (Unpacker::Nspack, EngineFeature::UnpackNspack),
            (Unpacker::Pespin, EngineFeature::UnpackPespin),
            (Unpacker::Petite, EngineFeature::UnpackPetite),
            (Unpacker::Yc, EngineFeature::UnpackYc),
            (Unpacker::Aspack, EngineFeature::UnpackAspack),
            (Unpacker::Wwpack, EngineFeature::UnpackWwpack),
        ] {
            switched_on = switched_on.with(unpacker, self.feature_switched_on(feature)?);
        }
        Ok(switched_on)
    }

    fn feature_switched_on(&self, needed: EngineFeature) -> Result<bool, ScanFailure> {
        Ok(self
            .engine_features()?
            .is_some_and(|features| features.contains(needed)))
    }

    fn feature_switched_off(&self, feature: EngineFeature) -> Result<bool, ScanFailure> {
        Ok(self
            .engine_features()?
            .is_some_and(|features| !features.contains(feature)))
    }

    fn engine_features(&self) -> Result<Option<EngineFeatures>, ImageError> {
        if let Some(read) = self.engine_features.get() {
            return Ok(*read);
        }
        let read = self.image.engine_features()?;
        Ok(*self.engine_features.get_or_init(|| read))
    }

    fn links_checked(&mut self, links: LinksInAText) -> Result<Flow, ScanFailure> {
        let rules = match self.link_rules.take() {
            Some(rules) => rules,
            None => LinkRules::of(self.image, &self.ledger.shared_work())?,
        };
        let checked = self.links_checked_against(&rules, links);
        self.link_rules = Some(rules);
        checked
    }

    fn links_checked_against(
        &mut self,
        rules: &LinkRules<'i, 'm>,
        links: LinksInAText,
    ) -> Result<Flow, ScanFailure> {
        let work = self.ledger.shared_work();
        let mut alerted = Vec::new();
        if !links.had_room()
            && self.limit_reached_silently(Limit::RegeneratedReadingMemory) == Flow::Abort
        {
            return Ok(Flow::Abort);
        }
        for link in links {
            let Some(finding) = rules.finding_in(&link, &work)? else {
                continue;
            };
            if alerted.contains(&finding) {
                continue;
            }
            alerted.push(finding);
            if let Some(name) = self.image.engine_alert_name(alerted_for_a_link(finding))?
                && self.alert_once_until_the_next_pass(
                    DetectedName::Text(&name.text),
                    name.indicator,
                )? == Flow::Abort
            {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn module_fact(&mut self, fact: Fact) -> Result<Flow, ScanFailure> {
        if let Fact::BrokenUnlessOpenedAs { kind, at } = fact {
            self.current_mut().broken_unless_opened_as = Some(BrokenUnlessOpenedAs { kind, at });
            return Ok(Flow::Continue);
        }
        self.record_fact(fact);
        if matches!(fact, Fact::BrokenStructure { .. }) {
            if self.ledger.charges_signature_trust() {
                self.end_signature_trusts_work();
                return Ok(Flow::Abort);
            }
            self.the_module_named_what_it_left_out();
            return Ok(self.limit_reached_silently(Limit::DamagedStructure));
        }
        if let Some(left) = left_unscanned_by(fact) {
            let names_what_is_scanned_all_the_same = matches!(fact, Fact::MarkedPartitionTable(_));
            if !names_what_is_scanned_all_the_same {
                self.the_module_named_what_it_left_out();
            }
            self.record_left_unscanned(left);
            if self.ledger.charges_signature_trust() {
                return Ok(Flow::Abort);
            }
        }
        let Some(alert) = alerted_for(fact) else {
            return Ok(Flow::Continue);
        };
        if alert == EngineAlert::ObfuscatedNames
            && self.feature_switched_off(EngineFeature::OtherPdfNameObjects)?
        {
            return Ok(Flow::Continue);
        }
        let Some(name) = self.image.engine_alert_name(alert)? else {
            return Ok(Flow::Continue);
        };
        self.alert_once_until_the_next_pass(DetectedName::Text(&name.text), name.indicator)
    }

    fn note_a_kind_left_unopened(
        &mut self,
        kind: ObjectKind,
        first_bytes: Option<Vec<u8>>,
    ) -> Result<(), ScanFailure> {
        if !self.content_left_unscanned_matters() {
            return Ok(());
        }
        if kind == ObjectKind::HfsPlusPartition && !self.modules.claim(ObjectKind::MasterBootRecord)
        {
            self.note_an_unopened_kind(ObjectKind::MasterBootRecord)?;
        }
        let was_typed_by_a_mark =
            first_bytes.is_some() && KINDS_A_MARK_BEHIND_THE_START_GIVES.contains(&kind);
        if was_typed_by_a_mark || holds_a_format_known_by_its_own_marks(kind) {
            let first_bytes = match first_bytes {
                Some(read) => read,
                None => self.first_bytes()?,
            };
            let bytes = &self.current().bytes;
            if let Some(left) = left_unopened_by_its_own_marks(kind, &first_bytes, bytes)?
                && !self.its_archive_is_opened_for_its_marks(&first_bytes)?
            {
                self.record_left_unscanned(left);
                if !KINDS_A_MARK_BEHIND_THE_START_GIVES.contains(&kind) {
                    return Ok(());
                }
            }
        }
        if self.modules.claim(kind)
            && !KINDS_OPENED_AND_NAMED_ALL_THE_SAME.contains(&kind)
            && self.switch_leaving_unopened(kind)?.is_none()
        {
            return Ok(());
        }
        self.note_an_unopened_kind(kind)
    }

    fn its_archive_is_opened_for_its_marks(&self, first_bytes: &[u8]) -> Result<bool, ScanFailure> {
        if unopened_format(first_bytes) != Some(UnopenedFormat::Lha)
            || !self.asks_for_what_the_reference_passes_over()
        {
            return Ok(false);
        }
        for (kinds, kind_shown_in) in formats_marked_away_from_the_first_byte() {
            if kinds.contains(&ObjectKind::Lha) && kind_shown_in(&self.current().bytes)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn note_the_disk_its_bytes_lay_out(
        &mut self,
        kind: ObjectKind,
    ) -> Result<Option<FileSystemVolume>, ScanFailure> {
        if !self.content_left_unscanned_matters()
            || KINDS_WHOSE_MODULE_NAMES_THE_VOLUMES_IN_THEM.contains(&kind)
        {
            return Ok(None);
        }
        let sought = if KINDS_WHOSE_END_IS_READ_FOR_A_SPARE_HEADER.contains(&kind) {
            WhereAVolumeIsSought::AlsoAtTheEnd
        } else {
            WhereAVolumeIsSought::AtTheStartAlone
        };
        let layouts = disk_layouts_of(&self.current().bytes, sought)?;
        if let Some(volume) = layouts.volume {
            self.record_left_unscanned(volume_left_unopened(volume));
        }
        self.current_mut().laid_out_as = layouts.kinds;
        Ok(layouts.volume)
    }

    fn name_the_disks_laid_out_and_not_opened(&mut self) -> Result<(), ScanFailure> {
        let laid_out_as = std::mem::take(&mut self.current_mut().laid_out_as);
        if self.current().trusted_by_its_signature {
            return Ok(());
        }
        for laid_out in laid_out_as {
            let current = self.current();
            let was_opened = current
                .hooks_reached_as
                .iter()
                .chain(&current.opened_at_a_mark_as)
                .any(|opened| {
                    *opened == laid_out || KIND_THAT_READS_ANOTHER_BESIDE_IT == (*opened, laid_out)
                });
            if !was_opened && let Some(unopened) = kind_left_unopened(laid_out) {
                let left = unopened.left_unscanned(self.why_unopened(laid_out)?);
                self.record_left_unscanned(left);
            }
        }
        Ok(())
    }

    fn note_an_unopened_kind(&mut self, kind: ObjectKind) -> Result<(), ScanFailure> {
        let Some(unopened) = kind_left_unopened(kind) else {
            return Ok(());
        };
        let mut start = Vec::new();
        if unopened.depends_on_its_start() {
            let bytes = &self.current().bytes;
            let tested = bytes.length().min(LONGEST_START_TESTED);
            start = vec![0u8; usize::try_from(tested).unwrap_or(0)];
            bytes.read_at(0, &mut start)?;
        }
        if !unopened.holds_when_it_starts(&start) {
            return Ok(());
        }
        let left = unopened.left_unscanned(self.why_unopened(kind)?);
        let object = self.current().bytes.clone();
        if self.shows_its_structure(unopened.shown_by(), object)? {
            if kind == ObjectKind::Uuencoded {
                self.record_uuencoded_data(left, Some(0));
            } else {
                self.record_left_unscanned(left);
            }
        }
        Ok(())
    }

    fn shows_its_structure(
        &mut self,
        structure: Option<Structure>,
        from: Object<'o>,
    ) -> Result<bool, ScanFailure> {
        let Some(structure) = structure else {
            return Ok(true);
        };
        let parent = self.current().id;
        let read_apart = from.read_again_and_metered_by(self.work_beyond_the_reference());
        match structure_shown(structure, &read_apart) {
            Ok(shown) => Ok(shown),
            Err(failure) => {
                self.left_out_of_the_queue(extra_content_left_out_by(failure)?, parent);
                Ok(false)
            }
        }
    }

    fn note_what_nothing_opened(&mut self, stretches: OpenedInOrder) -> Result<(), ScanFailure> {
        if !self.content_left_unscanned_matters() || self.current().trusted_by_its_signature {
            return Ok(());
        }
        let length = self.current().bytes.length();
        let past_the_count = stretches.kinds_past_the_count();
        for (find, unopened) in stretches.left_unopened(length) {
            let Some((stands_unopened_in, unopened_kind)) =
                stands_unopened(find.kind).zip(kind_left_unopened(find.kind))
            else {
                continue;
            };
            let parent = self.current().id;
            let read_apart = self
                .current()
                .bytes
                .clone()
                .read_again_and_metered_by(self.work_beyond_the_reference());
            for stretch in unopened {
                match stands_unopened_in(&read_apart, stretch) {
                    Ok(false) => {}
                    Ok(true) => {
                        self.record_left_unscanned(if past_the_count.contains(&find.kind) {
                            OBJECT_FOUND_PAST_THE_RECORDED_COUNT
                        } else {
                            unopened_kind.left_unscanned(find.cause)
                        });
                        break;
                    }
                    Err(failure) => {
                        let limit = extra_content_left_out_by(ScanFailure::Input(failure))?;
                        self.left_out_of_the_queue(limit, parent);
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn left_out_for_want_of_a_place(&mut self) -> bool {
        if self.content == Content::Extra {
            return false;
        }
        let Some(limit) = self.no_place_in_the_queue() else {
            return false;
        };
        let parent = self.current().id;
        self.left_out_of_the_queue(limit, parent);
        true
    }

    fn would_act_on_a_find(
        &self,
        action: OffsetAction,
        description: &KindView<'m>,
        kind: ObjectKind,
        passed_as: ObjectKind,
    ) -> bool {
        match action {
            OffsetAction::Recorded => stands_unopened(kind).is_some(),
            OffsetAction::RetypesTheObject => {
                description.acts_in(self.current().kind.unwrap_or(passed_as))
            }
            OffsetAction::Embedded(_) => description.acts_in(passed_as),
        }
    }

    fn content_left_unscanned_matters(&self) -> bool {
        self.settings.not_scanned == NotScannedRecords::Kept
            || self.ledger.charges_signature_trust()
    }

    fn record_left_unscanned(&mut self, left: LeftUnscanned) {
        self.record_not_scanned(WhatWasNotScanned::Content(left.what), left.cause, None);
    }

    fn record_uuencoded_data(&mut self, left: LeftUnscanned, at: Option<u64>) {
        self.record_not_scanned(
            WhatWasNotScanned::Content(left.what),
            left.cause,
            at.map(MayBeOpened::AsABlockAt),
        );
    }

    fn program_triggered(&mut self, trigger: &ProgramTrigger) -> Result<Flow, ScanFailure> {
        match self.what_a_trigger_asks(trigger.outcome)? {
            TriggerAsks::Run(program, code) => self.run_a_triggered_program(program, code, trigger),
            TriggerAsks::RunAtItsHookPoint(program) => {
                self.layers.leave_waiting_at_a_hook_point(program);
                Ok(Flow::Continue)
            }
            TriggerAsks::RecordNotRun(program, cause) => {
                self.record_a_program_not_run(program.identifier, cause);
                Ok(Flow::Continue)
            }
            TriggerAsks::Nothing => Ok(Flow::Continue),
        }
    }

    fn what_a_trigger_asks(
        &self,
        outcome: LogicalOutcome,
    ) -> Result<TriggerAsks<'i, 'm>, ScanFailure> {
        let (program, waits_as) = match outcome {
            LogicalOutcome::RunProgram(program) => (self.indexed_program(program)?, None),
            LogicalOutcome::HookTriggered(id) => {
                let program = self.indexed_program(id)?;
                if !self.scan_reaches_the_hook_of(program) {
                    return Ok(TriggerAsks::Nothing);
                }
                (program, Some(id))
            }
            LogicalOutcome::Detection => return Ok(TriggerAsks::Nothing),
        };
        if program.proven_inert {
            return Ok(waits_as.map_or(TriggerAsks::Nothing, TriggerAsks::RunAtItsHookPoint));
        }
        Ok(match (self.switch_holding_off(program), &program.code) {
            (None, Some(code)) => match waits_as {
                None => TriggerAsks::Run(program, code),
                Some(id) => TriggerAsks::RunAtItsHookPoint(id),
            },
            _ if !self.content_left_unscanned_matters() => TriggerAsks::Nothing,
            (Some(switch), _) => {
                TriggerAsks::RecordNotRun(program, NotScannedCause::SwitchedOff(switch))
            }
            (None, None) => TriggerAsks::RecordNotRun(program, NotScannedCause::NotBuilt),
        })
    }

    fn switch_holding_off(&self, program: &IndexedProgram<'_>) -> Option<SwitchedOff> {
        match (self.settings.programs, self.settings.unsigned_programs) {
            (SignaturePrograms::NotRun, _) => Some(SwitchedOff::SignaturePrograms),
            (SignaturePrograms::Run, UnsignedPrograms::NotRun)
                if !program.from_signed_container =>
            {
                Some(SwitchedOff::UnsignedPrograms)
            }
            (SignaturePrograms::Run, UnsignedPrograms::Run | UnsignedPrograms::NotRun) => None,
        }
    }

    fn run_a_triggered_program(
        &mut self,
        program: &'i IndexedProgram<'m>,
        code: &'i ProgramCode<'m>,
        trigger: &ProgramTrigger,
    ) -> Result<Flow, ScanFailure> {
        if self.ledger.program_work().has_none_left_for(program.id) {
            return self.left_out_for_the_program_time(program);
        }
        let facts = TriggerFactsHeld::of(&trigger.subsignatures);
        let object = self.current().bytes.clone();
        let executable = self.program_executable(&object)?;
        let run = self.program_run(
            program,
            code,
            facts.facts(),
            ReadByAProgram::TheCurrentObject(executable.as_deref()),
        )?;
        let named_by = &self.program_rules()?.name_classes;
        self.program_run_ended(program, run, named_by, None)
            .map(|ended| ended.flow)
    }

    fn left_out_for_the_program_time(
        &mut self,
        program: &IndexedProgram<'_>,
    ) -> Result<Flow, ScanFailure> {
        self.name_as_left_out_for_the_program_time(program);
        self.limit_reached(Limit::ProgramTime)
    }

    fn name_as_left_out_for_the_program_time(&mut self, program: &IndexedProgram<'_>) {
        self.ledger.work().charge(UNITS_TO_NAME_A_PROGRAM_LEFT_OUT);
        self.record_a_program_not_run(program.identifier, NotScannedCause::Limit);
    }

    fn hook_points_given(&self) -> HookPoints {
        if self.a_program_waits_at(HOOK_POINTS_A_MODULE_GIVES) {
            HookPoints::Given
        } else {
            HookPoints::Passed
        }
    }

    fn a_program_waits_at(&self, points: impl IntoIterator<Item = ProgramKind>) -> bool {
        points.into_iter().any(|kind| {
            self.programs_waiting_at(kind)
                .any(|(_, asks)| matches!(asks, HookProgram::Runs(_)))
        })
    }

    fn programs_waiting_at(
        &self,
        kind: ProgramKind,
    ) -> impl Iterator<Item = (&'i IndexedProgram<'m>, HookProgram<'i, 'm>)> {
        let image = self.image;
        image
            .program_index()
            .into_iter()
            .flat_map(move |index| index.hooks(kind))
            .filter(|(id, program)| {
                self.scan_reaches_the_hook_of(program)
                    && self.switch_holding_off(program).is_none()
                    && (!program.triggered
                        || self
                            .current()
                            .programs_waiting_at_its_hook_points
                            .contains(id))
            })
            .filter_map(|(_, program)| {
                let asks = match &program.code {
                    code if program.proven_inert => HookProgram::HasNoEffect(code.as_ref()),
                    Some(code) => HookProgram::Runs(code),
                    None => return None,
                };
                Some((program, asks))
            })
    }

    fn hook_point_reached(
        &mut self,
        point: &PointReached<'_, 'o>,
    ) -> Result<HookPassed, ScanFailure> {
        let programs: Vec<_> = self.programs_waiting_at(point.kind()).collect();
        if programs.is_empty() {
            return Ok(HookPassed::On);
        }
        let state_held_by_others = self.state_held_by_waiting_programs;
        let passed = self.programs_run_at(point, programs);
        self.state_held_by_waiting_programs = state_held_by_others;
        passed
    }

    fn programs_run_at(
        &mut self,
        point: &PointReached<'_, 'o>,
        programs: Vec<(&'i IndexedProgram<'m>, HookProgram<'i, 'm>)>,
    ) -> Result<HookPassed, ScanFailure> {
        let state_held_by_others = self.state_held_by_waiting_programs;
        let hooks = &self.program_rules()?.hooks;
        let mut stopped_by = None;
        let mut a_name_was_reported = false;
        let mut named_by_a_failed_run: Option<Vec<u8>> = None;
        for (program, asks) in programs {
            let code = match (asks, &named_by_a_failed_run) {
                (HookProgram::HasNoEffect(_), None) => continue,
                (HookProgram::HasNoEffect(None), Some(name)) => {
                    if self.named_by_a_program(name, &hooks.name_classes)? == Flow::Abort {
                        return Ok(HookPassed::ScanEnded);
                    }
                    named_by_a_failed_run = None;
                    a_name_was_reported = true;
                    continue;
                }
                (HookProgram::Runs(code) | HookProgram::HasNoEffect(Some(code)), _) => code,
            };
            if self.ledger.program_work().has_none_left_for(program.id) {
                if self.left_out_for_the_program_time(program)? == Flow::Abort {
                    return Ok(HookPassed::ScanEnded);
                }
                continue;
            }
            self.state_held_by_waiting_programs = named_by_a_failed_run
                .as_ref()
                .map_or(state_held_by_others, |name| {
                    state_held_by_others.saturating_add(name.as_slice().length())
                });
            let mut run = self.program_run(program, code, NO_TRIGGER, point.read_by_a_program())?;
            let name_left = match (&run.end, run.named_before_its_fault.take()) {
                (RunEnd::Finished { .. }, _) => named_by_a_failed_run.take(),
                (_, Some(name)) => {
                    named_by_a_failed_run = Some(name);
                    None
                }
                (_, None) => None,
            };
            a_name_was_reported |= match &run.end {
                RunEnd::Finished { detection, .. } => detection.is_some() || name_left.is_some(),
                _ => false,
            };
            let ended = self.program_run_ended(program, run, &hooks.name_classes, name_left)?;
            if ended.flow == Flow::Abort {
                return Ok(HookPassed::ScanEnded);
            }
            let asks_to_stop = ended.result.is_some() && ended.result == hooks.result_that_stops;
            if asks_to_stop && !a_name_was_reported {
                stopped_by = Some(program);
            }
        }
        let Some(program) = stopped_by else {
            return Ok(HookPassed::On);
        };
        match point.what_a_stop_ends() {
            StopEnds::Nothing => return Ok(HookPassed::On),
            StopEnds::WhatIsStillUnread => {
                self.record_a_program_not_run(program.identifier, NotScannedCause::ProgramStop);
            }
            StopEnds::OnlyWhatTheModuleConcludes => {}
        }
        Ok(HookPassed::Stopped)
    }

    fn program_run(
        &mut self,
        program: &IndexedProgram<'_>,
        code: &'i ProgramCode<'m>,
        facts: TriggerFacts<'_>,
        reads: ReadByAProgram<'_, 'o>,
    ) -> Result<EndOfARun, ScanFailure> {
        let rules = self.program_rules()?;
        let program_work = self.ledger.program_work();
        let mut allowance = run_allowance(
            self.settings.limits.most_program_work,
            program_work.most_for_a_run_of(program.id),
        );
        let (object, blocks_read, globals) = self.what_a_run_reads(program.id, reads);
        let runs_on = match reads {
            ReadByAProgram::TheCurrentObject(None) => RunsOn::AnyObject,
            ReadByAProgram::TheCurrentObject(Some(executable)) => RunsOn::AnExecutable(executable),
            ReadByAProgram::ADocument { point, .. } => RunsOn::ADocument(point, &globals),
        };
        let scan_work = self.ledger.shared_work();
        let state_held_by_waiting = self.state_held_by_waiting_programs;
        let state_held_by_others = state_held_by_waiting.saturating_add(globals.held_bytes());
        let bounds = ProgramBounds {
            work: allowance.work,
            state_bytes: self
                .settings
                .limits
                .largest_program_state
                .unwrap_or(u64::MAX)
                .saturating_sub(state_held_by_others)
                .saturating_sub(self.state_held_between_points()),
        };
        let settings = self.settings.in_force();
        let place = WhereAProgramRuns {
            runs_on,
            origin: self.current().origin,
            settings: &settings,
        };
        let buffers = self.kept;
        let mut content = ContentOfARun {
            scan: self,
            scan_work: scan_work.clone(),
            written: None,
            is_read: false,
            read_since_handed_back: None,
            scanned_as: ContentScannedAs::default(),
            state_held_by_others,
            ended: None,
        };
        let run_it = || {
            run_program_charged(
                rules,
                code,
                &ReadByBlocks::over(&object, &blocks_read),
                facts,
                bounds,
                ScanTimeCharge {
                    meter: program_work.meter(),
                    units_for_program_work: SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK,
                },
                ProgramHost {
                    place: &place,
                    buffers,
                    content: &mut content,
                },
            )
        };
        let run = program_work.within_the_bound_of(program.id, || {
            scan_work.charging_instead_while(program_work.meter(), run_it)
        });
        let mut named_before_its_fault = None;
        let end = match run {
            Ok(run) => {
                named_before_its_fault = run.named_before_its_fault;
                Ok(run.end)
            }
            Err(RunFailure::Input(InputError::WorkSpent))
                if program_work.meter().stopped_for().is_none() =>
            {
                allowance.ends_with = Limit::ProgramTime;
                Ok(RunEnd::LimitReached(ProgramLimit::Work))
            }
            Err(RunFailure::Input(error)) => Err(ScanFailure::Input(error)),
            Err(RunFailure::Store(fault)) => Err(ScanFailure::Store(fault)),
        };
        scan_work.stopped_as(program_work.meter());
        content.scan.state_held_by_waiting_programs =
            state_held_by_waiting.saturating_add(globals.held_bytes());
        let scan_ended = content.scanned_what_is_left(&end);
        self.state_held_by_waiting_programs = state_held_by_waiting;
        self.current_mut()
            .globals_of_programs
            .last_for(program.id, globals);
        Ok(EndOfARun {
            end: end?,
            named_before_its_fault,
            scan_ended: scan_ended?,
            allowance,
        })
    }

    fn what_a_run_reads(
        &mut self,
        program: SignatureProgramId,
        reads: ReadByAProgram<'_, 'o>,
    ) -> (Object<'o>, Rc<BlocksRead>, GlobalsBetweenRuns) {
        let current = self.current_mut();
        let mut of_the_current_object = || {
            let blocks_read = Rc::clone(current.blocks_programs_read.get_or_insert_default());
            (current.bytes.clone(), blocks_read)
        };
        match reads {
            ReadByAProgram::TheCurrentObject(_) => {
                let (object, blocks_read) = of_the_current_object();
                (object, blocks_read, GlobalsBetweenRuns::default())
            }
            ReadByAProgram::ADocument { extracted, .. } => {
                let (object, blocks_read) = extracted
                    .map_or_else(of_the_current_object, |object| {
                        (object.clone(), Rc::default())
                    });
                let globals = current.globals_of_programs.taken_for(program);
                (object, blocks_read, globals)
            }
        }
    }

    fn state_held_between_points(&self) -> u64 {
        self.layers
            .each()
            .map(|layer| layer.globals_of_programs.held_bytes())
            .sum()
    }

    fn program_executable(
        &mut self,
        object: &Object<'o>,
    ) -> Result<Option<Rc<ExecutableFacts>>, ScanFailure> {
        if let ProgramExecutable::Read(facts) = &self.current().program_executable {
            return Ok(facts.clone());
        }
        let facts = match self.current().kind {
            Some(kind) => {
                program_executable_facts(kind, object, &self.ledger.shared_work())?.map(Rc::new)
            }
            None => None,
        };
        self.current_mut().program_executable = ProgramExecutable::Read(facts.clone());
        Ok(facts)
    }

    fn program_run_ended(
        &mut self,
        program: &IndexedProgram<'_>,
        run: EndOfARun,
        name_classes: &NameClasses,
        named_by_a_failed_run: Option<Vec<u8>>,
    ) -> Result<ProgramEnded, ScanFailure> {
        let ended = |flow| ProgramEnded { flow, result: None };
        if run.scan_ended {
            return Ok(ended(Flow::Abort));
        }
        let mut result = None;
        let flow = match run.end {
            RunEnd::Finished {
                detection,
                result: returned,
            } => {
                let detection = detection.or(named_by_a_failed_run);
                result = detection.is_none().then_some(returned);
                match detection {
                    Some(name) => self.named_by_a_program(&name, name_classes)?,
                    None => Flow::Continue,
                }
            }
            RunEnd::Fault(_) if program.proven_inert => Flow::Continue,
            RunEnd::Fault(_) => {
                self.record_not_scanned(
                    WhatWasNotScanned::SignatureProgram(program.identifier.to_owned()),
                    NotScannedCause::ProgramFault,
                    None,
                );
                Flow::Continue
            }
            RunEnd::LimitReached(ProgramLimit::Work) => {
                if run.allowance.ends_with == Limit::ProgramTime {
                    self.name_as_left_out_for_the_program_time(program);
                }
                self.limit_reached(run.allowance.ends_with)?
            }
            RunEnd::LimitReached(ProgramLimit::State) => {
                if program.kind == ProgramKind::Pdf {
                    self.record_a_program_not_run(program.identifier, NotScannedCause::Limit);
                }
                self.limit_reached(Limit::ProgramState)?
            }
            RunEnd::LimitReached(ProgramLimit::Buffers(limit)) => {
                self.limit_reached_silently(limit)
            }
            RunEnd::ScanEnded => Flow::Abort,
        };
        if flow == Flow::Continue && self.ledger.scan_time_spent() {
            return self.limit_reached(Limit::ScanTime).map(ended);
        }
        Ok(ProgramEnded { flow, result })
    }

    fn named_by_a_program(
        &mut self,
        name: &[u8],
        name_classes: &NameClasses,
    ) -> Result<Flow, ScanFailure> {
        self.alert(
            FoundThrough::AnythingElse,
            DetectedName::Text(&String::from_utf8_lossy(name)),
            name_classes.class_of(name),
        )
    }

    fn program_rules(&self) -> Result<&'i ProgramRules, ScanFailure> {
        let image = self.image;
        Ok(image.program_index().map(ProgramIndex::rules).ok_or(
            ImageError::CarriedSectionMalformed(SectionKind::SignaturePrograms),
        )?)
    }

    fn scan_reaches_the_hook_of(&self, program: &IndexedProgram<'_>) -> bool {
        self.current()
            .hooks_reached_as
            .is_some_and(|kind| program.kind.hooks_into(kind))
    }

    fn record_triggerless_hooks_left_unrun(&mut self) {
        if !self.content_left_unscanned_matters() {
            return;
        }
        let image = self.image;
        let Some(index) = image.program_index() else {
            return;
        };
        for program in index.triggerless_hooks_not_proven_inert() {
            let switch = self.switch_holding_off(program);
            let runs_at_its_hook_point = switch.is_none() && program.code.is_some();
            if !runs_at_its_hook_point && self.scan_reaches_the_hook_of(program) {
                let cause = switch.map_or(NotScannedCause::NotBuilt, NotScannedCause::SwitchedOff);
                self.record_a_program_not_run(program.identifier, cause);
            }
        }
    }

    fn indexed_program(
        &self,
        program: SignatureProgramId,
    ) -> Result<&'i IndexedProgram<'m>, ScanFailure> {
        let image = self.image;
        Ok(image
            .program_index()
            .and_then(|index| index.program(program))
            .ok_or(ImageError::CarriedSectionMalformed(
                SectionKind::SignaturePrograms,
            ))?)
    }

    fn record_a_program_not_run(&mut self, identifier: &str, cause: NotScannedCause) {
        self.record_not_scanned(
            WhatWasNotScanned::SignatureProgram(identifier.to_owned()),
            cause,
            None,
        );
    }

    fn record_not_scanned(
        &mut self,
        what: WhatWasNotScanned,
        cause: NotScannedCause,
        may_be_opened: Option<MayBeOpened>,
    ) {
        let Some(left) = self.content_not_scanned(what, cause) else {
            return;
        };
        let (left, place) = match may_be_opened {
            Some(MayBeOpened::AsABinHexFileAt(at)) => (Name::ABinHexFileNotOpened(left), Some(at)),
            Some(MayBeOpened::AsABlockAt(at)) => (Name::NotScanned(left), Some(at)),
            None => (Name::NotScanned(left), None),
        };
        let within = self.current().within;
        let met_in = if place.is_some() {
            within.the_text()
        } else {
            within.nearest()
        }
        .map(|text| MetIn::a_text_of_a_message(self.name_met_in(text, place)));
        self.named_unless_held_back(met_in, left);
    }

    fn record_left_unscanned_in(&mut self, reading: ReadingId, left: LeftUnscanned) {
        if let Some(left) =
            self.content_not_scanned(WhatWasNotScanned::Content(left.what), left.cause)
        {
            self.named_unless_held_back(
                Some(MetIn::a_reading_of_other_parts(reading)),
                Name::NotScanned(left),
            );
        }
    }

    fn content_not_scanned(
        &mut self,
        what: WhatWasNotScanned,
        cause: NotScannedCause,
    ) -> Option<ContentNotScanned> {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return None;
        }
        if !self.content_left_unscanned_matters() {
            return None;
        }
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        if self.results.tell_of_content_not_scanned(&what, cause) {
            return None;
        }
        Some(ContentNotScanned {
            first: self.layers.nearest_object_and_its_parent().0,
            what,
            cause,
        })
    }

    fn record_fact(&mut self, fact: Fact) {
        if self.ledger.charges_signature_trust() {
            return;
        }
        self.record_fact_about_the_object(fact);
    }

    fn record_fact_about_the_object(&mut self, fact: Fact) {
        if self.observer.records_sightings() {
            self.sighted(Sight::Fact(fact));
        }
        let found = ObjectFact {
            layer: self.current().id,
            fact,
        };
        if self.settings.facts == Facts::Gathered {
            self.results.list_a_fact(found);
        }
    }

    fn own_bytes(&mut self, kind: ObjectKind) -> Result<OwnBytesPassed, ScanFailure> {
        let (as_kind, recognising_types) = match self.description(kind)?.own_bytes {
            OwnBytes::Matched {
                as_kind,
                recognising_types,
            } => (as_kind, recognising_types),
            OwnBytes::MatchedByDebarAlone { as_kind } => {
                return self.own_bytes_only_debar_matches(kind, as_kind);
            }
            OwnBytes::NotMatched => return self.own_bytes_not_matched(kind),
        };
        let matched_as = as_kind.unwrap_or(kind);
        let sought = match TypesSought::of(recognising_types, self.current().arrival) {
            TypesSought::BeyondTheReferenceEndingTheObject => {
                self.sought_where_types_are_not_searched()?
            }
            sought @ (TypesSought::Every | TypesSought::NotAny) => sought,
        };
        let selection = sought.selection(matched_as);
        let kept = if self.description(kind)?.matched_again_as.is_some() {
            GroupsKept::ForAnotherPass
        } else {
            GroupsKept::Not
        };
        if self.fingerprint_the_picture(selection)? == Flow::Abort {
            return Ok(OwnBytesPassed::Aborted);
        }
        let BytesMatched::Finished {
            events,
            types_found,
            matched_groups,
        } = self.bytes_matched(selection, &MatchedGroups::default(), kept)?
        else {
            return Ok(OwnBytesPassed::Aborted);
        };
        let taken_from = self.layers.kind_the_current_was_taken_from();
        let found_kind = kind_after_full_scan(self.image, kind, taken_from, &types_found)?;
        let finds = FindsKept::of(types_found, &self.finds_past_the_count, |found| {
            self.when_a_find_is_acted_on(found)
        })?;
        let (found_kind, finds) = match self.settled_events(events)? {
            EventsSettled::EachScanned => (found_kind, finds),
            EventsSettled::ARescanWasRefused => (kind, FindsKept::default()),
            EventsSettled::Aborted => return Ok(OwnBytesPassed::Aborted),
        };
        self.current_mut().picture_fingerprint = None;
        self.current_mut().own_bytes_pass = OwnBytesPass::Finished;
        self.current_mut().own_bytes_search = Some(OwnBytesSearch {
            searched_as: kind,
            archives: match sought {
                TypesSought::Every => Some(ArchivesSought::AtEveryOffset),
                TypesSought::BeyondTheReferenceEndingTheObject => {
                    Some(ArchivesSought::EndingTheObject { matched_as })
                }
                TypesSought::NotAny => None,
            },
        });
        if finds.some_found_no_room {
            self.limit_reached_silently(Limit::HeldTypeFinds);
        }
        let mut opened = OpenedStretches::default();
        if self.found_at_offsets(kind, sought, &finds.at_once, &mut opened)? == Flow::Abort {
            return Ok(OwnBytesPassed::Aborted);
        }
        let waiting = Box::new(FindsWaitingForTheParts {
            passed_as: kind,
            sought,
            finds: finds.left_once_the_parts_are_scanned(),
            opened,
        });
        if self.current().trusted_by_its_signature {
            return Ok(OwnBytesPassed::Finished {
                matched_groups,
                waiting,
            });
        }
        if self.current().arrival == Arrival::Embedded(Embedding::WhatStandsBehindAnEnd)
            && self.found_where_an_object_no_types_are_sought_in_starts(kind)? == Flow::Abort
        {
            return Ok(OwnBytesPassed::Aborted);
        }
        if found_kind != kind
            && !self.found_kind_a_switch_leaves_unopened(found_kind)?
            && self.retype(found_kind, None)? == Flow::Abort
        {
            return Ok(OwnBytesPassed::Aborted);
        }
        Ok(OwnBytesPassed::Finished {
            matched_groups,
            waiting,
        })
    }

    fn own_bytes_not_matched(&mut self, kind: ObjectKind) -> Result<OwnBytesPassed, ScanFailure> {
        self.current_mut().own_bytes_pass = OwnBytesPass::NotRunForThisKind;
        if self.found_where_an_object_no_types_are_sought_in_starts(kind)? == Flow::Abort {
            return Ok(OwnBytesPassed::Aborted);
        }
        Ok(nothing_waits_for_the_parts_of(
            kind,
            OpenedStretches::default(),
        ))
    }

    fn own_bytes_only_debar_matches(
        &mut self,
        kind: ObjectKind,
        as_kind: ObjectKind,
    ) -> Result<OwnBytesPassed, ScanFailure> {
        let mut opened = OpenedStretches::default();
        let flow = match self.content {
            Content::Required if self.ledger.charges_signature_trust() => Flow::Continue,
            Content::Required => self.searched_as_data_with_alerts_waiting(as_kind, &mut opened)?,
            Content::Extra => self.searched_as_data(as_kind, &mut opened)?,
        };
        if flow == Flow::Abort {
            return Ok(OwnBytesPassed::Aborted);
        }
        if self.current().own_bytes_pass == OwnBytesPass::Finished {
            return Ok(nothing_waits_for_the_parts_of(kind, opened));
        }
        self.own_bytes_not_matched(kind)
    }

    fn searched_as_data_with_alerts_waiting(
        &mut self,
        as_kind: ObjectKind,
        opened: &mut OpenedStretches,
    ) -> Result<Flow, ScanFailure> {
        if self.settings.matching == Matching::FirstMatch
            && self.alerts_waiting_for_required_content.hold_a_detection()
        {
            return Ok(Flow::Continue);
        }
        let object = self.current().id;
        let work = self.work_beyond_the_reference();
        match self.trusted_above_without_charge_to_required_content(&work) {
            Ok(false) => {}
            Ok(true) => return Ok(Flow::Continue),
            Err(failure) => {
                self.left_out_of_the_queue(extra_content_left_out_by(failure)?, object);
                return Ok(Flow::Continue);
            }
        }
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        let evidence_before = std::mem::take(&mut self.current_mut().evidence);
        let strong_made_before = std::mem::take(&mut self.strong_made);
        self.results.list_once_required_content_is_scanned();
        let matched = self.as_extra_content(|scan| scan.searched_as_data_apart(as_kind, opened));
        self.results.list_for_the_result();
        self.results.next_pass_of(object);
        let evidence = std::mem::replace(&mut self.current_mut().evidence, evidence_before);
        let strong_made = std::mem::replace(&mut self.strong_made, strong_made_before);
        self.alerts_waiting_for_required_content
            .add(evidence, strong_made);
        if let Err(failure) = matched {
            self.left_out_of_the_queue(extra_content_left_out_by(failure)?, object);
        }
        Ok(Flow::Continue)
    }

    fn searched_as_data_apart(
        &mut self,
        as_kind: ObjectKind,
        opened: &mut OpenedStretches,
    ) -> Result<Flow, ScanFailure> {
        if self.ledger.scan_time_spent() {
            return self.limit_reached(Limit::ScanTime);
        }
        if let Err(limit) = self.ledger.count(self.current().bytes.length()) {
            return self.limit_reached(limit);
        }
        let read_apart = self
            .current()
            .bytes
            .clone()
            .read_again_and_metered_by(self.ledger.shared_work());
        let bytes = std::mem::replace(&mut self.current_mut().bytes, read_apart);
        let searched = self.searched_as_data(as_kind, opened);
        let searched = self.stopped_if_the_work_was_spent(searched);
        self.current_mut().bytes = bytes;
        searched
    }

    fn searched_as_data(
        &mut self,
        as_kind: ObjectKind,
        opened: &mut OpenedStretches,
    ) -> Result<Flow, ScanFailure> {
        let sought = TypesSought::Every;
        let BytesMatched::Finished {
            events,
            types_found,
            ..
        } = self.bytes_matched(
            sought.selection(as_kind),
            &MatchedGroups::default(),
            GroupsKept::Not,
        )?
        else {
            return Ok(Flow::Abort);
        };
        let finds = FindsKept::of(types_found, &self.finds_past_the_count, |_| {
            Ok::<_, ScanFailure>(ActedOn::AtOnce)
        })?;
        let finds = match self.settled_events(events)? {
            EventsSettled::EachScanned => finds,
            EventsSettled::ARescanWasRefused => FindsKept::default(),
            EventsSettled::Aborted => return Ok(Flow::Abort),
        };
        if finds.some_found_no_room {
            self.limit_reached_silently(Limit::HeldTypeFinds);
        }
        self.current_mut().own_bytes_pass = OwnBytesPass::Finished;
        self.current_mut().own_bytes_search = Some(OwnBytesSearch {
            searched_as: as_kind,
            archives: Some(ArchivesSought::AtEveryOffset),
        });
        let typed = self.current().kind;
        let flow = self.found_at_offsets(as_kind, sought, &finds.at_once, opened)?;
        self.current_mut().kind = typed;
        Ok(flow)
    }

    fn found_where_an_object_no_types_are_sought_in_starts(
        &mut self,
        found_in: ObjectKind,
    ) -> Result<Flow, ScanFailure> {
        let is_another_reading_of_bytes_searched_already = matches!(
            self.current().arrival,
            Arrival::Embedded(embedding) if embedding != Embedding::WhatStandsBehindAnEnd
        );
        if is_another_reading_of_bytes_searched_already
            || !self
                .scanned_for
                .content_the_reference_passes_over_is_scanned()
        {
            return Ok(Flow::Continue);
        }
        for found_kind in ObjectKind::all_that_may_start_the_object_they_are_found_in() {
            let kinds = self.image.object_kinds()?.ok_or(TypingError::NoKinds)?;
            let Some(description) = kinds.describe(found_kind).map_err(TypingError::Kinds)? else {
                continue;
            };
            let Some(OffsetAction::Embedded(embedded)) = description.offset_action else {
                continue;
            };
            let scanned_as = embedded.scanned_as;
            if !description.acts_in(found_in) || !self.starts_as(scanned_as)? {
                continue;
            }
            let find = EmbeddedFind {
                found_by: FoundBy::DebarAlone,
                found_kind,
                found_in,
                scanned_as,
                starts_at: 0,
            };
            let sought = TypesSought::BeyondTheReferenceEndingTheObject;
            if self.embedded_find_checked(
                find,
                0,
                sought,
                &mut OpenedStretches::default(),
                &mut LastTaken::default(),
            )? == Flow::Abort
            {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn starts_as(&mut self, scanned_as: ObjectKind) -> Result<bool, ScanFailure> {
        let read_apart = self
            .current()
            .bytes
            .clone()
            .read_again_and_metered_by(self.work_beyond_the_reference());
        self.modules.starts_as(scanned_as, &read_apart)
    }

    fn when_a_find_is_acted_on(&self, found: &TypeFound) -> Result<ActedOn, ScanFailure> {
        let description = self.description(found.kind)?;
        let embedded_beyond_the_reference = description.recognition.found_by == FoundBy::DebarAlone
            && matches!(description.offset_action, Some(OffsetAction::Embedded(_)));
        Ok(if embedded_beyond_the_reference {
            ActedOn::OnceThePartsAreScanned
        } else {
            ActedOn::AtOnce
        })
    }

    fn sought_where_types_are_not_searched(&mut self) -> Result<TypesSought, ScanFailure> {
        let read_apart = self
            .current()
            .bytes
            .clone()
            .read_again_and_metered_by(self.work_beyond_the_reference());
        let ends = match self
            .modules
            .end_with_an_archive_found_beyond_the_reference(&read_apart)
        {
            Ok(ends) => ends,
            Err(
                ModuleError::Damaged { .. }
                | ModuleError::Input(_)
                | ModuleError::Store(StoreError::Refused(_)),
            ) => false,
            Err(ModuleError::Store(StoreError::Fault(fault))) => {
                return Err(ScanFailure::Store(fault));
            }
        };
        Ok(if ends {
            TypesSought::BeyondTheReferenceEndingTheObject
        } else {
            TypesSought::NotAny
        })
    }

    fn fingerprint_the_picture(&mut self, selection: GroupSelection) -> Result<Flow, ScanFailure> {
        let Some(kind_switch) = picture_kind_switch(selection.kind()) else {
            return Ok(Flow::Continue);
        };
        if !selection_tests_picture_fingerprints(self.image, selection)? {
            return Ok(Flow::Continue);
        }
        let object = self.current().bytes.clone();
        let format = match recognised_picture(&object) {
            Ok(Some(format)) => format,
            Ok(None) => return Ok(Flow::Continue),
            Err(InputError::WorkSpent) => return self.limit_reached(Limit::ScanTime),
            Err(failure) => return Err(failure.into()),
        };
        let switched_off = match kind_switch {
            _ if !self.feature_switched_on(EngineFeature::OtherImageFuzzyHash)? => {
                Some(EngineFeature::OtherImageFuzzyHash)
            }
            PictureSwitch::AndTheKind(feature) if !self.feature_switched_on(feature)? => {
                Some(feature)
            }
            PictureSwitch::AndTheKind(_) | PictureSwitch::FingerprintsOnly => None,
        };
        if let Some(feature) = switched_off {
            self.record_a_picture_without_fingerprint(NotScannedCause::SwitchedOffByTheDatabases(
                feature,
            ));
            return Ok(Flow::Continue);
        }
        if self.settings.picture_hashes == PictureHashes::NotMade {
            self.record_a_picture_without_fingerprint(NotScannedCause::SwitchedOff(
                SwitchedOff::PictureHashes,
            ));
            return Ok(Flow::Continue);
        }
        let room = self
            .decoder_history_held
            .lent_to_a_picture_or_script(self.room_asked_for(self.settings.limits.largest_picture));
        match fingerprint_picture(&object, format, room.most()) {
            Ok(PictureFingerprint::Made(fingerprint)) => {
                self.current_mut().picture_fingerprint = Some(fingerprint);
                Ok(Flow::Continue)
            }
            Ok(PictureFingerprint::NotAPicture) => Ok(Flow::Continue),
            Ok(PictureFingerprint::NotMade(why)) => self.picture_left_without_fingerprint(why),
            Err(InputError::WorkSpent) => self.limit_reached(Limit::ScanTime),
            Err(failure) => Err(failure.into()),
        }
    }

    fn room_asked_for(&self, most: Option<u64>) -> RoomAsked {
        RoomAsked {
            most,
            most_beside_every_decoder: self.settings.held_while_one_object_is_matched(),
        }
    }

    fn picture_left_without_fingerprint(
        &mut self,
        why: WhyNoFingerprint,
    ) -> Result<Flow, ScanFailure> {
        match why {
            WhyNoFingerprint::Damaged | WhyNoFingerprint::DecoderPanicked => {
                self.record_fact(Fact::BrokenStructure { at: 0 });
                self.record_a_picture_without_fingerprint(NotScannedCause::Damage);
            }
            WhyNoFingerprint::BeyondTheReferenceBound | WhyNoFingerprint::VariantNotRead => {
                self.record_a_picture_without_fingerprint(NotScannedCause::Unsupported);
            }
            WhyNoFingerprint::MemoryLimit => {
                return self.limit_reached(Limit::PictureMemory);
            }
        }
        Ok(Flow::Continue)
    }

    fn record_a_picture_without_fingerprint(&mut self, cause: NotScannedCause) {
        self.record_not_scanned(WhatWasNotScanned::Fact(PICTURE_FINGERPRINT), cause, None);
    }

    fn found_at_offsets(
        &mut self,
        passed_as: ObjectKind,
        sought: TypesSought,
        types_found: &[TypeFound],
        opened: &mut OpenedStretches,
    ) -> Result<Flow, ScanFailure> {
        let mut last_taken = LastTaken::default();
        let mut last_checked_end = 0u64;
        for found in types_found {
            let description = self.description(found.kind)?;
            let Some(action) = description.offset_action else {
                continue;
            };
            let beyond_the_reference = description.recognition.found_by == FoundBy::DebarAlone;
            if !beyond_the_reference {
                let is_looked_for_to_the_end = stands_unopened(found.kind).is_some();
                if found.offset > 0
                    && is_looked_for_to_the_end
                    && self.would_act_on_a_find(action, &description, found.kind, passed_as)
                {
                    opened.found(FirstFind {
                        kind: found.kind,
                        starts_at: found.offset,
                        cause: self.why_nothing_opened_it(action, found.kind)?,
                    });
                }
                match found.recording {
                    Recording::NotRecorded => continue,
                    Recording::PastTheCount | Recording::PastTheCountForSeveral
                        if is_looked_for_to_the_end =>
                    {
                        self.note_a_find_passed_over(found, action, last_taken);
                        opened.one_is_past_the_count(found.kind);
                        continue;
                    }
                    Recording::PastTheCount | Recording::PastTheCountForSeveral => {
                        if self.would_act_on_a_find(action, &description, found.kind, passed_as) {
                            self.find_past_the_count(found, action, last_taken, opened);
                        }
                        continue;
                    }
                    Recording::WithinTheCount => {}
                }
                if found.offset <= last_taken.up_to {
                    if self.would_act_on_a_find(action, &description, found.kind, passed_as) {
                        self.note_a_find_passed_over(found, action, last_taken);
                    }
                    if found.offset < last_checked_end
                        && last_checked_end < found.offset.saturating_add(SHORTEST_MARK)
                    {
                        self.name_a_find_cut_by_the_one_before(action, found, passed_as);
                    }
                    continue;
                }
                last_taken = LastTaken::at(found.offset);
            }
            let current_kind = self.current().kind.unwrap_or(passed_as);
            match action {
                OffsetAction::Recorded => {}
                OffsetAction::RetypesTheObject => {
                    if KINDS_A_HIDDEN_MARK_LEAVES_AS_THEY_ARE.contains(&current_kind)
                        && self.a_mark_before_hides(found, types_found)?
                    {
                        continue;
                    }
                    if description.acts_in(current_kind)
                        && !self.found_kind_a_switch_leaves_unopened(found.kind)?
                        && self.retyped_where_its_mark_is_found(found.kind, found.offset)?
                            == Flow::Abort
                    {
                        return Ok(Flow::Abort);
                    }
                    if self.current().trusted_by_its_signature {
                        return Ok(Flow::Continue);
                    }
                }
                OffsetAction::Embedded(embedded) => {
                    if !description.acts_in(passed_as) {
                        continue;
                    }
                    let find = EmbeddedFind {
                        found_by: description.recognition.found_by,
                        found_kind: found.kind,
                        found_in: passed_as,
                        scanned_as: embedded.scanned_as,
                        starts_at: found.offset,
                    };
                    let taken_before = last_taken;
                    let checked = self.embedded_find_checked(
                        find,
                        u64::from(embedded.starts_before_the_match),
                        sought,
                        opened,
                        &mut last_taken,
                    )?;
                    if checked == Flow::Abort {
                        return Ok(Flow::Abort);
                    }
                    if last_taken.up_to > taken_before.up_to {
                        last_checked_end = last_taken.up_to.saturating_add(1);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }

    fn find_past_the_count(
        &mut self,
        found: &TypeFound,
        action: OffsetAction,
        last_taken: LastTaken,
        opened: &mut OpenedStretches,
    ) {
        if found.offset > last_taken.up_to {
            self.name_a_find_past_the_count(found, action, opened);
        } else {
            self.note_a_find_passed_over(found, action, last_taken);
        }
    }

    fn name_a_find_past_the_count(
        &mut self,
        found: &TypeFound,
        action: OffsetAction,
        opened: &mut OpenedStretches,
    ) {
        let marked = if self.its_parts_lie_in_sectors() {
            self.object_marked_at(found, action)
        } else {
            None
        };
        if marked.is_some_and(|marked| self.is_no_program(marked.begun)) {
            return;
        }
        let inside = self.current().reading_of_other_parts;
        let reading = marked.and_then(|marked| {
            self.names_held_back
                .readings
                .one_of_a_mark_that_may_lie_in_a_part(marked, inside, &self.accounts)
        });
        if let Some(reading) = reading {
            self.record_left_unscanned_in(reading, OBJECT_FOUND_PAST_THE_RECORDED_COUNT);
        } else {
            self.record_left_unscanned(OBJECT_FOUND_PAST_THE_RECORDED_COUNT);
            opened.everything_is_named_from(found.offset);
        }
    }

    fn object_marked_at(&self, found: &TypeFound, action: OffsetAction) -> Option<ObjectMarked> {
        if found.recording == Recording::PastTheCountForSeveral {
            return None;
        }
        let (kind, starts_before_the_match) = match action {
            OffsetAction::Embedded(embedded) => {
                (embedded.scanned_as, embedded.starts_before_the_match)
            }
            OffsetAction::Recorded => (found.kind, 0),
            OffsetAction::RetypesTheObject => return None,
        };
        Some(ObjectMarked {
            begun: ObjectBegun {
                begins: WhereAPartBegins {
                    container: self.current().id,
                    offset: found
                        .offset
                        .checked_sub(u64::from(starts_before_the_match))?,
                },
                kind,
            },
            mark_ends_at: found.offset.saturating_add(SHORTEST_MARK),
        })
    }

    fn is_no_program(&self, begun: ObjectBegun) -> bool {
        begun.kind == ObjectKind::WindowsExecutable
            && self
                .accounts
                .read_apart(&self.current().bytes)
                .onward_from(begun.begins.offset)
                .is_some_and(|onward| {
                    matches!(
                        self.modules
                            .header_check(begun.kind, &onward, &mut |_| AfterTheEntry::GoOn),
                        Ok(HeaderCheck::HoldsNothingOfItsFormat { .. })
                    )
                })
    }

    fn note_a_find_passed_over(&mut self, found: &TypeFound, action: OffsetAction, by: LastTaken) {
        let Some(reading) = by.read_in else {
            return;
        };
        if let Some(stands_unopened_in) = stands_unopened(found.kind)
            && found.recording != Recording::PastTheCountForSeveral
        {
            let at_the_mark = ObjectWindow {
                offset: found.offset,
                length: 1,
            };
            let read_apart = self.accounts.read_apart(&self.current().bytes);
            if matches!(stands_unopened_in(&read_apart, at_the_mark), Ok(false)) {
                return;
            }
        }
        let marked = self.object_marked_at(found, action);
        if marked.is_some_and(|marked| self.is_no_program(marked.begun)) {
            return;
        }
        let readings = &mut self.names_held_back.readings;
        if let Some(marked) = marked {
            readings.passed_over_a_mark(reading, marked, &self.accounts);
        } else {
            readings.is_answered_for_by_nothing(reading);
        }
    }

    fn its_parts_lie_in_sectors(&self) -> bool {
        let account = self.current().account.as_ref();
        account.is_some_and(|account| account.its_parts_lie == ItsPartsLie::InSectors)
    }

    fn name_a_find_cut_by_the_one_before(
        &mut self,
        action: OffsetAction,
        found: &TypeFound,
        passed_as: ObjectKind,
    ) {
        let OffsetAction::Embedded(embedded) = action else {
            return;
        };
        let find = EmbeddedFind {
            found_by: FoundBy::TheReference,
            found_kind: found.kind,
            found_in: passed_as,
            scanned_as: embedded.scanned_as,
            starts_at: found.offset,
        };
        self.name_a_find_left_out(&find, LeftOutOfAFind::ForItsDamage);
    }

    fn embedded_find_checked(
        &mut self,
        find: EmbeddedFind,
        starts_before_the_match: u64,
        sought: TypesSought,
        opened: &mut OpenedStretches,
        last_taken: &mut LastTaken,
    ) -> Result<Flow, ScanFailure> {
        let beyond_the_reference = find.found_by == FoundBy::DebarAlone;
        if find.starts_at <= starts_before_the_match
            && !self.is_opened_where_the_object_starts(&find, starts_before_the_match)
        {
            return Ok(Flow::Continue);
        }
        let starts_at = find.starts_at.saturating_sub(starts_before_the_match);
        let Some(from) = self.current().bytes.onward_from(starts_at) else {
            return Ok(Flow::Continue);
        };
        if self.embedded_find_a_switch_leaves_unopened(find, &from)? {
            return Ok(Flow::Continue);
        }
        if beyond_the_reference
            && sought == TypesSought::Every
            && self.left_out_for_want_of_a_place()
        {
            return Ok(Flow::Continue);
        }
        self.work_of_content_found_by(find.found_by)
            .charge_setup(SetupWork::EmbeddedFindChecked);
        let host_kind = self.current_kind();
        let modules = self.modules;
        let mut tested = Ok(Flow::Continue);
        let check = modules.header_check(find.scanned_as, &from, &mut |entry| {
            self.entry_tested_while(host_kind, &entry, &mut tested)
        });
        if tested? == Flow::Abort {
            return Ok(Flow::Abort);
        }
        let mut opened_beside_what_is_left = OpenedStretches::default();
        let mut opened = opened;
        let mut reading = None;
        let (bytes, its_end) = match check {
            Ok(HeaderCheck::HoldsFewerBytesThanItsHeader { length }) => {
                opened = &mut opened_beside_what_is_left;
                checked_extent(from, length)
            }
            Ok(HeaderCheck::NotNeeded | HeaderCheck::HoldsToTheEnd) => (from, ItsEnd::NotStated),
            Ok(HeaderCheck::HoldsNothingOfItsFormat { because: _ }) => {
                return Ok(Flow::Continue);
            }
            Ok(HeaderCheck::LeavesOut(left_out)) => {
                let find = EmbeddedFind { starts_at, ..find };
                return Ok(self.name_a_find_left_out(&find, left_out));
            }
            Err(ModuleError::Damaged { .. }) => {
                let find = EmbeddedFind { starts_at, ..find };
                return Ok(self.name_a_find_left_out(&find, LeftOutOfAFind::ForItsDamage));
            }
            Err(ModuleError::Input(error)) => return Err(error.into()),
            Err(ModuleError::Store(StoreError::Fault(fault))) => {
                return Err(ScanFailure::Store(fault));
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                return self.limit_reached(limit);
            }
            Ok(HeaderCheck::Holds { length }) => {
                reading = self.reading_of_what_begins_at(starts_at, find.scanned_as);
                if !beyond_the_reference {
                    *last_taken = LastTaken {
                        up_to: end_of_checked_header(find.starts_at, length),
                        read_in: reading,
                    };
                }
                checked_extent(from, length)
            }
        };
        let reading =
            reading.or_else(|| self.reading_of_what_begins_at(starts_at, find.scanned_as));
        if self.is_described_as_an_executable(find.scanned_as)?
            && self
                .settings
                .limits
                .largest_embedded_executable
                .is_some_and(|largest| bytes.length() > largest)
        {
            return Ok(self.as_met_in_a_reading(reading, |scan| {
                scan.limit_reached_silently(Limit::LargestEmbeddedExecutable)
            }));
        }
        let find = EmbeddedFind { starts_at, ..find };
        Ok(
            match self.embedded_find_scanned(find, sought, (bytes, its_end), reading, opened)? {
                Child::Aborted => Flow::Abort,
                Child::Scanned
                | Child::Trusted
                | Child::Refused(_)
                | Child::Queued
                | Child::LeftOutOfTheQueue
                | Child::FailedOnItsOwn => Flow::Continue,
            },
        )
    }

    fn is_opened_where_the_object_starts(
        &self,
        find: &EmbeddedFind,
        starts_before_the_match: u64,
    ) -> bool {
        find.found_by == FoundBy::DebarAlone
            && find.starts_at == starts_before_the_match
            && find.found_kind.may_start_the_object_it_is_found_in()
            && self.current_kind() != find.scanned_as
            && self.current().arrival != Arrival::PartAnotherOpensAs(find.scanned_as)
            && self
                .scanned_for
                .content_the_reference_passes_over_is_scanned()
    }

    fn name_a_find_left_out(&mut self, find: &EmbeddedFind, left_out: LeftOutOfAFind) -> Flow {
        if !self.content_left_unscanned_matters()
            || self.embedding_of(find) == Embedding::FragmentOfAMemberAPartScanned
            || self
                .the_part_searched_around(
                    find.scanned_as,
                    &(find.starts_at..find.starts_at.saturating_add(1)),
                )
                .is_some()
        {
            return Flow::Continue;
        }
        if find.scanned_as == FOUND_AS_ONE_MEMBER {
            self.current_mut()
                .members_left_out
                .push((find.starts_at, left_out));
            return Flow::Continue;
        }
        let reading = self.reading_of_what_begins_at(find.starts_at, find.scanned_as);
        self.as_met_in_a_reading(reading, |scan| scan.name_what_was_left_out(left_out))
    }

    fn as_met_in_a_reading<T>(
        &mut self,
        reading: Option<ReadingId>,
        naming: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let around = self.current().reading_of_other_parts;
        self.current_mut().reading_of_other_parts = reading.or(around);
        let named = naming(self);
        self.current_mut().reading_of_other_parts = around;
        named
    }

    fn name_what_was_left_out(&mut self, left_out: LeftOutOfAFind) -> Flow {
        match left_out {
            LeftOutOfAFind::ForItsDamage => self.limit_reached_silently(Limit::DamagedStructure),
            LeftOutOfAFind::NamedBy(fact) => {
                if let Some(left) = left_unscanned_by(fact) {
                    self.record_left_unscanned(left);
                }
                Flow::Continue
            }
        }
    }

    fn the_part_searched_around(
        &mut self,
        kind: ObjectKind,
        sought: &Range<u64>,
    ) -> Option<Range<u64>> {
        let carrying = self
            .current_mut()
            .bytes_its_parts_carry
            .holding_whole(sought.start, sought.end);
        let was_searched = |carrying: &CarriedStretch| {
            carrying.part.archives == Some(ArchivesSought::AtEveryOffset)
                || self
                    .modules
                    .claiming(kind)
                    .any(|module| module.kinds().contains(&carrying.part.searched_as))
        };
        carrying
            .filter(was_searched)
            .map(|carrying| carrying.start..carrying.end)
            .or_else(|| {
                let account = self.current().account.as_ref()?;
                account.what_its_parts_scanned_around(sought)
            })
    }

    fn embedded_find_scanned(
        &mut self,
        find: EmbeddedFind,
        sought: TypesSought,
        (bytes, its_end): (Object<'o>, ItsEnd),
        reading: Option<ReadingId>,
        opened: &mut OpenedStretches,
    ) -> Result<Child, ScanFailure> {
        if self.nested_in_a_certificate_table() {
            return Ok(Child::Aborted);
        }
        self.current_mut()
            .objects_its_search_found
            .push(EmbeddedObjectFound {
                starts_at: find.starts_at,
                scanned_as: find.scanned_as,
            });
        let EmbeddedFind {
            found_by,
            scanned_as: kind,
            ..
        } = find;
        let beyond_the_reference = found_by == FoundBy::DebarAlone;
        let Some((mut bytes, its_end)) =
            self.within_its_proved_extent(beyond_the_reference, find, sought, (bytes, its_end))?
        else {
            return Ok(Child::Scanned);
        };
        if beyond_the_reference
            && sought == TypesSought::BeyondTheReferenceEndingTheObject
            && self.left_out_for_want_of_a_place()
        {
            return Ok(Child::Scanned);
        }
        bytes.note_the_object_it_was_found_in(&self.current().bytes);
        let opened_in_place = opened.opened(find.starts_at, bytes, its_end);
        let mut child = FoundChild::embedded(self.embedding_of(&find), kind, opened_in_place);
        child.begins.reading_of_other_parts = reading;
        let outcome = self.found_child(found_by, child)?;
        if kind == FOUND_AS_ONE_MEMBER && outcome.is_scanned_or_answered_for_by_the_queue() {
            self.note_a_member_scanned_where_it_starts(find.starts_at);
        }
        Ok(outcome)
    }

    fn where_a_part_begins(&self, part: &PartInTheAccount) -> Option<(WhereAPartBegins, ReadBy)> {
        let current = self.current();
        let (offset, read_by) = current.account.as_ref()?.where_a_part_begins(part)?;
        let container = current.id;
        Some((WhereAPartBegins { container, offset }, read_by))
    }

    fn reading_of_what_begins_at(&mut self, offset: u64, kind: ObjectKind) -> Option<ReadingId> {
        let current = self.current();
        if kind == FOUND_AS_ONE_MEMBER || !self.its_parts_lie_in_sectors() {
            return None;
        }
        let begins = WhereAPartBegins {
            container: current.id,
            offset,
        };
        let inside = current.reading_of_other_parts;
        self.names_held_back
            .readings
            .one_of_an_object_found_where_it_begins(
                ObjectBegun { begins, kind },
                inside,
                &self.accounts,
            )
    }

    fn within_its_proved_extent(
        &mut self,
        beyond_the_reference: bool,
        find: EmbeddedFind,
        sought: TypesSought,
        (from, its_end): (Object<'o>, ItsEnd),
    ) -> Result<Option<(Object<'o>, ItsEnd)>, ScanFailure> {
        let kind = find.scanned_as;
        if !beyond_the_reference {
            return Ok(Some((from, its_end)));
        }
        let parent = self.current().id;
        let read_apart = from
            .clone()
            .read_again_and_metered_by(self.work_beyond_the_reference());
        let extent = match self
            .modules
            .extent_found_beyond_the_reference(kind, &read_apart)
        {
            Ok(extent) => extent,
            Err(ModuleError::Damaged { .. }) => ExtentFound::Unestablished {
                marker_ends_at: None,
            },
            Err(ModuleError::Input(error)) => {
                let limit = extra_content_left_out_by(ScanFailure::Input(error))?;
                self.left_out_of_the_queue(limit, parent);
                return Ok(None);
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                self.left_out_of_the_queue(limit, parent);
                return Ok(None);
            }
            Err(ModuleError::Store(StoreError::Fault(fault))) => {
                return Err(ScanFailure::Store(fault));
            }
        };
        if self.found_again_by_the_part_carrying_it(find, extent, from.length())? {
            return Ok(None);
        }
        if sought == TypesSought::BeyondTheReferenceEndingTheObject {
            if extent != ExtentFound::ToTheEnd {
                return Ok(None);
            }
            if !NO_COMPARISON_PROVES_AN_ARCHIVE_ENDING.contains(&find.found_in) {
                return Ok(Some((from, ItsEnd::Stated)));
            }
            self.omission_recorded_at(Limit::NotBuilt, parent, OmittedContent::Extra);
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
            return Ok(match self.scanned_for.unproved_extra_content() {
                UnprovedExtraContent::Scanned => Some((from, ItsEnd::Stated)),
                UnprovedExtraContent::LeftOut => None,
            });
        }
        let (unproved, named) = match extent {
            ExtentFound::ToTheEnd => return Ok(Some((from, ItsEnd::Stated))),
            ExtentFound::EndsBefore { length } => (checked_extent(from, length), Limit::NotBuilt),
            ExtentFound::Unestablished { .. } => {
                ((from, ItsEnd::NotStated), Limit::DamagedStructure)
            }
            ExtentFound::OpenedByNoOtherExtractor { starts_at } => {
                let Some(archive) = from.onward_from(starts_at) else {
                    return Ok(None);
                };
                ((archive, ItsEnd::NotStated), Limit::NotBuilt)
            }
            ExtentFound::NoArchive => return Ok(None),
        };
        self.omission_recorded_at(named, parent, OmittedContent::Extra);
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        Ok(match self.scanned_for.unproved_extra_content() {
            UnprovedExtraContent::Scanned => Some(unproved),
            UnprovedExtraContent::LeftOut => None,
        })
    }

    fn found_again_by_the_part_carrying_it(
        &mut self,
        find: EmbeddedFind,
        extent: ExtentFound,
        onward_length: u64,
    ) -> Result<bool, ScanFailure> {
        let (length, whole) = match extent {
            ExtentFound::ToTheEnd => (onward_length, true),
            ExtentFound::EndsBefore { length } => (length, true),
            ExtentFound::Unestablished {
                marker_ends_at: Some(marker_ends_at),
            } => (marker_ends_at, false),
            ExtentFound::Unestablished {
                marker_ends_at: None,
            }
            | ExtentFound::OpenedByNoOtherExtractor { .. }
            | ExtentFound::NoArchive => return Ok(false),
        };
        let Some(end) = find.starts_at.checked_add(length) else {
            return Ok(false);
        };
        let Some(carrying) = self
            .current_mut()
            .bytes_its_parts_carry
            .holding_whole(find.starts_at, end)
        else {
            return Ok(false);
        };
        if carrying.starts_the_part && carrying.start == find.starts_at {
            return Ok(carrying.part.searched_as == find.scanned_as);
        }
        let found = self.description(find.found_kind)?;
        Ok(match carrying.part.archives {
            Some(ArchivesSought::AtEveryOffset) => self
                .current_mut()
                .bytes_its_parts_carry
                .found_by_a_part(EmbeddedObjectFound {
                    starts_at: find.starts_at,
                    scanned_as: find.scanned_as,
                }),
            Some(ArchivesSought::EndingTheObject { matched_as }) => {
                whole
                    && carrying.ends_the_part
                    && end == carrying.end
                    && found.acts_in(carrying.part.searched_as)
                    && found.acts_in(matched_as)
            }
            None => false,
        })
    }

    fn work_beyond_the_reference(&self) -> WorkMeter {
        match self.content {
            Content::Extra => self.ledger.shared_work(),
            Content::Required => self.extra_work.meter(),
        }
    }

    fn a_mark_before_hides(
        &self,
        found: &TypeFound,
        types_found: &[TypeFound],
    ) -> Result<bool, ScanFailure> {
        let mut winning = None;
        for before in types_found.iter().take_while(|before| *before != found) {
            let rank = self.description(before.kind)?.recognition;
            if rank.replaces(winning) {
                winning = Some(rank.priority);
            }
        }
        let rank = self.description(found.kind)?.recognition;
        Ok(!rank.replaces(winning))
    }

    fn retyped_where_its_mark_is_found(
        &mut self,
        marked: ObjectKind,
        recognised_at: u64,
    ) -> Result<Flow, ScanFailure> {
        let kind = match self.kind_its_header_confirms(marked)? {
            Stepped::On(kind) => kind,
            Stepped::Ended(flow) => return Ok(flow),
        };
        let was_opened_at_a_mark = self.current().opened_at_a_mark_as.contains(&kind);
        let was_opened_before_its_own_bytes =
            was_opened_at_a_mark || self.current().hooks_reached_as == Some(kind);
        if !was_opened_at_a_mark {
            self.current_mut().opened_at_a_mark_as.push(kind);
        }
        self.is_typed_again_as(kind);
        if !KINDS_THEIR_MODULE_NAMES_AT_A_MARK.contains(&kind) {
            self.note_a_kind_left_unopened(kind, None)?;
        }
        self.current_mut()
            .bytes
            .note_the_mark_it_was_recognised_by(Some(recognised_at));
        let flow =
            self.opened_at_a_mark(kind, was_opened_before_its_own_bytes, was_opened_at_a_mark);
        self.current_mut()
            .bytes
            .note_the_mark_it_was_recognised_by(None);
        flow
    }

    fn is_typed_again_as(&mut self, kind: ObjectKind) {
        let current = self.current_mut();
        current.kind = Some(kind);
        current
            .broken_unless_opened_as
            .take_if(|broken| broken.kind == kind);
    }

    fn opened_at_a_mark(
        &mut self,
        kind: ObjectKind,
        was_opened_before_its_own_bytes: bool,
        was_opened_at_a_mark: bool,
    ) -> Result<Flow, ScanFailure> {
        for (stage, was_opened) in [
            (Stage::BeforeOwnBytes, was_opened_before_its_own_bytes),
            (Stage::WhereItsMarkIsFound, was_opened_at_a_mark),
        ] {
            let modules = self
                .modules
                .for_kind(kind, stage)
                .filter(|module| !was_opened || module.opens_an_object_again_at_each_mark());
            if self.run_those_for(kind, modules)? == Flow::Abort {
                return Ok(Flow::Abort);
            }
            if self.current().trusted_by_its_signature {
                break;
            }
        }
        Ok(Flow::Continue)
    }

    fn kind_its_header_confirms(
        &mut self,
        marked: ObjectKind,
    ) -> Result<Stepped<ObjectKind>, ScanFailure> {
        let host_kind = self.current_kind();
        let bytes = self.current().bytes.clone();
        let modules = self.modules;
        let mut tested = Ok(Flow::Continue);
        let mut each_entry =
            |entry: ContainerEntry| self.entry_tested_while(host_kind, &entry, &mut tested);
        let checked = modules.header_check(marked, &bytes, &mut each_entry);
        let refined = match checked {
            Ok(HeaderCheck::HoldsNothingOfItsFormat { because: _ }) | Err(_) => Ok(None),
            Ok(
                HeaderCheck::NotNeeded
                | HeaderCheck::HoldsToTheEnd
                | HeaderCheck::Holds { .. }
                | HeaderCheck::HoldsFewerBytesThanItsHeader { .. }
                | HeaderCheck::LeavesOut(_),
            ) => modules.refined_kind(marked, &bytes, &mut each_entry),
        };
        if tested? == Flow::Abort {
            return Ok(Stepped::Ended(Flow::Abort));
        }
        Ok(match (checked, refined) {
            (Ok(HeaderCheck::HoldsNothingOfItsFormat { because: _ }), _) => {
                Stepped::Ended(Flow::Continue)
            }
            (Ok(_), Ok(refined)) => Stepped::On(refined.unwrap_or(marked)),
            (Ok(_), Err(ModuleError::Damaged { .. })) => Stepped::On(marked),
            (Ok(_), Err(error)) | (Err(error), _) => Stepped::Ended(self.module_stopped(error)?),
        })
    }

    fn found_kind_a_switch_leaves_unopened(
        &mut self,
        kind: ObjectKind,
    ) -> Result<bool, ScanFailure> {
        if self.switch_leaving_unopened(kind)?.is_none() {
            return Ok(false);
        }
        if self.content_left_unscanned_matters()
            && let Some(unopened) = kind_left_unopened(kind)
        {
            let cause = self.why_unopened(kind)?;
            self.record_left_unscanned(unopened.left_unscanned(cause));
        }
        Ok(true)
    }

    fn every_executable_feature_leaves_unopened(
        &mut self,
        kind: ObjectKind,
    ) -> Result<bool, ScanFailure> {
        for feature in EngineFeature::OF_WINDOWS_EXECUTABLES {
            if !self.feature_switched_off(feature)? {
                return Ok(false);
            }
        }
        if self.content_left_unscanned_matters()
            && let Some(unopened) = kind_left_unopened(kind)
        {
            self.record_left_unscanned(unopened.left_unscanned(
                NotScannedCause::SwitchedOffByTheDatabases(EngineFeature::ExecutableSectionHashes),
            ));
        }
        Ok(true)
    }

    fn embedded_find_a_switch_leaves_unopened(
        &mut self,
        find: EmbeddedFind,
        from: &Object<'o>,
    ) -> Result<bool, ScanFailure> {
        if find.scanned_as == ObjectKind::WindowsExecutable {
            return self.every_executable_feature_leaves_unopened(find.scanned_as);
        }
        if self.switch_leaving_unopened(find.scanned_as)?.is_none() {
            return Ok(false);
        }
        if !self.content_left_unscanned_matters() {
            return Ok(true);
        }
        let modules = self.modules;
        let read_apart = from
            .clone()
            .read_again_and_metered_by(self.work_beyond_the_reference());
        let holds = if find.found_by == FoundBy::DebarAlone {
            !matches!(
                modules.extent_found_beyond_the_reference(find.scanned_as, &read_apart),
                Ok(ExtentFound::NoArchive)
            )
        } else {
            !matches!(
                modules.header_check(find.scanned_as, &read_apart, &mut |_| AfterTheEntry::GoOn),
                Ok(HeaderCheck::HoldsNothingOfItsFormat { .. })
            )
        };
        if holds {
            self.found_kind_a_switch_leaves_unopened(find.scanned_as)?;
        }
        Ok(true)
    }

    fn retype(
        &mut self,
        kind: ObjectKind,
        recognised_at: Option<u64>,
    ) -> Result<Flow, ScanFailure> {
        self.is_typed_again_as(kind);
        self.note_a_kind_left_unopened(kind, None)?;
        self.current_mut()
            .bytes
            .note_the_mark_it_was_recognised_by(recognised_at);
        let flow = self.run_those_for(kind, self.modules.for_kind(kind, Stage::BeforeOwnBytes));
        self.current_mut()
            .bytes
            .note_the_mark_it_was_recognised_by(None);
        flow
    }

    fn extra_pass(
        &mut self,
        typed_from_first_bytes: ObjectKind,
        matched_before: GroupsHeld,
    ) -> Result<Flow, ScanFailure> {
        let Some(again_as) = self.description(typed_from_first_bytes)?.matched_again_as else {
            return Ok(Flow::Continue);
        };
        self.pass(GroupSelection::ForKind(again_as), matched_before)
    }

    fn admitting_beyond_the_reference<'a>(
        &mut self,
        selection: GroupSelection,
        bytes: &Object<'o>,
        search: &'a EndingArchiveSearch,
    ) -> Option<Box<AdmitsBeyondTheReference<'a>>>
    where
        'i: 'a,
        'm: 'a,
        'o: 'a,
        'r: 'a,
    {
        match selection {
            GroupSelection::ForKindRecognisingKindsBeyondTheReference(host_kind) => {
                let read_apart = bytes
                    .clone()
                    .read_again_and_metered_by(self.work_beyond_the_reference());
                Some(admitting_only_archives_ending(
                    self.image,
                    self.modules,
                    host_kind,
                    read_apart,
                    search,
                ))
            }
            GroupSelection::ForKindRecognisingTypes(host_kind) => {
                let kind = self.current_kind();
                let text = holds_encoded_data(kind).then(|| {
                    bytes
                        .clone()
                        .read_again_and_metered_by(self.work_beyond_the_reference())
                });
                Some(admitting_only_kinds_acting_in(
                    self.image,
                    host_kind,
                    MarksNamedIn::an_object(kind, text),
                    search,
                ))
            }
            GroupSelection::ForKind(_)
            | GroupSelection::ForKindPlacedFromTheStartAlone(_)
            | GroupSelection::TypeRecognitionOnly(_)
            | GroupSelection::TypeRecognitionAtEveryOffset(_) => None,
        }
    }

    fn ending_archive_left_unproved(
        &mut self,
        search: EndingArchiveSearch,
    ) -> Result<(), ScanFailure> {
        for MarkLeftUnopened { kind, at } in search.marks_left_unopened() {
            if let Some(unopened) = kind_left_unopened(kind) {
                let cause = self.why_unopened(kind)?;
                let left = unopened.left_unscanned(cause);
                if kind == ObjectKind::UuencodedDataInAText {
                    self.record_uuencoded_data(left, at);
                } else {
                    self.record_left_unscanned(left);
                }
            }
        }
        if let Some(limit) = search.left_unproved_by()? {
            let parent = self.current().id;
            self.omission_recorded_at(limit, parent, OmittedContent::Extra);
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
        }
        Ok(())
    }

    fn pass(
        &mut self,
        selection: GroupSelection,
        matched_before: GroupsHeld,
    ) -> Result<Flow, ScanFailure> {
        let matched = self.bytes_matched(selection, &matched_before.groups, GroupsKept::Not)?;
        drop(matched_before);
        let BytesMatched::Finished { events, .. } = matched else {
            return Ok(Flow::Abort);
        };
        Ok(match self.settled_events(events)? {
            EventsSettled::EachScanned | EventsSettled::ARescanWasRefused => Flow::Continue,
            EventsSettled::Aborted => Flow::Abort,
        })
    }

    fn bytes_matched(
        &mut self,
        selection: GroupSelection,
        matched_before: &MatchedGroups,
        kept: GroupsKept,
    ) -> Result<BytesMatched, ScanFailure> {
        let layer = self.current().id;
        self.results.next_pass_of(layer);
        self.current_mut().its_last_pass_led_to = LedTo::Something;
        let bytes = self.current().bytes.clone();
        let length = bytes.length();
        let hashes = self.settings.hashes();
        let hashes_are_looked_up = self.current().arrival.has_its_hashes_looked_up();
        let needs = if hashes_are_looked_up {
            whole_object_digest_needs(self.image, length, hashes)
        } else {
            WholeObjectDigestNeeds::default()
        };
        let digest_need = needs.detection_and_trust;
        let ancestors = self.layers.ancestor_kinds();
        let context = ObjectContext {
            ancestors: &ancestors,
            depth: self.current().depth,
            retyped: self.current().arrival == Arrival::Retyped,
        };
        let missing_digests = self.current().digests.missing_from(digest_need);
        let mark = self
            .may_hold_archives_to_settle()
            .then(|| self.modules.mark_ending_archives())
            .flatten()
            .filter(|_| self.current().holds_the_mark_ending_archives.is_none());
        let watched = ReadsWatched::new(&bytes, self.observer.records_sightings(), mark);
        let ending_archive_search = EndingArchiveSearch::keeping_each_place_of_uuencoded_data(
            self.current()
                .within
                .the_text()
                .map(|_| self.accounts.memory().growing_room()),
        );
        let admits_beyond_the_reference =
            self.admitting_beyond_the_reference(selection, &bytes, &ending_archive_search);
        let mut room_for_version_information =
            RoomForVersionInformation::within(&self.regenerated_reading);
        let matched = match_own_bytes(
            self.image,
            &watched,
            self.pattern_request(selection, length, context),
            DigestsWhileRead {
                needed: missing_digests,
                past_the_patterns: self.current().digests.missing_from(needs.trust),
            },
            matched_before,
            admits_beyond_the_reference,
            MatchingAllowance {
                work: self.ledger.work(),
                version_information: &mut room_for_version_information,
            },
        );
        self.version_information_let_go(room_for_version_information);
        self.ending_archive_left_unproved(ending_archive_search)?;
        if let Some(holds_the_mark) = watched.holds_the_mark() {
            self.current_mut().holds_the_mark_ending_archives = Some(holds_the_mark);
        }
        if let Some(reads) = watched.finish() {
            self.sighted(Sight::Matched {
                matched_as: selection.kind(),
                length,
                reads,
            });
        }
        let matched = match matched? {
            OwnBytesEnd::Matched(matched) => matched,
            OwnBytesEnd::ScannedFileUnconfirmed {
                found_before,
                failure,
            } => return self.unconfirmed_after_matching(&found_before, failure),
        };
        self.limits_of_matching_reached(&matched.outcomes);
        if let Some(digests) = matched.digests_while_read {
            let layer = self.current_mut();
            layer.digests = layer.digests.joined_with(digests);
        }
        if self.ledger.scan_time_spent() {
            return self.stopped_by_the_scan_work_limit(&matched.outcomes);
        }
        let mut outcomes = matched.outcomes;
        if outcomes.hold_nothing() {
            self.current_mut().its_last_pass_led_to = LedTo::Nothing;
        }
        let matched_groups = self.groups_held(std::mem::take(&mut outcomes.matched_groups), kept);
        let events = self.events_held(&mut outcomes.logical);
        if self.alert_each_listed(&mut outcomes)? == Flow::Abort {
            return Ok(BytesMatched::Aborted);
        }
        if hashes_are_looked_up && self.digests_matched(digest_need, length)? == Flow::Abort {
            return Ok(BytesMatched::Aborted);
        }
        Ok(BytesMatched::Finished {
            events,
            types_found: outcomes.types_found,
            matched_groups,
        })
    }

    fn events_held(&mut self, logical: &mut LogicalFindings) -> EventsHeld {
        let events = EventsHeld {
            _room: self.results.charged_with(logical.held_bytes()),
            events: std::mem::take(&mut logical.events),
        };
        if logical.do_not_cache {
            self.current_mut().do_not_cache = true;
        }
        if logical.asked_for_past_the_room {
            self.record_left_unscanned(ASKED_FOR_PAST_THE_ROOM);
        }
        if logical.asked_for_past_the_room || logical.repeated_rescans_left_out {
            self.results.something_found_no_room();
        }
        events
    }

    fn version_information_let_go(&mut self, room: RoomForVersionInformation) {
        if room.left_some_out() {
            self.limit_reached_silently(Limit::RegeneratedReadingMemory);
        }
        drop(room);
    }

    fn alert_each_listed(&mut self, outcomes: &mut PatternOutcomes) -> Result<Flow, ScanFailure> {
        let _while_each_is_listed = self.results.charged_with(widened(
            outcomes
                .detections
                .capacity()
                .saturating_mul(size_of::<PatternDetection>()),
        ));
        let alerted = self.alert_each_found(outcomes)?;
        outcomes.detections = Vec::new();
        Ok(alerted)
    }

    fn limits_of_matching_reached(&mut self, outcomes: &PatternOutcomes) {
        if outcomes.regular_expressions_skipped {
            self.limit_reached_silently(Limit::LargestRegularExpressionObject);
        }
        if outcomes.waiting_candidates_given_up {
            self.limit_reached_silently(Limit::WaitingCandidates);
        }
        self.type_finds_limits_reached(outcomes.type_finds);
        for bound in &outcomes.backtracking_bounds_reached {
            self.limit_reached_silently(limit_of_the_bound(*bound));
        }
    }

    fn digests_matched(
        &mut self,
        digest_need: DigestNeed,
        length: u64,
    ) -> Result<Flow, ScanFailure> {
        let hashes = self.settings.hashes();
        let digests = self.current_mut().digests(digest_need)?;
        if self.observer.records_sightings() && !digest_need.is_empty() {
            self.sighted(Sight::Hashed(digests));
        }
        for detection in whole_object_detections(self.image, length, &digests, hashes)? {
            if self.alert(
                FoundThrough::AnythingElse,
                DetectedName::OfTheImage(detection.name),
                detection.indicator,
            )? == Flow::Abort
            {
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn groups_held(&self, groups: MatchedGroups, kept: GroupsKept) -> GroupsHeld {
        match kept {
            GroupsKept::ForAnotherPass => GroupsHeld {
                _room: Some(self.results.charged_with(groups.held_bytes())),
                groups,
            },
            GroupsKept::Not => GroupsHeld::default(),
        }
    }

    fn alert_each_found(&mut self, outcomes: &PatternOutcomes) -> Result<Flow, ScanFailure> {
        let listed = outcomes.detections.iter().map(|detection| {
            (
                FoundThrough::PatternsAlone,
                DetectedName::OfTheImage(detection.name),
                detection.indicator,
            )
        });
        let left_unlisted = [
            (FoundThrough::PatternsAlone, outcomes.unlisted),
            (FoundThrough::ALogicalSignature, outcomes.logical.unlisted),
        ]
        .into_iter()
        .flat_map(|(through, unlisted)| {
            [
                (unlisted.strong, Indicator::Strong),
                (
                    unlisted.potentially_unwanted,
                    Indicator::PotentiallyUnwanted,
                ),
            ]
            .into_iter()
            .filter(|(found, _)| *found)
            .map(move |(_, indicator)| (through, DetectedName::LeftUnlisted, indicator))
        });
        for (through, name, indicator) in listed.chain(left_unlisted) {
            if self.alert(through, name, indicator)? == Flow::Abort {
                if outcomes.unlisted.strong {
                    self.results.something_found_no_room();
                }
                return Ok(Flow::Abort);
            }
        }
        Ok(Flow::Continue)
    }

    fn settled_events(&mut self, held: EventsHeld) -> Result<EventsSettled, ScanFailure> {
        let EventsHeld { events, _room } = held;
        let bytes = self.current().bytes.clone();
        let mut icons = None;
        let mut room_for_icons = self.regenerated_reading.growing_room();
        let mut a_rescan_was_refused = false;
        for event in events {
            if self.compares_icons_for_nothing(&event)? {
                continue;
            }
            let event = match self.with_its_icons_compared(
                event,
                &mut icons,
                &mut room_for_icons,
                &bytes,
            )? {
                IconsSettled::Event(event) => event,
                IconsSettled::NotAlike => continue,
                IconsSettled::Aborted => return Ok(EventsSettled::Aborted),
            };
            let child = match event {
                LogicalEvent::Detection(detection) => {
                    match self.alert(
                        FoundThrough::ALogicalSignature,
                        DetectedName::OfTheImage(detection.name),
                        detection.indicator,
                    )? {
                        Flow::Continue => Child::Scanned,
                        Flow::Abort => Child::Aborted,
                    }
                }
                LogicalEvent::Rescan(kind) => {
                    let _room = self.room_for_the_icons_kept(&mut icons);
                    self.rescanned(kind, bytes.clone())?
                }
                LogicalEvent::ProgramTrigger(trigger) => {
                    let _room = self.room_for_the_icons_kept(&mut icons);
                    match self.program_triggered(&trigger)? {
                        Flow::Continue => Child::Scanned,
                        Flow::Abort => Child::Aborted,
                    }
                }
                LogicalEvent::IfIconsMatch { .. } => Child::Scanned,
            };
            match child {
                Child::Scanned
                | Child::Trusted
                | Child::Queued
                | Child::LeftOutOfTheQueue
                | Child::FailedOnItsOwn => {}
                Child::Aborted => return Ok(EventsSettled::Aborted),
                Child::Refused(_) => a_rescan_was_refused = true,
            }
        }
        Ok(if a_rescan_was_refused {
            EventsSettled::ARescanWasRefused
        } else {
            EventsSettled::EachScanned
        })
    }

    fn room_for_the_icons_kept(&self, icons: &mut Option<IconLikeness>) -> Option<GrowingRoom> {
        let room = self.results.room_for(icons.as_ref()?.held_bytes());
        if room.is_none() {
            *icons = None;
        }
        room
    }

    fn compares_icons_for_nothing(&self, event: &LogicalEvent) -> Result<bool, ScanFailure> {
        let LogicalEvent::IfIconsMatch {
            then: SignatureOutcome::ProgramTrigger(trigger),
            ..
        } = event
        else {
            return Ok(false);
        };
        Ok(matches!(
            self.what_a_trigger_asks(trigger.outcome)?,
            TriggerAsks::Nothing
        ))
    }

    fn with_its_icons_compared(
        &mut self,
        event: LogicalEvent,
        icons: &mut Option<IconLikeness>,
        room_for_icons: &mut GrowingRoom,
        bytes: &dyn ObjectBytes,
    ) -> Result<IconsSettled, ScanFailure> {
        let LogicalEvent::IfIconsMatch { asked_by, then } = event else {
            return Ok(IconsSettled::Event(event));
        };
        let compared = match icons {
            Some(compared) => compared,
            None => icons.insert(IconLikeness::of(self.icon_signatures()?)),
        };
        let named = asked_by.icon_groups(self.image)?;
        if !compared.names_a_signature(named) {
            return Ok(IconsSettled::NotAlike);
        }
        if !compared.has_icons() {
            if self.ledger.scan_time_spent() {
                return self.icons_out_of_time();
            }
            let measured = match self.measured_icons(bytes, room_for_icons) {
                Ok(measured) => measured,
                Err(InputError::WorkSpent) => return self.icons_out_of_time(),
                Err(failure) => return Err(failure.into()),
            };
            if self.ledger.scan_time_spent() {
                return self.icons_out_of_time();
            }
            compared.set_icons(measured);
        }
        match compared.any_alike(named, &self.ledger.shared_work()) {
            Ok(true) => Ok(IconsSettled::Event(then.into_event())),
            Ok(false) => Ok(IconsSettled::NotAlike),
            Err(InputError::WorkSpent) => self.icons_out_of_time(),
            Err(failure) => Err(failure.into()),
        }
    }

    fn icons_out_of_time(&mut self) -> Result<IconsSettled, ScanFailure> {
        self.record_the_limit(Limit::ScanTime);
        Ok(match self.alert_the_limit(Limit::ScanTime)? {
            Flow::Continue => IconsSettled::NotAlike,
            Flow::Abort => IconsSettled::Aborted,
        })
    }

    fn icon_signatures(&self) -> Result<IconGroups, ScanFailure> {
        let switched_on = self.feature_switched_on(EngineFeature::ExecutableIcons)?;
        Ok(match self.image.icon_groups()? {
            Some(signatures) if switched_on => signatures,
            Some(_) | None => IconGroups::default(),
        })
    }

    fn measured_icons(
        &mut self,
        bytes: &dyn ObjectBytes,
        room: &mut GrowingRoom,
    ) -> Result<Vec<MeasuredIcon>, InputError> {
        let work = self.ledger.shared_work();
        let measured = executable_icons(
            bytes,
            &work,
            self.settings.limits.most_icon_group_entries,
            &self.regenerated_reading,
        )?;
        let held = room.grown_by(measured.held_bytes());
        if measured.some_resources_left_out || !held {
            self.limit_reached_silently(Limit::RegeneratedReadingMemory);
        }
        if measured.icon_entry_limit_reached {
            self.limit_reached_silently(Limit::IconGroupEntries);
        }
        Ok(if held { measured.icons } else { Vec::new() })
    }

    fn unconfirmed_after_matching(
        &mut self,
        found_before: &PatternOutcomes,
        failure: ScanFailure,
    ) -> Result<BytesMatched, ScanFailure> {
        self.alert_each_found(found_before)?;
        Err(failure)
    }

    fn stopped_by_the_scan_work_limit(
        &mut self,
        found_before: &PatternOutcomes,
    ) -> Result<BytesMatched, ScanFailure> {
        if self.alert_each_found(found_before)? == Flow::Abort {
            self.record_the_limit(Limit::ScanTime);
            return Ok(BytesMatched::Aborted);
        }
        self.limit_reached(Limit::ScanTime)?;
        Ok(BytesMatched::Aborted)
    }

    fn pattern_request<'q>(
        &self,
        selection: GroupSelection,
        length: u64,
        context: ObjectContext<'q>,
    ) -> PatternRequest<'q>
    where
        's: 'q,
    {
        PatternRequest {
            selection,
            settings: PatternSettings {
                bounds: &self.settings.limits.matching,
                potentially_unwanted: self.settings.potentially_unwanted,
                unwanted_categories: self.settings.unwanted_categories,
                every_match: self.settings.matching == Matching::EveryMatch,
                largest_object_for_regular_expressions: self
                    .settings
                    .largest_object_for_regular_expressions,
                most_files: self.settings.limits.most_files,
                most_extra_files: Some(self.settings.limits.extra_content.most_files),
                most_held_for_finds: self.results.room_left(),
            },
            object_length: length,
            context,
            image_fuzzy_hash: if picture_kind_switch(selection.kind()).is_some() {
                self.current().picture_fingerprint
            } else {
                None
            },
        }
    }

    fn alert(
        &mut self,
        found: FoundThrough,
        name: DetectedName<'_>,
        indicator: Indicator,
    ) -> Result<Flow, ScanFailure> {
        self.alert_made(found, name, indicator, Repeats::EachTime)
    }

    fn alert_once_until_the_next_pass(
        &mut self,
        name: DetectedName<'_>,
        indicator: Indicator,
    ) -> Result<Flow, ScanFailure> {
        self.alert_made(
            FoundThrough::AnythingElse,
            name,
            indicator,
            Repeats::OnceUntilTheNextPass,
        )
    }

    fn alert_made(
        &mut self,
        found: FoundThrough,
        name: DetectedName<'_>,
        indicator: Indicator,
        repeats: Repeats,
    ) -> Result<Flow, ScanFailure> {
        let class = match indicator {
            Indicator::Weak => AlertClass::Weak,
            Indicator::Strong => AlertClass::Strong,
            Indicator::PotentiallyUnwanted if self.settings.heuristic_precedence => {
                AlertClass::Strong
            }
            Indicator::PotentiallyUnwanted => AlertClass::PotentiallyUnwanted,
        };
        let alerting = match class {
            AlertClass::Weak => None,
            AlertClass::Strong => Some(Alerting::Strong),
            AlertClass::PotentiallyUnwanted => Some(Alerting::PotentiallyUnwanted),
        };
        if self.ledger.charges_signature_trust() {
            if alerting.is_some() {
                self.end_signature_trusts_work();
                return Ok(Flow::Abort);
            }
            return Ok(Flow::Continue);
        }
        let trust_work = match self.content {
            Content::Required => TrustWork::UnstoppedForADetection,
            Content::Extra => TrustWork::Charged,
        };
        let made_in = self.layers.layer_a_find_is_made_in(found);
        let trust_checked =
            alerting.map(|_| self.trusted_by_a_layer_each_up_from(made_in, trust_work));
        if self.observer.records_sightings()
            && let Some(name) = self.text_of(name)?
        {
            self.sighted(Sight::Alert {
                name: name.into_owned(),
                class,
                trusted: trust_checked
                    .as_ref()
                    .and_then(|checked| checked.as_ref().ok())
                    .copied(),
            });
        }
        let trusted = match trust_checked.transpose() {
            Err(failure) if self.content == Content::Extra && failure.is_work_spent() => {
                return self.limit_reached(Limit::ScanTime);
            }
            Err(failure) if failure.leaves_the_scanned_file_unconfirmed() => {
                if let Some(alerting) = alerting {
                    self.record_the_alert(made_in, name, alerting, repeats)?;
                }
                return Err(failure);
            }
            checked => checked?,
        };
        let Some(alerting) = alerting else {
            return Ok(Flow::Continue);
        };
        if trusted == Some(true) {
            return Ok(Flow::Continue);
        }
        self.record_the_alert(made_in, name, alerting, repeats)
    }

    fn text_of<'n>(&self, name: DetectedName<'n>) -> Result<Option<Cow<'n, str>>, ScanFailure> {
        Ok(match name {
            DetectedName::OfTheImage(name) => {
                Some(Cow::Owned(self.image.signature_name(name)?.text))
            }
            DetectedName::Text(name) => Some(Cow::Borrowed(name)),
            DetectedName::LeftUnlisted => None,
        })
    }

    fn record_the_alert(
        &mut self,
        made_in: LayerOfAFind,
        name: DetectedName<'_>,
        alerting: Alerting,
        repeats: Repeats,
    ) -> Result<Flow, ScanFailure> {
        let made = MadeOrder(self.detections_made);
        self.detections_made = self.detections_made.saturating_add(1);
        let nearest_object = self.layers.nearest_object();
        let found_in = self.layers.layer_of_a_find(made_in);
        let layer = found_in.id;
        found_in.evidence.record(alerting);
        if alerting == Alerting::Strong {
            self.strong_made.made_in(layer);
        }
        match self.text_of(name)? {
            Some(name) => {
                let at = MadeAt {
                    layer,
                    object: nearest_object,
                    made,
                };
                self.results.list_a_detection(&name, alerting, repeats, at);
            }
            None => self.results.something_found_no_room(),
        }
        let ends_the_scan =
            alerting == Alerting::Strong && self.settings.matching == Matching::FirstMatch;
        Ok(if ends_the_scan {
            Flow::Abort
        } else {
            Flow::Continue
        })
    }

    fn trust_resolved_before_the_verdict(&mut self) -> Result<(), ScanFailure> {
        let nothing_else_decides = self.layers.top_level().verdict() == Verdict::NothingFound;
        let content_left_unread = self.results.some_content_was_not_scanned()
            || self
                .results
                .limits()
                .any(|event| !event.declined_trust_only && leaves_content_unread(event.limit));
        if !nothing_else_decides || !content_left_unread {
            return Ok(());
        }
        match self.trusted_by_a_layer_each_up_from(LayerOfAFind::TheCurrent, TrustWork::Charged) {
            Err(failure) if failure.is_work_spent() => {
                self.limit_reached(Limit::ScanTime)?;
                Ok(())
            }
            checked => checked.map(|_| ()),
        }
    }

    fn trusted_by_a_layer_each_up_from(
        &mut self,
        lowest: LayerOfAFind,
        work: TrustWork,
    ) -> Result<bool, ScanFailure> {
        let image = self.image;
        let mut trusted_from = None;
        let mut levels_up = lowest.levels_up();
        loop {
            let read = {
                let Some(layer) = self.layers.each_from_the_current_up().nth(levels_up) else {
                    break;
                };
                let length = layer.bytes.length();
                let need = whole_object_trust_digest_need(image, length);
                if need.is_empty() {
                    None
                } else {
                    let digests = match work {
                        TrustWork::UnstoppedForADetection => {
                            let meter = layer.bytes.work();
                            meter.unstopped_while(|| layer.digests(need))?
                        }
                        TrustWork::Charged => layer.digests(need)?,
                    };
                    Some((length, layer.id, digests))
                }
            };
            if let Some((length, id, digests)) = read {
                if self.observer.records_sightings() {
                    let sighting = self
                        .layers
                        .sighting_from(levels_up, Sight::TrustTested(digests));
                    self.observer.sighted(sighting);
                }
                if whole_object_trust(image, length, &digests)? == Trust::Trusted {
                    trusted_from = Some(id);
                    break;
                }
            }
            levels_up = levels_up.saturating_add(1);
        }
        if let Some(highest) = trusted_from {
            self.scanned.as_stated_when_opened()?;
            self.remember_the_hash_trust_granted_at(levels_up);
            self.layers.trust_each_from_the_current_up_to(highest);
            self.results.forget_the_unwanted_since(highest);
        }
        Ok(trusted_from.is_some())
    }

    fn remember_the_hash_trust_granted_at(&mut self, levels_up: usize) {
        let image = self.image;
        let Some(layer) = self.layers.each_from_the_current_up().nth(levels_up) else {
            return;
        };
        if layer.bytes.is_held_by_debar()
            || self
                .hash_trust_granted
                .iter()
                .any(|granted| granted.layer == layer.id)
        {
            return;
        }
        let need = whole_object_trust_digest_need(image, layer.bytes.length());
        let granted = HashTrustGranted {
            layer: layer.id,
            bytes: layer.bytes.clone(),
            need,
            digests: layer.digests,
        };
        self.hash_trust_granted.push(granted);
    }

    fn the_hash_trust_granted_still_holds(&self) -> Result<(), InputError> {
        let work = self.ledger.shared_work();
        for granted in &self.hash_trust_granted {
            let again = granted.bytes.read_again_on(work.clone());
            let digests = work.unstopped_while(|| digests_of(&again, granted.need, work.clone()));
            granted.bytes.release_reading_state();
            self.layers.release_every_popped_reading_state();
            if !digests?.agree_with(&granted.digests, granted.need) {
                return Err(InputError::ChangedWhileScanned(
                    FileChange::ContentDiffers {
                        offset: granted.bytes.offset_in_the_scanned_file(),
                        length: granted.bytes.length(),
                    },
                ));
            }
        }
        Ok(())
    }

    fn ended_unless_the_scanned_file_changed(
        &self,
        ended: Result<Flow, ScanFailure>,
    ) -> Result<Flow, ScanFailure> {
        let checked = self
            .the_hash_trust_granted_still_holds()
            .and_then(|()| self.scanned.as_stated_when_opened());
        match (ended, checked) {
            (ended, Ok(())) => ended,
            (Err(failure), Err(_))
                if !failure.is_work_spent() && !self.verdict_would_be_trusted_or_clean() =>
            {
                Err(failure)
            }
            (_, Err(changed)) => Err(changed.into()),
        }
    }

    fn verdict_would_be_trusted_or_clean(&self) -> bool {
        matches!(
            self.layers.top_level().verdict(),
            Verdict::Trusted | Verdict::NothingFound
        )
    }

    fn limit_reached_silently(&mut self, limit: Limit) -> Flow {
        self.limit_reached_silently_omitting(limit, FoundBy::TheReference)
    }

    fn limit_reached_beyond_the_reference(&mut self, limit: Limit) -> Flow {
        self.limit_reached_silently_omitting(limit, FoundBy::DebarAlone)
    }

    fn limit_reached_silently_omitting(&mut self, limit: Limit, found_by: FoundBy) -> Flow {
        let limit = self.as_reached(limit);
        self.record_the_limit_of(limit, found_by);
        if ends_the_scan(self.content, limit) {
            Flow::Abort
        } else {
            Flow::Continue
        }
    }

    fn record_the_limit(&mut self, limit: Limit) {
        self.record_the_limit_of(limit, FoundBy::TheReference);
    }

    fn record_the_limit_of(&mut self, limit: Limit, found_by: FoundBy) {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return;
        }
        self.limit_event_recorded(limit, false, found_by);
    }

    fn signature_trust_still_offered(&self) -> bool {
        !self.signature_trust_declined_in_this_run && !self.ledger.scan_time_spent()
    }

    fn trust_declined_for(&mut self, limit: Limit) -> Flow {
        if limit == Limit::ScanTime {
            return self.limit_reached_silently(limit);
        }
        self.signature_trust_declined_in_this_run = true;
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
        }
        self.limit_event_recorded(limit, true, FoundBy::TheReference);
        Flow::Continue
    }

    fn limit_event_recorded(&mut self, limit: Limit, declined_trust_only: bool, found_by: FoundBy) {
        if self.stopped_and_not_out_of_time(limit) {
            return;
        }
        if limit == Limit::DamagedStructure && self.layers.current_is_a_fragment() {
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
            return;
        }
        let limit = if declined_trust_only {
            self.as_declining_trust(limit)
        } else {
            self.as_reached(limit)
        };
        if self.observer.records_sightings() {
            self.sighted(Sight::Limit(limit));
        }
        self.limit_event_kept(LimitEvent {
            limit,
            layer: self.current().id,
            declined_trust_only,
            omitted: self.omitted_by(limit, found_by),
        });
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
    }

    fn record_the_limit_at(&mut self, limit: Limit, layer: LayerId) {
        self.omission_recorded_at(limit, layer, self.omitted_by(limit, FoundBy::TheReference));
    }

    const fn omitted_by(&self, limit: Limit, found_by: FoundBy) -> OmittedContent {
        match (self.content, found_by, limit.bounds_only_extra_content()) {
            (Content::Extra, _, _) | (Content::Required, FoundBy::DebarAlone, _) | (_, _, true) => {
                OmittedContent::Extra
            }
            (Content::Required, FoundBy::TheReference, false) => OmittedContent::Required,
        }
    }

    fn omission_recorded_at(&mut self, limit: Limit, layer: LayerId, omitted: OmittedContent) {
        if self.is_past_recording(limit) {
            return;
        }
        self.limit_event_kept(LimitEvent {
            limit,
            layer,
            declined_trust_only: false,
            omitted,
        });
    }

    fn is_past_recording(&mut self, limit: Limit) -> bool {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return true;
        }
        self.stopped_and_not_out_of_time(limit)
    }

    fn limit_event_kept(&mut self, reached: LimitEvent) {
        let current = self.current();
        let met_in = match (reached.limit, current.reading_of_other_parts) {
            (Limit::LargestEmbeddedExecutable | Limit::RegeneratedReadingMemory, Some(reading))
                if self
                    .names_held_back
                    .readings
                    .is_of_an_object_read_past_its_part(reading) =>
            {
                Some(MetIn::a_reading_of_other_parts(reading))
            }
            (limit @ (Limit::DamagedStructure | Limit::ExtraSize), reading) => {
                let at = self.damage_in_the_lines_at;
                let nearest = current.within.nearest();
                let text = nearest.map(|text| self.name_met_in(text, at));
                let reading = reading.filter(|_| limit == Limit::DamagedStructure);
                (reading.is_some() || text.is_some()).then_some(MetIn { reading, text })
            }
            _ => None,
        };
        self.named_unless_held_back(met_in, Name::LeftOut(reached));
    }

    fn named_unless_held_back(&mut self, met_in: Option<MetIn>, name: Name) {
        let held_back = match met_in {
            Some(met_in) => self.names_held_back.hold_back(met_in, name, &self.accounts),
            None => Err(name),
        };
        if let Err(name) = held_back {
            self.named(name);
        }
    }

    fn limit_event_pushed(&mut self, reached: LimitEvent) {
        self.results.list_a_limit(reached);
    }

    const fn as_declining_trust(&self, limit: Limit) -> Limit {
        match (self.content, limit) {
            (Content::Extra, Limit::ExtraSize | Limit::MostProducedBytesHeld) => {
                Limit::SignatureTrustMemory
            }
            (Content::Required | Content::Extra, limit) => limit,
        }
    }

    const fn as_reached(&self, limit: Limit) -> Limit {
        match self.content {
            Content::Required => limit,
            Content::Extra => limit.of_extra_content(),
        }
    }

    fn limit_reached(&mut self, limit: Limit) -> Result<Flow, ScanFailure> {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return Ok(Flow::Abort);
        }
        let limit = self.as_reached(limit);
        self.record_the_limit(limit);
        let flow = self.alert_the_limit(limit)?;
        Ok(if ends_the_scan(self.content, limit) {
            Flow::Abort
        } else {
            flow
        })
    }

    fn stopped_and_not_out_of_time(&self, limit: Limit) -> bool {
        matches!(limit, Limit::ScanTime | Limit::AddedScanTime) && self.stop_seen().is_some()
    }

    fn stop_seen(&self) -> Option<StopReason> {
        self.ledger
            .stopped_for()
            .or_else(|| self.extra_work.stopped_for())
    }

    fn alert_the_limit(&mut self, limit: Limit) -> Result<Flow, ScanFailure> {
        if self.ledger.charges_signature_trust() {
            self.end_signature_trusts_work();
            return Ok(Flow::Abort);
        }
        if self.stopped_and_not_out_of_time(limit) {
            return Ok(Flow::Continue);
        }
        let Some(alert) = exceeded(limit) else {
            return Ok(Flow::Continue);
        };
        if self.content == Content::Extra {
            return Ok(Flow::Continue);
        }
        if !self.settings.alert_on_limits || self.limit_alerted {
            return Ok(Flow::Continue);
        }
        self.limit_alerted = true;
        let Some(name) = self.image.engine_alert_name(alert)? else {
            return Ok(Flow::Continue);
        };
        self.alert(
            FoundThrough::AnythingElse,
            DetectedName::Text(&name.text),
            name.indicator,
        )
    }

    fn type_finds_limits_reached(&mut self, type_finds: TypeFindsHeld) {
        if type_finds.bound_reached {
            self.limit_reached_silently(Limit::HeldTypeFinds);
        }
        if type_finds.left_out {
            self.limit_reached_silently(Limit::TypeFindsLeftOut);
        }
        if type_finds.extra_files_reached {
            self.record_the_limit(Limit::ExtraFiles);
        }
    }

    fn typing_rules(&self) -> Result<TypingRules, ScanFailure> {
        let kinds = self.image.object_kinds()?.ok_or(TypingError::NoKinds)?;
        Ok(kinds.typing_rules())
    }

    fn kind_of_the_object(&mut self, first_bytes: &[u8]) -> Result<ObjectKind, ScanFailure> {
        let typed = self.kind_from_first_bytes(first_bytes)?;
        for bound in typed.backtracking_bounds_reached {
            self.limit_reached_silently(limit_of_the_bound(bound));
        }
        self.type_finds_limits_reached(typed.type_finds);
        let typed = typed.kind;
        let bytes = self.current().bytes.clone();
        let modules = self.modules;
        let mut tested = Ok(Flow::Continue);
        let refined = modules.refined_kind(typed, &bytes, &mut |entry| {
            self.entry_tested_while(ObjectKind::Untyped, &entry, &mut tested)
        });
        tested?;
        match refined {
            Ok(refined) => Ok(refined.unwrap_or(typed)),
            Err(ModuleError::Damaged { .. }) => {
                if self.ledger.charges_signature_trust() {
                    self.end_signature_trusts_work();
                }
                Ok(typed)
            }
            Err(ModuleError::Input(error)) => Err(error.into()),
            Err(ModuleError::Store(StoreError::Fault(fault))) => Err(ScanFailure::Store(fault)),
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                self.limit_reached(limit)?;
                Ok(typed)
            }
        }
    }

    fn entry_tested_while(
        &mut self,
        container: ObjectKind,
        entry: &ContainerEntry,
        tested: &mut Result<Flow, ScanFailure>,
    ) -> AfterTheEntry {
        if matches!(tested, Ok(Flow::Continue)) {
            *tested = self.container_entry(container, entry);
        }
        match tested {
            Ok(Flow::Continue) => AfterTheEntry::GoOn,
            Ok(Flow::Abort) | Err(_) => AfterTheEntry::Stop,
        }
    }

    fn first_bytes(&self) -> Result<Vec<u8>, ScanFailure> {
        let bytes = &self.current().bytes;
        let prefix_length = u64::from(self.typing_rules()?.prefix_length).min(bytes.length());
        let mut first_bytes = vec![0u8; usize::try_from(prefix_length).unwrap_or(0)];
        bytes.read_at(0, &mut first_bytes)?;
        Ok(first_bytes)
    }

    fn kind_from_first_bytes(
        &mut self,
        first_bytes: &[u8],
    ) -> Result<TypedFromFirstBytes, ScanFailure> {
        let work = self.ledger.work().clone();
        let modules = self.modules;
        if modules.may_find_by_its_beginning(first_bytes) {
            self.current_mut().found_by_its_beginning = FoundByItsBeginning::PerhapsAsAnotherKind;
        }
        Ok(kind_from_first_bytes_and_structure(
            self.image,
            first_bytes,
            &self.settings.limits.matching,
            &work,
            &|first_bytes| modules.kind_in_binary_data(first_bytes),
        )?)
    }

    fn description(&self, kind: ObjectKind) -> Result<KindView<'m>, ScanFailure> {
        kind_described(self.image, kind)
    }

    fn is_described_as_an_executable(&self, kind: ObjectKind) -> Result<bool, ScanFailure> {
        let kinds = self.image.object_kinds()?.ok_or(TypingError::NoKinds)?;
        Ok(kinds
            .describe(kind)
            .map_err(TypingError::Kinds)?
            .is_some_and(|description| description.executable))
    }

    fn end_signature_trusts_work(&mut self) {
        self.layers.mark_each_from_the_current_up_not_to_be_cached();
        self.ledger.end_signature_trusts_work();
    }

    fn finish_layer_after(&mut self, flow: &Result<Flow, ScanFailure>) {
        if let Some(broken) = self.current_mut().broken_unless_opened_as.take() {
            self.record_fact(Fact::BrokenStructure { at: broken.at });
            self.limit_reached_silently(Limit::DamagedStructure);
        }
        if flow.is_err() || self.ledger.scan_time_spent() {
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
        }
        self.finish_layer();
    }

    fn finish_layer(&mut self) {
        if self.ledger.asked_to_stop() {
            self.layers.mark_each_from_the_current_up_not_to_be_cached();
        }
        let found_by = match self.content {
            Content::Required => FoundBy::TheReference,
            Content::Extra => FoundBy::DebarAlone,
        };
        let only_examined_before_trust = self.examining_a_certificate_table;
        let layer = self.layers.current();
        let observer = &mut self.observer;
        self.ledger.shared_work().uncharged_while(|| {
            observer.object_finished(&FinishedObject {
                layer: layer.id,
                parent: layer.parent,
                depth: layer.depth,
                kind: layer.kind,
                is_an_object_of_its_own: layer.arrival.is_an_object_of_its_own(),
                found_by,
                cacheable: !layer.do_not_cache,
                only_examined_before_trust,
                bytes: &layer.bytes,
            });
        });
    }

    fn report(self, completion: Completion) -> ScanReport {
        let top_level = self.layers.top_level();
        let verdict = match (top_level.verdict(), &completion) {
            (Verdict::NothingFound, Completion::LimitReached | Completion::Incomplete(_)) => {
                Verdict::NotWhollyScanned
            }
            (Verdict::Trusted, Completion::Incomplete(failure))
                if failure.leaves_the_scanned_file_unconfirmed() =>
            {
                Verdict::NotWhollyScanned
            }
            (Verdict::NothingFound, Completion::Complete)
                if self.results.some_content_was_not_scanned() =>
            {
                Verdict::NotWhollyScanned
            }
            (verdict, _) => verdict,
        };
        let Results {
            strong: mut reported,
            potentially_unwanted,
            limits,
            facts,
            not_scanned,
        } = self.results.told();
        match self.settings.matching {
            Matching::EveryMatch => reported.extend(potentially_unwanted),
            Matching::FirstMatch => {
                if verdict == Verdict::PotentiallyUnwanted {
                    reported.extend(potentially_unwanted.into_iter().next_back());
                }
            }
        }
        ScanReport {
            verdict,
            reported,
            completion,
            limits,
            facts,
            not_scanned,
            work_spent: self
                .ledger
                .work_spent()
                .saturating_add(self.ledger.program_work_spent())
                .saturating_add(self.matched_alone.work_spent())
                .saturating_add(self.matched_alone.program_work_spent())
                .saturating_add(self.extra_work.spent())
                .saturating_add(self.accounts.work().spent()),
            work_spent_on_extra_content: self.extra_work.spent(),
            pages_opened_from_the_spill: self.kept.pages_opened_from_the_spill(),
            most_bytes_kept: self.kept.most_bytes_kept(),
            most_extra_bytes_held: self.held_beyond_the_reference.most_bytes(),
        }
    }

    fn sighted(&mut self, sight: Sight) {
        let sighting = self.layers.sighting_from(0, sight);
        self.observer.sighted(sighting);
    }

    fn current(&self) -> &Layer<'o> {
        self.layers.current()
    }

    fn current_mut(&mut self) -> &mut Layer<'o> {
        self.layers.current_mut()
    }
}

fn structure_shown(structure: Structure, from: &Object<'_>) -> Result<bool, ScanFailure> {
    Ok(match structure {
        Structure::StandsUnopened(kind) => match stands_unopened(kind) {
            Some(stands_unopened_in) => stands_unopened_in(from, whole_of(from))?,
            None => true,
        },
        Structure::MbrPartitionTable => holds_an_mbr_partition_table(from)?,
        Structure::UuencodedLines => {
            EncodedDataInAText::new(from.clone()).starts_at(EncodedText::Uuencoded, 0)?
        }
    })
}

pub(crate) fn left_unopened_by_its_own_marks(
    kind: ObjectKind,
    first_bytes: &[u8],
    object: &Object<'_>,
) -> Result<Option<LeftUnscanned>, ScanFailure> {
    let starts_as = match unopened_format(first_bytes) {
        Some(UnopenedFormat::Lha) if KINDS_OF_PLAIN_TEXT.contains(&kind) => None,
        Some(UnopenedFormat::AutoIt) if kind == ObjectKind::AutoIt => None,
        starts_as => starts_as,
    };
    if let Some(format) = starts_as {
        return Ok(Some(format_left_unopened(format)));
    }
    Ok(office_document_in_xml(first_bytes, object)?.map(xml_document_left_unopened))
}

fn handed_on_by_debar_alone(bytes: Object<'_>, embedding: Embedding) -> FoundChild<'_> {
    FoundChild {
        arrival: Arrival::Embedded(embedding),
        kind: None,
        bytes,
        held: None,
        begins: Begins::default(),
    }
}

fn end_of_checked_header(offset: u64, length: u64) -> u64 {
    match length.checked_sub(1) {
        Some(after_the_first_byte) => offset.saturating_add(after_the_first_byte),
        None => offset.saturating_sub(1),
    }
}

fn checked_extent(from: Object<'_>, length: u64) -> (Object<'_>, ItsEnd) {
    if length == 0 {
        return (from, ItsEnd::NotStated);
    }
    let within = length.min(from.length());
    (from.window(0, within).unwrap_or(from), ItsEnd::Stated)
}

fn whole_of(object: &Object<'_>) -> ObjectWindow {
    ObjectWindow {
        offset: 0,
        length: object.length(),
    }
}

const fn alerted_for_a_link(finding: LinkFinding) -> EngineAlert {
    match finding {
        LinkFinding::BlockedAddress => EngineAlert::BlockedAddress,
        LinkFinding::SuspectedPhishingAddress => EngineAlert::SuspectedPhishingAddress,
        LinkFinding::SuspectedMalwareAddress => EngineAlert::SuspectedMalwareAddress,
        LinkFinding::ShownAsAMonitoredDomain => EngineAlert::LinkShownAsAMonitoredDomain,
        LinkFinding::ShownAsSecure => EngineAlert::LinkShownAsSecure,
        LinkFinding::HoldsANullByte => EngineAlert::LinkHoldingANullByte,
    }
}

const fn infection_by(infector: FileInfector) -> EngineAlert {
    match infector {
        FileInfector::Parite => EngineAlert::InfectedByParite,
        FileInfector::Kriz => EngineAlert::InfectedByKriz,
        FileInfector::MagistrA(MagistrBody::Whole) => EngineAlert::InfectedByMagistrA,
        FileInfector::MagistrA(MagistrBody::Damaged) => EngineAlert::InfectedByMagistrADamaged,
        FileInfector::MagistrB(MagistrBody::Whole) => EngineAlert::InfectedByMagistrB,
        FileInfector::MagistrB(MagistrBody::Damaged) => EngineAlert::InfectedByMagistrBDamaged,
        FileInfector::Polipos => EngineAlert::InfectedByPolipos,
    }
}

const fn alerted_for(fact: Fact) -> Option<EngineAlert> {
    match fact {
        Fact::OverlappingParts => Some(EngineAlert::OverlappingParts),
        Fact::ObfuscatedNames => Some(EngineAlert::ObfuscatedNames),
        Fact::MarksOf(infector) => Some(infection_by(infector)),
        Fact::CursorHeaderOfAnotherSize => Some(EngineAlert::CursorHeaderOfAnotherSize),
        Fact::UnpackingReadsPastTheFile => Some(EngineAlert::UnpackingReadsPastTheFile),
        Fact::Macros(_)
        | Fact::Script(_)
        | Fact::ExecutableContent
        | Fact::Encrypted { .. }
        | Fact::DocumentAction(_)
        | Fact::ExternalLink
        | Fact::KindDisagreesWithName
        | Fact::Expansion { .. }
        | Fact::BrokenStructure { .. }
        | Fact::BrokenUnlessOpenedAs { .. }
        | Fact::Unsupported(_)
        | Fact::UnopenedVolume(_)
        | Fact::MarkedPartitionTable(_) => None,
    }
}

const KINDS_A_HIDDEN_MARK_LEAVES_AS_THEY_ARE: [ObjectKind; 2] = [
    ObjectKind::GuidPartitionTable,
    ObjectKind::ApplePartitionMap,
];

const KINDS_WHOSE_MODULE_NAMES_THE_VOLUMES_IN_THEM: [ObjectKind; 5] = [
    ObjectKind::AnyPartition,
    ObjectKind::HfsPlusPartition,
    ObjectKind::GuidPartitionTable,
    ObjectKind::ApplePartitionMap,
    ObjectKind::BtrfsVolume,
];

const MOST_INSTALLERS_LEFT_TO_A_SEARCH: usize = 10;

const KINDS_A_MARK_BEHIND_THE_START_GIVES: [ObjectKind; 8] = [
    ObjectKind::WindowsExecutable,
    ObjectKind::MasterBootRecord,
    ObjectKind::Html,
    ObjectKind::Mail,
    ObjectKind::NullsoftInstaller,
    ObjectKind::AutoIt,
    ObjectKind::InstallShieldMsi,
    ObjectKind::XmlDataPackage,
];

fn holds_a_format_known_by_its_own_marks(kind: ObjectKind) -> bool {
    matches!(kind, ObjectKind::BinaryData | ObjectKind::AutoIt)
        || KINDS_OF_PLAIN_TEXT.contains(&kind)
}

const KINDS_THEIR_MODULE_NAMES_AT_A_MARK: [ObjectKind; 3] = [
    ObjectKind::MasterBootRecord,
    ObjectKind::GuidPartitionTable,
    ObjectKind::ApplePartitionMap,
];

const KINDS_OPENED_AND_NAMED_ALL_THE_SAME: [ObjectKind; 4] = [
    ObjectKind::HfsPlusPartition,
    ObjectKind::MasterBootRecord,
    ObjectKind::GuidPartitionTable,
    ObjectKind::ApplePartitionMap,
];
pub(crate) const KINDS_OF_PLAIN_TEXT: [ObjectKind; 4] = [
    ObjectKind::Text,
    ObjectKind::TextUtf8,
    ObjectKind::TextUtf16LittleEndian,
    ObjectKind::TextUtf16BigEndian,
];
const KIND_THAT_READS_ANOTHER_BESIDE_IT: (ObjectKind, ObjectKind) =
    (ObjectKind::Iso9660, ObjectKind::Udf);

const KINDS_WHOSE_END_IS_READ_FOR_A_SPARE_HEADER: [ObjectKind; 21] = [
    ObjectKind::BinaryData,
    ObjectKind::MasterBootRecord,
    ObjectKind::Arj,
    ObjectKind::Egg,
    ObjectKind::Alz,
    ObjectKind::MicrosoftHelp,
    ObjectKind::Iso9660,
    ObjectKind::Udf,
    ObjectKind::Tnef,
    ObjectKind::SevenZip,
    ObjectKind::Hangul3,
    ObjectKind::Lha,
    ObjectKind::AutoIt,
    ObjectKind::HangulOle2,
    ObjectKind::Ole2,
    ObjectKind::Xar,
    ObjectKind::XmlWord,
    ObjectKind::XmlSpreadsheet,
    ObjectKind::XmlDataPackage,
    ObjectKind::XmlHangul,
    ObjectKind::OneNote,
];
const PICTURE_FINGERPRINT: &str = "picture-fingerprint";

#[derive(Clone, Copy)]
enum PictureSwitch {
    FingerprintsOnly,
    AndTheKind(EngineFeature),
}

#[allow(clippy::too_many_lines)]
const fn picture_kind_switch(kind: ObjectKind) -> Option<PictureSwitch> {
    match kind {
        ObjectKind::Graphics => Some(PictureSwitch::FingerprintsOnly),
        ObjectKind::Png => Some(PictureSwitch::AndTheKind(EngineFeature::OtherPng)),
        ObjectKind::Gif => Some(PictureSwitch::AndTheKind(EngineFeature::OtherGif)),
        ObjectKind::Jpeg => Some(PictureSwitch::AndTheKind(EngineFeature::OtherJpeg)),
        ObjectKind::Tiff => Some(PictureSwitch::AndTheKind(EngineFeature::OtherTiff)),
        ObjectKind::Untyped
        | ObjectKind::WithoutAName
        | ObjectKind::Text
        | ObjectKind::TextUtf8
        | ObjectKind::TextUtf16LittleEndian
        | ObjectKind::TextUtf16BigEndian
        | ObjectKind::BinaryData
        | ObjectKind::Unreadable
        | ObjectKind::WindowsExecutable
        | ObjectKind::Elf
        | ObjectKind::MachO
        | ObjectKind::MachOUniversal
        | ObjectKind::PosixTar
        | ObjectKind::OldTar
        | ObjectKind::CpioOld
        | ObjectKind::CpioOdc
        | ObjectKind::CpioNewc
        | ObjectKind::CpioCrc
        | ObjectKind::Gzip
        | ObjectKind::Zip
        | ObjectKind::Bzip2
        | ObjectKind::Rar
        | ObjectKind::Arj
        | ObjectKind::MicrosoftSzdd
        | ObjectKind::Ole2
        | ObjectKind::MicrosoftCabinet
        | ObjectKind::MicrosoftHelp
        | ObjectKind::SymbianInstaller
        | ObjectKind::ScriptEncoded
        | ObjectKind::Riff
        | ObjectKind::BinHex
        | ObjectKind::Tnef
        | ObjectKind::CryptFf
        | ObjectKind::Pdf
        | ObjectKind::Uuencoded
        | ObjectKind::Script
        | ObjectKind::HtmlUtf16
        | ObjectKind::RichText
        | ObjectKind::SevenZip
        | ObjectKind::Flash
        | ObjectKind::JavaClass
        | ObjectKind::Xar
        | ObjectKind::Xz
        | ObjectKind::OfficeOpenWord
        | ObjectKind::OfficeOpenPresentation
        | ObjectKind::OfficeOpenSpreadsheet
        | ObjectKind::ScannerMetadata
        | ObjectKind::Hangul3
        | ObjectKind::HangulOpen
        | ObjectKind::PostScript
        | ObjectKind::Egg
        | ObjectKind::OneNote
        | ObjectKind::PythonCompiled
        | ObjectKind::Lha
        | ObjectKind::AiModel
        | ObjectKind::AnyPartition
        | ObjectKind::HfsPlusPartition
        | ObjectKind::MasterBootRecord
        | ObjectKind::Html
        | ObjectKind::Mail
        | ObjectKind::SelfExtracting
        | ObjectKind::ZipSelfExtracting
        | ObjectKind::RarSelfExtracting
        | ObjectKind::Rar5SelfExtracting
        | ObjectKind::Rar14SelfExtracting
        | ObjectKind::Rar4FoundByDebarAlone
        | ObjectKind::SymbianPackageFoundByDebarAlone
        | ObjectKind::InstallShieldCabinet
        | ObjectKind::UuencodedDataInAText
        | ObjectKind::BinHexDataInAText
        | ObjectKind::EncodedScriptInAText
        | ObjectKind::BtrfsVolume
        | ObjectKind::SevenZipSelfExtracting
        | ObjectKind::CabinetSelfExtracting
        | ObjectKind::ArjSelfExtracting
        | ObjectKind::EggSelfExtracting
        | ObjectKind::NullsoftInstaller
        | ObjectKind::AutoIt
        | ObjectKind::InstallShieldMsi
        | ObjectKind::Iso9660
        | ObjectKind::AppleDiskImage
        | ObjectKind::GuidPartitionTable
        | ObjectKind::ApplePartitionMap
        | ObjectKind::XmlDataPackage
        | ObjectKind::XmlWord
        | ObjectKind::XmlSpreadsheet
        | ObjectKind::XmlHangul
        | ObjectKind::HangulOle2
        | ObjectKind::Mhtml
        | ObjectKind::WindowsShortcut
        | ObjectKind::Udf
        | ObjectKind::Alz
        | ObjectKind::Other
        | ObjectKind::Ignored => None,
    }
}

const fn exceeded(limit: Limit) -> Option<EngineAlert> {
    match limit {
        Limit::ScanTime => Some(EngineAlert::ScanTimeLimitExceeded),
        Limit::LargestScan => Some(EngineAlert::ScanSizeLimitExceeded),
        Limit::LargestFile => Some(EngineAlert::FileSizeLimitExceeded),
        Limit::MostFiles => Some(EngineAlert::FileCountLimitExceeded),
        Limit::DeepestLevel => Some(EngineAlert::RecursionLimitExceeded),
        Limit::LargestVbaModule
        | Limit::MostDecodedScriptBytes
        | Limit::LargestNormalisedPage
        | Limit::LargestPageWithoutTags
        | Limit::LargestNormalisedText
        | Limit::MostProducedBytesHeld
        | Limit::RegeneratedReadingMemory
        | Limit::SpillSpace
        | Limit::LargestDecoderHistory
        | Limit::LargestDecodedFolder
        | Limit::LargestSolidBlocks
        | Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::ExtraSize
        | Limit::ExtraFiles
        | Limit::AddedScanTime
        | Limit::ExtraContentFailed
        | Limit::ExtraDepth
        | Limit::EncryptedExtraContent
        | Limit::SectionHashBytesPerObjectByte
        | Limit::LargestHashedSection
        | Limit::IconGroupEntries
        | Limit::ExecutableImports
        | Limit::RtfObjectDataDepth
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::LargestRegularExpressionObject
        | Limit::RegularExpressionSteps
        | Limit::RegularExpressionChoices
        | Limit::RegularExpressionStack
        | Limit::WaitingCandidates
        | Limit::HeldTypeFinds
        | Limit::ResultsMemory
        | Limit::TypeFindsLeftOut
        | Limit::SignatureTrustMemory
        | Limit::ProgramWork
        | Limit::ProgramTime
        | Limit::ProgramState
        | Limit::ProgramBuffers
        | Limit::PictureMemory
        | Limit::ScriptMemory
        | Limit::LargestEmbeddedExecutable => None,
    }
}

const fn leaves_the_scan_short(limit: Limit) -> bool {
    match limit {
        Limit::SignatureTrustMemory | Limit::ResultsMemory => false,
        Limit::ScanTime
        | Limit::LargestFile
        | Limit::LargestScan
        | Limit::MostFiles
        | Limit::DeepestLevel
        | Limit::LargestVbaModule
        | Limit::MostDecodedScriptBytes
        | Limit::LargestNormalisedPage
        | Limit::LargestPageWithoutTags
        | Limit::LargestNormalisedText
        | Limit::MostProducedBytesHeld
        | Limit::RegeneratedReadingMemory
        | Limit::LargestDecoderHistory
        | Limit::LargestDecodedFolder
        | Limit::LargestSolidBlocks
        | Limit::SectionHashBytesPerObjectByte
        | Limit::LargestHashedSection
        | Limit::IconGroupEntries
        | Limit::ExecutableImports
        | Limit::RtfObjectDataDepth
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::LargestRegularExpressionObject
        | Limit::RegularExpressionSteps
        | Limit::RegularExpressionChoices
        | Limit::RegularExpressionStack
        | Limit::WaitingCandidates
        | Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::ExtraSize
        | Limit::ExtraFiles
        | Limit::AddedScanTime
        | Limit::ExtraContentFailed
        | Limit::ExtraDepth
        | Limit::EncryptedExtraContent
        | Limit::SpillSpace
        | Limit::HeldTypeFinds
        | Limit::TypeFindsLeftOut
        | Limit::ProgramWork
        | Limit::ProgramTime
        | Limit::ProgramState
        | Limit::ProgramBuffers
        | Limit::PictureMemory
        | Limit::ScriptMemory
        | Limit::LargestEmbeddedExecutable => true,
    }
}

const fn leaves_content_unread(limit: Limit) -> bool {
    match limit {
        Limit::UndecodedCompression
        | Limit::NotBuilt
        | Limit::DamagedStructure
        | Limit::MissingVolume
        | Limit::AlternateDataStream
        | Limit::ServiceData
        | Limit::Encrypted
        | Limit::EncryptedExtraContent
        | Limit::ExtraFiles
        | Limit::ExtraSize
        | Limit::AddedScanTime
        | Limit::ExtraContentFailed
        | Limit::ExtraDepth
        | Limit::SpillSpace
        | Limit::HeldTypeFinds
        | Limit::TypeFindsLeftOut
        | Limit::ProgramWork
        | Limit::ProgramTime
        | Limit::ProgramState
        | Limit::ProgramBuffers
        | Limit::PictureMemory
        | Limit::ScriptMemory
        | Limit::LargestEmbeddedExecutable => true,
        Limit::ScanTime
        | Limit::LargestFile
        | Limit::LargestScan
        | Limit::MostFiles
        | Limit::DeepestLevel
        | Limit::LargestVbaModule
        | Limit::MostDecodedScriptBytes
        | Limit::LargestNormalisedPage
        | Limit::LargestPageWithoutTags
        | Limit::LargestNormalisedText
        | Limit::MostProducedBytesHeld
        | Limit::RegeneratedReadingMemory
        | Limit::LargestDecoderHistory
        | Limit::LargestDecodedFolder
        | Limit::LargestSolidBlocks
        | Limit::SectionHashBytesPerObjectByte
        | Limit::LargestHashedSection
        | Limit::IconGroupEntries
        | Limit::ExecutableImports
        | Limit::RtfObjectDataDepth
        | Limit::EmailLineFolds
        | Limit::EmailHeaderBytes
        | Limit::EmailHeaders
        | Limit::EmailMimeArguments
        | Limit::EmailMimeParts
        | Limit::LargestRegularExpressionObject
        | Limit::RegularExpressionSteps
        | Limit::RegularExpressionChoices
        | Limit::RegularExpressionStack
        | Limit::WaitingCandidates
        | Limit::ResultsMemory
        | Limit::SignatureTrustMemory => false,
    }
}

const fn limit_of_the_bound(bound: BacktrackingBound) -> Limit {
    match bound {
        BacktrackingBound::Steps => Limit::RegularExpressionSteps,
        BacktrackingBound::Choices => Limit::RegularExpressionChoices,
        BacktrackingBound::Stack => Limit::RegularExpressionStack,
    }
}

const HOOK_POINTS_A_MODULE_GIVES: [ProgramKind; 3] = [
    ProgramKind::EveryExecutable,
    ProgramKind::ExecutableUnpacker,
    ProgramKind::Pdf,
];
const HOOK_POINTS_AFTER_AN_OBJECT: [ProgramKind; 2] =
    [ProgramKind::ElfUnpacker, ProgramKind::MachOUnpacker];

const UNITS_TO_NAME_A_PROGRAM_LEFT_OUT: u64 = 64;
const NO_TRIGGER: TriggerFacts<'static> = TriggerFacts {
    counts: &[0; SUBSIGNATURE_FACTS],
    first_offsets: &[Some(0); SUBSIGNATURE_FACTS],
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookPassed {
    On,
    Stopped,
    ScanEnded,
}

enum PointReached<'p, 'o> {
    OfAnExecutable {
        kind: ProgramKind,
        executable: Option<&'p ExecutableFacts>,
    },
    OfADocument {
        point: DocumentHookPoint<'p>,
        extracted: Option<&'p Object<'o>>,
    },
}

enum StopEnds {
    Nothing,
    WhatIsStillUnread,
    OnlyWhatTheModuleConcludes,
}

impl<'p, 'o> PointReached<'p, 'o> {
    const fn kind(&self) -> ProgramKind {
        match self {
            Self::OfAnExecutable { kind, .. } => *kind,
            Self::OfADocument { .. } => ProgramKind::Pdf,
        }
    }

    const fn read_by_a_program(&self) -> ReadByAProgram<'p, 'o> {
        match self {
            Self::OfAnExecutable { executable, .. } => {
                ReadByAProgram::TheCurrentObject(*executable)
            }
            Self::OfADocument { point, extracted } => ReadByAProgram::ADocument {
                point: *point,
                extracted: *extracted,
            },
        }
    }

    const fn what_a_stop_ends(&self) -> StopEnds {
        match self {
            Self::OfAnExecutable {
                kind: ProgramKind::EveryExecutable,
                ..
            } => StopEnds::WhatIsStillUnread,
            Self::OfAnExecutable { .. } => StopEnds::Nothing,
            Self::OfADocument { point, .. } => match point.phase {
                DocumentPhase::BeforeItsObjectsAreFound | DocumentPhase::ItsObjectsAreFound => {
                    StopEnds::WhatIsStillUnread
                }
                DocumentPhase::AnObjectIsExtracted => StopEnds::Nothing,
                DocumentPhase::ItsExtractionEnded => StopEnds::OnlyWhatTheModuleConcludes,
            },
        }
    }
}

#[derive(Clone, Copy)]
enum ReadByAProgram<'p, 'o> {
    TheCurrentObject(Option<&'p ExecutableFacts>),
    ADocument {
        point: DocumentHookPoint<'p>,
        extracted: Option<&'p Object<'o>>,
    },
}

impl ModuleRun {
    const fn goes_on_past(&mut self, passed: HookPassed) -> Flow {
        self.last_part = match passed {
            HookPassed::On => None,
            HookPassed::Stopped => Some(PartOutcome::StoppedByAProgram),
            HookPassed::ScanEnded => return Flow::Abort,
        };
        Flow::Continue
    }
}

struct EndOfARun {
    end: RunEnd,
    named_before_its_fault: Option<Vec<u8>>,
    scan_ended: bool,
    allowance: RunAllowance,
}

struct ProgramEnded {
    flow: Flow,
    result: Option<u32>,
}

struct ContentOfARun<'c, 'i, 'm, 's, 'r, 'o, 'b> {
    scan: &'c mut Scan<'i, 'm, 's, 'r, 'o, 'b>,
    scan_work: WorkMeter,
    written: Option<Box<dyn Production>>,
    is_read: bool,
    read_since_handed_back: Option<Rc<dyn ObjectBytes>>,
    scanned_as: ContentScannedAs,
    state_held_by_others: u64,
    ended: Option<Result<(), ScanFailure>>,
}

impl ContentOfARun<'_, '_, '_, '_, '_, '_, '_> {
    fn length_written(&self) -> u64 {
        self.written.as_ref().map_or(0, |written| written.length())
    }

    fn after<T>(&mut self, result: Result<Option<T>, ScanFailure>) -> Result<T, ScanEnded> {
        match result {
            Ok(Some(value)) => Ok(value),
            Ok(None) => {
                self.ended = Some(Ok(()));
                Err(ScanEnded)
            }
            Err(failure) => {
                self.ended = Some(Err(failure));
                Err(ScanEnded)
            }
        }
    }

    fn admitted(&mut self, length: u64) -> Result<Option<Admitted>, ScanFailure> {
        let Err(limit) = self.scan.admission(length) else {
            return Ok(Some(Admitted::Yes));
        };
        Ok(match self.scan.limit_reached(limit)? {
            Flow::Continue => Some(Admitted::PastALimit),
            Flow::Abort => None,
        })
    }

    fn handed_back(&mut self) -> Result<Option<HandedBack>, ScanFailure> {
        if self.length_written() == 0 {
            return Ok(Some(HandedBack::NothingWritten));
        }
        let Some(written) = self.written.take() else {
            return Ok(Some(HandedBack::NothingWritten));
        };
        if self
            .scan
            .ledger
            .work()
            .charge_setup_within_the_budget(SetupWork::ContentOutput)
            .is_err()
        {
            released_unfinished(written);
            return Ok(match self.scan.limit_reached(Limit::ScanTime)? {
                Flow::Continue => Some(HandedBack::Scanned),
                Flow::Abort => None,
            });
        }
        let kind = match self.scanned_as {
            ContentScannedAs::WhatItIsRecognisedAs => None,
            ContentScannedAs::Given(kind) => Some(kind),
            ContentScannedAs::Nothing => {
                let length = written.length();
                released_unfinished(written);
                return Ok(Some(HandedBack::PassedOver { length }));
            }
        };
        let room = self.scan.ledger.room_of_a_module_run();
        let written = written.finished();
        let read_after =
            (self.is_read && self.read_since_handed_back.is_none()).then(|| Rc::clone(&written));
        let part = Part {
            bytes: PartBytes::Kept(written),
            role: PartRole::Child {
                kind,
                found_by: FoundBy::TheReference,
            },
        };
        let child = self.scan.part_scanned_or_contained(part, None, &room)?;
        if matches!(child, Child::Scanned | Child::Trusted) {
            self.read_since_handed_back = self.read_since_handed_back.take().or(read_after);
        }
        Ok(match child {
            Child::Aborted => None,
            Child::Refused(Limit::DeepestLevel) => Some(HandedBack::TooDeep),
            Child::Refused(_) => Some(HandedBack::KeptForALimit),
            Child::Scanned
            | Child::Trusted
            | Child::Queued
            | Child::LeftOutOfTheQueue
            | Child::FailedOnItsOwn => Some(HandedBack::Scanned),
        })
    }

    fn scanned_what_is_left(
        mut self,
        run: &Result<RunEnd, ScanFailure>,
    ) -> Result<bool, ScanFailure> {
        self.stop_reading();
        if self.ended.is_none() && run.is_ok() {
            let handed_back = self.handed_back();
            let _ended = self.after(handed_back);
        }
        if let Some(written) = self.written.take() {
            released_unfinished(written);
        }
        match self.ended {
            None => Ok(false),
            Some(ended) => ended.map(|()| true),
        }
    }
}

impl ProgramContent for ContentOfARun<'_, '_, '_, '_, '_, '_, '_> {
    fn admits(&mut self, more_bytes: u64) -> Result<Admitted, ScanEnded> {
        let length = self.length_written().saturating_add(more_bytes);
        let scan_work = self.scan_work.clone();
        let admitted = scan_work.charging_itself_while(|| self.admitted(length));
        self.after(admitted)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        let written = match &mut self.written {
            Some(written) => written,
            None => self.written.insert(self.scan.store().produce()?),
        };
        self.scan_work
            .charging_itself_while(|| written.write(bytes))
    }

    fn hand_back(&mut self, state_held: u64) -> Result<HandedBack, ScanEnded> {
        self.scan.state_held_by_waiting_programs =
            self.state_held_by_others.saturating_add(state_held);
        let scan_work = self.scan_work.clone();
        let handed_back = scan_work.charging_itself_while(|| self.handed_back());
        self.scan.state_held_by_waiting_programs = self.state_held_by_others;
        self.after(handed_back)
    }

    fn scan_what_is_handed_back_as(&mut self, scanned_as: ContentScannedAs) {
        self.scanned_as = scanned_as;
    }

    fn length_to_read(&self) -> u64 {
        self.read_since_handed_back
            .as_ref()
            .map_or_else(|| self.length_written(), |handed_back| handed_back.length())
    }

    fn start_reading(&mut self) {
        self.is_read = true;
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        match (&self.read_since_handed_back, &self.written) {
            (Some(handed_back), _) => handed_back.read_at(offset, into),
            (None, Some(written)) => written.read_back(offset, into),
            (None, None) => [].as_slice().read_at(offset, into),
        }
    }

    fn stop_reading(&mut self) {
        self.is_read = false;
        self.read_since_handed_back = None;
    }
}

enum HookProgram<'i, 'm> {
    Runs(&'i ProgramCode<'m>),
    HasNoEffect(Option<&'i ProgramCode<'m>>),
}

enum TriggerAsks<'i, 'm> {
    Run(&'i IndexedProgram<'m>, &'i ProgramCode<'m>),
    RunAtItsHookPoint(SignatureProgramId),
    RecordNotRun(&'i IndexedProgram<'m>, NotScannedCause),
    Nothing,
}

enum IconsSettled {
    Event(LogicalEvent),
    NotAlike,
    Aborted,
}

const fn flow_after_a_part(child: Child) -> Flow {
    match child {
        Child::Aborted => Flow::Abort,
        Child::Scanned
        | Child::Trusted
        | Child::Queued
        | Child::LeftOutOfTheQueue
        | Child::Refused(_)
        | Child::FailedOnItsOwn => Flow::Continue,
    }
}

fn windows_a_part_names(bytes: &PartBytes<'_>) -> ObjectWindows {
    match bytes {
        PartBytes::Window { offset, length } => ObjectWindows::one(ObjectWindow {
            offset: *offset,
            length: *length,
        }),
        PartBytes::KeptCopy { of, .. } => of.clone(),
        PartBytes::Produced(_)
        | PartBytes::HeldElsewhere { .. }
        | PartBytes::Regenerable(_)
        | PartBytes::Kept(_)
        | PartBytes::Decoded { .. } => ObjectWindows::none(),
    }
}

#[cfg(test)]
mod tests {
    use debar_formats::Limit;
    use debar_platform::input::{InputError, ObjectBytes as _};

    use debar_formats::ProducedBytesHeld;
    use debar_matching::WorkMeter;

    use super::{HeldWhileItWaits, extra_content_left_out_by, produced_held_while_it_waits};
    use crate::report::ScanFailure;

    #[test]
    fn a_part_produced_beyond_the_reference_waits_in_its_own_buffer_charged_to_the_extra_room() {
        let produced = vec![7u8; 64];
        let produced_at = produced.as_ptr();
        let held_beyond_the_reference = ProducedBytesHeld::default();
        let HeldWhileItWaits::Held { bytes, room } = produced_held_while_it_waits(
            produced,
            &held_beyond_the_reference,
            64,
            &WorkMeter::unlimited(),
        ) else {
            panic!("a part within the extra room is left out");
        };
        assert_eq!(
            bytes.bytes_in_memory().map(<[u8]>::as_ptr),
            Some(produced_at)
        );
        assert_eq!(held_beyond_the_reference.bytes(), 64);
        drop(room);
        assert_eq!(held_beyond_the_reference.bytes(), 0);
    }

    #[test]
    fn a_part_produced_beyond_the_reference_is_charged_for_its_whole_allocation_not_its_length() {
        let with_spare_capacity = || {
            let mut produced = Vec::with_capacity(1024 * 1024);
            produced.resize(64 * 1024, 7u8);
            let allocation = u64::try_from(produced.capacity()).unwrap();
            (produced, allocation)
        };
        let held_beyond_the_reference = ProducedBytesHeld::default();
        let (produced, allocation) = with_spare_capacity();
        assert!(allocation >= 1024 * 1024);
        assert!(matches!(
            produced_held_while_it_waits(
                produced,
                &held_beyond_the_reference,
                allocation - 1,
                &WorkMeter::unlimited(),
            ),
            HeldWhileItWaits::LeftOut(Limit::ExtraSize)
        ));
        assert_eq!(held_beyond_the_reference.bytes(), 0);
        let (produced, allocation) = with_spare_capacity();
        let HeldWhileItWaits::Held { bytes, room } = produced_held_while_it_waits(
            produced,
            &held_beyond_the_reference,
            allocation,
            &WorkMeter::unlimited(),
        ) else {
            panic!("a part whose allocation fits the extra room is left out");
        };
        assert_eq!(bytes.length(), 64 * 1024);
        assert_eq!(held_beyond_the_reference.bytes(), allocation);
        drop(room);
        assert_eq!(held_beyond_the_reference.bytes(), 0);
    }

    #[test]
    fn a_part_produced_beyond_the_reference_past_the_extra_room_is_left_out_for_its_size() {
        let held_beyond_the_reference = ProducedBytesHeld::default();
        assert!(matches!(
            produced_held_while_it_waits(
                vec![7u8; 65],
                &held_beyond_the_reference,
                64,
                &WorkMeter::unlimited(),
            ),
            HeldWhileItWaits::LeftOut(Limit::ExtraSize)
        ));
        assert_eq!(held_beyond_the_reference.bytes(), 0);
    }

    #[test]
    fn a_failure_copying_extra_content_leaves_it_out_only_when_it_is_the_object_s_own() {
        assert!(matches!(
            extra_content_left_out_by(ScanFailure::Input(InputError::WorkSpent)),
            Ok(Limit::AddedScanTime)
        ));
        assert!(matches!(
            extra_content_left_out_by(ScanFailure::Input(InputError::BeyondTheEnd {
                offset: 8,
                wanted: 4,
                length: 10,
            })),
            Ok(Limit::ExtraContentFailed)
        ));
        assert!(matches!(
            extra_content_left_out_by(ScanFailure::Input(InputError::Unreadable {
                offset: 0,
                reason: std::io::Error::other("unreadable"),
            })),
            Err(ScanFailure::Input(InputError::Unreadable { .. }))
        ));
    }
}
