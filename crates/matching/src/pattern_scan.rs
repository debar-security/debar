use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::num::NonZeroU32;
use std::ops::{ControlFlow, Range};

use debar_image::{
    AnchorBytes, AnchorCase, AnchorTables, AnchoredProgram, ArmedAnchor, Category, Displacement,
    GroupMalformed, HeldStarts, Image, ImageError, Indicator, KindsMalformed, LONG_ANCHOR_LENGTH,
    LogicalGroup, LogicalSignatureId, LongAnchorFilter, LongAnchorTable, MacroBodyId,
    MacroSubsignatures, MatchingCounts, MatchingPass, NameId, ObjectKind, ObjectKinds,
    OffsetAction, PatternGroup, PatternSignatureId, PatternSignatureRecord, Placement,
    PlugInSubsignatures, ProgramHeader, ProgramId, ProgramView, RecordedOutcome, ReportWindows,
    SHORT_ANCHOR_LENGTH, STARTS_PER_BLOCK, SelectionFilter, SelectionShape, ShortAnchorEntries,
    ShortAnchorEntriesView, ShortAnchorFilter, ShortAnchorSearch, SignatureGroup, ascii_lowercase,
};

use debar_platform::input::{InputError, ObjectBytes};

use crate::awake_programs::{
    AwakePrograms, LEAST_PASSED_OVER_AT_REST, SharedAnchor, worth_listing,
};
use crate::backtracking_search::BacktrackingBound;
use crate::chained_parts::{BeforeASuccessor, ChainedParts};
use crate::ends_in_reach::{PartGap, StartsAfter};
use crate::executable_layout::{
    ExecutableLayout, LayoutState, VersionInformationNeed, placed_range, version_information_of,
};
use crate::far_reaching::{FarReaching, Waits};
use crate::held_lists::{ROOM_A_GROWN_LIST_TAKES, list_bytes, widened};
use crate::kept_in_order::{KeptInOrder, Ordered};
use crate::logical_state::{
    CountedMatches, LogicalFindings, LogicalState, MatchedObject, ObjectContext, StartsLeftToCount,
    UnwantedCategories,
};
use crate::macro_turns::{MacroTurns, TurnsSeen};
use crate::matching_bounds::MatchingBounds;
use crate::part_ends::PartEnds;
use crate::places_marked::PlacesMarked;
use crate::plug_in_matching::{PlugInRequest, RegularExpressions, match_plug_ins};
use crate::released_bytes::{
    ObjectSource, Reach, each_window_of_released, each_window_of_starts, starts_held,
};
use crate::report_windows::{combined_report_windows, report_window, window_end};
use crate::room_for_finds::{DetectionsLeftUnlisted, RoomForFinds};
use crate::second_pass_search::{ArmedGroup, SearchWork, SecondPassSearch};
use crate::settled_bytes::{BytesBeside, FedBytes, ObjectStart, SettledPositions, oldest_beside};
use crate::types_found::{
    AdmitsBeyondTheReference, MarkFound, MarkStarts, TypeFindsHeld, TypesFound,
};
use crate::verification::{
    Examined, ExaminedBytes, PositionSet, RetainedBytes, StartsFound, Unverified, anchor_rules_out,
    each_place_matching, each_run_start, earliest_end, every_end,
};
use crate::whole_object::{ChargedObjectBytes, WholeObject};
use crate::work_meter::{ByteWork, CandidateWork, ProbedWork, WorkMeter};

pub(crate) const STARTS_SEEN_BY_MACROS_PER_BLOCK: u64 = 64;
const POSITIONS_PER_PASS: u64 = 4096;
pub(crate) const HITS_HELD_PER_PASS: usize = 65_536;
pub(crate) const TABLE_HITS_HELD_PER_PASS: usize = HITS_HELD_PER_PASS / 2;
const ARMED_HITS_HELD_PER_PASS: usize = HITS_HELD_PER_PASS - TABLE_HITS_HELD_PER_PASS;
pub(crate) const HELD_PER_SIGNATURE_FOUND: u64 = widened(
    ROOM_A_GROWN_LIST_TAKES * size_of::<Found>()
        + size_of::<Found>()
        + size_of::<PatternDetection>(),
);
const CANDIDATES_HELD_PER_HIT: usize = 6;
const HITS_HELD_PER_HIT: usize = 2;
pub(crate) const HELD_PER_PROGRAM_HIT_IN_A_PASS: usize = HITS_HELD_PER_HIT
    * size_of::<(u64, usize, AnchoredProgram)>()
    + CANDIDATES_HELD_PER_HIT * size_of::<Candidate>();
const CANDIDATES_HELD_PER_POSITIONAL_PROGRAM: usize = 2;
pub(crate) const HELD_PER_POSITIONAL_PROGRAM: usize =
    CANDIDATES_HELD_PER_POSITIONAL_PROGRAM * size_of::<Candidate>();
const ARMED_PARTS_HELD_WHILE_EXPIRING: usize = 4;
const ARMED_INDICES_HELD_PER_PART: usize = 2;
pub(crate) const ARMED_PART_HELD_OUTSIDE_ITS_MAPS: usize = ARMED_PARTS_HELD_WHILE_EXPIRING
    * size_of::<ArmedPart>()
    + ARMED_INDICES_HELD_PER_PART * size_of::<usize>();
pub(crate) const ARMED_PART_MAP_ENTRIES: usize = 3;
pub(crate) const DEFAULT_QUEUED_REACH: u64 = POSITIONS_PER_PASS;
const CHUNK_LENGTH: usize = 128 * 1024;
const ARMED_FILTER_WORDS: usize = 1 << 10;
const LONGEST_DEFERRED_REACH: u64 = 1 << 16;
const WORDS_PER_INDEX_BLOCK: usize = 16;
const PLACED_CANDIDATE_BYTES: u64 = 16;
const CANDIDATES_PLACED_IN_A_SMALL_OBJECT: usize = 64;
const AN_AWAKE_LIST_FOUND: u64 = 1;
const FIRST_AFTER_A_LONG_ANCHOR: i8 = 4;
const _: () = assert!(LONG_ANCHOR_LENGTH == 4);
const LEFT_TO_PROBE_FOR_A_PROGRAM_TO_REST: u64 = 1 << 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternSettings<'s> {
    pub potentially_unwanted: bool,
    pub unwanted_categories: UnwantedCategories<'s>,
    pub every_match: bool,
    pub largest_object_for_regular_expressions: Option<u64>,
    pub most_files: Option<u64>,
    pub most_extra_files: Option<u64>,
    pub most_held_for_finds: Option<u64>,
    pub bounds: &'s MatchingBounds,
}

impl Default for PatternSettings<'_> {
    fn default() -> Self {
        Self {
            potentially_unwanted: false,
            unwanted_categories: UnwantedCategories::default(),
            every_match: false,
            largest_object_for_regular_expressions: None,
            most_files: None,
            most_extra_files: None,
            most_held_for_finds: None,
            bounds: &MatchingBounds::DEFAULT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupSelection {
    ForKind(ObjectKind),
    ForKindPlacedFromTheStartAlone(ObjectKind),
    ForKindRecognisingTypes(ObjectKind),
    ForKindRecognisingKindsBeyondTheReference(ObjectKind),
    TypeRecognitionOnly(ObjectKind),
    TypeRecognitionAtEveryOffset(ObjectKind),
}

impl GroupSelection {
    const fn shape(self) -> SelectionShape {
        match self {
            Self::ForKind(_) | Self::ForKindPlacedFromTheStartAlone(_) => SelectionShape::OwnGroups,
            Self::ForKindRecognisingTypes(_) => SelectionShape::WithTypeRecognition,
            Self::TypeRecognitionOnly(_) | Self::TypeRecognitionAtEveryOffset(_) => {
                SelectionShape::TypeRecognitionOnly
            }
            Self::ForKindRecognisingKindsBeyondTheReference(_) => {
                SelectionShape::WithRecognitionBeyondTheReference
            }
        }
    }

    const fn recognises_types_only(self) -> bool {
        matches!(
            self,
            Self::TypeRecognitionOnly(_) | Self::TypeRecognitionAtEveryOffset(_)
        )
    }

    const fn finds_types_at_every_offset(self) -> bool {
        match self {
            Self::ForKindRecognisingTypes(_)
            | Self::ForKindRecognisingKindsBeyondTheReference(_)
            | Self::TypeRecognitionAtEveryOffset(_) => true,
            Self::ForKind(_)
            | Self::ForKindPlacedFromTheStartAlone(_)
            | Self::TypeRecognitionOnly(_) => false,
        }
    }

    #[must_use]
    pub const fn kind(self) -> ObjectKind {
        match self {
            Self::ForKind(kind)
            | Self::ForKindPlacedFromTheStartAlone(kind)
            | Self::ForKindRecognisingTypes(kind)
            | Self::ForKindRecognisingKindsBeyondTheReference(kind)
            | Self::TypeRecognitionOnly(kind)
            | Self::TypeRecognitionAtEveryOffset(kind) => kind,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternRequest<'r> {
    pub selection: GroupSelection,
    pub settings: PatternSettings<'r>,
    pub object_length: u64,
    pub context: ObjectContext<'r>,
    pub image_fuzzy_hash: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternDetection {
    pub name: NameId,
    pub indicator: Indicator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeFound {
    pub kind: ObjectKind,
    pub offset: u64,
    pub recognised_at: u64,
    pub recording: Recording,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recording {
    WithinTheCount,
    PastTheCount,
    PastTheCountForSeveral,
    NotRecorded,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatternOutcomes {
    pub detections: Vec<PatternDetection>,
    pub unlisted: DetectionsLeftUnlisted,
    pub types_found: Vec<TypeFound>,
    pub logical: LogicalFindings,
    pub matched_groups: MatchedGroups,
    pub regular_expressions_skipped: bool,
    pub waiting_candidates_given_up: bool,
    pub type_finds: TypeFindsHeld,
    pub backtracking_bounds_reached: Vec<BacktrackingBound>,
    pub second_pass: Option<SecondPassRoute>,
}

impl PatternOutcomes {
    #[must_use]
    pub fn hold_nothing(&self) -> bool {
        let Self {
            detections,
            unlisted,
            types_found,
            logical,
            matched_groups: _,
            regular_expressions_skipped,
            waiting_candidates_given_up,
            type_finds,
            backtracking_bounds_reached,
            second_pass: _,
        } = self;
        detections.is_empty()
            && types_found.is_empty()
            && !unlisted.any()
            && logical.hold_nothing()
            && !*regular_expressions_skipped
            && !*waiting_candidates_given_up
            && *type_finds == TypeFindsHeld::default()
            && backtracking_bounds_reached.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondPassRoute {
    ThroughItsOwnIndex,
    ThroughEveryAnchorTable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatchedGroups {
    object_length: u64,
    every_match: bool,
    image_fuzzy_hash: Option<u64>,
    groups: Vec<MatchedGroup>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MatchedGroup {
    id: SignatureGroup,
    found: Vec<Found>,
    logical: LogicalFindings,
}

impl MatchedGroup {
    fn found_again_at(
        &self,
        position: usize,
        report_windows: Option<ReportWindows>,
    ) -> impl Iterator<Item = Found> {
        self.found.iter().map(move |earlier| {
            let mut moved = *earlier;
            moved.order.window = report_window(report_windows, moved.match_end);
            moved.order.group = position;
            moved
        })
    }

    fn held_while_matched_again_bytes(&self) -> u64 {
        widened(self.found.len())
            .saturating_mul(HELD_PER_SIGNATURE_FOUND)
            .saturating_add(self.logical.held_while_matched_bytes())
    }
}

impl MatchedGroups {
    fn reusable_for(&self, request: &PatternRequest<'_>, layout: LayoutNeed) -> bool {
        layout == LayoutNeed::NotExecutable
            && self.object_length == request.object_length
            && self.every_match == request.settings.every_match
            && self.image_fuzzy_hash == request.image_fuzzy_hash
    }

    fn group(&self, id: SignatureGroup) -> Option<&MatchedGroup> {
        self.groups.iter().find(|group| group.id == id)
    }

    #[must_use]
    pub fn held_bytes(&self) -> u64 {
        let of_groups = list_bytes(&self.groups);
        self.groups.iter().fold(of_groups, |held, group| {
            held.saturating_add(list_bytes(&group.found))
                .saturating_add(group.logical.held_bytes())
        })
    }
}

#[derive(Debug)]
pub enum PatternScanError {
    Image(ImageError),
    Group(GroupMalformed),
    Kinds(KindsMalformed),
    KindNotDescribed(ObjectKind),
    NoTypeRecognition,
    MoreBytesThanDeclared { declared: u64 },
    ReleasedBeforeProbed { position: u64 },
    FewerBytesThanDeclared { declared: u64, fed: u64 },
    SecondPassNotRun,
    WholeObjectNotGiven,
    Input(InputError),
}

impl fmt::Display for PatternScanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(error) => write!(formatter, "{error}"),
            Self::Group(error) => {
                write!(formatter, "the pattern signatures are malformed: {error:?}")
            }
            Self::Kinds(error) => write!(formatter, "the object kinds are malformed: {error:?}"),
            Self::KindNotDescribed(kind) => write!(
                formatter,
                "the image does not say which signatures apply to {kind:?}"
            ),
            Self::NoTypeRecognition => {
                write!(formatter, "the image holds no type recognition signatures")
            }
            Self::MoreBytesThanDeclared { declared } => {
                write!(
                    formatter,
                    "the object holds more than its declared {declared} bytes"
                )
            }
            Self::ReleasedBeforeProbed { position } => write!(
                formatter,
                "the bytes beside position {position} were released before it was searched"
            ),
            Self::FewerBytesThanDeclared { declared, fed } => write!(
                formatter,
                "the object ended after {fed} of its declared {declared} bytes"
            ),
            Self::WholeObjectNotGiven => write!(
                formatter,
                "the whole object must be given before its regular expressions and byte comparisons are matched"
            ),
            Self::Input(error) => write!(formatter, "{error}"),
            Self::SecondPassNotRun => write!(
                formatter,
                "the object must be matched a second time before its outcomes are known"
            ),
        }
    }
}

impl std::error::Error for PatternScanError {}

impl From<GroupMalformed> for PatternScanError {
    fn from(error: GroupMalformed) -> Self {
        Self::Group(error)
    }
}

impl From<InputError> for PatternScanError {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

impl From<ImageError> for PatternScanError {
    fn from(error: ImageError) -> Self {
        Self::Image(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProgress {
    Continue,
    Stopped,
}

pub enum ScanEnd<'i, 'm, 'r> {
    Complete(PatternOutcomes),
    OutOfWork(PatternOutcomes),
    SecondPassNeeded(Box<PatternScan<'i, 'm, 'r>>),
    WholeObjectNeeded(Box<PatternScan<'i, 'm, 'r>>),
}

impl ScanEnd<'_, '_, '_> {
    pub fn into_outcomes(self) -> Result<PatternOutcomes, PatternScanError> {
        match self {
            Self::Complete(outcomes) | Self::OutOfWork(outcomes) => Ok(outcomes),
            Self::SecondPassNeeded(_) => Err(PatternScanError::SecondPassNotRun),
            Self::WholeObjectNeeded(_) => Err(PatternScanError::WholeObjectNotGiven),
        }
    }
}

pub enum WholeObjectEnd {
    Complete(PatternOutcomes),
    OutOfWork(PatternOutcomes),
}

pub fn scan_object(
    image: &Image<'_>,
    request: PatternRequest<'_>,
    executable_layout: impl FnOnce() -> Result<Option<ExecutableLayout>, InputError>,
    object: &[u8],
) -> Result<PatternOutcomes, PatternScanError> {
    scan_object_within(
        image,
        request,
        executable_layout,
        object,
        &mut WorkMeter::unlimited(),
    )
}

pub fn scan_object_within(
    image: &Image<'_>,
    request: PatternRequest<'_>,
    executable_layout: impl FnOnce() -> Result<Option<ExecutableLayout>, InputError>,
    object: &[u8],
    work: &mut WorkMeter,
) -> Result<PatternOutcomes, PatternScanError> {
    let mut scan = PatternScan::reusing_with_layout_for(
        image,
        request,
        object,
        |_| executable_layout(),
        &MatchedGroups::default(),
        work,
    )?;
    loop {
        for chunk in object.chunks(CHUNK_LENGTH) {
            work.charge_bytes(
                ByteWork::MatchedBeyondItsRead,
                u64::try_from(chunk.len()).unwrap_or(u64::MAX),
            );
            if work.ran_out() {
                return scan.cut_short();
            }
            match scan.feed(chunk) {
                Ok(ScanProgress::Continue) => {}
                Ok(ScanProgress::Stopped) => break,
                Err(PatternScanError::Input(InputError::WorkSpent)) => return scan.cut_short(),
                Err(error) => return Err(error),
            }
        }
        if object.len() > scan.fed_length() {
            let rest =
                object
                    .get(scan.fed_length()..)
                    .ok_or(PatternScanError::MoreBytesThanDeclared {
                        declared: request.object_length,
                    })?;
            scan.skip(rest.len())?;
        }
        match scan.finish()? {
            ScanEnd::Complete(outcomes) | ScanEnd::OutOfWork(outcomes) => return Ok(outcomes),
            ScanEnd::SecondPassNeeded(second) => scan = *second,
            ScanEnd::WholeObjectNeeded(waiting) => {
                return match waiting.match_bytes_in_memory_within(object, work)? {
                    WholeObjectEnd::Complete(outcomes) | WholeObjectEnd::OutOfWork(outcomes) => {
                        Ok(outcomes)
                    }
                };
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LayoutRead {
    Read(Option<ExecutableLayout>),
    OutOfWork,
}

impl LayoutRead {
    fn of(
        need: LayoutNeed,
        read: impl FnOnce() -> Result<Option<ExecutableLayout>, InputError>,
    ) -> Result<Self, InputError> {
        match need {
            LayoutNeed::Executable => match read() {
                Ok(layout) => Ok(Self::Read(layout)),
                Err(InputError::WorkSpent) => Ok(Self::OutOfWork),
                Err(error) => Err(error),
            },
            LayoutNeed::NotExecutable | LayoutNeed::NeverResolved => Ok(Self::Read(None)),
        }
    }

    fn known(&self) -> Option<&ExecutableLayout> {
        match self {
            Self::Read(layout) => layout.as_ref(),
            Self::OutOfWork => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FoundAs {
    OnItsOwn { turn: Turn },
    FollowingPart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Turn(NonZeroU32);

impl Turn {
    const FIRST: Self = Self(NonZeroU32::MIN);

    fn after(earlier: usize) -> Self {
        Self(NonZeroU32::MIN.saturating_add(u32::try_from(earlier).unwrap_or(u32::MAX)))
    }

    #[inline]
    fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

const _: () = assert!(size_of::<Candidate>() == 48);

#[derive(Debug, Clone)]
struct Candidate {
    group: usize,
    anchor: u64,
    program: ProgramId,
    found_as: FoundAs,
    first_start: u64,
    last_start: u64,
    ready_at: u64,
}

impl Candidate {
    #[inline]
    fn comes_before_or_with(&self, other: &Self) -> bool {
        self.anchor <= other.anchor && self.order() <= other.order()
    }

    #[inline]
    fn reaches_beyond(&self, queued_reach: Option<u64>, object_length: u64) -> bool {
        queued_reach.is_some_and(|reach| {
            self.ready_at.min(object_length).saturating_sub(self.anchor) > reach
        })
    }

    fn outgrows_a_block(&self) -> bool {
        self.anchor == self.first_start
            && self.last_start.saturating_sub(self.first_start) >= STARTS_PER_BLOCK
    }

    fn spans_a_placed_range(&self) -> bool {
        matches!(self.found_as, FoundAs::OnItsOwn { .. })
            && self.anchor == self.first_start
            && self.first_start < self.last_start
    }
}

impl Waits for Candidate {
    fn ready_at(&self) -> u64 {
        self.ready_at
    }

    fn anchor(&self) -> u64 {
        self.anchor
    }

    fn first_start(&self) -> u64 {
        self.first_start
    }
}

impl Ordered for Candidate {
    type Order = (u64, FoundAs, usize, u32);

    const LEAST: Self::Order = (0, FoundAs::OnItsOwn { turn: Turn::FIRST }, 0, 0);

    fn order(&self) -> Self::Order {
        match self.found_as {
            FoundAs::OnItsOwn { .. } => (self.anchor, self.found_as, 0, 0),
            FoundAs::FollowingPart => (
                self.anchor,
                FoundAs::FollowingPart,
                self.group,
                self.program.0,
            ),
        }
    }

    #[inline]
    fn compare(&self, other: &Self) -> Ordering {
        self.anchor
            .cmp(&other.anchor)
            .then_with(|| self.order().cmp(&other.order()))
    }
}

struct PlacedCandidates {
    once: Vec<Candidate>,
    at_each_key: Vec<PlacedAtEachKey>,
    at_the_keys: u64,
}

const _: () = assert!(size_of::<PlacedAtEachKey>() <= size_of::<Candidate>());

struct PlacedAtEachKey {
    group: usize,
    program: ProgramId,
    turn: Turn,
    shortest: u32,
    reach: u64,
}

#[derive(Default)]
struct AtEachKey {
    placed: Vec<PlacedAtEachKey>,
    next: usize,
    key: Option<u64>,
    waiting: Option<(u64, FoundAs)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitingFar {
    WithinBound,
    GivenUpPastTheBound,
}

enum QueuedRun {
    Paused,
    Drained,
    FarArrived,
    FarComesFirst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SignatureKey {
    group: usize,
    signature: u32,
}

#[derive(Debug, Clone)]
struct ArmedPart {
    group: usize,
    program: ProgramId,
    anchor: [u8; SHORT_ANCHOR_LENGTH],
    case: AnchorCase,
    displacement: Displacement,
    admitted: Range<u64>,
}

impl ArmedPart {
    fn anchored_by(&self, window: [u8; SHORT_ANCHOR_LENGTH]) -> bool {
        match self.case {
            AnchorCase::Exact => window == self.anchor,
            AnchorCase::Folded => ascii_lowercase(window) == self.anchor,
        }
    }
}

fn anchors_of_starts(starts: Range<u64>, displacement: Displacement) -> Range<u64> {
    starts.start.saturating_add(u64::from(displacement.nearest))
        ..starts.end.saturating_add(u64::from(displacement.farthest))
}

#[derive(Default)]
struct ArmedParts {
    parts: Vec<ArmedPart>,
    by_program: BTreeMap<(usize, u32), usize>,
    by_anchor: BTreeMap<[u8; SHORT_ANCHOR_LENGTH], Vec<usize>>,
    filter: Option<Box<ArmedFilter>>,
    admitted_before_expiry: BTreeMap<(usize, u32), Range<u64>>,
}

type ArmedFilter = [u64; ARMED_FILTER_WORDS];

impl ArmedParts {
    fn clear(&mut self) {
        *self = Self::default();
    }

    fn expire_before(&mut self, probed_to: u64, most: usize) -> Result<(), GroupMalformed> {
        let expired = |part: &ArmedPart| part.admitted.end <= probed_to;
        let stale = self.parts.iter().filter(|part| expired(part)).count();
        if stale.saturating_mul(2) <= self.parts.len() {
            return Ok(());
        }
        let (gone, kept): (Vec<ArmedPart>, Vec<ArmedPart>) =
            self.parts.drain(..).partition(|part| expired(part));
        let mut admitted_before_expiry = std::mem::take(&mut self.admitted_before_expiry);
        for part in gone {
            let held = admitted_before_expiry.len();
            match admitted_before_expiry.entry((part.group, part.program.0)) {
                Entry::Occupied(mut admitted) => {
                    admitted.insert(part.admitted);
                }
                Entry::Vacant(_) if held >= most => {
                    return Err(GroupMalformed::HeldPastItsHeader);
                }
                Entry::Vacant(admitted) => {
                    admitted.insert(part.admitted);
                }
            }
        }
        *self = Self {
            admitted_before_expiry,
            ..Self::default()
        };
        for part in kept {
            self.hold(part);
        }
        Ok(())
    }

    fn may_hold(&self, window: u16) -> bool {
        self.filter
            .as_deref()
            .is_some_and(|filter| armed_filter_holds(filter, window))
    }

    fn hits(
        &self,
        window: [u8; SHORT_ANCHOR_LENGTH],
        lowered: [u8; SHORT_ANCHOR_LENGTH],
        position: u64,
        most: usize,
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    ) -> (u64, bool) {
        let entries = self.by_anchor.get(&lowered).map_or(&[][..], Vec::as_slice);
        let mut held_past = false;
        for index in entries {
            if let Some(part) = self.parts.get(*index)
                && part.anchored_by(window)
                && part.admitted.contains(&position)
            {
                if hits.len() >= most {
                    held_past = true;
                    continue;
                }
                hits.push((
                    position,
                    part.group,
                    AnchoredProgram {
                        program: part.program,
                        displacement: part.displacement,
                    },
                ));
            }
        }
        (u64::try_from(entries.len()).unwrap_or(u64::MAX), held_past)
    }

    fn arm_within(
        &mut self,
        part: &ArmedPart,
        no_later_part_starts_before: u64,
        most: usize,
    ) -> Result<[Range<u64>; 2], GroupMalformed> {
        let key = (part.group, part.program.0);
        if self.parts.len() >= most && !self.by_program.contains_key(&key) {
            return Err(GroupMalformed::HeldPastItsHeader);
        }
        let held = self
            .by_program
            .get(&key)
            .and_then(|index| self.parts.get_mut(*index));
        let earlier = held
            .as_ref()
            .map(|held| held.admitted.clone())
            .or_else(|| self.admitted_before_expiry.get(&key).cloned())
            .filter(|earlier| earlier.end > no_later_part_starts_before)
            .unwrap_or(part.admitted.start..part.admitted.start);
        let admitted = earlier.start.min(part.admitted.start)..earlier.end.max(part.admitted.end);
        let newly_admitted = [admitted.start..earlier.start, earlier.end..admitted.end];
        match held {
            Some(held) => held.admitted = admitted,
            None => self.hold(ArmedPart {
                admitted,
                ..part.clone()
            }),
        }
        Ok(newly_admitted)
    }

    fn hold(&mut self, part: ArmedPart) {
        let index = self.parts.len();
        let anchor = ascii_lowercase(part.anchor);
        let filter = self
            .filter
            .get_or_insert_with(|| Box::new([0; ARMED_FILTER_WORDS]));
        for variant in case_variants(anchor) {
            let window = u16::from_le_bytes(variant);
            if let Some(word) = filter.get_mut(usize::from(window >> 6)) {
                *word |= 1u64 << (window & 63);
            }
        }
        self.by_anchor.entry(anchor).or_default().push(index);
        self.by_program.insert((part.group, part.program.0), index);
        self.parts.push(part);
    }
}

fn case_variants(
    lowered: [u8; SHORT_ANCHOR_LENGTH],
) -> impl Iterator<Item = [u8; SHORT_ANCHOR_LENGTH]> {
    let [first, second] = lowered.map(|byte| [byte, byte.to_ascii_uppercase()]);
    first
        .into_iter()
        .flat_map(move |first| second.map(|second| [first, second]))
}

struct GroupProbe<'g, 'm> {
    group: usize,
    view: &'g PatternGroup<'m>,
    at_rest: &'g ProgramsAtRest<'g>,
    tables: AnchorTables<'m>,
    exact: LongAnchorTable<'m>,
    exact_filter: LongAnchorFilter<'m>,
    folded: Option<(LongAnchorTable<'m>, LongAnchorFilter<'m>)>,
    short: Option<ShortAnchorFilter<'m>>,
    last_short_entries: Cell<Option<([u8; SHORT_ANCHOR_LENGTH], ShortAnchorEntriesView<'m>)>>,
}

impl<'g, 'm> GroupProbe<'g, 'm> {
    #[inline]
    fn short_entries(
        &self,
        window: [u8; SHORT_ANCHOR_LENGTH],
        search: &mut ShortAnchorSearch,
    ) -> ShortAnchorEntriesView<'m> {
        if let Some((anchor, entries)) = self.last_short_entries.get()
            && anchor == window
        {
            return entries;
        }
        let entries = self
            .tables
            .short_entries(self.tables.short_bucket(window, search));
        self.last_short_entries.set(Some((window, entries)));
        entries
    }

    #[inline(never)]
    fn forget_lists_without(&self, woken: ProgramId) {
        let header = self.view.program_header(woken);
        self.at_rest.change_lists(|lists| match header {
            Ok(header) => {
                let anchor = header.anchor();
                for shared in anchors_shared_as(anchor.bytes, anchor.case) {
                    lists.forget(shared);
                }
            }
            Err(_) => lists.clear(),
        });
    }

    fn of(group: usize, selected: &'g SelectedGroup<'m>, at_rest: &'g ProgramsAtRest<'g>) -> Self {
        let tables = selected.tables;
        let exact = tables.exact_long();
        let folded = tables.folded_long();
        Self {
            group,
            view: &selected.view,
            at_rest,
            tables,
            exact,
            exact_filter: exact.filter(),
            folded: (!folded.is_empty()).then(|| (folded, folded.filter())),
            short: tables
                .has_short_anchors()
                .then(|| tables.short_anchor_filter()),
            last_short_entries: Cell::new(None),
        }
    }
}

struct ProgramsAtRest<'g> {
    nothing_at_rest: bool,
    resting: &'g IndexBits,
    awaiting_predecessor: &'g IndexBits,
    with_candidates: &'g IndexBits,
    predecessors_found: RefCell<IndexBits>,
    awake: &'g RefCell<AwakePrograms>,
    lists_some_awake: Cell<bool>,
}

impl<'g> ProgramsAtRest<'g> {
    fn of(selected: &'g SelectedGroup<'_>) -> Self {
        Self {
            nothing_at_rest: selected.programs_resting.is_empty()
                && selected.programs_awaiting_predecessor.is_empty(),
            resting: &selected.programs_resting,
            awaiting_predecessor: &selected.programs_awaiting_predecessor,
            with_candidates: &selected.programs_with_candidates,
            predecessors_found: RefCell::new(IndexBits::sized_for(selected.view.program_count())),
            awake: &selected.awake,
            lists_some_awake: Cell::new(!selected.awake.borrow().lists_none()),
        }
    }

    #[inline]
    fn holds(&self, program: ProgramId) -> bool {
        if self.nothing_at_rest {
            return false;
        }
        self.resting.contains(program.0)
            || (self.awaiting_predecessor.contains(program.0)
                && program.0.checked_sub(1).is_some_and(|predecessor| {
                    !self.with_candidates.contains(predecessor)
                        && !self.predecessors_found.borrow().contains(predecessor)
                }))
    }

    #[inline]
    fn woken_by(&self, program: ProgramId) -> Option<ProgramId> {
        if self.nothing_at_rest || self.with_candidates.contains(program.0) {
            return None;
        }
        self.woken_by_a_first_find(program)
    }

    #[inline(never)]
    fn woken_by_a_first_find(&self, program: ProgramId) -> Option<ProgramId> {
        let successor = program
            .0
            .checked_add(1)
            .filter(|successor| self.awaiting_predecessor.contains(*successor))?;
        let mut found = self.predecessors_found.borrow_mut();
        let found_before = found.contains(program.0);
        found.insert(program.0);
        (!found_before).then_some(ProgramId(successor))
    }

    fn pays_for_reading(&self, entries: usize, anchor: SharedAnchor, passed_over: usize) -> bool {
        self.awake
            .borrow_mut()
            .pays_for_reading(entries, anchor, passed_over)
    }

    fn change_lists(&self, change: impl FnOnce(&mut AwakePrograms)) {
        let mut lists = self.awake.borrow_mut();
        change(&mut lists);
        self.lists_some_awake.set(!lists.lists_none());
    }
}

fn anchors_shared_as(bytes: AnchorBytes, case: AnchorCase) -> Vec<SharedAnchor> {
    match (bytes, case) {
        (AnchorBytes::Long(long), _) => vec![SharedAnchor::Long(case, u32::from_le_bytes(long))],
        (AnchorBytes::Short(short), AnchorCase::Exact) => vec![SharedAnchor::Short(short)],
        (AnchorBytes::Short(short), AnchorCase::Folded) => {
            case_variants(short).map(SharedAnchor::Short).collect()
        }
        (AnchorBytes::None, _) => Vec::new(),
    }
}

#[derive(Default)]
struct ProbeCounts {
    long_anchor_lookups: Cell<u64>,
    long_anchors_compared: Cell<u64>,
    long_hits_tested: Cell<u64>,
    tested_beside_the_tables: Cell<u64>,
    passed_over_at_rest: Cell<u64>,
    short_anchor_lookups: Cell<u64>,
    anchor_search_steps: Cell<u64>,
    armed_hits_tested: Cell<u64>,
}

impl ProbeCounts {
    fn add(counter: &Cell<u64>, more: u64) {
        counter.set(counter.get().wrapping_add(more));
    }

    fn long_lookup(&self, anchors_compared: u64) {
        Self::add(&self.long_anchor_lookups, 1);
        Self::add(&self.long_anchors_compared, anchors_compared);
    }

    fn long_hits_tested(&self, tested: u64) {
        Self::add(&self.long_hits_tested, tested);
    }

    fn tested_beside_the_tables(&self, tested: u64) {
        Self::add(&self.tested_beside_the_tables, tested);
    }

    fn passed_over_at_rest(&self, programs: u64) {
        Self::add(&self.passed_over_at_rest, programs);
    }

    fn short_lookup(&self, search_steps: u64) {
        Self::add(&self.short_anchor_lookups, 1);
        Self::add(&self.anchor_search_steps, search_steps);
    }

    fn armed_hits_tested(&self, tested: u64) {
        Self::add(&self.armed_hits_tested, tested);
    }

    fn total(&self) -> ProbedWork {
        let long_hits_tested = self.long_hits_tested.get();
        ProbedWork {
            long_anchor_lookups: self.long_anchor_lookups.get(),
            long_anchors_mismatched: self
                .long_anchors_compared
                .get()
                .saturating_sub(long_hits_tested),
            short_anchor_lookups: self.short_anchor_lookups.get(),
            anchor_search_steps: self.anchor_search_steps.get(),
            hits_tested: long_hits_tested
                .saturating_add(self.tested_beside_the_tables.get())
                .saturating_add(self.armed_hits_tested.get()),
            programs_passed_over: self.passed_over_at_rest.get(),
            ..ProbedWork::default()
        }
    }
}

struct ProbedWindow<'b, 'm> {
    settled: SettledPositions<'b>,
    anchors: &'b [u8],
    positions: usize,
    work: ProbeCounts,
    selection_filter: Option<SelectionFilter<'m>>,
    held_through: Cell<usize>,
    most_table_hits: usize,
    most_armed_hits: usize,
    held_past_its_header: Cell<bool>,
}

impl ProbedWindow<'_, '_> {
    fn filled_before(&self, offset: usize) -> bool {
        offset > self.held_through.get()
    }

    fn hold(
        &self,
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
        hit: (u64, usize, AnchoredProgram),
    ) {
        if hits.len() < self.most_table_hits {
            hits.push(hit);
        } else {
            self.held_past_its_header.set(true);
        }
    }

    fn note_held(&self, offset: usize, hits: &[(u64, usize, AnchoredProgram)], most: usize) {
        if hits.len() >= most && offset < self.held_through.get() {
            self.held_through.set(offset);
        }
    }
}

#[inline(never)]
fn probe_windows<'m>(
    window: &ProbedWindow<'_, 'm>,
    probes: &[GroupProbe<'_, 'm>],
    armed: Option<&ArmedParts>,
    hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    armed_hits: &mut Vec<(u64, usize, AnchoredProgram)>,
) -> usize {
    let mut probe = PositionProbe {
        window,
        probes,
        armed,
        armed_hits,
        probes_long: !probes.is_empty(),
        probes_short: probes.iter().any(|probe| probe.short.is_some()),
        probes_folded: probes.iter().any(|probe| probe.folded.is_some()),
    };
    let tests = probe.tests();
    let long_positions = window
        .positions
        .min(window.anchors.len().saturating_sub(LONG_ANCHOR_LENGTH - 1));
    let mut offset = 0;
    while let Some(admitted) = tests.next_admitted(window.anchors, offset, long_positions) {
        if let Some(anchored) = window.anchors.get(admitted..) {
            probe.long_position(admitted, anchored, hits);
        }
        offset = admitted.saturating_add(1);
    }
    let short_positions = window
        .positions
        .min(window.anchors.len().saturating_sub(SHORT_ANCHOR_LENGTH - 1));
    for offset in long_positions..short_positions {
        if let Some(anchored) = window.anchors.get(offset..) {
            probe.short_position(offset, anchored, hits);
        }
    }
    window
        .held_through
        .get()
        .saturating_add(1)
        .min(window.positions)
}

#[derive(Default)]
struct ProbedHits {
    table: Vec<(u64, usize, AnchoredProgram)>,
    armed: Vec<(u64, usize, AnchoredProgram)>,
}

struct PositionProbe<'p, 'w, 'm> {
    window: &'p ProbedWindow<'w, 'm>,
    probes: &'p [GroupProbe<'p, 'm>],
    armed: Option<&'p ArmedParts>,
    armed_hits: &'p mut Vec<(u64, usize, AnchoredProgram)>,
    probes_long: bool,
    probes_short: bool,
    probes_folded: bool,
}

impl<'p, 'm> PositionProbe<'p, '_, 'm> {
    fn tests(&self) -> PositionTests<'p, 'm> {
        let selection = self.window.selection_filter;
        let unfiltered = selection.is_none() && (self.probes_long || self.probes_short);
        PositionTests {
            long: selection.filter(|_| self.probes_long),
            short: selection.filter(|_| self.probes_short),
            armed: self.armed.and_then(|armed| armed.filter.as_deref()),
            every_position: unfiltered,
        }
    }

    fn long_position(
        &mut self,
        offset: usize,
        bytes: &[u8],
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    ) {
        let Some(long) = bytes
            .first_chunk::<LONG_ANCHOR_LENGTH>()
            .copied()
            .map(u32::from_le_bytes)
        else {
            return;
        };
        let selection = self.window.selection_filter;
        if self.probes_long && selection.is_none_or(|filter| filter.may_hold_long(long)) {
            long_hits(
                self.window,
                self.probes,
                self.probes_folded,
                offset,
                long,
                hits,
            );
        }
        self.short_position(offset, bytes, hits);
    }

    #[inline(never)]
    fn short_position(
        &mut self,
        offset: usize,
        bytes: &[u8],
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    ) {
        let Some(short) = bytes.first_chunk::<SHORT_ANCHOR_LENGTH>().copied() else {
            return;
        };
        let selection = self.window.selection_filter;
        if self.probes_short
            && selection.is_none_or(|filter| filter.may_hold_short(u16::from_le_bytes(short)))
        {
            short_hits(self.window, self.probes, offset, short, hits);
        }
        if let Some(armed) = self.armed
            && armed.may_hold(u16::from_le_bytes(short))
        {
            armed_part_hits(self.window, armed, offset, short, self.armed_hits);
        }
    }
}

#[inline(never)]
fn armed_part_hits(
    window: &ProbedWindow<'_, '_>,
    armed: &ArmedParts,
    offset: usize,
    short: [u8; SHORT_ANCHOR_LENGTH],
    armed_hits: &mut Vec<(u64, usize, AnchoredProgram)>,
) {
    if window.filled_before(offset) {
        return;
    }
    let (tested, held_past) = armed.hits(
        short,
        ascii_lowercase(short),
        window.settled.position(offset),
        window.most_armed_hits,
        armed_hits,
    );
    if held_past {
        window.held_past_its_header.set(true);
    }
    window.work.armed_hits_tested(tested);
    window.note_held(offset, armed_hits, ARMED_HITS_HELD_PER_PASS);
}

#[derive(Clone, Copy)]
struct PositionTests<'f, 'm> {
    long: Option<SelectionFilter<'m>>,
    short: Option<SelectionFilter<'m>>,
    armed: Option<&'f ArmedFilter>,
    every_position: bool,
}

impl PositionTests<'_, '_> {
    fn next_admitted(&self, bytes: &[u8], from: usize, positions: usize) -> Option<usize> {
        if from >= positions {
            return None;
        }
        if self.every_position {
            return Some(from);
        }
        let windows = bytes
            .get(from..positions.saturating_add(LONG_ANCHOR_LENGTH - 1))?
            .windows(LONG_ANCHOR_LENGTH);
        for (index, window) in windows.enumerate() {
            let Some(long) = window
                .first_chunk::<LONG_ANCHOR_LENGTH>()
                .copied()
                .map(u32::from_le_bytes)
            else {
                continue;
            };
            if self.admits(long) {
                return Some(from.saturating_add(index));
            }
        }
        None
    }

    fn admits(&self, long: u32) -> bool {
        let [first, second, _, _] = long.to_le_bytes();
        let short = u16::from_le_bytes([first, second]);
        self.long.is_some_and(|filter| filter.may_hold_long(long))
            || self
                .short
                .is_some_and(|filter| filter.may_hold_short(short))
            || self
                .armed
                .is_some_and(|words| armed_filter_holds(words, short))
    }
}

fn armed_filter_holds(words: &ArmedFilter, window: u16) -> bool {
    words
        .get(usize::from(window >> 6))
        .is_some_and(|word| word & (1u64 << (window & 63)) != 0)
}

fn neighbours_differ(program: &ProgramHeader, beside: BytesBeside<'_>) -> bool {
    let neighbours = program.anchor_neighbours();
    let folded = program.anchor().case == AnchorCase::Folded;
    let differs = |expected: u8, offset: i8| {
        beside.inside_the_object(offset).is_some_and(|found| {
            expected
                != if folded {
                    found.to_ascii_lowercase()
                } else {
                    found
                }
        })
    };
    let before = neighbours.before.iter().rev().zip(1i8..);
    for (&expected, distance) in before.take(usize::from(neighbours.before_length)) {
        if differs(expected, distance.wrapping_neg()) {
            return true;
        }
    }
    let after = neighbours.after.iter().zip(FIRST_AFTER_A_LONG_ANCHOR..);
    for (&expected, offset) in after.take(usize::from(neighbours.after_length)) {
        if differs(expected, offset) {
            return true;
        }
    }
    false
}

fn neighbours_admit(
    probe: &GroupProbe<'_, '_>,
    hit: &AnchoredProgram,
    settled: &SettledPositions<'_>,
    offset: usize,
) -> bool {
    probe
        .view
        .program_header(hit.program)
        .map_or(true, |program| {
            !neighbours_differ(program, settled.beside(offset))
        })
}

#[inline(never)]
fn long_hits<'m>(
    window: &ProbedWindow<'_, 'm>,
    probes: &[GroupProbe<'_, 'm>],
    probes_folded: bool,
    offset: usize,
    long: u32,
    hits: &mut Vec<(u64, usize, AnchoredProgram)>,
) {
    if window.filled_before(offset) {
        return;
    }
    let lowered = if probes_folded {
        ascii_lowercase_word(long)
    } else {
        long
    };
    let position = window.settled.position(offset);
    let mut hits_tested: u64 = 0;
    for probe in probes {
        if probe.exact_filter.may_hold(long) {
            let visit = || LongAnchorVisit {
                window,
                probe,
                table: probe.exact,
                case: AnchorCase::Exact,
                anchor: long,
                offset,
            };
            if !probe.at_rest.lists_some_awake.get() || !visit().held_from_its_list(hits) {
                let mut passed_over = 0usize;
                let compared = probe.exact.each_anchored(long.to_le_bytes(), |hit| {
                    hits_tested = hits_tested.wrapping_add(1);
                    if probe.at_rest.holds(hit.program) {
                        passed_over = passed_over.wrapping_add(1);
                    } else if neighbours_admit(probe, &hit, &window.settled, offset) {
                        if let Some(woken) = probe.at_rest.woken_by(hit.program) {
                            probe.forget_lists_without(woken);
                        }
                        window.hold(hits, (position, probe.group, hit));
                    }
                });
                window.work.long_lookup(compared);
                if worth_listing(compared, passed_over) {
                    visit().list_awake(compared, passed_over);
                }
            }
        }
        if let Some((folded, filter)) = &probe.folded
            && filter.may_hold(lowered)
        {
            let visit = || LongAnchorVisit {
                window,
                probe,
                table: *folded,
                case: AnchorCase::Folded,
                anchor: lowered,
                offset,
            };
            if !probe.at_rest.lists_some_awake.get() || !visit().held_from_its_list(hits) {
                let mut passed_over = 0usize;
                let compared = folded.each_anchored(lowered.to_le_bytes(), |hit| {
                    hits_tested = hits_tested.wrapping_add(1);
                    if probe.at_rest.holds(hit.program) {
                        passed_over = passed_over.wrapping_add(1);
                    } else if neighbours_admit(probe, &hit, &window.settled, offset) {
                        if let Some(woken) = probe.at_rest.woken_by(hit.program) {
                            probe.forget_lists_without(woken);
                        }
                        window.hold(hits, (position, probe.group, hit));
                    }
                });
                window.work.long_lookup(compared);
                if worth_listing(compared, passed_over) {
                    visit().list_awake(compared, passed_over);
                }
            }
        }
    }
    if hits_tested > 0 {
        window.work.long_hits_tested(hits_tested);
        window.note_held(offset, hits, TABLE_HITS_HELD_PER_PASS);
    }
}

struct LongAnchorVisit<'v, 'g, 'm> {
    window: &'v ProbedWindow<'v, 'm>,
    probe: &'v GroupProbe<'g, 'm>,
    table: LongAnchorTable<'m>,
    case: AnchorCase,
    anchor: u32,
    offset: usize,
}

impl LongAnchorVisit<'_, '_, '_> {
    fn shared(&self) -> SharedAnchor {
        SharedAnchor::Long(self.case, self.anchor)
    }

    #[inline(never)]
    fn held_from_its_list(&self, hits: &mut Vec<(u64, usize, AnchoredProgram)>) -> bool {
        let at_rest = self.probe.at_rest;
        let mut passed_over = 0usize;
        let mut woken = Vec::new();
        let awake = at_rest.awake.borrow();
        let Some(listed) = awake.long(self.case, self.anchor) else {
            return false;
        };
        for hit in listed {
            if at_rest.holds(hit.program) {
                passed_over = passed_over.saturating_add(1);
            } else if neighbours_admit(self.probe, hit, &self.window.settled, self.offset) {
                woken.extend(at_rest.woken_by(hit.program));
                let position = self.window.settled.position(self.offset);
                self.window.hold(hits, (position, self.probe.group, *hit));
            }
        }
        let tested = as_count(listed.len());
        drop(awake);
        self.window.work.long_lookup(0);
        self.window
            .work
            .tested_beside_the_tables(tested.saturating_add(AN_AWAKE_LIST_FOUND));
        for woken in woken {
            self.probe.forget_lists_without(woken);
        }
        self.window
            .note_held(self.offset, hits, TABLE_HITS_HELD_PER_PASS);
        if worth_listing(tested, passed_over) {
            self.shorten_its_list(tested, passed_over);
        }
        true
    }

    #[inline(never)]
    fn list_awake(&self, compared: u64, passed_over: usize) {
        let at_rest = self.probe.at_rest;
        let entries = usize::try_from(compared).unwrap_or(usize::MAX);
        if !at_rest.pays_for_reading(entries, self.shared(), passed_over) {
            return;
        }
        let mut awake = Vec::new();
        self.table.each_anchored(self.anchor.to_le_bytes(), |hit| {
            if !at_rest.holds(hit.program) {
                awake.push(hit);
            }
        });
        self.window.work.tested_beside_the_tables(compared);
        at_rest.change_lists(|lists| lists.list_long((self.case, self.anchor), awake));
    }

    #[inline(never)]
    fn shorten_its_list(&self, listed: u64, passed_over: usize) {
        let at_rest = self.probe.at_rest;
        let entries = usize::try_from(listed).unwrap_or(usize::MAX);
        if !at_rest.pays_for_reading(entries, self.shared(), passed_over) {
            return;
        }
        self.window.work.tested_beside_the_tables(listed);
        at_rest.change_lists(|lists| {
            lists.shorten_long((self.case, self.anchor), |hit| !at_rest.holds(hit.program));
        });
    }
}

#[inline(never)]
fn short_hits(
    window: &ProbedWindow<'_, '_>,
    probes: &[GroupProbe<'_, '_>],
    offset: usize,
    short: [u8; SHORT_ANCHOR_LENGTH],
    hits: &mut Vec<(u64, usize, AnchoredProgram)>,
) {
    if window.filled_before(offset) {
        return;
    }
    let value = u16::from_le_bytes(short);
    for probe in probes {
        if let Some(filter) = &probe.short
            && filter.may_hold(value)
        {
            if !probe.at_rest.lists_some_awake.get()
                || !held_from_a_short_list(window, probe, offset, short, hits)
            {
                let beside = window.settled.beside(offset);
                let mut search = ShortAnchorSearch::default();
                let mut passed_over = 0usize;
                probe.short_entries(short, &mut search).each_anchored(
                    |check_offset| beside.inside_the_object(check_offset),
                    &mut search,
                    |hit| {
                        if probe.at_rest.holds(hit.program) {
                            passed_over = passed_over.wrapping_add(1);
                        } else {
                            let position = window.settled.position(offset);
                            window.hold(hits, (position, probe.group, hit));
                        }
                    },
                );
                window.work.short_lookup(search.steps);
                if passed_over > 0 {
                    let entries = probe.short_entries(short, &mut ShortAnchorSearch::default());
                    pass_over_short_anchored(
                        (window, probe),
                        (offset, short),
                        hits,
                        (entries.count(), passed_over),
                        || Some(entries.only(|program| !probe.at_rest.holds(program))),
                    );
                }
            }
            window.note_held(offset, hits, TABLE_HITS_HELD_PER_PASS);
        }
    }
}

#[inline(never)]
fn held_from_a_short_list(
    window: &ProbedWindow<'_, '_>,
    probe: &GroupProbe<'_, '_>,
    offset: usize,
    short: [u8; SHORT_ANCHOR_LENGTH],
    hits: &mut Vec<(u64, usize, AnchoredProgram)>,
) -> bool {
    let at_rest = probe.at_rest;
    let lists = at_rest.awake.borrow();
    let Some(listed) = lists.short(short) else {
        return false;
    };
    let position = window.settled.position(offset);
    let beside = window.settled.beside(offset);
    let mut search = ShortAnchorSearch::default();
    let mut passed_over = 0usize;
    listed.view().each_anchored(
        |check_offset| beside.inside_the_object(check_offset),
        &mut search,
        |hit| {
            if probe.at_rest.holds(hit.program) {
                passed_over = passed_over.saturating_add(1);
            } else {
                window.hold(hits, (position, probe.group, hit));
            }
        },
    );
    let entries = listed.count();
    drop(lists);
    window.work.tested_beside_the_tables(AN_AWAKE_LIST_FOUND);
    window.work.short_lookup(search.steps);
    if passed_over > 0 {
        pass_over_short_anchored(
            (window, probe),
            (offset, short),
            hits,
            (entries, passed_over),
            || {
                let lists = at_rest.awake.borrow();
                let listed = lists.short(short)?;
                Some(listed.view().only(|program| !at_rest.holds(program)))
            },
        );
    }
    true
}

#[inline(never)]
fn pass_over_short_anchored(
    (window, probe): (&ProbedWindow<'_, '_>, &GroupProbe<'_, '_>),
    (offset, short): (usize, [u8; SHORT_ANCHOR_LENGTH]),
    hits: &[(u64, usize, AnchoredProgram)],
    (entries, passed_over): (usize, usize),
    awake: impl FnOnce() -> Option<ShortAnchorEntries>,
) {
    window.work.passed_over_at_rest(as_count(passed_over));
    if passed_over < LEAST_PASSED_OVER_AT_REST {
        return;
    }
    let position = window.settled.position(offset);
    let held = hits
        .iter()
        .rev()
        .take_while(|(at, group, _)| *at == position && *group == probe.group)
        .count();
    if !worth_listing(as_count(held.saturating_add(passed_over)), passed_over)
        || !probe
            .at_rest
            .pays_for_reading(entries, SharedAnchor::Short(short), passed_over)
    {
        return;
    }
    window.work.tested_beside_the_tables(as_count(entries));
    if let Some(awake) = awake() {
        probe
            .at_rest
            .change_lists(|lists| lists.list_short(short, awake));
    }
}

fn probe_everywhere(
    window: &ProbedWindow<'_, '_>,
    probes: &[GroupProbe<'_, '_>],
    positions_probed: usize,
    hits: &mut Vec<(u64, usize, AnchoredProgram)>,
) -> usize {
    let mut positions_probed = positions_probed;
    for probe in probes {
        let everywhere: Vec<ProgramId> = probe.tables.everywhere().collect();
        if everywhere.is_empty() {
            continue;
        }
        positions_probed =
            positions_probed.min(positions_within_the_pass(hits.len(), everywhere.len()));
        for offset in 0..positions_probed {
            if hits.len().saturating_add(everywhere.len()) > window.most_table_hits {
                window.held_past_its_header.set(true);
                break;
            }
            let position = window.settled.position(offset);
            hits.extend(everywhere.iter().map(|program| {
                (
                    position,
                    probe.group,
                    AnchoredProgram {
                        program: *program,
                        displacement: Displacement {
                            nearest: 0,
                            farthest: 0,
                        },
                    },
                )
            }));
        }
    }
    positions_probed
}

pub(crate) fn positions_within_the_pass(hits_held: usize, hits_at_each_position: usize) -> usize {
    TABLE_HITS_HELD_PER_PASS
        .saturating_sub(hits_held)
        .div_ceil(hits_at_each_position.max(1))
        .max(1)
}

const ASCII_SEVEN_BITS: u32 = 0x7f7f_7f7f;
const PAST_CAPITAL_Z: u32 = 0x2525_2525;
const FROM_CAPITAL_A: u32 = 0x3f3f_3f3f;
const HIGH_BITS: u32 = 0x8080_8080;
const HIGH_BIT_TO_CASE_BIT: u32 = 2;

fn ascii_lowercase_word(word: u32) -> u32 {
    let seven_bits = word & ASCII_SEVEN_BITS;
    let at_least_a = seven_bits.wrapping_add(FROM_CAPITAL_A);
    let past_z = seven_bits.wrapping_add(PAST_CAPITAL_Z);
    let capitals = at_least_a & !past_z & !word & HIGH_BITS;
    word | (capitals >> HIGH_BIT_TO_CASE_BIT)
}

struct IndexBits {
    blocks: Vec<Option<Box<IndexBlock>>>,
    indices: usize,
}

type IndexBlock = [u64; WORDS_PER_INDEX_BLOCK];

impl IndexBits {
    fn sized_for(indices: usize) -> Self {
        Self {
            blocks: Vec::new(),
            indices,
        }
    }

    fn contains(&self, index: u32) -> bool {
        let (block, word, bit) = index_bit(index);
        self.blocks
            .get(block)
            .and_then(Option::as_deref)
            .and_then(|words| words.get(word))
            .is_some_and(|word| word & bit != 0)
    }

    fn insert(&mut self, index: u32) {
        if self.blocks.is_empty() {
            let indices_per_block = WORDS_PER_INDEX_BLOCK.saturating_mul(64);
            self.blocks
                .resize_with(self.indices.div_ceil(indices_per_block), || None);
        }
        let (block, word, bit) = index_bit(index);
        if let Some(slot) = self.blocks.get_mut(block)
            && let Some(word) = slot
                .get_or_insert_with(|| Box::new([0; WORDS_PER_INDEX_BLOCK]))
                .get_mut(word)
        {
            *word |= bit;
        }
    }

    fn remove(&mut self, index: u32) {
        let (block, word, bit) = index_bit(index);
        if let Some(word) = self
            .blocks
            .get_mut(block)
            .and_then(Option::as_deref_mut)
            .and_then(|words| words.get_mut(word))
        {
            *word &= !bit;
        }
    }

    fn clear(&mut self) {
        self.blocks.clear();
    }

    fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    fn bytes(&self) -> usize {
        let held_blocks = self.blocks.iter().filter(|block| block.is_some()).count();
        self.blocks
            .capacity()
            .saturating_mul(std::mem::size_of::<Option<Box<IndexBlock>>>())
            .saturating_add(held_blocks.saturating_mul(std::mem::size_of::<IndexBlock>()))
    }
}

fn index_bit(index: u32) -> (usize, usize, u64) {
    let word = usize::try_from(index / u64::BITS).unwrap_or(usize::MAX);
    (
        word / WORDS_PER_INDEX_BLOCK,
        word % WORDS_PER_INDEX_BLOCK,
        1u64 << (index % u64::BITS),
    )
}

struct SelectedGroup<'m> {
    id: SignatureGroup,
    position: usize,
    finds_types: bool,
    found_types: bool,
    reached_a_backtracking_bound: bool,
    plug_ins: Option<PlugInSubsignatures<'m>>,
    view: PatternGroup<'m>,
    tables: AnchorTables<'m>,
    logical: Option<LogicalState<'m>>,
    chained: ChainedParts,
    deferred: BTreeMap<u32, VecDeque<DeferredPart>>,
    resting_first_parts: BTreeMap<u32, RestingFirstPart>,
    detected: IndexBits,
    programs_with_candidates: IndexBits,
    programs_resting: IndexBits,
    programs_awaiting_predecessor: IndexBits,
    awake: RefCell<AwakePrograms>,
}

impl<'m> SelectedGroup<'m> {
    fn of(
        views: &SelectedViews<'m>,
        position: usize,
        finds_types: bool,
        (report_windows, object_length): (Option<ReportWindows>, u64),
    ) -> Self {
        let SelectedViews {
            group,
            view,
            logical,
            macros,
            plug_ins,
        } = *views;
        Self {
            id: group,
            position,
            finds_types,
            found_types: false,
            reached_a_backtracking_bound: false,
            plug_ins,
            view,
            tables: view.anchor_tables(MatchingPass::Main),
            logical: logical.map(|logical| {
                let macros = macros.map(|macros| {
                    MacroTurns::new(macros, view.part_memory(), report_windows, object_length)
                });
                LogicalState::new(logical, macros, group)
            }),
            chained: ChainedParts::default(),
            deferred: BTreeMap::new(),
            resting_first_parts: BTreeMap::new(),
            detected: IndexBits::sized_for(view.signature_count()),
            programs_with_candidates: IndexBits::sized_for(view.program_count()),
            programs_resting: IndexBits::sized_for(view.program_count()),
            programs_awaiting_predecessor: IndexBits::sized_for(view.program_count()),
            awake: RefCell::default(),
        }
    }
}

impl SelectedGroup<'_> {
    fn note_candidate(&mut self, program: &ProgramHeader, id: ProgramId) {
        if program.successor_found_on_its_own() {
            self.programs_with_candidates.insert(id.0);
        }
    }

    fn close_once_detected(&mut self, signature: u32) {
        self.detected.insert(signature);
        self.resting_first_parts.remove(&signature);
        self.forget_chain(signature);
    }

    fn forget_chain(&mut self, signature: u32) {
        self.chained.forget(signature);
        self.deferred.remove(&signature);
    }
}

struct DeferredPart {
    candidate: Candidate,
    useful_until: u64,
}

#[derive(Clone, Copy)]
struct RestingFirstPart {
    program: ProgramId,
    anchor: FirstPartAnchor,
    case: AnchorCase,
    displacement: Displacement,
    reach: u64,
    resting_from: u64,
    looked_back_to: u64,
}

impl RestingFirstPart {
    fn looked_back_from(&self, successor_anchor: u64) -> u64 {
        self.resting_from.max(self.looked_back_to).max(
            successor_anchor
                .saturating_add(u64::from(self.displacement.nearest))
                .saturating_sub(self.reach),
        )
    }

    fn anchored_by(&self, window: [u8; LONG_ANCHOR_LENGTH]) -> bool {
        let anchor: &[u8] = match &self.anchor {
            FirstPartAnchor::Long(anchor) => anchor,
            FirstPartAnchor::Short(anchor) => anchor,
        };
        let found = window.get(..anchor.len()).unwrap_or_default();
        match self.case {
            AnchorCase::Exact => found == anchor,
            AnchorCase::Folded => found.eq_ignore_ascii_case(anchor),
        }
    }
}

#[derive(Clone, Copy)]
enum FirstPartAnchor {
    Long([u8; LONG_ANCHOR_LENGTH]),
    Short([u8; SHORT_ANCHOR_LENGTH]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Deferral {
    Allowed,
    Refused,
}

pub struct PatternScan<'i, 'm, 'r> {
    admits_beyond_the_reference: Option<Box<AdmitsBeyondTheReference<'r>>>,
    image: &'i Image<'m>,
    object: ObjectSource<'r>,
    groups: Vec<SelectedGroup<'m>>,
    kind: ObjectKind,
    settings: PatternSettings<'r>,
    context: ObjectContext<'r>,
    object_length: u64,
    pass: MatchingPass,
    report_windows: Option<ReportWindows>,
    lookback: u32,
    parts_beside: PartsBeside,
    executable_layout: LayoutRead,
    layout_need: LayoutNeed,
    version_information_work: Option<Box<WorkMeter>>,
    work: WorkMeter,
    examined: ExaminedBytes,
    retained: Vec<u8>,
    first_retained: u64,
    fed: u64,
    probed_to: u64,
    positional_placed: bool,
    placed: usize,
    positional: VecDeque<Candidate>,
    at_each_key: AtEachKey,
    beyond_probed: KeptInOrder<Candidate>,
    queue: KeptInOrder<Candidate>,
    arriving_far: KeptInOrder<Candidate>,
    far_reaching: FarReaching<SignatureKey, Candidate>,
    waiting_far: WaitingFar,
    programs_waiting_far: Vec<IndexBits>,
    hits: ProbedHits,
    armed: ArmedParts,
    second_pass_search: Option<SecondPassSearch>,
    second_pass: Option<SecondPassRoute>,
    selection_filter: Option<SelectionFilter<'m>>,
    found: Vec<Found>,
    room_for_finds: RoomForFinds,
    unlisted: LeftUnlisted,
    matched_before: Vec<(usize, LogicalFindings)>,
    types_found: TypesFound,
    types_found_at_every_offset: bool,
    type_weighing: TypeWeighing,
    stop_once_past: Option<u64>,
    stopped: bool,
    regular_expressions: RegularExpressions,
    image_fuzzy_hash: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TypeWeighing {
    NotWeighed,
    Weighed { winning_priority: Option<u32> },
}

impl TypeWeighing {
    fn for_selection(selection: GroupSelection) -> Self {
        match selection {
            GroupSelection::TypeRecognitionAtEveryOffset(_) => Self::Weighed {
                winning_priority: None,
            },
            GroupSelection::ForKind(_)
            | GroupSelection::ForKindPlacedFromTheStartAlone(_)
            | GroupSelection::ForKindRecognisingTypes(_)
            | GroupSelection::ForKindRecognisingKindsBeyondTheReference(_)
            | GroupSelection::TypeRecognitionOnly(_) => Self::NotWeighed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReportOrder {
    window: u64,
    group: usize,
    rank: u8,
    position: u64,
    signature: u32,
}

#[derive(Debug, Clone, Copy, Default)]
struct LeftUnlisted {
    kinds: DetectionsLeftUnlisted,
    first_strong: Option<ReportOrder>,
}

impl LeftUnlisted {
    fn note(&mut self, indicator: Indicator, order: ReportOrder) {
        self.kinds.note(indicator);
        if indicator == Indicator::Strong {
            let first = self
                .first_strong
                .map_or(order, |earlier| earlier.min(order));
            self.first_strong = Some(first);
        }
    }

    fn only_before_the_first_match(&mut self, first_match: ReportOrder) {
        self.kinds.strong = self
            .first_strong
            .is_some_and(|unlisted| unlisted < first_match);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Found {
    order: ReportOrder,
    match_end: u64,
    detection: PatternDetection,
}

impl<'i, 'm, 'r> PatternScan<'i, 'm, 'r> {
    pub fn new(
        image: &'i Image<'m>,
        request: PatternRequest<'r>,
        object: impl Into<ObjectSource<'r>>,
        executable_layout: impl FnOnce() -> Result<Option<ExecutableLayout>, InputError>,
    ) -> Result<Self, PatternScanError> {
        Self::reusing(
            image,
            request,
            object,
            executable_layout,
            &MatchedGroups::default(),
        )
    }

    pub fn reusing(
        image: &'i Image<'m>,
        request: PatternRequest<'r>,
        object: impl Into<ObjectSource<'r>>,
        executable_layout: impl FnOnce() -> Result<Option<ExecutableLayout>, InputError>,
        matched_before: &MatchedGroups,
    ) -> Result<Self, PatternScanError> {
        Self::reusing_with_layout_for(
            image,
            request,
            object,
            |_| executable_layout(),
            matched_before,
            &WorkMeter::unlimited(),
        )
    }

    #[inline(never)]
    pub fn reusing_with_layout_for(
        image: &'i Image<'m>,
        request: PatternRequest<'r>,
        object: impl Into<ObjectSource<'r>>,
        executable_layout: impl FnOnce(
            VersionInformationNeed,
        ) -> Result<Option<ExecutableLayout>, InputError>,
        matched_before: &MatchedGroups,
        work: &WorkMeter,
    ) -> Result<Self, PatternScanError> {
        let selected = selected_groups(image, request.selection)?;
        let version_information = selected.version_information_need();
        let report_windows = combined_report_windows(
            selected
                .groups
                .iter()
                .filter_map(|group| group.view.report_windows()),
        );
        let reusable = matched_before.reusable_for(&request, selected.layout);
        let mut groups = Vec::with_capacity(selected.groups.len());
        let mut found = Vec::new();
        let mut room_for_finds = RoomForFinds::of(request.settings.most_held_for_finds);
        let mut logical_before = Vec::new();
        for (position, selected_views) in selected.groups.into_iter().enumerate() {
            let group = selected_views.group;
            if let Some(earlier) = matched_before.group(group).filter(|earlier| {
                reusable && room_for_finds.takes(earlier.held_while_matched_again_bytes())
            }) {
                found.extend(earlier.found_again_at(position, report_windows));
                logical_before.push((position, earlier.logical.clone()));
                continue;
            }
            groups.push(SelectedGroup::of(
                &selected_views,
                position,
                selected.types_found_in == Some(group),
                (report_windows, request.object_length),
            ));
        }
        let parts_beside = PartsBeside::of(&groups);
        if parts_beside == PartsBeside::SeenByMacros && !logical_before.is_empty() {
            return Self::reusing_with_layout_for(
                image,
                request,
                object,
                executable_layout,
                &MatchedGroups::default(),
                work,
            );
        }
        let matched_ids: Vec<SignatureGroup> = groups.iter().map(|group| group.id).collect();
        let selection_filter = image.selection_filter(&matched_ids)?;
        let lookback = farthest_lookback(&groups);
        let executable_layout =
            LayoutRead::of(selected.layout, || executable_layout(version_information))?;
        Ok(Self {
            admits_beyond_the_reference: None,
            image,
            object: object.into(),
            groups,
            kind: request.selection.kind(),
            settings: request.settings,
            context: request.context,
            object_length: request.object_length,
            pass: MatchingPass::Main,
            report_windows,
            lookback,
            parts_beside,
            executable_layout,
            layout_need: selected.layout,
            version_information_work: (version_information == VersionInformationNeed::Wanted)
                .then(|| Box::new(work.clone())),
            work: work.clone(),
            examined: ExaminedBytes::charged_to(work.clone()),
            retained: Vec::new(),
            first_retained: 0,
            fed: 0,
            probed_to: 0,
            positional_placed: false,
            placed: 0,
            positional: VecDeque::new(),
            at_each_key: AtEachKey::default(),
            beyond_probed: KeptInOrder::default(),
            arriving_far: KeptInOrder::default(),
            far_reaching: FarReaching::default(),
            waiting_far: WaitingFar::WithinBound,
            programs_waiting_far: Vec::new(),
            queue: KeptInOrder::default(),
            hits: ProbedHits::default(),
            armed: ArmedParts::default(),
            second_pass_search: None,
            second_pass: None,
            selection_filter,
            found,
            room_for_finds,
            unlisted: LeftUnlisted::default(),
            matched_before: logical_before,
            types_found: TypesFound::for_settings(request.selection.kind(), &request.settings),
            types_found_at_every_offset: request.selection.finds_types_at_every_offset(),
            type_weighing: TypeWeighing::for_selection(request.selection),
            stop_once_past: None,
            stopped: false,
            regular_expressions: RegularExpressions::default(),
            image_fuzzy_hash: request.image_fuzzy_hash,
        })
    }

    #[must_use]
    pub fn holding_finds_beyond_the_reference_only_where(
        mut self,
        admits: Box<AdmitsBeyondTheReference<'r>>,
    ) -> Self {
        self.admits_beyond_the_reference = Some(admits);
        self
    }

    #[must_use]
    pub fn needs_the_bytes(&self) -> bool {
        !self.groups.is_empty()
    }

    #[must_use]
    pub fn fed_length(&self) -> usize {
        usize::try_from(self.fed).unwrap_or(usize::MAX)
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Result<ScanProgress, PatternScanError> {
        let length = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let fed = self
            .fed
            .checked_add(length)
            .filter(|fed| *fed <= self.object_length)
            .ok_or(PatternScanError::MoreBytesThanDeclared {
                declared: self.object_length,
            })?;
        if self.is_done() || self.groups.is_empty() {
            self.fed = fed;
            return Ok(self.progress());
        }
        self.retained.extend_from_slice(chunk);
        self.fed = fed;
        self.advance()?;
        Ok(self.progress())
    }

    pub fn skip(&mut self, length: usize) -> Result<(), PatternScanError> {
        if !self.is_done() && !self.groups.is_empty() {
            return Err(PatternScanError::FewerBytesThanDeclared {
                declared: self.object_length,
                fed: self.fed,
            });
        }
        self.fed = self
            .fed
            .checked_add(u64::try_from(length).unwrap_or(u64::MAX))
            .filter(|fed| *fed <= self.object_length)
            .ok_or(PatternScanError::MoreBytesThanDeclared {
                declared: self.object_length,
            })?;
        Ok(())
    }

    #[must_use]
    pub fn logical_state_bytes(&self) -> usize {
        self.groups
            .iter()
            .map(|group| {
                group
                    .logical
                    .as_ref()
                    .map_or(0, LogicalState::state_bytes)
                    .saturating_add(group.detected.bytes())
                    .saturating_add(group.programs_with_candidates.bytes())
            })
            .fold(
                self.second_pass_search
                    .as_ref()
                    .map_or(0, SecondPassSearch::state_bytes),
                usize::saturating_add,
            )
    }

    pub fn finish(mut self) -> Result<ScanEnd<'i, 'm, 'r>, PatternScanError> {
        if self.fed != self.object_length {
            return Err(PatternScanError::FewerBytesThanDeclared {
                declared: self.object_length,
                fed: self.fed,
            });
        }
        if !self.is_done() && !self.groups.is_empty() {
            let walked = self.advance().and_then(|()| self.end_the_walk_of_macros());
            match walked {
                Err(PatternScanError::Input(InputError::WorkSpent)) => {
                    return Ok(ScanEnd::OutOfWork(self.cut_short()?));
                }
                walked => walked?,
            }
        }
        if self.pass == MatchingPass::Main && !self.stopped && self.needs_second_pass() {
            self.start_second_pass()?;
            return Ok(ScanEnd::SecondPassNeeded(Box::new(self)));
        }
        if !self.stopped && self.groups.iter().any(|group| group.plug_ins.is_some()) {
            return Ok(ScanEnd::WholeObjectNeeded(Box::new(self)));
        }
        Ok(ScanEnd::Complete(self.outcomes()?))
    }

    pub fn match_whole_object(
        self: Box<Self>,
        object: &dyn ObjectBytes,
    ) -> Result<ScanEnd<'i, 'm, 'r>, PatternScanError> {
        match self.match_whole_object_reading(object, None, &mut WorkMeter::unlimited())? {
            WholeObjectEnd::Complete(outcomes) | WholeObjectEnd::OutOfWork(outcomes) => {
                Ok(ScanEnd::Complete(outcomes))
            }
        }
    }

    pub fn match_whole_object_within(
        self: Box<Self>,
        object: &dyn ChargedObjectBytes,
        work: &mut WorkMeter,
    ) -> Result<WholeObjectEnd, PatternScanError> {
        self.match_whole_object_reading(object, Some(object.meter_each_read_charges()), work)
    }

    #[inline(never)]
    fn match_whole_object_reading(
        mut self: Box<Self>,
        object: &dyn ObjectBytes,
        reads_charged_to: Option<&WorkMeter>,
        work: &mut WorkMeter,
    ) -> Result<WholeObjectEnd, PatternScanError> {
        self.declared_length_is(object.length())?;
        let matched = WholeObject::of(
            object,
            reads_charged_to,
            self.settings.bounds.whole_object_bytes,
        )
        .map_err(PatternScanError::Input)
        .and_then(|mut whole| self.match_plug_ins_on(&mut whole, work));
        self.ended_after(matched, work)
    }

    pub fn match_bytes_in_memory_within(
        mut self: Box<Self>,
        bytes: &[u8],
        work: &mut WorkMeter,
    ) -> Result<WholeObjectEnd, PatternScanError> {
        self.declared_length_is(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        let matched = self.match_plug_ins_on(&mut WholeObject::in_memory(bytes), work);
        self.ended_after(matched, work)
    }

    const fn declared_length_is(&self, length: u64) -> Result<(), PatternScanError> {
        if length != self.object_length {
            return Err(PatternScanError::FewerBytesThanDeclared {
                declared: self.object_length,
                fed: length,
            });
        }
        Ok(())
    }

    fn ended_after(
        self: Box<Self>,
        matched: Result<(), PatternScanError>,
        work: &WorkMeter,
    ) -> Result<WholeObjectEnd, PatternScanError> {
        match matched {
            Ok(()) if !work.ran_out() => Ok(WholeObjectEnd::Complete((*self).outcomes()?)),
            Ok(()) | Err(PatternScanError::Input(InputError::WorkSpent)) => {
                Ok(WholeObjectEnd::OutOfWork((*self).cut_short()?))
            }
            Err(error) => Err(error),
        }
    }

    fn match_plug_ins_on(
        &mut self,
        whole: &mut WholeObject<'_>,
        work: &mut WorkMeter,
    ) -> Result<(), PatternScanError> {
        let request = PlugInRequest {
            image: self.image,
            windows: self.report_windows,
            image_fuzzy_hash: self.image_fuzzy_hash,
            settings: self.settings,
            context: self.context,
            layout: match self.layout_need {
                LayoutNeed::Executable => match self.executable_layout.known() {
                    Some(layout) => LayoutState::Known(layout),
                    None => LayoutState::Missing,
                },
                LayoutNeed::NotExecutable | LayoutNeed::NeverResolved => LayoutState::NotExecutable,
            },
        };
        for group in &mut self.groups {
            if let (Some(plug_ins), Some(state)) = (&group.plug_ins, group.logical.as_mut()) {
                let searched = match_plug_ins(group.id, plug_ins, state, &request, whole, work)?;
                group.reached_a_backtracking_bound |= !searched.bounds_reached.is_empty();
                self.regular_expressions.join(searched);
            }
            if work.ran_out() {
                return Ok(());
            }
        }
        Ok(())
    }

    pub fn cut_short(mut self) -> Result<PatternOutcomes, PatternScanError> {
        self.stopped = true;
        self.outcomes()
    }

    fn layout_state(&self) -> LayoutState<'_> {
        match self.layout_need {
            LayoutNeed::Executable => match self.executable_layout.known() {
                Some(layout) => LayoutState::Known(layout),
                None => LayoutState::Missing,
            },
            LayoutNeed::NotExecutable | LayoutNeed::NeverResolved => LayoutState::NotExecutable,
        }
    }

    fn needs_second_pass(&self) -> bool {
        self.groups.iter().any(|group| {
            group
                .logical
                .as_ref()
                .is_some_and(LogicalState::needs_second_pass)
        })
    }

    fn is_done(&self) -> bool {
        self.stopped
    }

    fn start_second_pass(&mut self) -> Result<(), PatternScanError> {
        self.pass = MatchingPass::Second;
        let armed: Vec<ArmedGroup<'_, '_>> = self
            .groups
            .iter()
            .enumerate()
            .filter_map(|(index, group)| {
                group.logical.as_ref().map(|state| ArmedGroup {
                    index,
                    patterns: &group.view,
                    logical: state.view(),
                    armed: state.armed_signatures(),
                })
            })
            .collect();
        self.second_pass_search =
            SecondPassSearch::for_armed(&armed, self.settings.bounds.second_pass_programs)?;
        self.second_pass = Some(if self.second_pass_search.is_some() {
            SecondPassRoute::ThroughItsOwnIndex
        } else {
            SecondPassRoute::ThroughEveryAnchorTable
        });
        for group in &mut self.groups {
            group.tables = group.view.anchor_tables(MatchingPass::Second);
            group.chained = ChainedParts::default();
            group.deferred.clear();
            group.resting_first_parts.clear();
            group.programs_with_candidates.clear();
            group.programs_resting.clear();
            group.programs_awaiting_predecessor.clear();
            group.awake.get_mut().clear();
        }
        self.retained.clear();
        self.first_retained = 0;
        self.fed = 0;
        self.probed_to = 0;
        self.positional.clear();
        self.at_each_key = AtEachKey::default();
        self.beyond_probed.clear();
        self.queue.clear();
        self.arriving_far.clear();
        self.far_reaching.clear();
        self.programs_waiting_far.clear();
        self.armed.clear();
        Ok(())
    }

    fn outcomes(mut self) -> Result<PatternOutcomes, PatternScanError> {
        self.found.sort_by_key(|found| found.order);
        let mut room = self.room_for_finds;
        let mut detections = Vec::with_capacity(self.found.len());
        for found in &self.found {
            detections.push(found.detection);
            if found.detection.indicator == Indicator::Strong && !self.settings.every_match {
                self.unlisted.only_before_the_first_match(found.order);
                break;
            }
        }
        let (image, matched_as) = (self.image, self.kind);
        self.types_found
            .record_all_waiting(|| image.type_reorder_reach(matched_as));
        let types_found_ended = self.types_found.ended();
        let types_found = self.types_found.in_offset_order();
        if self.stopped || self.stop_once_past.is_some() {
            return Ok(PatternOutcomes {
                detections,
                unlisted: self.unlisted.kinds,
                types_found,
                logical: LogicalFindings::default(),
                matched_groups: MatchedGroups::default(),
                regular_expressions_skipped: self.regular_expressions.skipped_for_size,
                waiting_candidates_given_up: self.waiting_far == WaitingFar::GivenUpPastTheBound,
                type_finds: types_found_ended,
                backtracking_bounds_reached: self.regular_expressions.bounds_reached,
                second_pass: self.second_pass,
            });
        }
        for group in &mut self.groups {
            if let Some(macros) = group.logical.as_mut().and_then(LogicalState::macros) {
                macros.test_every_macro_once_more();
            }
        }
        let each_group_logical = self.each_group_logical_findings(&mut room)?;
        let logical = self.logical_findings(&each_group_logical);
        let matched_groups = self.matched_groups(each_group_logical);
        Ok(PatternOutcomes {
            detections,
            unlisted: self.unlisted.kinds,
            types_found,
            logical,
            matched_groups,
            regular_expressions_skipped: self.regular_expressions.skipped_for_size,
            waiting_candidates_given_up: self.waiting_far == WaitingFar::GivenUpPastTheBound,
            type_finds: types_found_ended,
            backtracking_bounds_reached: self.regular_expressions.bounds_reached,
            second_pass: self.second_pass,
        })
    }

    #[inline(never)]
    fn each_group_logical_findings(
        &self,
        room: &mut RoomForFinds,
    ) -> Result<Vec<LogicalFindings>, PatternScanError> {
        let layout = self.layout_state();
        let mut each_group = Vec::with_capacity(self.groups.len());
        for group in &self.groups {
            let findings = match &group.logical {
                Some(logical) => logical.evaluate(
                    self.image,
                    &self.settings,
                    MatchedObject {
                        context: &self.context,
                        length: self.object_length,
                        layout,
                    },
                    room,
                    &self.work,
                )?,
                None => LogicalFindings::default(),
            };
            each_group.push(findings);
        }
        Ok(each_group)
    }

    fn logical_findings(&self, each_group: &[LogicalFindings]) -> LogicalFindings {
        let matched_now = self
            .groups
            .iter()
            .map(|group| group.position)
            .zip(each_group);
        let matched_before = self
            .matched_before
            .iter()
            .map(|(position, findings)| (*position, findings));
        let mut in_selection_order: Vec<(usize, &LogicalFindings)> =
            matched_now.chain(matched_before).collect();
        in_selection_order.sort_by_key(|(position, _)| *position);
        let mut findings = LogicalFindings::default();
        for (_, group_findings) in in_selection_order {
            findings.followed_by(group_findings);
            if findings.ends_the_scan(self.settings.every_match) {
                break;
            }
        }
        findings
    }

    fn matched_groups(&self, each_group_logical: Vec<LogicalFindings>) -> MatchedGroups {
        let whole =
            !self.unlisted.kinds.any() && each_group_logical.iter().all(LogicalFindings::is_whole);
        if self.layout_need != LayoutNeed::NotExecutable
            || !whole
            || self.parts_beside == PartsBeside::SeenByMacros
        {
            return MatchedGroups::default();
        }
        let groups = self
            .groups
            .iter()
            .zip(each_group_logical)
            .filter(|(group, _)| !group.found_types && !group.reached_a_backtracking_bound)
            .map(|(group, logical)| MatchedGroup {
                id: group.id,
                found: self
                    .found
                    .iter()
                    .filter(|found| found.order.group == group.position)
                    .copied()
                    .collect(),
                logical,
            })
            .collect();
        MatchedGroups {
            object_length: self.object_length,
            every_match: self.settings.every_match,
            image_fuzzy_hash: self.image_fuzzy_hash,
            groups,
        }
    }

    fn progress(&self) -> ScanProgress {
        if self.is_done() {
            ScanProgress::Stopped
        } else {
            ScanProgress::Continue
        }
    }

    fn placed_candidates(
        &self,
        start: &ObjectStart<'_>,
    ) -> Result<PlacedCandidates, PatternScanError> {
        let layout = match self.layout_need {
            LayoutNeed::NotExecutable => LayoutState::NotExecutable,
            LayoutNeed::NeverResolved => LayoutState::Missing,
            LayoutNeed::Executable => match &self.executable_layout {
                LayoutRead::Read(Some(layout)) => LayoutState::Known(layout),
                LayoutRead::Read(None) => LayoutState::Missing,
                LayoutRead::OutOfWork => {
                    return Err(PatternScanError::Input(InputError::WorkSpent));
                }
            },
        };
        let mut placed = PlacedCandidates {
            once: Vec::with_capacity(CANDIDATES_PLACED_IN_A_SMALL_OBJECT),
            at_each_key: Vec::new(),
            at_the_keys: 0,
        };
        let mut turns = 0usize;
        let mut anchored = Vec::new();
        for (group_index, group) in self.groups.iter().enumerate() {
            anchored.clear();
            group.view.placed_by_anchor_that_may_match(
                start.bytes(),
                self.object_length,
                &mut anchored,
            );
            anchored.sort_unstable();
            self.work
                .charge_candidates_within_the_budget(CandidateWork::Placed {
                    signatures: as_count(group.view.positional_program_count())
                        .saturating_add(as_count(anchored.len())),
                })
                .map_err(PatternScanError::Input)?;
            for id in in_signature_order(group.view.positional(), &anchored) {
                let record = group.view.signature(id)?;
                if !self.category_is_live(record.category) {
                    continue;
                }
                let turn = Turn::after(turns);
                if let Some(keys) = version_information_of(record.placement, layout) {
                    let program = group.view.program_header(record.first_program)?;
                    let candidates = self.candidates_at_each_key(program, keys)?;
                    if candidates > 0 {
                        turns = turns.saturating_add(1);
                        placed.at_the_keys = placed.at_the_keys.saturating_add(candidates);
                        placed.at_each_key.push(PlacedAtEachKey {
                            group: group_index,
                            program: record.first_program,
                            turn,
                            shortest: program.shortest.get(),
                            reach: ready_at(program, 0),
                        });
                    }
                    continue;
                }
                let Some((first_start, last_start)) =
                    placed_range(record.placement, self.object_length, layout)
                else {
                    continue;
                };
                let program = group.view.program_header(record.first_program)?;
                if ends_past(program, first_start, self.object_length) {
                    continue;
                }
                let blocks = BlocksOfStarts::of(record.outcome)
                    .unwrap_or(BlocksOfStarts::AfterTheWholeRange);
                turns = turns.saturating_add(1);
                placed.once.push(Candidate {
                    group: group_index,
                    anchor: first_start,
                    program: record.first_program,
                    first_start,
                    last_start,
                    ready_at: blocks.ready_at(program, (first_start, last_start)),
                    found_as: FoundAs::OnItsOwn { turn },
                });
            }
        }
        Ok(placed)
    }

    fn candidates_at_each_key(
        &self,
        program: &ProgramHeader,
        keys: &PlacesMarked,
    ) -> Result<u64, PatternScanError> {
        if let Some(work) = self.version_information_work.as_deref() {
            work.charge_bytes_within_the_budget(
                ByteWork::Decoded,
                keys.count().saturating_mul(PLACED_CANDIDATE_BYTES),
            )
            .map_err(PatternScanError::Input)?;
        }
        let Some(last) = self
            .object_length
            .checked_sub(u64::from(program.shortest.get()))
        else {
            return Ok(0);
        };
        let too_late = keys.count_from(last.saturating_add(1));
        Ok(keys.count().saturating_sub(too_late))
    }

    fn placed_anchors_end(&self) -> u64 {
        self.groups
            .iter()
            .map(|group| group.view.placed_anchors_end())
            .max()
            .unwrap_or(0)
    }

    fn place_positional(&mut self, placed: PlacedCandidates) -> Result<(), PatternScanError> {
        let PlacedCandidates {
            mut once,
            at_each_key,
            at_the_keys,
        } = placed;
        self.work
            .charge_candidates_within_the_budget(CandidateWork::Found {
                candidates: as_count(once.len()).saturating_add(at_the_keys),
            })
            .map_err(PatternScanError::Input)?;
        let each_program = once
            .iter()
            .map(|candidate| (candidate.group, candidate.program))
            .chain(
                at_each_key
                    .iter()
                    .map(|placed| (placed.group, placed.program)),
            );
        for (group, program) in each_program {
            if let Some(group) = self.groups.get_mut(group) {
                let header = group.view.program_header(program)?;
                group.note_candidate(header, program);
            }
        }
        self.placed = once.len().saturating_add(at_each_key.len());
        once.sort_by_key(|candidate| candidate.first_start);
        self.queue.make_room_to_append(once.len());
        self.positional = once.into();
        self.at_each_key = AtEachKey {
            key: (!at_each_key.is_empty())
                .then(|| self.key_from(0))
                .flatten(),
            placed: at_each_key,
            ..AtEachKey::default()
        };
        Ok(())
    }

    fn key_from(&self, position: u64) -> Option<u64> {
        self.executable_layout
            .known()?
            .version_information
            .first_from(position)
    }

    fn admit_one_placed_at_a_key(&mut self) {
        while self.at_each_key.waiting.is_none()
            && let Some(key) = self.at_each_key.key.filter(|key| *key < self.probed_to)
        {
            let Some(placed) = self.at_each_key.placed.get(self.at_each_key.next) else {
                self.at_each_key.next = 0;
                self.at_each_key.key = self.key_from(key.saturating_add(1));
                continue;
            };
            self.at_each_key.next = self.at_each_key.next.saturating_add(1);
            if key.saturating_add(u64::from(placed.shortest)) > self.object_length {
                continue;
            }
            let candidate = Candidate {
                group: placed.group,
                anchor: key,
                program: placed.program,
                found_as: FoundAs::OnItsOwn { turn: placed.turn },
                first_start: key,
                last_start: key,
                ready_at: key.saturating_add(placed.reach),
            };
            self.at_each_key.waiting = Some((key, candidate.found_as));
            self.insert_in_order(candidate);
        }
    }

    #[inline]
    fn admit_what_follows(&mut self, taken: &Candidate) {
        if let Some(waiting) = self.at_each_key.waiting
            && waiting == (taken.anchor, taken.found_as)
        {
            self.at_each_key.waiting = None;
            self.admit_one_placed_at_a_key();
        }
    }

    #[inline]
    fn take_queued(&mut self) -> Option<Candidate> {
        let taken = self.queue.pop_front()?;
        self.admit_what_follows(&taken);
        Some(taken)
    }

    fn take_far_arrival(&mut self) -> Option<Candidate> {
        let taken = self.arriving_far.pop_front()?;
        self.admit_what_follows(&taken);
        Some(taken)
    }

    fn category_is_live(&self, category: Category) -> bool {
        match category {
            Category::Malware => true,
            Category::PotentiallyUnwanted => self.settings.potentially_unwanted,
        }
    }

    fn advance(&mut self) -> Result<(), PatternScanError> {
        let complete = self.fed == self.object_length;
        if !self.positional_placed {
            let awaited = if complete {
                self.object_length
            } else {
                self.placed_anchors_end()
            };
            let Some(start) = self.fed_bytes().object_start(awaited) else {
                return if complete {
                    Err(PatternScanError::ReleasedBeforeProbed { position: 0 })
                } else {
                    Ok(())
                };
            };
            let placed = self.placed_candidates(&start)?;
            self.place_positional(placed)?;
            self.positional_placed = true;
        }
        let probe_limit = self.fed_bytes().settled_before();
        let mut positions_in_a_pass = POSITIONS_PER_PASS;
        while self.probed_to < probe_limit && !self.is_done() {
            let pass_end = self
                .probed_to
                .saturating_add(positions_in_a_pass)
                .min(probe_limit);
            positions_in_a_pass = match self.probe(pass_end)? {
                Some(positions_before_filling) => positions_before_filling.max(1),
                None => positions_in_a_pass
                    .saturating_mul(2)
                    .min(POSITIONS_PER_PASS),
            };
            self.verify_ready()?;
            self.pay_for_examined_bytes()?;
        }
        if complete {
            while let Some(candidate) = self.positional.pop_front() {
                self.queue_or_wait_far(candidate);
            }
        }
        self.verify_ready()?;
        self.release_unneeded();
        self.pay_for_examined_bytes()
    }

    fn one_more_may_wait(&mut self, signature: SignatureKey) -> Result<bool, PatternScanError> {
        if self
            .settings
            .bounds
            .waiting_candidates
            .is_none_or(|bound| self.far_reaching.entries() < bound)
        {
            return Ok(true);
        }
        let mut given_up: Vec<SignatureKey> = self.far_reaching.signatures().collect();
        given_up.push(signature);
        given_up.dedup();
        for key in given_up {
            self.leave_incomplete(key)?;
        }
        self.far_reaching.clear();
        self.programs_waiting_far.clear();
        self.waiting_far = WaitingFar::GivenUpPastTheBound;
        Ok(false)
    }

    fn leave_incomplete(&mut self, key: SignatureKey) -> Result<(), PatternScanError> {
        let Some(group) = self.groups.get_mut(key.group) else {
            return Ok(());
        };
        let record = group.view.signature(PatternSignatureId(key.signature))?;
        let Some(state) = group.logical.as_mut() else {
            return Ok(());
        };
        match record.outcome {
            RecordedOutcome::Subsignature { logical, .. } => {
                state.leave_incomplete(logical);
                Ok(())
            }
            RecordedOutcome::SeenByMacros(body) => state.leave_incomplete_without(body),
            RecordedOutcome::Detection(_)
            | RecordedOutcome::TypeFound(_)
            | RecordedOutcome::PartBesideMacros { .. } => Ok(()),
        }
    }

    fn probe(&mut self, pass_end: u64) -> Result<Option<u64>, PatternScanError> {
        let ProbedHits {
            table: mut hits,
            armed: mut armed_hits,
        } = std::mem::take(&mut self.hits);
        hits.clear();
        armed_hits.clear();
        let (searched, searched_to) = self.search_armed_signatures(pass_end, &mut hits)?;
        let (probed, probed_to) = self.probe_positions(searched_to, &mut hits, &mut armed_hits)?;
        let positions_before_filling = (hits.len() >= TABLE_HITS_HELD_PER_PASS
            || armed_hits.len() >= ARMED_HITS_HELD_PER_PASS)
            .then(|| probed_to.saturating_sub(self.probed_to));
        if probed_to < pass_end {
            hits.retain(|(position, _, _)| *position < probed_to);
            let armed_held = armed_hits.partition_point(|(position, _, _)| *position < probed_to);
            armed_hits.truncate(armed_held);
        }
        let pass_end = probed_to;
        self.work
            .charge_probing_within_the_budget(&ProbedWork {
                second_pass_lookups: searched.lookups,
                second_pass_anchors_compared: searched.anchors_compared,
                ..probed
            })
            .map_err(PatternScanError::Input)?;
        self.work
            .charge_candidates_within_the_budget(CandidateWork::Found {
                candidates: as_count(hits.len().saturating_add(armed_hits.len())),
            })
            .map_err(PatternScanError::Input)?;
        hits.sort_by_key(|(position, group, _)| (*position, *group));
        self.probed_to = pass_end;
        let mut next_turn = Turn::after(self.placed);
        for &(position, group_index, hit) in &hits {
            let turn = next_turn;
            next_turn = turn.next();
            if self.positional_due_by(position) {
                self.admit_positional_up_to(position);
            }
            if let Some(candidate) =
                self.candidate_from_hit(position, group_index, hit, FoundAs::OnItsOwn { turn })?
            {
                self.queue_or_wait_far(candidate);
            }
        }
        if !armed_hits.is_empty() {
            self.queue_following_parts(&mut armed_hits)?;
        }
        self.hits = ProbedHits {
            table: hits,
            armed: armed_hits,
        };
        self.admit_positional_up_to(pass_end.saturating_sub(1));
        self.admit_probed_parts();
        self.admit_one_placed_at_a_key();
        let most = self.declared_by_the_groups(PatternGroup::armed_programs);
        self.armed.expire_before(self.probed_to, most)?;
        Ok(positions_before_filling)
    }

    #[inline(never)]
    fn queue_following_parts(
        &mut self,
        following_parts: &mut [(u64, usize, AnchoredProgram)],
    ) -> Result<(), PatternScanError> {
        following_parts.sort_by_key(|(position, group, part)| (*position, *group, part.program.0));
        for &(position, group_index, part) in &*following_parts {
            self.admit_positional_up_to(position);
            if let Some(candidate) =
                self.candidate_from_hit(position, group_index, part, FoundAs::FollowingPart)?
            {
                self.insert_in_order(candidate);
            }
        }
        Ok(())
    }

    #[inline]
    fn candidate_from_hit(
        &mut self,
        position: u64,
        group_index: usize,
        hit: AnchoredProgram,
        found_as: FoundAs,
    ) -> Result<Option<Candidate>, PatternScanError> {
        let group = self
            .groups
            .get_mut(group_index)
            .ok_or(GroupMalformed::UnknownProgram(hit.program))?;
        let program = group.view.program_header(hit.program)?;
        if predecessor_never_a_candidate(group, program, hit.program) {
            if found_as != FoundAs::FollowingPart
                && rest_pays_off(self.object_length, self.probed_to)
                && predecessor_found_in_the_long_tables(&group.view, program, hit.program)?
            {
                group.programs_awaiting_predecessor.insert(hit.program.0);
            }
            return Ok(None);
        }
        let Some(last_start) = position.checked_sub(u64::from(hit.displacement.nearest)) else {
            return Ok(None);
        };
        group.note_candidate(program, hit.program);
        Ok(Some(Candidate {
            group: group_index,
            anchor: position,
            program: hit.program,
            first_start: position.saturating_sub(u64::from(hit.displacement.farthest)),
            last_start,
            ready_at: ready_at(program, last_start),
            found_as,
        }))
    }

    fn arm_next_part(
        &mut self,
        candidate: &Candidate,
        new_ends: &PositionSet,
    ) -> Result<(), PatternScanError> {
        for ends in new_ends.ranges() {
            self.arm_after(candidate, ends)?;
        }
        Ok(())
    }

    fn arm_after(
        &mut self,
        candidate: &Candidate,
        part_ends: &Range<u64>,
    ) -> Result<(), PatternScanError> {
        let group = candidate.group;
        let next = ProgramId(candidate.program.0.saturating_add(1));
        let Some(program) = self
            .groups
            .get(group)
            .map(|group| group.view.program(next))
            .transpose()?
        else {
            return Ok(());
        };
        let Some(ArmedAnchor {
            bytes: anchor,
            case,
            displacement,
        }) = program.armed_anchor()
        else {
            return Ok(());
        };
        let gap = gap_before(program.header);
        let first_start = gap.first_start_after(part_ends.start);
        let last_start = gap.last_start_after(part_ends.end.saturating_sub(1));
        let Some(anchor) = anchor else {
            self.work
                .charge_candidates_within_the_budget(CandidateWork::Found { candidates: 1 })
                .map_err(PatternScanError::Input)?;
            let last_start = last_start.unwrap_or(self.object_length.saturating_sub(1));
            self.queue_in_position_order(Candidate {
                group,
                anchor: first_start,
                program: next,
                first_start,
                last_start,
                ready_at: ready_at(program.header, last_start),
                found_as: FoundAs::FollowingPart,
            });
            return Ok(());
        };
        let starts = first_start..last_start.map_or(u64::MAX, |last| last.saturating_add(1));
        let part = ArmedPart {
            group,
            program: next,
            anchor,
            case,
            displacement,
            admitted: anchors_of_starts(starts, displacement),
        };
        let most = self.declared_by_the_groups(PatternGroup::armed_programs);
        let newly_admitted = self.armed.arm_within(&part, candidate.first_start, most)?;
        for admitted in newly_admitted {
            for position in self.anchors_already_probed(&part, admitted)? {
                let Some(last_start) = position.checked_sub(u64::from(displacement.nearest)) else {
                    continue;
                };
                self.insert_in_order(Candidate {
                    group,
                    anchor: position,
                    program: next,
                    first_start: position.saturating_sub(u64::from(displacement.farthest)),
                    last_start,
                    ready_at: ready_at(program.header, last_start),
                    found_as: FoundAs::FollowingPart,
                });
            }
        }
        Ok(())
    }

    fn anchors_already_probed(
        &self,
        part: &ArmedPart,
        admitted: Range<u64>,
    ) -> Result<Vec<u64>, PatternScanError> {
        let mut found = Vec::new();
        let from = admitted.start;
        let searched_to = admitted.end.min(self.probed_to);
        if from >= searched_to {
            return Ok(found);
        }
        self.work
            .charge_candidates_within_the_budget(CandidateWork::Examined(Examined {
                searched: searched_to.saturating_sub(from),
                ..Examined::default()
            }))
            .map_err(PatternScanError::Input)?;
        if from < self.first_retained {
            let released_end = self.first_retained.min(searched_to);
            let overlap = u64::try_from(SHORT_ANCHOR_LENGTH.saturating_sub(1)).unwrap_or(0);
            each_window_of_released(&self.object, from..released_end, overlap, |at, bytes| {
                for (offset, window) in bytes.windows(SHORT_ANCHOR_LENGTH).enumerate() {
                    let position = at.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
                    if position >= released_end {
                        break;
                    }
                    if let Ok(window) = <[u8; SHORT_ANCHOR_LENGTH]>::try_from(window)
                        && part.anchored_by(window)
                    {
                        found.push(position);
                    }
                }
            })
            .map_err(PatternScanError::Input)?;
        }
        let from = from.max(self.first_retained);
        let first = usize::try_from(from.saturating_sub(self.first_retained)).unwrap_or(usize::MAX);
        let last = usize::try_from(
            searched_to
                .saturating_sub(self.first_retained)
                .saturating_add(1),
        )
        .unwrap_or(usize::MAX)
        .min(self.retained.len());
        if let Some(searched) = self.retained.get(first..last) {
            for (offset, window) in searched.windows(SHORT_ANCHOR_LENGTH).enumerate() {
                let Ok(window) = <[u8; SHORT_ANCHOR_LENGTH]>::try_from(window) else {
                    continue;
                };
                let position = from.saturating_add(u64::try_from(offset).unwrap_or(0));
                if part.anchored_by(window) {
                    found.push(position);
                }
            }
        }
        self.work
            .charge_candidates_within_the_budget(CandidateWork::Found {
                candidates: as_count(found.len()),
            })
            .map_err(PatternScanError::Input)?;
        Ok(found)
    }

    fn queue_in_position_order(&mut self, candidate: Candidate) {
        if candidate.anchor < self.probed_to {
            self.insert_in_order(candidate);
        } else {
            let moved = self.beyond_probed.insert(candidate);
            self.examined.kept_out_of_order(moved);
        }
    }

    fn admit_probed_parts(&mut self) {
        while self
            .beyond_probed
            .front()
            .is_some_and(|candidate| candidate.anchor < self.probed_to)
        {
            if let Some(candidate) = self.beyond_probed.pop_front() {
                self.insert_in_order(candidate);
            }
        }
    }

    fn insert_in_order(&mut self, candidate: Candidate) {
        if candidate.reaches_beyond(self.settings.bounds.queued_reach, self.object_length)
            && !self.finds_a_type(&candidate)
        {
            let moved = self.arriving_far.insert(candidate);
            self.examined.kept_out_of_order(moved);
        } else {
            let moved = self.queue.insert(candidate);
            self.examined.kept_out_of_order(moved);
        }
    }

    #[cold]
    fn finds_a_type(&self, candidate: &Candidate) -> bool {
        self.groups
            .get(candidate.group)
            .and_then(|group| {
                let header = group.view.program_header(candidate.program).ok()?;
                group
                    .view
                    .signature(PatternSignatureId(header.signature.get()))
                    .ok()
            })
            .is_some_and(|record| matches!(record.outcome, RecordedOutcome::TypeFound(_)))
    }

    #[inline]
    fn queue_or_wait_far(&mut self, candidate: Candidate) {
        if candidate.reaches_beyond(self.settings.bounds.queued_reach, self.object_length)
            && !self.finds_a_type(&candidate)
        {
            let moved = self.arriving_far.insert(candidate);
            self.examined.kept_out_of_order(moved);
        } else {
            self.queue.append(candidate);
        }
    }

    #[inline(never)]
    fn probe_positions(
        &self,
        pass_end: u64,
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
        armed_hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    ) -> Result<(ProbedWork, u64), PatternScanError> {
        let settled = self.unprobed_before(pass_end)?;
        let positions = settled.count();
        let probed_groups: Vec<(usize, &SelectedGroup<'m>)> = if self.second_pass_search.is_some() {
            Vec::new()
        } else {
            self.groups
                .iter()
                .enumerate()
                .filter(|(_, group)| !group.tables.is_empty())
                .collect()
        };
        let at_rest: Vec<ProgramsAtRest<'_>> = probed_groups
            .iter()
            .map(|(_, group)| ProgramsAtRest::of(group))
            .collect();
        let probes: Vec<GroupProbe<'_, 'm>> = probed_groups
            .iter()
            .zip(&at_rest)
            .map(|((index, group), at_rest)| GroupProbe::of(*index, group, at_rest))
            .collect();
        let window = ProbedWindow {
            anchors: settled.anchors(),
            settled,
            positions,
            work: ProbeCounts::default(),
            selection_filter: self
                .selection_filter
                .filter(|_| self.pass == MatchingPass::Main),
            held_through: Cell::new(positions.saturating_sub(1)),
            most_table_hits: (TABLE_HITS_HELD_PER_PASS - 1).saturating_add(
                self.declared_by_the_groups(PatternGroup::programs_at_one_position),
            ),
            most_armed_hits: (ARMED_HITS_HELD_PER_PASS - 1)
                .saturating_add(self.declared_by_the_groups(PatternGroup::armed_at_one_position)),
            held_past_its_header: Cell::new(false),
        };
        let armed = (!self.armed.by_anchor.is_empty()).then_some(&self.armed);
        let positions_probed = if !probes.is_empty() || armed.is_some() {
            probe_windows(&window, &probes, armed, hits, armed_hits)
        } else {
            positions
        };
        let positions_probed = probe_everywhere(&window, &probes, positions_probed, hits);
        if window.held_past_its_header.get() {
            return Err(PatternScanError::Group(GroupMalformed::HeldPastItsHeader));
        }
        Ok((
            window.work.total(),
            window.settled.position(positions_probed),
        ))
    }

    fn declared_by_the_groups(&self, declared: impl Fn(&PatternGroup<'m>) -> u32) -> usize {
        self.groups.iter().fold(0usize, |sum, group| {
            sum.saturating_add(usize::try_from(declared(&group.view)).unwrap_or(usize::MAX))
        })
    }

    fn search_armed_signatures(
        &self,
        pass_end: u64,
        hits: &mut Vec<(u64, usize, AnchoredProgram)>,
    ) -> Result<(SearchWork, u64), PatternScanError> {
        let Some(search) = &self.second_pass_search else {
            return Ok((SearchWork::default(), pass_end));
        };
        let settled = self.unprobed_before(pass_end)?;
        let (work, searched) = search.search(&settled, hits);
        Ok((work, settled.position(searched)))
    }

    fn fed_bytes(&self) -> FedBytes<'_> {
        FedBytes {
            held: &self.retained,
            first_held: self.first_retained,
            object_length: self.object_length,
        }
    }

    fn unprobed_before(&self, pass_end: u64) -> Result<SettledPositions<'_>, PatternScanError> {
        self.fed_bytes()
            .settled_between(self.probed_to, pass_end)
            .ok_or(PatternScanError::ReleasedBeforeProbed {
                position: self.probed_to,
            })
    }

    #[inline]
    fn positional_due_by(&self, position: u64) -> bool {
        self.positional
            .front()
            .is_some_and(|candidate| candidate.first_start <= position)
    }

    fn admit_positional_up_to(&mut self, position: u64) {
        while self.positional_due_by(position) {
            if let Some(candidate) = self.positional.pop_front() {
                self.queue_or_wait_far(candidate);
            }
        }
    }

    #[inline(never)]
    fn verify_ready(&mut self) -> Result<(), PatternScanError> {
        self.verify_in_order()?;
        self.stopped |= self.everything_before_the_stop_is_verified();
        Ok(())
    }

    fn everything_before_the_stop_is_verified(&self) -> bool {
        self.stop_once_past.is_some_and(|window_end| {
            self.probed_to >= window_end
                && !self.waits_before_the_stop(window_end)
                && self
                    .arriving_far
                    .front()
                    .is_none_or(|arrival| arrival.anchor >= window_end)
        })
    }

    #[inline]
    fn verify_in_order(&mut self) -> Result<(), PatternScanError> {
        let complete = self.fed == self.object_length;
        loop {
            match self.verify_queued(complete)? {
                QueuedRun::Paused | QueuedRun::Drained if !self.far_reaching.any_waiting() => {
                    return Ok(());
                }
                QueuedRun::Paused
                | QueuedRun::Drained
                | QueuedRun::FarArrived
                | QueuedRun::FarComesFirst => {}
            }
            if !self.verify_next_beside_far(complete)? {
                return Ok(());
            }
        }
    }

    fn verify_queued(&mut self, complete: bool) -> Result<QueuedRun, PatternScanError> {
        let far_ready_at = self.far_reaching.first_ready_position();
        while let Some(candidate) = self.queue.front() {
            if self.stopped {
                return Ok(QueuedRun::Paused);
            }
            if self
                .arriving_far
                .front()
                .is_some_and(|arrival| arrival.comes_before_or_with(candidate))
            {
                return Ok(QueuedRun::FarArrived);
            }
            if self
                .stop_once_past
                .is_some_and(|window_end| candidate.anchor >= window_end)
            {
                if far_ready_at.is_some() {
                    return Ok(QueuedRun::FarComesFirst);
                }
                self.stopped = true;
                continue;
            }
            if let Some(far_ready_at) = far_ready_at
                && (far_ready_at < candidate.anchor || self.held_program(candidate))
            {
                return Ok(QueuedRun::FarComesFirst);
            }
            if !complete && candidate.ready_at > self.fed {
                return Ok(QueuedRun::Paused);
            }
            if let Some(candidate) = self.take_queued() {
                self.verify(&candidate)?;
            }
        }
        Ok(match self.arriving_far.front() {
            Some(_) => QueuedRun::FarArrived,
            None => QueuedRun::Drained,
        })
    }

    fn verify_next_beside_far(&mut self, complete: bool) -> Result<bool, PatternScanError> {
        if self.stopped {
            return Ok(false);
        }
        if self.far_reaching_comes_next() {
            self.verify_first_far_reaching()?;
            return Ok(true);
        }
        if self.arrival_comes_next() {
            self.wait_arrivals_coming_next()?;
            return Ok(true);
        }
        let Some(candidate) = self.queue.front() else {
            return Ok(false);
        };
        if let Some(window_end) = self
            .stop_once_past
            .filter(|window_end| candidate.anchor >= *window_end)
        {
            if self.waits_before_the_stop(window_end) {
                self.take_queued();
            } else {
                self.stopped = true;
            }
            return Ok(true);
        }
        if !complete && candidate.ready_at > self.fed {
            return Ok(false);
        }
        let Some(candidate) = self.take_queued() else {
            return Ok(false);
        };
        if self.rests(&candidate) {
            return Ok(true);
        }
        if let Some(signature) = self.held_behind_its_own_waiting(&candidate)? {
            if self.one_more_may_wait(signature)? {
                self.examined.kept_waiting();
                self.far_reaching.hold(signature, candidate);
            }
            return Ok(true);
        }
        self.verify(&candidate)?;
        Ok(true)
    }

    fn far_reaching_comes_next(&self) -> bool {
        let Some(ready_at) = self.far_reaching.first_ready_position() else {
            return false;
        };
        let next_anchor = self
            .queue
            .front()
            .into_iter()
            .chain(self.arriving_far.front())
            .map(|next| next.anchor)
            .min();
        match next_anchor {
            Some(anchor) => ready_at < anchor,
            None => ready_at < self.probed_to || self.probed_to == self.object_length,
        }
    }

    fn past_the_stop(&self, candidate: &Candidate) -> bool {
        self.stop_once_past
            .is_some_and(|window_end| candidate.anchor >= window_end)
    }

    #[inline]
    fn arrival_comes_next(&self) -> bool {
        self.arriving_far.front().is_some_and(|arrival| {
            self.queue
                .front()
                .is_none_or(|queued| arrival.comes_before_or_with(queued))
        })
    }

    #[inline(never)]
    fn wait_arrivals_coming_next(&mut self) -> Result<(), PatternScanError> {
        while self.arrival_comes_next() && !self.far_reaching_comes_next() {
            let Some(candidate) = self.take_far_arrival() else {
                break;
            };
            if self.rests(&candidate) || self.past_the_stop(&candidate) {
                continue;
            }
            self.wait_far(candidate)?;
        }
        Ok(())
    }

    fn wait_far(&mut self, candidate: Candidate) -> Result<(), PatternScanError> {
        let signature = self.signature_of(&candidate)?;
        if !self.one_more_may_wait(signature)? {
            return Ok(());
        }
        let record = self
            .groups
            .get(candidate.group)
            .ok_or(GroupMalformed::UnknownProgram(candidate.program))?
            .view
            .signature(PatternSignatureId(signature.signature))?;
        if self.programs_waiting_far.is_empty() {
            self.programs_waiting_far = self
                .groups
                .iter()
                .map(|group| IndexBits::sized_for(group.view.program_count()))
                .collect();
        }
        if let Some(programs) = self.programs_waiting_far.get_mut(candidate.group) {
            let first = record.first_program.0;
            for program in first..first.saturating_add(record.segment_count) {
                programs.insert(program);
            }
        }
        self.examined.kept_waiting();
        self.far_reaching.wait(signature, candidate);
        Ok(())
    }

    fn forget_programs_waiting_far(
        &mut self,
        signature: SignatureKey,
    ) -> Result<(), PatternScanError> {
        let (Some(group), Some(programs)) = (
            self.groups.get(signature.group),
            self.programs_waiting_far.get_mut(signature.group),
        ) else {
            return Ok(());
        };
        let record = group
            .view
            .signature(PatternSignatureId(signature.signature))?;
        let first = record.first_program.0;
        for program in first..first.saturating_add(record.segment_count) {
            programs.remove(program);
        }
        Ok(())
    }

    fn signature_of(&self, candidate: &Candidate) -> Result<SignatureKey, PatternScanError> {
        let header = self
            .groups
            .get(candidate.group)
            .ok_or(GroupMalformed::UnknownProgram(candidate.program))?
            .view
            .program_header(candidate.program)?;
        Ok(SignatureKey {
            group: candidate.group,
            signature: header.signature.get(),
        })
    }

    fn held_program(&self, candidate: &Candidate) -> bool {
        self.programs_waiting_far
            .get(candidate.group)
            .is_some_and(|programs| programs.contains(candidate.program.0))
    }

    fn held_behind_its_own_waiting(
        &self,
        candidate: &Candidate,
    ) -> Result<Option<SignatureKey>, PatternScanError> {
        if !self.held_program(candidate) {
            return Ok(None);
        }
        let signature = self.signature_of(candidate)?;
        Ok(self
            .far_reaching
            .waits_before(signature, candidate)
            .then_some(signature))
    }

    fn verify_first_far_reaching(&mut self) -> Result<(), PatternScanError> {
        let Some((signature, candidate)) = self.far_reaching.take_first() else {
            return Ok(());
        };
        if !self.far_reaching.waits_for(signature) {
            self.forget_programs_waiting_far(signature)?;
        }
        if let Some(window_end) = self
            .stop_once_past
            .filter(|window_end| candidate.anchor >= *window_end)
        {
            self.stopped = !self.waits_before_the_stop(window_end);
            self.release_held(signature);
            return Ok(());
        }
        if self.far_reaching.waits_before(signature, &candidate) {
            self.examined.kept_waiting();
            self.far_reaching.hold(signature, candidate);
            return Ok(());
        }
        self.verify(&candidate)?;
        self.release_held(signature);
        Ok(())
    }

    fn release_held(&mut self, signature: SignatureKey) {
        for candidate in self.far_reaching.release(signature) {
            self.insert_in_order(candidate);
        }
    }

    fn waits_before_the_stop(&self, window_end: u64) -> bool {
        self.queue
            .front()
            .is_some_and(|queued| queued.anchor < window_end)
            || self
                .far_reaching
                .earliest_anchor()
                .is_some_and(|anchor| anchor < window_end)
    }

    fn verify(&mut self, candidate: &Candidate) -> Result<(), PatternScanError> {
        if self.rests(candidate) {
            return Ok(());
        }
        self.verify_part(candidate, Deferral::Allowed)
    }

    fn pay_for_verifying(&self) -> Result<(), PatternScanError> {
        if self.examined.verified() {
            Ok(())
        } else {
            Err(PatternScanError::Input(InputError::WorkSpent))
        }
    }

    fn pay_for_examined_bytes(&self) -> Result<(), PatternScanError> {
        self.examined.pay().map_err(PatternScanError::Input)
    }

    fn verify_part(
        &mut self,
        candidate: &Candidate,
        deferral: Deferral,
    ) -> Result<(), PatternScanError> {
        self.pay_for_verifying()?;
        let Some(header) = self.header_after_waiting_first_parts(candidate)? else {
            return Ok(());
        };
        let Some(group) = self.groups.get(candidate.group) else {
            return Ok(());
        };
        let view = &group.view;
        let position_in_selection = group.position;
        let bytes = self.retained_bytes();
        if anchor_rules_out(header, candidate.first_start, candidate.last_start, &bytes) {
            return Ok(());
        }
        let signature = header.signature.get();
        if group.detected.contains(signature) {
            self.rest(candidate);
            return Ok(());
        }
        let segment = header.segment.get();
        let previous_ends = match segment.checked_sub(1) {
            None => None,
            Some(previous) => match group.chained.ends_of_part(signature, previous) {
                None => return Ok(()),
                held => held,
            },
        };
        let own_ends = if segment == 0 || header.successor_gap_unbounded() {
            group.chained.ends_of_part(signature, segment)
        } else {
            None
        };
        if end_adds_nothing(header, own_ends, candidate.first_start) {
            return self.rest_once_no_end_adds_anything(candidate, segment, signature);
        }
        if deferral == Deferral::Allowed
            && own_ends.is_some()
            && first_part_a_successor_wakes(header)
            && let Some(useful_until) = deferrable_until(view, header, candidate)?
            && !candidate.outgrows_a_block()
            && !(group.finds_types && view.signature_finds_a_type(PatternSignatureId(signature))?)
        {
            return self.defer_and_rest(candidate, signature, header, useful_until);
        }
        let record = view.signature(PatternSignatureId(signature))?;
        if !self.category_is_live(record.category) {
            self.rest(candidate);
            return Ok(());
        }
        if unarmed_in_the_second_pass(self.pass, group, record.outcome) {
            return Ok(());
        }
        let is_last = segment.saturating_add(1) >= record.segment_count;
        let marks_a_type = matches!(record.outcome, RecordedOutcome::TypeFound(_));
        let ends_wanted = EndsWanted::for_a_part(header, is_last, marks_a_type);
        if ends_wanted == EndsWanted::Every && candidate.outgrows_a_block() {
            return self.verify_the_first_block(candidate, header);
        }
        let program = view.program(candidate.program)?;
        let starts = candidate_starts(previous_ends, header, candidate, &self.examined);
        if record.segment_count > 1 && self.parts_beside == PartsBeside::SeenByMacros {
            let part = PartBesideMacros {
                pattern: PatternSignatureId(signature),
                segment,
            };
            self.met_beside_macros(candidate, header, &program, part)?;
        }
        let Some(first_start) = starts.first() else {
            return Ok(());
        };
        if candidate.spans_a_placed_range()
            && let Some(blocks) = BlocksOfStarts::of(record.outcome)
        {
            return self.queue_each_match_of_the_first_block(candidate, header, &program, blocks);
        }
        if record.outcome.is_seen_by_macros_alone() {
            return self.met_for_macros_alone(candidate, header, &program, record.outcome);
        }
        let ends = self.ends_of(candidate, header, &program, &starts, ends_wanted)?;
        let Some(earliest_end) = ends.first() else {
            return Ok(());
        };
        let verified = VerifiedPart {
            header,
            program: &program,
            starts: &starts,
            first_start,
            ends: &ends,
            earliest_end,
            position_in_selection,
        };
        self.part_with_an_end(candidate, &record, &verified)
    }

    #[inline(never)]
    fn met_for_macros_alone(
        &mut self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        outcome: RecordedOutcome,
    ) -> Result<(), PatternScanError> {
        match outcome {
            RecordedOutcome::SeenByMacros(body) => {
                self.met_by_macros(candidate, header, program, body)
            }
            RecordedOutcome::PartBesideMacros { pattern, segment } => {
                let part = PartBesideMacros {
                    pattern,
                    segment: u32::from(segment),
                };
                self.met_beside_macros(candidate, header, program, part)
            }
            RecordedOutcome::Detection(_)
            | RecordedOutcome::TypeFound(_)
            | RecordedOutcome::Subsignature { .. } => Ok(()),
        }
    }

    fn part_with_an_end(
        &mut self,
        candidate: &Candidate,
        record: &PatternSignatureRecord,
        verified: &VerifiedPart<'_>,
    ) -> Result<(), PatternScanError> {
        let VerifiedPart {
            header,
            program,
            starts,
            first_start,
            ends,
            earliest_end,
            position_in_selection,
        } = *verified;
        let signature = header.signature.get();
        if record.segment_count > 1
            && self.chain_part(candidate, header, record, program, starts, ends)?
                == PartChained::Armed
        {
            return Ok(());
        }
        if let RecordedOutcome::Subsignature { logical, index } = record.outcome {
            let matches =
                self.matches_counted(candidate, header, program, starts, (logical, index))?;
            return self.count_subsignature(candidate.group, signature, logical, index, &matches);
        }
        let order = ReportOrder {
            window: report_window(self.report_windows, earliest_end),
            group: position_in_selection,
            rank: record.report_rank,
            position: first_start,
            signature,
        };
        let matched = if matches!(record.outcome, RecordedOutcome::TypeFound(_)) {
            self.start_of_a_type_mark(candidate, header, program, starts, earliest_end)?
        } else {
            first_start
        }..earliest_end;
        self.matched(candidate, signature, record, order, &matched)
    }

    #[inline(never)]
    fn met_by_macros(
        &mut self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        body: MacroBodyId,
    ) -> Result<(), PatternScanError> {
        let starts = PositionSet::between(candidate.first_start, candidate.last_start);
        let matches = self.each_match(candidate, header, program, &starts, usize::MAX)?;
        let Some(state) = self
            .groups
            .get_mut(candidate.group)
            .and_then(|group| group.logical.as_mut())
        else {
            return Ok(());
        };
        let seen = state.meet_for_macros(candidate.anchor, body, &matches, &self.work)?;
        self.charge_turns(seen)
    }

    fn each_match(
        &self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        at_most: usize,
    ) -> Result<Vec<Range<u64>>, PatternScanError> {
        let mut found = Vec::new();
        each_start_matching(
            (program, candidate.program),
            &self.retained_bytes(),
            &self.object,
            self.reach_of(header),
            starts,
            |start| {
                found.push(start);
                if found.len() >= at_most {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )?;
        let of_one_length = header.shortest.get() == header.longest.get();
        let mut matches = Vec::with_capacity(found.len());
        for start in found {
            let end = if of_one_length {
                Some(start.saturating_add(u64::from(header.longest.get())))
            } else {
                let here = PositionSet::between(start, start);
                self.ends_of(candidate, header, program, &here, EndsWanted::Earliest)?
                    .first()
            };
            matches.extend(end.map(|end| start..end));
        }
        Ok(matches)
    }

    #[inline(never)]
    fn met_beside_macros(
        &mut self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        part: PartBesideMacros,
    ) -> Result<(), PatternScanError> {
        let Some(found_in) = self.groups.get(candidate.group).map(|group| group.id) else {
            return Ok(());
        };
        let malformed =
            |group, reason| PatternScanError::Image(ImageError::MacrosMalformed { group, reason });
        for index in 0..self.groups.len() {
            let Some((group, macros)) = self.groups.get_mut(index).and_then(|group| {
                let id = group.id;
                Some((id, group.logical.as_mut()?.macros()?))
            }) else {
                continue;
            };
            let Some(run) = macros
                .wait_for_the_part_after(
                    (found_in, part.pattern, part.segment),
                    candidate.first_start,
                )
                .map_err(|reason| malformed(group, reason))?
            else {
                continue;
            };
            let Some(after) = self.earliest_end_held_of_the_part_before(candidate.group, part)
            else {
                return Ok(());
            };
            let first = after.max(candidate.first_start);
            let starts = PositionSet::between(first, candidate.last_start);
            let first = self.each_match(candidate, header, program, &starts, 1)?;
            let macros = self
                .groups
                .get_mut(index)
                .and_then(|group| group.logical.as_mut())
                .and_then(LogicalState::macros);
            if let (Some(macros), Some(first)) = (macros, first.first()) {
                macros.meet_a_part_beside(run, part.segment, first);
            }
        }
        Ok(())
    }

    fn earliest_end_held_of_the_part_before(
        &self,
        group: usize,
        part: PartBesideMacros,
    ) -> Option<u64> {
        let Some(before) = part.segment.checked_sub(1) else {
            return Some(0);
        };
        self.groups
            .get(group)?
            .chained
            .ends_of_part(part.pattern.0, before)?
            .earliest_held()
    }

    fn charge_turns(&self, seen: TurnsSeen) -> Result<(), PatternScanError> {
        if seen == TurnsSeen::default() {
            return Ok(());
        }
        self.work
            .charge_candidates_within_the_budget(CandidateWork::TurnsOfMacros(seen))
            .map_err(PatternScanError::Input)
    }

    fn end_the_walk_of_macros(&mut self) -> Result<(), PatternScanError> {
        let mut seen = TurnsSeen::default();
        for state in self
            .groups
            .iter_mut()
            .filter_map(|group| group.logical.as_mut())
        {
            seen = seen.and(state.end_the_walk_of_macros(&self.work)?);
        }
        self.charge_turns(seen)
    }

    #[inline(never)]
    fn verify_the_first_block(
        &mut self,
        candidate: &Candidate,
        header: &ProgramHeader,
    ) -> Result<(), PatternScanError> {
        let after_the_block = candidate.first_start.saturating_add(STARTS_PER_BLOCK);
        if !ends_past(header, after_the_block, self.object_length) {
            self.work
                .charge_candidates_within_the_budget(CandidateWork::Found { candidates: 1 })
                .map_err(PatternScanError::Input)?;
            self.queue_in_position_order(Candidate {
                anchor: after_the_block,
                first_start: after_the_block,
                ..candidate.clone()
            });
        }
        self.verify_part(
            &Candidate {
                last_start: after_the_block.saturating_sub(1),
                ..candidate.clone()
            },
            Deferral::Refused,
        )
    }

    #[inline(never)]
    fn queue_each_match_of_the_first_block(
        &mut self,
        range: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        blocks: BlocksOfStarts,
    ) -> Result<(), PatternScanError> {
        let after_the_block = range.first_start.saturating_add(blocks.starts_in_one());
        let last_in_the_block = after_the_block.saturating_sub(1).min(range.last_start);
        let mut starts = Vec::new();
        each_start_matching(
            (program, range.program),
            &self.retained_bytes(),
            &self.object,
            self.reach_of(header),
            &PositionSet::between(range.first_start, last_in_the_block),
            |start| {
                starts.push((start, start));
                ControlFlow::Continue(())
            },
        )?;
        self.work
            .charge_candidates_within_the_budget(CandidateWork::Found {
                candidates: as_count(starts.len()),
            })
            .map_err(PatternScanError::Input)?;
        if after_the_block <= range.last_start {
            starts.push((after_the_block, range.last_start));
        }
        for (first_start, last_start) in starts {
            self.queue_in_position_order(Candidate {
                anchor: first_start,
                first_start,
                last_start,
                ready_at: blocks.ready_at(header, (first_start, last_start)),
                ..range.clone()
            });
        }
        Ok(())
    }

    #[inline]
    fn ends_of(
        &self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        wanted: EndsWanted,
    ) -> Result<PositionSet, PatternScanError> {
        let bytes = self.retained_bytes();
        if starts_held(&bytes, u64::from(self.lookback), starts) {
            return match wanted {
                EndsWanted::Earliest => {
                    earliest_end(program, &bytes, starts).map(PositionSet::holding_any)
                }
                EndsWanted::Every => every_end(program, &bytes, starts),
            }
            .map_err(|reason| unverified(candidate.program, reason));
        }
        ends_read_again(
            (program, candidate.program),
            &bytes,
            &self.object,
            self.reach_of(header),
            starts,
            wanted,
        )
    }

    fn start_of_a_type_mark(
        &self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        end: u64,
    ) -> Result<u64, PatternScanError> {
        if candidate.first_start == candidate.last_start {
            return Ok(candidate.first_start);
        }
        match_start(
            program,
            candidate.program,
            &self.retained_bytes(),
            &self.object,
            self.reach_of(header),
            starts,
            end,
        )?
        .ok_or_else(|| GroupMalformed::Program(candidate.program).into())
    }

    fn defer_and_rest(
        &mut self,
        candidate: &Candidate,
        signature: u32,
        first_part: &ProgramHeader,
        useful_until: u64,
    ) -> Result<(), PatternScanError> {
        self.defer(candidate, signature, useful_until);
        if self.second_pass_search.is_some()
            || candidate.found_as == FoundAs::FollowingPart
            || !rest_pays_off(self.object_length, candidate.anchor)
        {
            return Ok(());
        }
        let Some(group) = self.groups.get(candidate.group) else {
            return Ok(());
        };
        if group.resting_first_parts.contains_key(&signature) {
            return Ok(());
        }
        let successor = group
            .view
            .program_header(ProgramId(candidate.program.0.saturating_add(1)))?;
        let placement = group
            .view
            .signature(PatternSignatureId(signature))?
            .placement;
        let first_anchor = first_part.anchor();
        let AnchorBytes::Long(successor_anchor) = successor.anchor().bytes else {
            return Ok(());
        };
        let anchor = match first_anchor.bytes {
            AnchorBytes::Long(anchor)
                if ascii_lowercase(anchor) != ascii_lowercase(successor_anchor) =>
            {
                FirstPartAnchor::Long(anchor)
            }
            AnchorBytes::Short(anchor) => FirstPartAnchor::Short(anchor),
            AnchorBytes::Long(_) | AnchorBytes::None => return Ok(()),
        };
        let queued_reach = self.settings.bounds.queued_reach;
        if placement != Placement::Anywhere
            || ready_after_its_anchor(first_part) > ready_after_its_anchor(successor)
            || reaches_beyond_the_queue(first_part, queued_reach)
            || reaches_beyond_the_queue(successor, queued_reach)
        {
            return Ok(());
        }
        let resting = RestingFirstPart {
            program: candidate.program,
            anchor,
            case: first_anchor.case,
            displacement: first_anchor.displacement,
            reach: useful_until.saturating_sub(candidate.last_start),
            resting_from: candidate.anchor.saturating_add(1),
            looked_back_to: 0,
        };
        let program = candidate.program.0;
        if let Some(group) = self.groups.get_mut(candidate.group) {
            group.resting_first_parts.insert(signature, resting);
            group.programs_resting.insert(program);
        }
        Ok(())
    }

    fn resting_first_parts_before(
        &mut self,
        group: usize,
        signature: u32,
        successor_anchor: u64,
    ) -> Result<Vec<Candidate>, PatternScanError> {
        let Some(selected) = self.groups.get_mut(group) else {
            return Ok(Vec::new());
        };
        let Some(resting) = selected.resting_first_parts.get_mut(&signature) else {
            return Ok(Vec::new());
        };
        let from = resting.looked_back_from(successor_anchor);
        resting.looked_back_to = resting.looked_back_to.max(successor_anchor);
        let resting = *resting;
        let header = selected.view.program_header(resting.program)?;
        let positions = self.first_part_anchors_within(&resting, from..successor_anchor)?;
        Ok(positions
            .into_iter()
            .filter_map(|anchor| {
                let last_start = anchor.checked_sub(u64::from(resting.displacement.nearest))?;
                Some(Candidate {
                    group,
                    anchor,
                    program: resting.program,
                    found_as: FoundAs::OnItsOwn { turn: Turn::FIRST },
                    first_start: anchor.saturating_sub(u64::from(resting.displacement.farthest)),
                    last_start,
                    ready_at: ready_at(header, last_start),
                })
            })
            .collect())
    }

    fn first_part_anchors_within(
        &self,
        resting: &RestingFirstPart,
        searched: Range<u64>,
    ) -> Result<Vec<u64>, InputError> {
        let mut found = Vec::new();
        if searched.is_empty() {
            return Ok(found);
        }
        self.work
            .charge_candidates_within_the_budget(CandidateWork::Examined(Examined {
                searched: searched.end.saturating_sub(searched.start),
                ..Examined::default()
            }))?;
        let mut visit = |at: u64, bytes: &[u8]| {
            for (offset, window) in bytes.windows(LONG_ANCHOR_LENGTH).enumerate() {
                let position = at.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
                if position >= searched.end {
                    break;
                }
                if let Ok(window) = <[u8; LONG_ANCHOR_LENGTH]>::try_from(window)
                    && resting.anchored_by(window)
                {
                    found.push(position);
                }
            }
        };
        let overlap = u64::try_from(LONG_ANCHOR_LENGTH - 1).unwrap_or(0);
        if searched.start < self.first_retained {
            let released_end = self.first_retained.min(searched.end);
            each_window_of_released(
                &self.object,
                searched.start..released_end,
                overlap,
                |at, bytes| {
                    visit(at, bytes);
                },
            )?;
        }
        let from = searched.start.max(self.first_retained);
        if from < searched.end {
            let first =
                usize::try_from(from.saturating_sub(self.first_retained)).unwrap_or(usize::MAX);
            let last = usize::try_from(
                searched
                    .end
                    .saturating_add(overlap)
                    .saturating_sub(self.first_retained),
            )
            .unwrap_or(usize::MAX)
            .min(self.retained.len());
            if let Some(bytes) = self.retained.get(first..last) {
                visit(from, bytes);
            }
        }
        Ok(found)
    }

    fn resting_first_parts_needed_from(&self, next_verified: u64) -> u64 {
        self.groups
            .iter()
            .flat_map(|group| group.resting_first_parts.values())
            .map(|resting| {
                resting
                    .looked_back_from(next_verified)
                    .saturating_sub(u64::from(resting.displacement.farthest))
            })
            .fold(u64::MAX, u64::min)
    }

    fn rest_once_no_end_adds_anything(
        &mut self,
        candidate: &Candidate,
        segment: u32,
        signature: u32,
    ) -> Result<(), PatternScanError> {
        if !rest_pays_off(self.object_length, candidate.anchor)
            || segment == 1
            || candidate.found_as == FoundAs::FollowingPart
            || candidate.reaches_beyond(self.settings.bounds.queued_reach, self.object_length)
        {
            return Ok(());
        }
        let finds_a_type = match self.groups.get(candidate.group) {
            Some(group) => {
                group.finds_types
                    && group
                        .view
                        .signature_finds_a_type(PatternSignatureId(signature))?
            }
            None => return Ok(()),
        };
        if !finds_a_type {
            self.rest(candidate);
        }
        Ok(())
    }

    #[inline]
    fn rest(&mut self, candidate: &Candidate) {
        if rest_pays_off(self.object_length, candidate.anchor)
            && let Some(group) = self.groups.get_mut(candidate.group)
        {
            group.programs_resting.insert(candidate.program.0);
        }
    }

    #[inline]
    fn rests(&self, candidate: &Candidate) -> bool {
        self.groups
            .get(candidate.group)
            .is_some_and(|group| group.programs_resting.contains(candidate.program.0))
    }

    fn retained_bytes(&self) -> RetainedBytes<'_> {
        RetainedBytes {
            bytes: &self.retained,
            first_position: self.first_retained,
            object_length: self.object_length,
            examined: &self.examined,
        }
    }

    fn completions_counted(
        &self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        left: &StartsLeftToCount<'_>,
    ) -> Result<CountedMatches, PatternScanError> {
        let placing_step = program
            .placing_step()
            .ok_or(GroupMalformed::Program(candidate.program))?;
        let form = left
            .form_of(header.signature.get())
            .ok_or(GroupMalformed::Program(candidate.program))?;
        let mut places = BTreeSet::new();
        let mut stopped = None;
        each_window_of_starts(
            &self.retained_bytes(),
            &self.object,
            self.reach_of(header),
            starts,
            |window, starts| {
                each_place_matching(
                    program,
                    placing_step,
                    window,
                    starts,
                    |place| left.already_completed_at(place, form),
                    |place| {
                        places.insert(place);
                        if places.len() >= left.left {
                            ControlFlow::Break(())
                        } else {
                            ControlFlow::Continue(())
                        }
                    },
                )
                .unwrap_or_else(|reason| {
                    stopped = Some(reason);
                    ControlFlow::Break(())
                })
            },
        )?;
        if let Some(reason) = stopped {
            return Err(unverified(candidate.program, reason));
        }
        Ok(CountedMatches::CompletionsAt {
            places: places.into_iter().collect(),
            form,
            longest: header.longest.get(),
            first_part_start: self.first_part_start(candidate.group, header.signature.get()),
        })
    }

    fn matches_counted(
        &self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        (logical, index): (LogicalSignatureId, u16),
    ) -> Result<CountedMatches, PatternScanError> {
        let signature = header.signature.get();
        let in_several_parts = header.segment_count.get() > 1;
        let placed_by_its_end = in_several_parts && header.shortest.get() == header.longest.get();
        let left = self
            .groups
            .get(candidate.group)
            .filter(|_| !placed_by_its_end)
            .and_then(|group| group.logical.as_ref())
            .map(|state| state.starts_left_to_count(logical, index))
            .transpose()?
            .flatten();
        match left {
            Some(left) if in_several_parts => {
                self.completions_counted(candidate, header, program, starts, &left)
            }
            Some(left) => Ok(CountedMatches::EachStart(starts_counted(
                program,
                candidate.program,
                &self.retained_bytes(),
                &self.object,
                self.reach_of(header),
                starts,
                &left,
            )?)),
            None if in_several_parts => Ok(CountedMatches::Completion {
                first_part_start: self.first_part_start(candidate.group, signature),
            }),
            None => Ok(CountedMatches::Once),
        }
    }

    fn reach_of(&self, header: &ProgramHeader) -> Reach {
        Reach {
            before: u64::from(self.lookback),
            after: u64::from(header.longest.get())
                .saturating_add(u64::from(header.after_reach.get())),
        }
    }

    fn header_after_waiting_first_parts(
        &mut self,
        candidate: &Candidate,
    ) -> Result<Option<&'m ProgramHeader>, PatternScanError> {
        let Some(header) = self
            .groups
            .get(candidate.group)
            .map(|group| group.view.program_header(candidate.program))
            .transpose()?
        else {
            return Ok(None);
        };
        if header.segment.get() == 1 {
            self.verify_deferred(candidate.group, header.signature.get(), candidate.anchor)?;
        }
        Ok(Some(header))
    }

    fn defer(&mut self, candidate: &Candidate, signature: u32, useful_until: u64) {
        if let Some(group) = self.groups.get_mut(candidate.group) {
            group
                .deferred
                .entry(signature)
                .or_default()
                .push_back(DeferredPart {
                    candidate: candidate.clone(),
                    useful_until,
                });
        }
    }

    fn first_part_start(&self, group: usize, signature: u32) -> Option<u64> {
        self.groups
            .get(group)
            .and_then(|group| group.chained.first_part_start(signature))
    }

    fn chain_part(
        &mut self,
        candidate: &Candidate,
        header: &ProgramHeader,
        record: &PatternSignatureRecord,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        ends: &PositionSet,
    ) -> Result<PartChained, PatternScanError> {
        let is_last = header.segment.get().saturating_add(1) >= record.segment_count;
        if self.reports_part_starts(candidate.group, record.outcome)? {
            let held_starts = self.held_starts_of(record.outcome)?;
            return self.chain_trigger_part(
                candidate,
                header,
                (record.outcome, is_last, held_starts),
                program,
                starts,
                ends,
            );
        }
        if is_last {
            return Ok(PartChained::Last);
        }
        let remembered = self.remember_part_ends(candidate, header, record.outcome, ends)?;
        self.arm_next_part(candidate, &remembered.new)?;
        Ok(PartChained::Armed)
    }

    #[inline(never)]
    fn chain_trigger_part(
        &mut self,
        candidate: &Candidate,
        header: &ProgramHeader,
        (outcome, is_last, held_starts): (RecordedOutcome, bool, HeldStarts),
        program: &ProgramView<'_>,
        starts: &PositionSet,
        ends: &PositionSet,
    ) -> Result<PartChained, PatternScanError> {
        if header.segment.get() == 1
            && let Some(earliest_end) = ends.first()
        {
            let start = self.start_ending_at(candidate, header, program, starts, earliest_end)?;
            self.chain_through_first_qualifying_first_part(
                candidate,
                (header.signature.get(), held_starts),
                gap_before(program.header),
                start,
            )?;
        }
        if is_last {
            return Ok(PartChained::Last);
        }
        let remembered = self.remember_part_ends(candidate, header, outcome, ends)?;
        if header.segment.get() == 0 {
            self.note_first_part_starts(candidate, header, program, starts, &remembered, ends)?;
        }
        self.arm_next_part(candidate, &remembered.new)?;
        Ok(PartChained::Armed)
    }

    fn note_first_part_starts(
        &mut self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        remembered: &Remembered,
        ends: &PositionSet,
    ) -> Result<(), PatternScanError> {
        let signature = header.signature.get();
        if let Some(chained_in) = remembered.slot {
            let Some(end) = ends.first() else {
                return Ok(());
            };
            let start = self.start_ending_at(candidate, header, program, starts, end)?;
            if let Some(group) = self.groups.get_mut(candidate.group) {
                group
                    .chained
                    .note_first_part_start(signature, chained_in, start);
            }
            return Ok(());
        }
        for end in remembered.new.positions() {
            let start = self.start_ending_at(candidate, header, program, starts, end)?;
            if let Some(group) = self.groups.get_mut(candidate.group) {
                let memory = group.view.part_memory();
                group
                    .chained
                    .note_first_part_a_program_is_given(signature, memory, end, start);
            }
        }
        Ok(())
    }

    fn start_ending_at(
        &self,
        candidate: &Candidate,
        header: &ProgramHeader,
        program: &ProgramView<'_>,
        starts: &PositionSet,
        end: u64,
    ) -> Result<u64, PatternScanError> {
        match_start(
            program,
            candidate.program,
            &self.retained_bytes(),
            &self.object,
            self.reach_of(header),
            starts,
            end,
        )?
        .ok_or_else(|| GroupMalformed::Program(candidate.program).into())
    }

    fn always_replaces(&self, outcome: RecordedOutcome) -> Result<bool, PatternScanError> {
        let RecordedOutcome::TypeFound(finding) = outcome else {
            return Ok(false);
        };
        Ok(self
            .image
            .object_kinds()?
            .map(|kinds| kinds.describe(finding.found))
            .transpose()
            .map_err(PatternScanError::Kinds)?
            .flatten()
            .is_some_and(|description| {
                description.recognition.always_replaces || description.recognition.ends_recognition
            }))
    }

    fn held_starts_of(&self, outcome: RecordedOutcome) -> Result<HeldStarts, PatternScanError> {
        let RecordedOutcome::TypeFound(finding) = outcome else {
            return Ok(HeldStarts::CompletingStartFirst);
        };
        let action = self
            .image
            .object_kinds()?
            .map(|kinds| kinds.describe(finding.found))
            .transpose()
            .map_err(PatternScanError::Kinds)?
            .flatten()
            .and_then(|description| description.offset_action);
        Ok(match action {
            Some(OffsetAction::Embedded(embedded)) => embedded.held_starts,
            Some(OffsetAction::Recorded | OffsetAction::RetypesTheObject) | None => {
                HeldStarts::CompletingStartFirst
            }
        })
    }

    #[inline(never)]
    fn reports_part_starts(
        &self,
        group: usize,
        outcome: RecordedOutcome,
    ) -> Result<bool, PatternScanError> {
        let Some(group) = self.groups.get(group) else {
            return Ok(false);
        };
        match outcome {
            RecordedOutcome::Subsignature { logical, .. } => Ok(group
                .logical
                .as_ref()
                .map(|state| state.runs_a_program(logical))
                .transpose()?
                .unwrap_or(false)),
            RecordedOutcome::TypeFound(_) => Ok(group.finds_types),
            RecordedOutcome::Detection(_)
            | RecordedOutcome::SeenByMacros(_)
            | RecordedOutcome::PartBesideMacros { .. } => Ok(false),
        }
    }

    fn remember_part_ends(
        &mut self,
        candidate: &Candidate,
        program: &ProgramHeader,
        outcome: RecordedOutcome,
        ends: &PositionSet,
    ) -> Result<Remembered, PatternScanError> {
        self.examined.part_chained();
        let (Some(group), Some(earliest)) = (self.groups.get_mut(candidate.group), ends.first())
        else {
            return Ok(Remembered::default());
        };
        if matches!(outcome, RecordedOutcome::TypeFound(_)) {
            let memory = group.view.part_memory();
            return Ok(Remembered {
                new: PositionSet::holding(earliest),
                slot: group
                    .chained
                    .remember_first_and_latest_ends(program, memory, earliest),
            });
        }
        let successor = group
            .view
            .program_header(ProgramId(candidate.program.0.saturating_add(1)))?;
        let added = group.chained.remember_ends(
            program,
            ends,
            BeforeASuccessor {
                gap: gap_before(successor),
                no_successor_starts_before: candidate
                    .anchor
                    .saturating_sub(u64::from(successor.anchor_farthest.get())),
            },
        );
        if group.chained.ends_held_in_reach() > group.view.part_ends_in_reach() {
            return Err(GroupMalformed::HeldPastItsHeader.into());
        }
        self.examined.part_ends_weighed(added.places_moved);
        self.examined
            .ranges_of_part_ends(ends.ranges().skip(1).count());
        Ok(Remembered {
            new: added.new,
            slot: None,
        })
    }

    fn chain_through_first_qualifying_first_part(
        &mut self,
        second_part: &Candidate,
        (signature, held_starts): (u32, HeldStarts),
        gap: PartGap,
        second_part_start: u64,
    ) -> Result<(), PatternScanError> {
        let Some(group) = self.groups.get_mut(second_part.group) else {
            return Ok(());
        };
        if group.chained.complete_with_a_first_part_held(
            signature,
            held_starts,
            gap,
            second_part_start,
        ) {
            return Ok(());
        }
        let start =
            self.start_of_a_first_part_in_reach(second_part, signature, gap, second_part_start)?;
        if let Some(group) = self.groups.get_mut(second_part.group) {
            group.chained.complete_with(signature, start);
        }
        Ok(())
    }

    #[inline(never)]
    fn start_of_a_first_part_in_reach(
        &self,
        second_part: &Candidate,
        signature: u32,
        gap: PartGap,
        second_part_start: u64,
    ) -> Result<Option<u64>, PatternScanError> {
        let Some(group) = self.groups.get(second_part.group) else {
            return Ok(None);
        };
        let Some(end) = group
            .chained
            .ends_of_part(signature, 0)
            .and_then(|ends| ends.one_admitting(gap, second_part_start))
        else {
            return Ok(None);
        };
        let first_part = ProgramId(second_part.program.0.saturating_sub(1));
        let program = group.view.program(first_part)?;
        match_start(
            &program,
            first_part,
            &self.retained_bytes(),
            &self.object,
            self.reach_of(program.header),
            &PositionSet::between(0, end),
            end,
        )
    }

    fn verify_deferred(
        &mut self,
        group: usize,
        signature: u32,
        successor_anchor: u64,
    ) -> Result<(), PatternScanError> {
        let waiting = self
            .groups
            .get_mut(group)
            .and_then(|group| group.deferred.remove(&signature))
            .unwrap_or_default();
        for part in waiting {
            if part.useful_until >= successor_anchor {
                self.verify_part(&part.candidate, Deferral::Refused)?;
            }
        }
        for part in self.resting_first_parts_before(group, signature, successor_anchor)? {
            self.verify_part(&part, Deferral::Refused)?;
        }
        Ok(())
    }

    fn count_subsignature(
        &mut self,
        group_index: usize,
        signature: u32,
        logical: LogicalSignatureId,
        index: u16,
        matches: &CountedMatches,
    ) -> Result<(), PatternScanError> {
        let pass = self.pass;
        let Some(group) = self.groups.get_mut(group_index) else {
            return Ok(());
        };
        let Some(state) = group.logical.as_mut() else {
            return Ok(());
        };
        if state
            .count(logical, index, matches, pass, &self.work)?
            .saturated
        {
            group.close_once_detected(signature);
        }
        Ok(())
    }

    fn matched(
        &mut self,
        candidate: &Candidate,
        signature: u32,
        record: &PatternSignatureRecord,
        order: ReportOrder,
        matched: &Range<u64>,
    ) -> Result<(), PatternScanError> {
        let group_index = candidate.group;
        let type_found = matches!(record.outcome, RecordedOutcome::TypeFound(_))
            && self
                .groups
                .get(group_index)
                .is_some_and(|group| group.finds_types);
        let found_at_every_offset = self.types_found_at_every_offset && type_found;
        let held_part_starts = if type_found && record.segment_count > 1 {
            self.groups
                .get(group_index)
                .and_then(|group| group.chained.first_part_starts(signature))
        } else {
            None
        };
        let clears_held_parts = found_at_every_offset
            && self.type_weighing == TypeWeighing::NotWeighed
            && self.always_replaces(record.outcome)?;
        if let Some(group) = self.groups.get_mut(group_index) {
            group.found_types |= type_found;
            if found_at_every_offset {
                if clears_held_parts {
                    group.forget_chain(signature);
                }
            } else {
                group.close_once_detected(signature);
            }
        }
        match record.outcome {
            RecordedOutcome::Detection(name) => {
                if record.category == Category::PotentiallyUnwanted
                    && !self.settings.unwanted_categories.admit(self.image, name)?
                {
                    return Ok(());
                }
                let indicator = self.image.signature_indicator(name)?;
                if indicator == Indicator::Strong
                    && !self.settings.every_match
                    && self.stop_once_past.is_none()
                {
                    self.stop_once_past = Some(window_end(self.report_windows, order.window));
                }
                if !self
                    .room_for_finds
                    .takes_a_detection(HELD_PER_SIGNATURE_FOUND)
                {
                    self.unlisted.note(indicator, order);
                    return Ok(());
                }
                self.found.push(Found {
                    order,
                    match_end: matched.end,
                    detection: PatternDetection { name, indicator },
                });
            }
            RecordedOutcome::TypeFound(finding) => {
                self.work
                    .charge_candidates_within_the_budget(CandidateWork::TypeFound)
                    .map_err(PatternScanError::Input)?;
                if type_found
                    && finding
                        .required
                        .is_none_or(|required| required == self.kind)
                {
                    let group = self
                        .groups
                        .get(group_index)
                        .map_or(SignatureGroup(u32::MAX), |group| group.id);
                    let (image, matched_as) = (self.image, self.kind);
                    let starts = match held_part_starts {
                        Some(starts) => MarkStarts::EachHeld {
                            starts,
                            recognised_at: matched.start,
                        },
                        None => MarkStarts::OnePart(matched.start),
                    };
                    self.types_found.found_where_admitted(
                        image,
                        MarkFound {
                            group,
                            signature,
                            kind: finding.found,
                            no_later_mark_starts_before: candidate
                                .anchor
                                .saturating_sub(image.type_anchor_reach()),
                        },
                        starts,
                        || image.type_reorder_reach(matched_as),
                        self.admits_beyond_the_reference.as_deref_mut(),
                    )?;
                    self.weigh_type_found(group_index, signature, finding.found)?;
                }
            }
            RecordedOutcome::Subsignature { .. }
            | RecordedOutcome::SeenByMacros(_)
            | RecordedOutcome::PartBesideMacros { .. } => {}
        }
        Ok(())
    }

    fn weigh_type_found(
        &mut self,
        group: usize,
        signature: u32,
        found: ObjectKind,
    ) -> Result<(), PatternScanError> {
        let TypeWeighing::Weighed { winning_priority } = self.type_weighing else {
            return Ok(());
        };
        let Some(rank) = self
            .image
            .object_kinds()?
            .map(|kinds| kinds.describe(found))
            .transpose()
            .map_err(PatternScanError::Kinds)?
            .flatten()
            .map(|description| description.recognition)
        else {
            return Ok(());
        };
        if rank.replaces(winning_priority) {
            self.type_weighing = TypeWeighing::Weighed {
                winning_priority: Some(rank.priority),
            };
            if let Some(group) = self.groups.get_mut(group) {
                group.forget_chain(signature);
            }
        }
        Ok(())
    }

    fn drop_deferred_parts_no_successor_can_use(&mut self, next_verified: u64) -> u64 {
        let mut oldest = u64::MAX;
        for group in &mut self.groups {
            group.deferred.retain(|_, parts| {
                while parts
                    .front()
                    .is_some_and(|part| part.useful_until < next_verified)
                {
                    parts.pop_front();
                }
                if let Some(part) = parts.front() {
                    oldest = oldest.min(part.candidate.first_start);
                }
                !parts.is_empty()
            });
        }
        oldest
    }

    fn held_for_waiting_from(&self) -> u64 {
        self.far_reaching
            .earliest_first_start()
            .filter(|first_start| {
                self.settings
                    .bounds
                    .whole_object_bytes
                    .is_none_or(|most| self.probed_to.saturating_sub(*first_start) <= most)
            })
            .unwrap_or(self.probed_to)
    }

    fn release_unneeded(&mut self) {
        let far_reaching = (!self.far_reaching.is_empty()).then_some(&self.far_reaching);
        let next_verified = self
            .queue
            .front()
            .map(|candidate| candidate.anchor)
            .into_iter()
            .chain(far_reaching.and_then(FarReaching::earliest_anchor))
            .fold(self.probed_to, u64::min);
        let oldest_deferred = self
            .drop_deferred_parts_no_successor_can_use(next_verified)
            .min(self.resting_first_parts_needed_from(next_verified));
        let oldest_needed = self
            .queue
            .front()
            .map_or(self.probed_to, |candidate| {
                candidate.first_start.min(self.probed_to)
            })
            .min(self.held_for_waiting_from())
            .min(oldest_deferred)
            .saturating_sub(u64::from(self.lookback))
            .min(oldest_beside(self.probed_to));
        let releasable = usize::try_from(oldest_needed.saturating_sub(self.first_retained))
            .unwrap_or(usize::MAX)
            .min(self.retained.len());
        if releasable > 0 && releasable >= self.retained.len() / 2 {
            self.retained.drain(..releasable);
            self.first_retained = self
                .first_retained
                .saturating_add(u64::try_from(releasable).unwrap_or(u64::MAX));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayoutNeed {
    NotExecutable,
    NeverResolved,
    Executable,
}

struct SelectedViews<'m> {
    group: SignatureGroup,
    view: PatternGroup<'m>,
    logical: Option<LogicalGroup<'m>>,
    macros: Option<MacroSubsignatures<'m>>,
    plug_ins: Option<PlugInSubsignatures<'m>>,
}

struct Selected<'m> {
    groups: Vec<SelectedViews<'m>>,
    layout: LayoutNeed,
    types_found_in: Option<SignatureGroup>,
}

impl Selected<'_> {
    fn version_information_need(&self) -> VersionInformationNeed {
        let wanted = self.layout == LayoutNeed::Executable
            && self
                .groups
                .iter()
                .any(|selected| selected.view.has_version_information_placements());
        if wanted {
            VersionInformationNeed::Wanted
        } else {
            VersionInformationNeed::NotWanted
        }
    }
}

pub fn selection_tests_picture_fingerprints(
    image: &Image<'_>,
    selection: GroupSelection,
) -> Result<bool, PatternScanError> {
    Ok(selected_groups(image, selection)?.groups.iter().any(
        |SelectedViews { plug_ins, .. }| {
            plug_ins
                .as_ref()
                .is_some_and(|plug_ins| plug_ins.image_hash_count() > 0)
        },
    ))
}

fn selected_groups<'m>(
    image: &Image<'m>,
    selection: GroupSelection,
) -> Result<Selected<'m>, PatternScanError> {
    let kinds = image.object_kinds()?;
    let recognition_group = || -> Result<SignatureGroup, PatternScanError> {
        kinds
            .and_then(|kinds| kinds.typing_rules().recognition_group)
            .ok_or(PatternScanError::NoTypeRecognition)
    };
    let types_found_in = match selection {
        GroupSelection::ForKindRecognisingTypes(_)
        | GroupSelection::TypeRecognitionOnly(_)
        | GroupSelection::TypeRecognitionAtEveryOffset(_) => Some(recognition_group()?),
        GroupSelection::ForKindRecognisingKindsBeyondTheReference(_) => {
            kinds.and_then(|kinds| kinds.typing_rules().recognition_beyond_the_reference)
        }
        GroupSelection::ForKind(_) | GroupSelection::ForKindPlacedFromTheStartAlone(_) => None,
    };
    let mut wanted: Vec<SignatureGroup> = Vec::new();
    let mut unchecked = None;
    let layout = match selection {
        GroupSelection::TypeRecognitionOnly(kind)
        | GroupSelection::TypeRecognitionAtEveryOffset(kind) => {
            wanted.extend(types_found_in);
            if !image.matching_counts_checked(kind, selection.shape()) {
                unchecked = Some(kind);
            }
            LayoutNeed::NeverResolved
        }
        GroupSelection::ForKind(kind)
        | GroupSelection::ForKindPlacedFromTheStartAlone(kind)
        | GroupSelection::ForKindRecognisingTypes(kind)
        | GroupSelection::ForKindRecognisingKindsBeyondTheReference(kind) => {
            let description = kinds
                .map(|kinds| kinds.describe(kind))
                .transpose()
                .map_err(PatternScanError::Kinds)?
                .flatten()
                .ok_or(PatternScanError::KindNotDescribed(kind))?;
            wanted.extend(description.groups());
            if let Some(group) = types_found_in.filter(|group| !wanted.contains(group)) {
                wanted.push(group);
            }
            let layout = if matches!(selection, GroupSelection::ForKindPlacedFromTheStartAlone(_)) {
                LayoutNeed::NeverResolved
            } else if description.executable {
                LayoutNeed::Executable
            } else {
                LayoutNeed::NotExecutable
            };
            if !image.matching_counts_checked(kind, selection.shape()) {
                unchecked = Some(kind);
            }
            layout
        }
    };
    let mut groups = Vec::with_capacity(wanted.len());
    for group in wanted {
        if let Some(view) = image.pattern_group(group)? {
            groups.push(SelectedViews {
                group,
                view,
                logical: image.logical_group(group)?,
                macros: image.macro_subsignatures(group)?,
                plug_ins: image.plug_in_subsignatures(group)?,
            });
        }
    }
    if let Some(kind) = unchecked {
        check_matching_counts(image, kind, selection, &groups)?;
    }
    Ok(Selected {
        groups,
        layout,
        types_found_in,
    })
}

#[cold]
#[inline(never)]
fn check_matching_counts(
    image: &Image<'_>,
    kind: ObjectKind,
    selection: GroupSelection,
    groups: &[SelectedViews<'_>],
) -> Result<(), PatternScanError> {
    let kinds = image.object_kinds()?;
    let description = kinds
        .as_ref()
        .map(|kinds| kinds.describe(kind))
        .transpose()
        .map_err(PatternScanError::Kinds)?
        .flatten();
    if let Some(description) = &description {
        description.format_name().map_err(PatternScanError::Kinds)?;
    }
    let held = groups
        .iter()
        .map(|group| {
            MatchingCounts::of_a_group(
                Some(&group.view),
                group.logical.as_ref(),
                group.macros.as_ref(),
            )
        })
        .fold(MatchingCounts::default(), MatchingCounts::and);
    let declared = match description {
        Some(description) => held.within(description.matching_counts()),
        None if selection.recognises_types_only() => {
            within_a_described_kind(kinds.as_ref(), held).map_err(PatternScanError::Kinds)?
        }
        None => return Err(PatternScanError::KindNotDescribed(kind)),
    };
    if !declared {
        return Err(PatternScanError::Kinds(
            KindsMalformed::MatchingCountsUnderstated,
        ));
    }
    image.record_matching_counts_checked(kind, selection.shape());
    Ok(())
}

fn within_a_described_kind(
    kinds: Option<&ObjectKinds<'_>>,
    held: MatchingCounts,
) -> Result<bool, KindsMalformed> {
    let Some(kinds) = kinds else {
        return Ok(false);
    };
    for described in kinds.described() {
        if let Some(description) = kinds.describe(described?)?
            && held.within(description.matching_counts())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[inline]
fn first_part_a_successor_wakes(program: &ProgramHeader) -> bool {
    program.segment.get() == 0
        && program.successor_found_on_its_own()
        && !program.successor_gap_unbounded()
}

fn deferrable_until(
    view: &PatternGroup<'_>,
    program: &ProgramHeader,
    candidate: &Candidate,
) -> Result<Option<u64>, PatternScanError> {
    let successor = view.program_header(ProgramId(candidate.program.0.saturating_add(1)))?;
    let reach = u64::from(program.longest.get())
        .saturating_add(u64::from(successor.gap_most.get()))
        .saturating_add(u64::from(successor.anchor_farthest.get()));
    Ok((reach <= LONGEST_DEFERRED_REACH).then(|| candidate.last_start.saturating_add(reach)))
}

fn end_adds_nothing(
    program: &ProgramHeader,
    own_ends: Option<&PartEnds>,
    first_start: u64,
) -> bool {
    program.successor_gap_unbounded()
        && own_ends
            .and_then(PartEnds::earliest_weighed_before)
            .is_some_and(|earliest| {
                first_start.saturating_add(u64::from(program.shortest.get())) >= earliest
            })
}

fn rest_pays_off(object_length: u64, position: u64) -> bool {
    object_length.saturating_sub(position) >= LEFT_TO_PROBE_FOR_A_PROGRAM_TO_REST
}

fn reaches_beyond_the_queue(program: &ProgramHeader, queued_reach: Option<u64>) -> bool {
    queued_reach.is_some_and(|reach| ready_after_its_anchor(program) > reach)
}

fn ready_after_its_anchor(program: &ProgramHeader) -> u64 {
    u64::from(program.longest.get())
        .saturating_add(u64::from(program.after_reach.get()))
        .saturating_sub(u64::from(program.anchor_nearest.get()))
}

fn predecessor_found_in_the_long_tables(
    view: &PatternGroup<'_>,
    successor: &ProgramHeader,
    successor_id: ProgramId,
) -> Result<bool, PatternScanError> {
    let Some(predecessor_id) = successor_id.0.checked_sub(1) else {
        return Ok(false);
    };
    let predecessor = view.program_header(ProgramId(predecessor_id))?;
    let long_anchored = matches!(predecessor.anchor().bytes, AnchorBytes::Long(_))
        && !predecessor.is_armed_by_predecessor();
    let placed_anywhere = predecessor.segment.get() > 0
        || view
            .signature(PatternSignatureId(successor.signature.get()))?
            .placement
            == Placement::Anywhere;
    Ok(long_anchored && placed_anywhere)
}

fn predecessor_never_a_candidate(
    group: &SelectedGroup<'_>,
    program: &ProgramHeader,
    id: ProgramId,
) -> bool {
    program.predecessor_found_on_its_own()
        && !program.is_armed_by_predecessor()
        && id
            .0
            .checked_sub(1)
            .is_some_and(|predecessor| !group.programs_with_candidates.contains(predecessor))
}

fn candidate_starts(
    previous_ends: Option<&PartEnds>,
    program: &ProgramHeader,
    candidate: &Candidate,
    examined: &ExaminedBytes,
) -> PositionSet {
    let Some(previous_ends) = previous_ends else {
        return PositionSet::between(candidate.first_start, candidate.last_start);
    };
    let StartsAfter { starts, weighed } = previous_ends.starts_after(
        gap_before(program),
        candidate.first_start,
        candidate.last_start,
    );
    examined.part_ends_weighed(weighed);
    starts
}

fn gap_before(program: &ProgramHeader) -> PartGap {
    PartGap {
        least: u64::from(program.gap_before.get()),
        most: program.gap_most_before().map(u64::from),
    }
}

#[derive(Default)]
struct Remembered {
    new: PositionSet,
    slot: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndsWanted {
    Earliest,
    Every,
}

impl EndsWanted {
    fn for_a_part(header: &ProgramHeader, is_last: bool, marks_a_type: bool) -> Self {
        if is_last || marks_a_type || header.successor_gap_unbounded() {
            Self::Earliest
        } else {
            Self::Every
        }
    }

    #[inline]
    fn of(
        self,
        program: &ProgramView<'_>,
        bytes: &RetainedBytes<'_>,
        starts: &PositionSet,
    ) -> Result<PositionSet, Unverified> {
        match self {
            Self::Earliest => earliest_end(program, bytes, starts).map(PositionSet::holding_any),
            Self::Every => every_end(program, bytes, starts),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartChained {
    Armed,
    Last,
}

#[inline(never)]
fn ends_read_again(
    (program, program_id): (&ProgramView<'_>, ProgramId),
    retained: &RetainedBytes<'_>,
    object: &dyn ObjectBytes,
    reach: Reach,
    starts: &PositionSet,
    wanted: EndsWanted,
) -> Result<PositionSet, PatternScanError> {
    let mut ends: Vec<Range<u64>> = Vec::new();
    let mut stopped = None;
    each_window_of_starts(retained, object, reach, starts, |window, starts| {
        let earliest = ends.first().map(|range| range.start);
        if wanted == EndsWanted::Earliest
            && earliest.is_some_and(|end| starts.first().is_some_and(|first| first >= end))
        {
            return ControlFlow::Break(());
        }
        match (wanted, wanted.of(program, window, starts)) {
            (EndsWanted::Every, Ok(found)) => ends.extend(found.ranges().cloned()),
            (EndsWanted::Earliest, Ok(found)) => {
                if let Some(end) = found.first()
                    && earliest.is_none_or(|earliest| end < earliest)
                {
                    ends.clear();
                    ends.push(end..end.saturating_add(1));
                }
            }
            (_, Err(reason)) => {
                stopped = Some(reason);
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    })?;
    if let Some(reason) = stopped {
        return Err(unverified(program_id, reason));
    }
    Ok(PositionSet::of_unordered(ends))
}

fn unverified(program: ProgramId, reason: Unverified) -> PatternScanError {
    match reason {
        Unverified::ProgramMalformed => GroupMalformed::Program(program).into(),
        Unverified::WorkSpent => PatternScanError::Input(InputError::WorkSpent),
    }
}

fn unarmed_in_the_second_pass(
    pass: MatchingPass,
    group: &SelectedGroup<'_>,
    outcome: RecordedOutcome,
) -> bool {
    if let RecordedOutcome::Subsignature { logical, .. } = outcome {
        pass == MatchingPass::Second
            && !group
                .logical
                .as_ref()
                .is_some_and(|state| state.is_armed(logical))
    } else {
        false
    }
}

fn starts_counted(
    program: &ProgramView<'_>,
    program_id: ProgramId,
    retained: &RetainedBytes<'_>,
    object: &dyn ObjectBytes,
    reach: Reach,
    starts: &PositionSet,
    left: &StartsLeftToCount<'_>,
) -> Result<Vec<u64>, PatternScanError> {
    let mut counted = Vec::new();
    if left.left == 0 {
        return Ok(counted);
    }
    each_start_matching(
        (program, program_id),
        retained,
        object,
        reach,
        starts,
        |start| {
            if !left.already_recorded(start) {
                counted.push(start);
            }
            if counted.len() >= left.left {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        },
    )?;
    Ok(counted)
}

fn each_start_matching(
    (program, program_id): (&ProgramView<'_>, ProgramId),
    retained: &RetainedBytes<'_>,
    object: &dyn ObjectBytes,
    reach: Reach,
    starts: &PositionSet,
    mut matching: impl FnMut(u64) -> ControlFlow<()>,
) -> Result<(), PatternScanError> {
    let mut stopped = None;
    each_window_of_starts(retained, object, reach, starts, |window, starts| {
        let mut wanted = ControlFlow::Continue(());
        let searched = each_run_start(program, window, starts, |start| {
            wanted = matching(start);
            wanted
        });
        match searched {
            StartsFound::Searched => return wanted,
            StartsFound::WorkSpent => {
                stopped = Some(Unverified::WorkSpent);
                return ControlFlow::Break(());
            }
            StartsFound::NotOneRun => {}
        }
        match earliest_end(program, window, starts) {
            Ok(None) => return ControlFlow::Continue(()),
            Ok(Some(_)) => {}
            Err(reason) => {
                stopped = Some(reason);
                return ControlFlow::Break(());
            }
        }
        for start in starts.positions() {
            if !retained.examined.verified() {
                stopped = Some(Unverified::WorkSpent);
                return ControlFlow::Break(());
            }
            match earliest_end(program, window, &PositionSet::between(start, start)) {
                Ok(Some(_)) => matching(start)?,
                Ok(None) => {}
                Err(reason) => {
                    stopped = Some(reason);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    })?;
    match stopped {
        Some(reason) => Err(unverified(program_id, reason)),
        None => Ok(()),
    }
}

fn match_start(
    program: &ProgramView<'_>,
    program_id: ProgramId,
    retained: &RetainedBytes<'_>,
    object: &dyn ObjectBytes,
    reach: Reach,
    starts: &PositionSet,
    end: u64,
) -> Result<Option<u64>, PatternScanError> {
    let shortest = u64::from(program.header.shortest.get());
    let longest = u64::from(program.header.longest.get());
    if shortest == longest {
        return Ok(end.checked_sub(longest));
    }
    let ending_here = starts.within(&(end.saturating_sub(longest)..end.saturating_add(1)));
    let mut found = None;
    let mut stopped = None;
    each_window_of_starts(retained, object, reach, &ending_here, |window, starts| {
        for start in starts.positions() {
            match every_end(program, window, &PositionSet::between(start, start)) {
                Ok(ends) if ends.contains(end) => {
                    found = Some(start);
                    return ControlFlow::Break(());
                }
                Ok(_) => {}
                Err(reason) => {
                    stopped = Some(reason);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    })?;
    if let Some(reason) = stopped {
        return Err(unverified(program_id, reason));
    }
    Ok(found)
}

fn farthest_lookback(groups: &[SelectedGroup<'_>]) -> u32 {
    groups
        .iter()
        .map(|group| group.view.lookback())
        .max()
        .unwrap_or(0)
}

fn as_count(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

fn in_signature_order(
    positional: impl Iterator<Item = PatternSignatureId>,
    anchored: &[PatternSignatureId],
) -> impl Iterator<Item = PatternSignatureId> {
    let mut positional = positional.peekable();
    let mut anchored = anchored.iter().copied().peekable();
    std::iter::from_fn(move || match (positional.peek(), anchored.peek()) {
        (Some(first), Some(second)) if second < first => anchored.next(),
        (Some(_), _) => positional.next(),
        (None, _) => anchored.next(),
    })
}

struct VerifiedPart<'a> {
    header: &'a ProgramHeader,
    program: &'a ProgramView<'a>,
    starts: &'a PositionSet,
    first_start: u64,
    position_in_selection: usize,
    ends: &'a PositionSet,
    earliest_end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartsBeside {
    SeenByMacros,
    SeenByNoMacro,
}

impl PartsBeside {
    fn of(groups: &[SelectedGroup<'_>]) -> Self {
        let seen = groups
            .iter()
            .filter_map(|group| group.logical.as_ref())
            .any(LogicalState::macros_see_parts_beside);
        if seen {
            Self::SeenByMacros
        } else {
            Self::SeenByNoMacro
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PartBesideMacros {
    pattern: PatternSignatureId,
    segment: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlocksOfStarts {
    AfterTheWholeRange,
    EachOnceItsOwnBytesAreHeld,
}

impl BlocksOfStarts {
    const fn of(outcome: RecordedOutcome) -> Option<Self> {
        match outcome {
            RecordedOutcome::TypeFound(_) => Some(Self::AfterTheWholeRange),
            RecordedOutcome::SeenByMacros(_) => Some(Self::EachOnceItsOwnBytesAreHeld),
            RecordedOutcome::Detection(_)
            | RecordedOutcome::Subsignature { .. }
            | RecordedOutcome::PartBesideMacros { .. } => None,
        }
    }

    const fn starts_in_one(self) -> u64 {
        match self {
            Self::AfterTheWholeRange => STARTS_PER_BLOCK,
            Self::EachOnceItsOwnBytesAreHeld => STARTS_SEEN_BY_MACROS_PER_BLOCK,
        }
    }

    fn ready_at(self, program: &ProgramHeader, (first_start, last_start): (u64, u64)) -> u64 {
        let last_awaited = match self {
            Self::AfterTheWholeRange => last_start,
            Self::EachOnceItsOwnBytesAreHeld => {
                last_start.min(first_start.saturating_add(self.starts_in_one()))
            }
        };
        ready_at(program, last_awaited)
    }
}

fn ends_past(program: &ProgramHeader, start: u64, object_length: u64) -> bool {
    start.saturating_add(u64::from(program.shortest.get())) > object_length
}

fn ready_at(program: &ProgramHeader, last_start: u64) -> u64 {
    last_start
        .saturating_add(u64::from(program.longest.get()))
        .saturating_add(u64::from(program.after_reach.get()))
}
