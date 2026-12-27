use std::fmt;
use std::ops::Range;
use std::rc::Rc;

use debar_image::{EngineFeature, FoundBy, ObjectKind, ProgramKind};
use debar_matching::{EmbeddedCertificate, ExecutableSection};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::AfterTheWindow;
use crate::accounts::{AccountsForItself, ContentOwed, DecodingEnd, ReadFrom, Settlement};
use crate::byte_store::{StoreError, StoreFault};
use crate::context::ModuleContext;
use crate::facts::{Fact, LeftByASwitch};
use crate::held_bytes::BoundedMemory;
use crate::held_bytes::HeldBytes;
use crate::object::{Object, Regenerable};
use crate::signature_program::ExecutableFacts;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    BeforeOwnBytes,
    WhereItsMarkIsFound,
    AfterOwnBytes,
}

#[derive(Clone, Copy)]
pub struct FeatureSwitch {
    pub feature: EngineFeature,
    pub left_unopened_when_off: LeftUnopenedWhenOff,
}

pub type LeftUnopenedWhenOff = fn(&Object<'_>) -> Result<Option<LeftByASwitch>, InputError>;

pub const fn nothing_left_unopened(_: &Object<'_>) -> Result<Option<LeftByASwitch>, InputError> {
    Ok(None)
}

pub trait FormatModule: Sync {
    fn kinds(&self) -> &[ObjectKind];

    fn claims(&self, kind: ObjectKind) -> bool {
        self.kinds().contains(&kind)
    }

    fn stage(&self) -> Stage;

    fn accounts_for_itself(&self) -> AccountsForItself<'_>;

    fn opens_an_object_again_at_each_mark(&self) -> bool {
        false
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        None
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError>;

    fn header_check(
        &self,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        let _ = (from, entries);
        Ok(HeaderCheck::NotNeeded)
    }

    fn read_by_a_program(
        &self,
        from: &Object<'_>,
        around: &mut dyn AroundAMark,
    ) -> Result<ReadByAProgram, ModuleError> {
        let _ = (from, around);
        Ok(ReadByAProgram::NotToldInOneWay)
    }

    fn end_told_by_a_header(
        &self,
        object: &Object<'_>,
        header_at: u64,
    ) -> Result<EndTold, ModuleError> {
        let _ = (object, header_at);
        Ok(EndTold::Nowhere)
    }

    fn what_follows_a_member_ends_at(
        &self,
        object: &Object<'_>,
        at: u64,
    ) -> Result<bool, ModuleError> {
        let _ = (object, at);
        Ok(false)
    }

    fn mark_ending_its_archives(&self) -> Option<[u8; 4]> {
        None
    }

    fn archives_inside_settled(
        &self,
        object: &Object<'_>,
        read: &MembersReadInside<'_>,
        not_read: &mut dyn FnMut(ListedMember),
    ) -> Result<Settled, ModuleError> {
        let _ = (object, read, not_read);
        Ok(Settled::EveryListedMemberIsAccountedFor)
    }

    fn extent_found_beyond_the_reference(
        &self,
        from: &Object<'_>,
    ) -> Result<ExtentFound, ModuleError> {
        let _ = from;
        Ok(ExtentFound::ToTheEnd)
    }

    fn ends_with_an_archive_found_beyond_the_reference(
        &self,
        object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        let _ = object;
        Ok(false)
    }

    fn kind_in_binary_data(&self, first_bytes: &[u8]) -> Option<ObjectKind> {
        let _ = first_bytes;
        None
    }

    fn refined_kind(
        &self,
        object: &Object<'_>,
        typed_as: ObjectKind,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        let _ = (object, typed_as, entries);
        Ok(None)
    }
}

pub trait OpenedByAMarkAlone: FormatModule {
    fn is_marked(&self, object: &Object<'_>) -> Result<bool, InputError>;
}

pub trait PartSource<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AfterTheEntry {
    GoOn,
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCheck {
    NotNeeded,
    Holds {
        length: u64,
    },
    HoldsWhatAProgramMayPassOver {
        length: u64,
    },
    HoldsToTheEnd,
    HoldsNothingOfItsFormat {
        because: &'static str,
    },
    LeavesOut(LeftOutOfAFind),
    LeavesOutWhatAProgramMayRead {
        else_left_out: Option<LeftOutOfAFind>,
    },
}

pub trait AroundAMark {
    fn has_room_to_read(&mut self, bytes: u64) -> bool;

    fn stands_right_behind_a_member(&mut self) -> Result<bool, ModuleError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandsWhere {
    AProgramMayReadIt,
    NoProgramReachesIt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndTold {
    Nowhere,
    At(u64),
    InMoreThanOneWay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadByAProgram {
    AMember(ListedMember),
    NothingIsHeld,
    NotToldInOneWay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Settled {
    EveryListedMemberIsAccountedFor,
    BytesAreListedTwice { at: u64 },
    SomeReadingIsLeftOut { at: u64 },
    ItsFirstHeaderMayBePassedOver { at: u64 },
    Contradicted { at: u64 },
}

pub struct MembersReadInside<'a> {
    pub opened_at: &'a [u64],
    pub left_out_by_name_at: &'a [u64],
    pub scanned_apart_around: &'a dyn Fn(&Range<u64>) -> Option<Range<u64>>,
    pub bytes_in_no_member: JudgedBytesInNoMember<'a>,
}

#[derive(Clone, Copy)]
pub struct JudgedBytesInNoMember<'a> {
    pub memory: &'a BoundedMemory,
    pub each: &'a dyn Fn(ObjectWindow) -> AfterTheWindow,
    pub not_learned: &'a dyn Fn(),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedMember {
    pub starts_at: u64,
    pub length: u64,
    pub told: ToldByItsListing,
}

impl ListedMember {
    #[must_use]
    pub const fn holds_nothing(&self) -> bool {
        match self.told.read_as {
            ReadAs::AMemberBehindItsHeader => self.told.real_size == 0,
            ReadAs::DataAlone { .. } => self.told.compressed_size == 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToldByItsListing {
    pub compressed_size: u64,
    pub real_size: u64,
    pub method: u16,
    pub read_as: ReadAs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAs {
    AMemberBehindItsHeader,
    DataAlone { flags: u16, if_it_fails: IfItFails },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfItFails {
    TheFileIsNamed,
    NothingIsNamed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOutOfAFind {
    ForItsDamage,
    NamedBy(Fact),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtentFound {
    ToTheEnd,
    EndsBefore { length: u64 },
    Unestablished { marker_ends_at: Option<u64> },
    OpenedByNoOtherExtractor { starts_at: u64 },
    NoArchive,
}

pub enum ModuleOutput<'o> {
    Part(Part<'o>),
    Entry(ContainerEntry),
    Fact(Fact),
    Settling {
        owed: ContentOwed,
        settlement: Settlement<'o>,
    },
    SwitchedOff(LeftByASwitch),
    ExecutableSections(Vec<ExecutableSection>),
    EmbeddedCertificate(EmbeddedCertificate),
    EveryEmbeddedCertificateRead {
        trust_judgement: Option<Box<dyn TrustJudgement<'o> + 'o>>,
    },
    EmbeddedCertificatesUnreadable {
        at: u64,
    },
    ListedMember(ListedMember),
    MemberHandedOnFrom {
        starts_at: u64,
    },
    HookPoint {
        kind: ProgramKind,
        executable: Rc<ExecutableFacts>,
    },
    TextWithLinks(Vec<u8>),
}

impl ModuleOutput<'_> {
    #[must_use]
    pub const fn hands_a_part_on(&self) -> bool {
        matches!(
            self,
            Self::Part(_)
                | Self::Settling {
                    settlement: Settlement::Part(_),
                    ..
                }
        )
    }
}

pub trait TrustJudgement<'o> {
    fn judged(self: Box<Self>, context: &mut ModuleContext) -> Result<TrustJudged<'o>, StoreFault>;
}

pub enum TrustJudged<'o> {
    Trusted { certificate_table: Part<'o> },
    NotTrusted,
}

pub struct Part<'o> {
    pub bytes: PartBytes<'o>,
    pub role: PartRole,
}

impl Part<'_> {
    #[must_use]
    pub const fn is_read_as_any_other_reading_of_its_place(&self) -> bool {
        matches!(self.role, PartRole::Child { kind: None, .. })
            && !matches!(
                self.bytes,
                PartBytes::Decoded {
                    ended: DecodingEnd::BeforeIt,
                    ..
                }
            )
    }
}

pub enum PartBytes<'o> {
    Window {
        offset: u64,
        length: u64,
    },
    Produced(Vec<u8>),
    HeldElsewhere {
        bytes: Rc<HeldBytes>,
        offset: u64,
        length: u64,
    },
    Regenerable(Box<dyn Regenerable + 'o>),
    Kept(Rc<dyn ObjectBytes>),
    Decoded {
        kept: Rc<dyn ObjectBytes>,
        from: ReadFrom,
        ended: DecodingEnd,
    },
    KeptCopy {
        kept: Rc<dyn ObjectBytes>,
        of: Vec<ObjectWindow>,
    },
}

impl PartBytes<'_> {
    #[must_use]
    pub fn length(&self) -> u64 {
        match self {
            Self::Window { length, .. } | Self::HeldElsewhere { length, .. } => *length,
            Self::Produced(bytes) => ObjectBytes::length(bytes.as_slice()),
            Self::Regenerable(producer) => producer.length(),
            Self::Kept(kept) | Self::KeptCopy { kept, .. } | Self::Decoded { kept, .. } => {
                kept.length()
            }
        }
    }

    #[must_use]
    pub fn most_reading_state_bytes(&self) -> u64 {
        match self {
            Self::Regenerable(producer) => producer.most_reading_state_bytes(),
            Self::Window { .. }
            | Self::Produced(_)
            | Self::HeldElsewhere { .. }
            | Self::Kept(_)
            | Self::KeptCopy { .. }
            | Self::Decoded { .. } => 0,
        }
    }

    #[must_use]
    pub fn where_they_were_read(&mut self) -> Option<ReadFrom> {
        match self {
            Self::Regenerable(producer) => producer.where_it_lies().map(ReadFrom::TheObject),
            Self::Decoded { from, .. } => {
                Some(std::mem::replace(from, ReadFrom::BytesOtherPartsHold))
            }
            Self::Window { .. }
            | Self::KeptCopy { .. }
            | Self::Produced(_)
            | Self::HeldElsewhere { .. }
            | Self::Kept(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectWindow {
    pub offset: u64,
    pub length: u64,
}

impl ObjectWindow {
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.offset.saturating_add(self.length)
    }

    #[must_use]
    pub fn up_to(&self, end: u64) -> Self {
        Self {
            offset: self.offset,
            length: end.min(self.end()).saturating_sub(self.offset),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartRole {
    Child {
        kind: Option<ObjectKind>,
        found_by: FoundBy,
    },
    OwnBytesOnlyBeyondTheReference,
    ChildAnotherPartOpensAs {
        format: ObjectKind,
    },
    ReadingOfOtherParts {
        kind: Option<ObjectKind>,
    },
    NormalisedChild,
    View {
        matched_as: ObjectKind,
        of: ViewOf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewOf {
    TheObject,
    ContentTheObjectHolds,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerEntry {
    pub name: Option<Vec<u8>>,
    pub compressed_size: u64,
    pub real_size: u64,
    pub encrypted: bool,
    pub position: u64,
    pub stated_check: Option<u32>,
}

#[derive(Debug)]
pub enum ModuleError {
    Input(InputError),
    Damaged { at: u64 },
    Store(StoreError),
}

impl fmt::Display for ModuleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(error) => write!(formatter, "{error}"),
            Self::Damaged { at } => write!(formatter, "the object is damaged at {at}"),
            Self::Store(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for ModuleError {}

impl From<StoreError> for ModuleError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<StoreFault> for ModuleError {
    fn from(fault: StoreFault) -> Self {
        Self::Store(StoreError::Fault(fault))
    }
}

impl From<InputError> for ModuleError {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}
