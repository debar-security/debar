use std::cell::RefCell;
use std::fmt;
use std::rc::Rc;

use debar_image::{FoundBy, ObjectKind, SecondsSinceTheEpoch, TypeMagic};
use debar_matching::{TrustingRules, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::Accounts;
use crate::authenticode::TrustMemory;
use crate::auxiliary_content::{AuxiliaryContentKept, AuxiliaryKept};
use crate::byte_store::{ByteStore, Production, StoreError};
use crate::decoded_child::LARGEST_WRITE_PAST_A_LIMIT;
use crate::decoder_history::{
    DecoderHistory, DecoderHistoryHeld, DecoderMemory, HistoryCharged, RoomAsked, RoomLent,
};
use crate::executable_layout::ImportsWanted;
use crate::held_bytes::{
    BoundedMemory, ChargedRoom, GrowingRoom, HeldBytes, HeldPieces, Pieces, ProducedBytesHeld,
};
use crate::html::{ScriptBounds, SoughtInAText};
use crate::limits::{Limit, Reached, Room, TheWorkSpent};
use crate::lines_read::{AlreadyRead, LinesRead, OpenedMessage};
use crate::mail::MessagesOpened;
use crate::module::{ModuleError, ToldByItsListing};
use crate::object::ReadingCharged;
use crate::scan_room::ScanRoom;
use crate::solid_blocks::{SolidBlockKept, SolidBlocksKept};
use crate::tables_read::TablesRead;

pub const LARGEST_OBJECT_LEFT_UNSCANNED: u64 = 5;

#[derive(Clone)]
pub struct ModuleContext<'s> {
    room: Room,
    room_to_produce: u64,
    largest_decoder_history: u64,
    most_files: Option<u64>,
    deepest_level: u32,
    most_decoded_script_bytes: Option<u64>,
    largest_page_normalised: Option<u64>,
    largest_page_without_tags: Option<u64>,
    largest_text_normalised: Option<u64>,
    largest_vba_module: Option<u64>,
    deepest_rtf_object_data: u64,
    found_inside_another: bool,
    facts_wanted: bool,
    records_wanted: bool,
    current_kind: ObjectKind,
    text_normalised_in_pieces_of: Option<u64>,
    last_part: Option<PartOutcome>,
    work: WorkMeter,
    refusals: Vec<Reached>,
    damaged_in_the_lines_at: Vec<u64>,
    rooms_for_the_lines: Vec<Rc<RefCell<GrowingRoom>>>,
    already_read: Vec<AlreadyRead>,
    opening: Option<u64>,
    lines_handed_on: Option<LinesRead>,
    held_without_a_live_room: u64,
    kept_beyond_without_a_live_room: u64,
    live_room: Option<&'s dyn ScanRoom>,
    produced_bytes_held: ProducedBytesHeld,
    signature_trust: Option<Rc<SignatureTrust>>,
    decoder_history_held: DecoderHistoryHeld,
    regenerated_reading: BoundedMemory,
    solid_blocks_kept: Option<&'s SolidBlocksKept>,
    room_asked_for_a_script: RoomAsked,
    auxiliary_content_kept: Option<&'s AuxiliaryContentKept>,
    messages_opened: Option<&'s MessagesOpened>,
    store: Option<&'s dyn ByteStore>,
    store_beyond_the_reference: Option<&'s dyn ByteStore>,
    work_beyond_the_reference: Option<&'s dyn WorkBeyondTheReference>,
    reading_beyond_the_reference: Option<BoundedMemory>,
    no_place_beyond_the_reference: Option<Limit>,
    room_to_match_alone: Option<RoomToMatchAlone<'s>>,
    scanned_for: ScannedFor,
    content_being_scanned: ContentBeingScanned,
    its_member: ItsMember,
    type_magic: Option<TypeMagic<'s>>,
    texts_in_mail: TextsInMail,
    names_of_mail_parts: NamesOfMailParts,
    opened_as: OpenedAs,
    unpackers_switched_on: UnpackersSwitchedOn,
    accounts: Option<Accounts>,
    tables_read: TablesRead,
    told_by_its_listing: Option<ToldByItsListing>,
    hook_points: HookPoints,
    imports_wanted: ImportsWanted,
    content_switches: ContentSwitches,
}

#[derive(Clone)]
pub struct RoomToMatchAlone<'s> {
    pub room: Room,
    pub work: WorkMeter,
    pub store: &'s dyn ByteStore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentSwitches {
    pub character_references: CharacterReferences,
    pub page_scripts: PageScripts,
    pub lzw_streams: LzwStreams,
    pub normalised_text: NormalisedText,
    pub texts_found_to_be_pages: TextsFoundToBePages,
    pub partition_tables: PartitionTablesOpened,
    pub infectors: InfectorsLookedFor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionTablesOpened {
    pub boot_records: bool,
    pub guid_tables: bool,
    pub apple_maps: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfectorLookedFor {
    Parite,
    Kriz,
    Magistr,
    Polipos,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfectorsLookedFor {
    looked_for: u8,
}

impl InfectorsLookedFor {
    pub const EVERY_ONE: Self = Self {
        looked_for: Self::flag(InfectorLookedFor::Parite)
            | Self::flag(InfectorLookedFor::Kriz)
            | Self::flag(InfectorLookedFor::Magistr)
            | Self::flag(InfectorLookedFor::Polipos),
    };

    #[must_use]
    pub const fn without(mut self, infector: InfectorLookedFor) -> Self {
        self.looked_for &= !Self::flag(infector);
        self
    }

    #[must_use]
    pub const fn any_is_looked_for(self) -> bool {
        self.looked_for != 0
    }

    #[must_use]
    pub const fn looks_for(self, infector: InfectorLookedFor) -> bool {
        self.looked_for & Self::flag(infector) != 0
    }

    const fn flag(infector: InfectorLookedFor) -> u8 {
        match infector {
            InfectorLookedFor::Parite => 1,
            InfectorLookedFor::Kriz => 2,
            InfectorLookedFor::Magistr => 4,
            InfectorLookedFor::Polipos => 8,
        }
    }
}

impl ContentSwitches {
    pub const EVERY_ONE_ON: Self = Self {
        character_references: CharacterReferences::NamedAndNumeric,
        page_scripts: PageScripts::Normalised,
        lzw_streams: LzwStreams::Decoded,
        normalised_text: NormalisedText::MatchedAsAnObjectOfItsOwn,
        texts_found_to_be_pages: TextsFoundToBePages::MatchedAsPagesAlone,
        partition_tables: PartitionTablesOpened {
            boot_records: true,
            guid_tables: true,
            apple_maps: true,
        },
        infectors: InfectorsLookedFor::EVERY_ONE,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageScripts {
    Normalised,
    LeftOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalisedText {
    MatchedAsAnObjectOfItsOwn,
    MatchedInItsText,
    LeftOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextsFoundToBePages {
    MatchedAsPagesAlone,
    MatchedAsNormalisedTextToo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzwStreams {
    Decoded,
    LeftEncoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharacterReferences {
    NamedAndNumeric,
    NumericAlone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unpacker {
    Upx,
    Upack,
    Fsg,
    Mew,
    Nspack,
    Pespin,
    Petite,
    Yc,
    Aspack,
    Wwpack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpackersSwitchedOn {
    switched_on: u16,
}

impl UnpackersSwitchedOn {
    pub const EVERY_ONE: Self = Self {
        switched_on: Self::flag(Unpacker::Upx)
            | Self::flag(Unpacker::Upack)
            | Self::flag(Unpacker::Fsg)
            | Self::flag(Unpacker::Mew)
            | Self::flag(Unpacker::Nspack)
            | Self::flag(Unpacker::Pespin)
            | Self::flag(Unpacker::Petite)
            | Self::flag(Unpacker::Yc)
            | Self::flag(Unpacker::Aspack)
            | Self::flag(Unpacker::Wwpack),
    };

    #[must_use]
    pub const fn with(mut self, unpacker: Unpacker, on: bool) -> Self {
        if on {
            self.switched_on |= Self::flag(unpacker);
        } else {
            self.switched_on &= !Self::flag(unpacker);
        }
        self
    }

    #[must_use]
    pub const fn any_is_on(self) -> bool {
        self.switched_on != 0
    }

    #[must_use]
    pub const fn is_on(self, unpacker: Unpacker) -> bool {
        self.switched_on & Self::flag(unpacker) != 0
    }

    const fn flag(unpacker: Unpacker) -> u16 {
        match unpacker {
            Unpacker::Upx => 1,
            Unpacker::Upack => 2,
            Unpacker::Fsg => 4,
            Unpacker::Mew => 8,
            Unpacker::Nspack => 16,
            Unpacker::Pespin => 32,
            Unpacker::Petite => 64,
            Unpacker::Yc => 128,
            Unpacker::Aspack => 256,
            Unpacker::Wwpack => 512,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ContentBeingScanned {
    #[default]
    Required,
    Extra,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ItsMember {
    #[default]
    OnlyHere,
    ScannedInAPart,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnprovedExtraContent {
    #[default]
    LeftOut,
    Scanned,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ScannedFor {
    #[default]
    NativeMode,
    AComparisonReport(UnprovedExtraContent),
}

impl ScannedFor {
    #[must_use]
    pub const fn unproved_extra_content(self) -> UnprovedExtraContent {
        match self {
            Self::NativeMode => UnprovedExtraContent::LeftOut,
            Self::AComparisonReport(unproved) => unproved,
        }
    }

    #[must_use]
    pub const fn content_the_reference_passes_over_is_scanned(self) -> bool {
        match self {
            Self::NativeMode | Self::AComparisonReport(UnprovedExtraContent::Scanned) => true,
            Self::AComparisonReport(UnprovedExtraContent::LeftOut) => false,
        }
    }
}

pub trait WorkBeyondTheReference {
    fn meter(&self) -> WorkMeter;
}

impl fmt::Debug for ModuleContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ModuleContext")
            .field("room", &self.room)
            .field("current_kind", &self.current_kind)
            .field("refusals", &self.refusals)
            .field("keeps_produced_bytes", &self.store.is_some())
            .field("signature_trust", &self.signature_trust)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct SignatureTrust {
    pub rules: Rc<TrustingRules>,
    pub moment: Option<SecondsSinceTheEpoch>,
    pub work: WorkMeter,
    pub memory: TrustMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextOfTheObject {
    pub room: Room,
    pub room_to_produce: u64,
    pub largest_decoder_history: u64,
    pub most_files: Option<u64>,
    pub deepest_level: u32,
    pub most_decoded_script_bytes: Option<u64>,
    pub largest_page_normalised: Option<u64>,
    pub largest_page_without_tags: Option<u64>,
    pub largest_text_normalised: Option<u64>,
    pub largest_vba_module: Option<u64>,
    pub deepest_rtf_object_data: u64,
    pub found_inside_another: bool,
    pub facts_wanted: bool,
    pub records_wanted: bool,
    pub current_kind: ObjectKind,
    pub text_normalised_in_pieces_of: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedAs {
    TheKindItIsTypedAs,
    AKindItsBeginningShows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPoints {
    Passed,
    Given,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextsInMail {
    ReadAsPagesFor(SoughtInAText),
    NotReadAsPages,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamesOfMailParts {
    Tested,
    NotTested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Residence {
    Held,
    MadeAgain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewSizeBound {
    NormalisedPage,
    PageWithoutTags,
    NormalisedText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartOutcome {
    Scanned,
    TrustedWithItsObject,
    Refused(Limit),
    Queued,
    FailedOnItsOwn,
    StoppedByWhatIsSetAside,
    StoppedByAProgram,
}

impl<'s> ModuleContext<'s> {
    #[must_use]
    pub fn new(
        object: ContextOfTheObject,
        last_part: Option<PartOutcome>,
        work: WorkMeter,
        produced_bytes_held: &ProducedBytesHeld,
        decoder_history_held: &DecoderHistoryHeld,
        regenerated_reading: &BoundedMemory,
    ) -> Self {
        Self {
            room: object.room,
            room_to_produce: object.room_to_produce,
            largest_decoder_history: object.largest_decoder_history,
            most_files: object.most_files,
            deepest_level: object.deepest_level,
            most_decoded_script_bytes: object.most_decoded_script_bytes,
            largest_page_normalised: object.largest_page_normalised,
            largest_page_without_tags: object.largest_page_without_tags,
            largest_text_normalised: object.largest_text_normalised,
            largest_vba_module: object.largest_vba_module,
            deepest_rtf_object_data: object.deepest_rtf_object_data,
            found_inside_another: object.found_inside_another,
            facts_wanted: object.facts_wanted,
            records_wanted: object.records_wanted,
            current_kind: object.current_kind,
            text_normalised_in_pieces_of: object.text_normalised_in_pieces_of,
            last_part,
            work,
            refusals: Vec::new(),
            damaged_in_the_lines_at: Vec::new(),
            already_read: Vec::new(),
            opening: None,
            lines_handed_on: None,
            held_without_a_live_room: 0,
            kept_beyond_without_a_live_room: 0,
            live_room: None,
            produced_bytes_held: produced_bytes_held.clone(),
            signature_trust: None,
            decoder_history_held: decoder_history_held.clone(),
            regenerated_reading: regenerated_reading.clone(),
            solid_blocks_kept: None,
            room_asked_for_a_script: RoomAsked::default(),
            auxiliary_content_kept: None,
            messages_opened: None,
            store: None,
            store_beyond_the_reference: None,
            work_beyond_the_reference: None,
            reading_beyond_the_reference: None,
            no_place_beyond_the_reference: None,
            room_to_match_alone: None,
            scanned_for: ScannedFor::NativeMode,
            content_being_scanned: ContentBeingScanned::Required,
            its_member: ItsMember::OnlyHere,
            type_magic: None,
            texts_in_mail: TextsInMail::NotReadAsPages,
            names_of_mail_parts: NamesOfMailParts::Tested,
            opened_as: OpenedAs::TheKindItIsTypedAs,
            unpackers_switched_on: UnpackersSwitchedOn::EVERY_ONE,
            accounts: None,
            rooms_for_the_lines: Vec::new(),
            tables_read: TablesRead::default(),
            told_by_its_listing: None,
            hook_points: HookPoints::Passed,
            imports_wanted: ImportsWanted::NONE,
            content_switches: ContentSwitches::EVERY_ONE_ON,
        }
    }

    #[inline]
    #[must_use]
    pub fn where_the_tables_read_are(mut self, tables_read: TablesRead) -> Self {
        self.tables_read = tables_read;
        self
    }

    pub const fn opens_it_as_its_beginning_shows(&mut self) {
        self.opened_as = OpenedAs::AKindItsBeginningShows;
        self.texts_in_mail = TextsInMail::NotReadAsPages;
    }

    #[must_use]
    pub const fn tables_read(&self) -> &TablesRead {
        &self.tables_read
    }

    pub fn reads_every_table_of_the_object(&self) {
        self.tables_read.everything_is_read_now();
        if let Some(accounts) = &self.accounts {
            accounts.all_its_bytes_are_in_use();
        }
    }

    #[inline]
    #[must_use]
    pub fn keeping_accounts(mut self, accounts: Option<Accounts>) -> Self {
        self.accounts = accounts;
        self
    }

    #[must_use]
    pub const fn read_as_told_by(mut self, listing: Option<ToldByItsListing>) -> Self {
        self.told_by_its_listing = listing;
        self
    }

    #[must_use]
    pub const fn told_by_its_listing(&self) -> Option<ToldByItsListing> {
        self.told_by_its_listing
    }

    #[must_use]
    pub const fn opened_as(&self) -> OpenedAs {
        self.opened_as
    }

    #[must_use]
    pub const fn reading_texts_in_mail(mut self, texts_in_mail: TextsInMail) -> Self {
        self.texts_in_mail = texts_in_mail;
        self
    }

    #[must_use]
    pub const fn testing_the_names_of_mail_parts(mut self, names: NamesOfMailParts) -> Self {
        self.names_of_mail_parts = names;
        self
    }

    #[must_use]
    pub const fn accounts(&self) -> Option<&Accounts> {
        self.accounts.as_ref()
    }

    #[must_use]
    pub const fn names_of_mail_parts(&self) -> NamesOfMailParts {
        self.names_of_mail_parts
    }

    #[must_use]
    pub const fn texts_in_mail(&self) -> TextsInMail {
        self.texts_in_mail
    }

    #[must_use]
    pub const fn unpacking_with(mut self, switched_on: UnpackersSwitchedOn) -> Self {
        self.unpackers_switched_on = switched_on;
        self
    }

    #[must_use]
    pub const fn giving_its_hook_points(mut self, hook_points: HookPoints) -> Self {
        self.hook_points = hook_points;
        self
    }

    #[must_use]
    pub const fn digesting_imports(mut self, wanted: ImportsWanted) -> Self {
        self.imports_wanted = wanted;
        self
    }

    #[must_use]
    pub const fn imports_wanted(&self) -> ImportsWanted {
        self.imports_wanted
    }

    #[must_use]
    pub const fn following(mut self, switches: ContentSwitches) -> Self {
        self.content_switches = switches;
        self
    }

    #[must_use]
    pub fn gives_its_hook_points(&self) -> bool {
        self.hook_points == HookPoints::Given
    }

    #[must_use]
    pub const fn content_switches(&self) -> ContentSwitches {
        self.content_switches
    }

    #[must_use]
    pub const fn unpackers_switched_on(&self) -> UnpackersSwitchedOn {
        self.unpackers_switched_on
    }

    #[must_use]
    pub const fn typing_by(mut self, type_magic: Option<TypeMagic<'s>>) -> Self {
        self.type_magic = type_magic;
        self
    }

    #[must_use]
    pub const fn type_magic(&self) -> Option<TypeMagic<'s>> {
        self.type_magic
    }

    #[must_use]
    pub fn metering_work_beyond_the_reference_by(
        mut self,
        work: &'s dyn WorkBeyondTheReference,
    ) -> Self {
        self.work_beyond_the_reference = Some(work);
        self
    }

    #[must_use]
    pub fn watching_the_room_of(mut self, live_room: &'s dyn ScanRoom) -> Self {
        self.live_room = Some(live_room);
        self
    }

    #[must_use]
    pub const fn scanned_for(mut self, scanned_for: ScannedFor) -> Self {
        self.scanned_for = scanned_for;
        self
    }

    #[must_use]
    pub const fn unproved_extra_content(&self) -> UnprovedExtraContent {
        self.scanned_for.unproved_extra_content()
    }

    #[must_use]
    pub const fn content_the_reference_passes_over_is_scanned(&self) -> bool {
        self.scanned_for
            .content_the_reference_passes_over_is_scanned()
    }

    #[must_use]
    pub const fn scanning(mut self, content_being_scanned: ContentBeingScanned) -> Self {
        self.content_being_scanned = content_being_scanned;
        self
    }

    #[must_use]
    pub const fn content_being_scanned(&self) -> ContentBeingScanned {
        self.content_being_scanned
    }

    #[must_use]
    pub const fn whose_member_is(mut self, its_member: ItsMember) -> Self {
        self.its_member = its_member;
        self
    }

    #[must_use]
    pub const fn its_member(&self) -> ItsMember {
        self.its_member
    }

    #[must_use]
    pub fn scan_stopped(&self) -> bool {
        self.work.stopped_for().is_some()
            || self
                .work_beyond_the_reference()
                .is_some_and(|work| work.stopped_for().is_some())
    }

    #[must_use]
    pub fn work_beyond_the_reference(&self) -> Option<WorkMeter> {
        self.work_beyond_the_reference
            .map(WorkBeyondTheReference::meter)
    }

    #[must_use]
    pub const fn holding_a_script_within(mut self, asked: RoomAsked) -> Self {
        self.room_asked_for_a_script = asked;
        self
    }

    #[must_use]
    pub const fn keeping_solid_blocks_within(
        mut self,
        solid_blocks_kept: &'s SolidBlocksKept,
    ) -> Self {
        self.solid_blocks_kept = Some(solid_blocks_kept);
        self
    }

    pub(crate) fn keep_a_solid_block(&self) -> SolidBlockKept {
        self.solid_blocks_kept
            .map_or_else(|| SolidBlocksKept::default().keep(), SolidBlocksKept::keep)
    }

    #[must_use]
    pub const fn keeping_auxiliary_content_within(
        mut self,
        auxiliary_content_kept: &'s AuxiliaryContentKept,
    ) -> Self {
        self.auxiliary_content_kept = Some(auxiliary_content_kept);
        self
    }

    #[must_use]
    pub const fn noting_messages_opened_in(mut self, messages_opened: &'s MessagesOpened) -> Self {
        self.messages_opened = Some(messages_opened);
        self
    }

    pub(crate) const fn messages_opened(&self) -> Option<&'s MessagesOpened> {
        self.messages_opened
    }

    pub(crate) fn keep_auxiliary_content(&self) -> AuxiliaryKept {
        self.auxiliary_content_kept.map_or_else(
            || AuxiliaryContentKept::default().keep(),
            AuxiliaryContentKept::keep,
        )
    }

    #[must_use]
    pub fn keeping_produced_bytes_in(mut self, store: &'s dyn ByteStore) -> Self {
        self.store = Some(store);
        self
    }

    #[must_use]
    pub fn keeping_bytes_beyond_the_reference_in(mut self, store: &'s dyn ByteStore) -> Self {
        self.store_beyond_the_reference = Some(store);
        self
    }

    #[inline]
    #[must_use]
    pub fn reading_beyond_the_reference_within(mut self, memory: BoundedMemory) -> Self {
        self.reading_beyond_the_reference = Some(memory);
        self
    }

    #[inline]
    #[must_use]
    pub fn matching_alone_within(mut self, room: RoomToMatchAlone<'s>) -> Self {
        self.room_to_match_alone = Some(room);
        self
    }

    pub(crate) fn to_match_alone(&self) -> Option<Self> {
        let RoomToMatchAlone { room, work, store } = self.room_to_match_alone.clone()?;
        Some(Self {
            room,
            work,
            store: Some(store),
            live_room: None,
            refusals: Vec::new(),
            ..self.clone()
        })
    }

    pub(crate) fn name_what_was_not_matched_alone(&mut self, alone: Self) {
        for reached in alone.into_refusals() {
            self.record(match reached {
                Reached::Alerting(Limit::ScanTime) | Reached::Silently(Limit::ScanTime) => {
                    Reached::CuttingShort(Limit::ScanTime)
                }
                reached => reached,
            });
        }
    }

    pub(crate) const fn reading_beyond_the_reference(&self) -> Option<&BoundedMemory> {
        self.reading_beyond_the_reference.as_ref()
    }

    pub(crate) fn beyond_the_reference(&self) -> Option<Self> {
        if !self.content_the_reference_passes_over_is_scanned() {
            return None;
        }
        let work = self.work_beyond_the_reference()?;
        let memory = self.reading_beyond_the_reference.clone()?;
        Some(Self {
            room: Room {
                scan_time_spent: false,
                largest_file: self.largest_file(),
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: memory.most().unwrap_or(u64::MAX),
            most_files: None,
            live_room: None,
            work,
            produced_bytes_held: memory.counts().clone(),
            regenerated_reading: memory,
            store: self.store_beyond_the_reference,
            refusals: Vec::new(),
            damaged_in_the_lines_at: Vec::new(),
            already_read: Vec::new(),
            opening: None,
            lines_handed_on: None,
            ..self.clone()
        })
    }

    pub(crate) fn name_what_was_left_out_of(&mut self, beyond: Self) {
        for reached in beyond.into_refusals() {
            match reached {
                Reached::Alerting(limit)
                | Reached::Silently(limit)
                | Reached::InTheLinesAt { limit, .. }
                | Reached::CuttingShort(limit)
                | Reached::BeyondTheReference(limit) => {
                    self.reached_beyond_the_reference(match limit {
                        Limit::RegeneratedReadingMemory => Limit::ExtraSize,
                        limit => self.limit_of_extra_content(limit),
                    });
                }
                Reached::ByTheReferenceAlone(_) => {}
                Reached::DecliningTrust(limit) => self.trust_declined_for(limit),
            }
        }
    }

    pub(crate) fn left_out_for_want_of_work(
        &mut self,
        error: ModuleError,
    ) -> Result<(), ModuleError> {
        let limit = self.limit_leaving_out_for_want_of_work(error)?;
        self.reached_beyond_the_reference(limit);
        Ok(())
    }

    pub(crate) fn limit_of_extra_content(&self, limit: Limit) -> Limit {
        limit.of_extra_content(TheWorkSpent::told_by(
            self.work_beyond_the_reference().as_ref(),
        ))
    }

    pub(crate) fn limit_leaving_out_for_want_of_work(
        &self,
        error: ModuleError,
    ) -> Result<Limit, ModuleError> {
        if !matches!(error, ModuleError::Input(InputError::WorkSpent)) || self.scan_stopped() {
            return Err(error);
        }
        match self.limit_of_extra_content(Limit::ScanTime) {
            Limit::ScanTime if self.work.ran_out() => Err(error),
            spent => Ok(spent),
        }
    }

    #[must_use]
    pub const fn leaving_no_place_beyond_the_reference(mut self, because: Option<Limit>) -> Self {
        self.no_place_beyond_the_reference = because;
        self
    }

    #[must_use]
    pub const fn no_place_beyond_the_reference(&self) -> Option<Limit> {
        self.no_place_beyond_the_reference
    }

    pub fn produce_beyond_the_reference(&self) -> Result<Box<dyn Production>, StoreError> {
        match self.store_beyond_the_reference {
            Some(store) => store.produce(),
            None => Err(StoreError::Refused(Limit::ExtraSize)),
        }
    }

    pub fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        match self.store {
            Some(store) => store.produce(),
            None => Err(StoreError::Refused(Limit::MostProducedBytesHeld)),
        }
    }

    pub fn produce_out_of_memory(&self) -> Result<Box<dyn Production>, StoreError> {
        match self.store {
            Some(store) => store.produce_out_of_memory(),
            None => Err(StoreError::Refused(Limit::MostProducedBytesHeld)),
        }
    }

    #[must_use]
    pub fn with_signature_trust(mut self, signature_trust: Option<SignatureTrust>) -> Self {
        self.signature_trust = signature_trust.map(Rc::new);
        self
    }

    pub fn judging_trust_with(&mut self, signature_trust: Rc<SignatureTrust>) {
        self.signature_trust = Some(signature_trust);
    }

    #[must_use]
    pub fn signature_trust(&self) -> Option<&SignatureTrust> {
        self.signature_trust.as_deref()
    }

    #[must_use]
    pub(crate) fn room_lent_to_scripts(&self) -> RoomLent {
        self.decoder_history_held
            .lent_to_a_picture_or_script(self.room_asked_for_a_script)
    }

    #[must_use]
    pub(crate) const fn script_bounds_within(&self, room: &RoomLent) -> ScriptBounds {
        ScriptBounds {
            decoding_allowance: self.most_decoded_script_bytes,
            most_held: room.most(),
        }
    }

    pub fn admit_a_view_bounded_by(
        &mut self,
        bound: ViewSizeBound,
        object_length: u64,
    ) -> Result<(), Limit> {
        let (largest, limit) = match bound {
            ViewSizeBound::NormalisedPage => {
                (self.largest_page_normalised, Limit::LargestNormalisedPage)
            }
            ViewSizeBound::PageWithoutTags => (
                self.largest_page_without_tags,
                Limit::LargestPageWithoutTags,
            ),
            ViewSizeBound::NormalisedText => {
                (self.largest_text_normalised, Limit::LargestNormalisedText)
            }
        };
        if self.content_being_scanned == ContentBeingScanned::Required
            && largest.is_some_and(|largest| object_length > largest)
        {
            self.reached_silently(limit);
            return Err(limit);
        }
        Ok(())
    }

    #[must_use]
    pub const fn largest_vba_module(&self) -> Option<u64> {
        self.largest_vba_module
    }

    #[must_use]
    pub const fn deepest_rtf_object_data(&self) -> u64 {
        self.deepest_rtf_object_data
    }

    pub fn reached(&mut self, limit: Limit) {
        self.record(Reached::Alerting(limit));
    }

    pub fn reached_silently(&mut self, limit: Limit) {
        self.record(Reached::Silently(limit));
    }

    pub(crate) fn damaged_in_the_lines_at(&mut self, place: u64) {
        if self.damaged_in_the_lines_at.last() == Some(&place) {
            return;
        }
        if self.lines_have_room_for::<u64>() {
            self.damaged_in_the_lines_at.push(place);
        } else {
            self.reached_silently(Limit::DamagedStructure);
        }
    }

    pub(crate) fn lines_were_scanned_in_a_part(&mut self, lines: LinesRead) {
        if self.lines_have_room_for::<AlreadyRead>() {
            self.already_read
                .push(AlreadyRead::LinesScannedInAPart(lines));
        }
    }

    pub(crate) fn a_part_ends_at_its_delimiter(&mut self, from: u64, to: u64) {
        if self.lines_have_room_for::<AlreadyRead>() {
            self.already_read
                .push(AlreadyRead::APartEndsAtItsDelimiter { from, to });
        }
    }

    pub(crate) fn a_binhex_file_starts_at(&mut self, place: u64) -> bool {
        let has_room = self.lines_have_room_for::<AlreadyRead>();
        if has_room {
            self.already_read
                .push(AlreadyRead::ABinHexFileStartsAt(place));
        }
        has_room
    }

    pub(crate) fn content_starts_at(&mut self, place: u64) {
        self.already_read.push(AlreadyRead::ContentStartsAt(place));
    }

    pub(crate) fn is_the_same_message_as(&mut self, before: OpenedMessage) {
        self.already_read
            .push(AlreadyRead::TheSameMessage { before });
    }

    pub(crate) const fn hands_on_lines(&mut self, lines: Option<LinesRead>) {
        self.lines_handed_on = lines;
    }

    pub const fn take_lines_handed_on(&mut self) -> Option<LinesRead> {
        self.lines_handed_on.take()
    }

    fn lines_have_room_for<Entry>(&mut self) -> bool {
        if self.rooms_for_the_lines.is_empty() {
            let kept_in_the_accounts = self.accounts.as_ref().map(Accounts::memory);
            self.rooms_for_the_lines = [self.reading_beyond_the_reference(), kept_in_the_accounts]
                .into_iter()
                .flatten()
                .map(|memory| Rc::new(RefCell::new(memory.to_read_faster().growing_room())))
                .collect();
        }
        let bytes = u64::try_from(size_of::<Entry>())
            .unwrap_or(u64::MAX)
            .saturating_mul(2);
        self.rooms_for_the_lines.is_empty()
            || self
                .rooms_for_the_lines
                .iter()
                .any(|room| room.borrow_mut().grown_by(bytes))
    }

    pub fn take_already_read(&mut self) -> Vec<AlreadyRead> {
        std::mem::take(&mut self.already_read)
    }

    #[must_use]
    pub const fn opening_it_as(mut self, opening: Option<u64>) -> Self {
        self.opening = opening;
        self
    }

    pub(crate) const fn opening(&self) -> Option<u64> {
        self.opening
    }

    pub fn cut_short_by(&mut self, limit: Limit) {
        self.record(Reached::CuttingShort(limit));
    }

    pub fn reached_beyond_the_reference(&mut self, limit: Limit) {
        let limit = match limit {
            Limit::ScanTime => self.limit_of_extra_content(limit),
            limit => limit,
        };
        self.record(Reached::BeyondTheReference(limit));
    }

    pub fn reached_silently_where_found(&mut self, found_by: FoundBy, limit: Limit) {
        match found_by {
            FoundBy::TheReference => self.reached_silently(limit),
            FoundBy::DebarAlone => self.reached_beyond_the_reference(limit),
        }
    }

    pub fn trust_declined_for(&mut self, limit: Limit) {
        self.record(Reached::DecliningTrust(limit));
    }

    pub(crate) fn has_recorded(&self, limit: Limit) -> bool {
        let is_damage_in_the_lines =
            limit == Limit::DamagedStructure && !self.damaged_in_the_lines_at.is_empty();
        is_damage_in_the_lines
            || self.refusals.iter().any(|reached| match reached {
                Reached::Alerting(recorded)
                | Reached::Silently(recorded)
                | Reached::InTheLinesAt {
                    limit: recorded, ..
                }
                | Reached::CuttingShort(recorded)
                | Reached::BeyondTheReference(recorded) => *recorded == limit,
                Reached::ByTheReferenceAlone(_) | Reached::DecliningTrust(_) => false,
            })
    }

    fn record(&mut self, reached: Reached) {
        if !self.refusals.contains(&reached) {
            self.refusals.push(reached);
        }
    }

    #[must_use]
    pub fn largest_file(&self) -> Option<u64> {
        self.room().largest_file
    }

    #[must_use]
    pub const fn most_files(&self) -> Option<u64> {
        self.most_files
    }

    #[must_use]
    pub const fn deepest_level(&self) -> u32 {
        self.deepest_level
    }

    #[must_use]
    pub fn scan_bytes_left(&self) -> Option<u64> {
        self.room().scan_bytes_left
    }

    #[must_use]
    pub fn files_left(&self) -> Option<u64> {
        self.room().files_left
    }

    #[must_use]
    pub const fn found_inside_another(&self) -> bool {
        self.found_inside_another
    }

    pub fn admit_a_part(&mut self, length: u64) -> Result<(), Limit> {
        if length <= LARGEST_OBJECT_LEFT_UNSCANNED {
            return Ok(());
        }
        self.admit(length)
    }

    pub fn admit_a_view(&mut self, length: u64) -> Result<(), Limit> {
        if length == 0 {
            return Ok(());
        }
        self.admit(length)
    }

    pub fn admit(&mut self, needed: u64) -> Result<(), Limit> {
        self.admit_a_declared_size(Some(needed))
    }

    pub fn admit_what_is_not_there(&mut self, stated: u64) -> Result<(), Limit> {
        let admitted = self.room().admit(stated);
        if let Err(limit) = admitted {
            self.record(match limit {
                Limit::LargestFile | Limit::LargestScan => Reached::ByTheReferenceAlone(limit),
                limit => Reached::Alerting(limit),
            });
        }
        admitted
    }

    pub fn admit_a_declared_size(&mut self, declared: Option<u64>) -> Result<(), Limit> {
        let admitted = self.room().admit_a_declared_size(declared);
        if let Err(limit) = admitted {
            self.record(Reached::Alerting(limit));
        }
        admitted
    }

    pub fn charge_noting_any_refusal(&mut self, needed: u64) {
        match self.admit(needed) {
            Ok(()) | Err(_) => {}
        }
    }

    #[must_use]
    pub(crate) fn length_past_which_every_length_is_refused_alike(&self) -> u64 {
        let room = self.room();
        room.scan_bytes_left
            .or(room.largest_file)
            .unwrap_or(u64::MAX)
    }

    #[must_use]
    pub fn room_to_decode(&self) -> Option<u64> {
        self.room().largest_admitted()
    }

    #[must_use]
    pub(crate) fn most_written_before_admission(&self) -> u64 {
        self.room_to_decode()
            .unwrap_or(u64::MAX)
            .max(LARGEST_OBJECT_LEFT_UNSCANNED)
    }

    #[must_use]
    pub fn residence_of(&self, bytes: u64) -> Residence {
        if bytes <= self.room_to_produce() {
            Residence::Held
        } else {
            Residence::MadeAgain
        }
    }

    #[must_use]
    pub(crate) fn charge_what_can_be_made_again(
        &self,
        bytes: u64,
        left_free_beside: u64,
    ) -> Option<ChargedRoom> {
        match self.residence_of(bytes.saturating_add(left_free_beside)) {
            Residence::Held => self.charge(bytes),
            Residence::MadeAgain => None,
        }
    }

    pub(crate) fn charge_or_name_the_limit(&mut self, bytes: u64) -> Result<ChargedRoom, Limit> {
        self.charge(bytes).ok_or_else(|| {
            let limit = Limit::MostProducedBytesHeld;
            self.reached_silently(limit);
            limit
        })
    }

    fn room_to_produce(&self) -> u64 {
        self.room_free_now()
            .saturating_add(self.store.map_or(0, ByteStore::memory_it_can_give_back))
    }

    fn room_free_now(&self) -> u64 {
        self.room_to_produce
            .saturating_sub(self.produced_bytes_held.bytes())
    }

    fn room_made_for(&self, bytes: u64) -> bool {
        let free = self.room_free_now();
        if bytes > free
            && let Some(store) = self.store
        {
            store.give_back_memory(bytes.saturating_sub(free));
        }
        bytes <= self.room_free_now()
    }

    fn charge(&self, bytes: u64) -> Option<ChargedRoom> {
        self.room_made_for(bytes)
            .then(|| ChargedRoom::charged_to(&self.produced_bytes_held, bytes))
    }

    pub(crate) fn history(&self, length: usize) -> Result<DecoderHistory, Limit> {
        self.decoder_memory().history(length)
    }

    pub(crate) fn decoder_memory_charged(&self, bytes: u64) -> Result<HistoryCharged, Limit> {
        self.decoder_memory().charged(bytes)
    }

    pub(crate) fn decoder_memory(&self) -> DecoderMemory {
        DecoderMemory::within(
            self.decoder_history_held.clone(),
            self.largest_decoder_history,
        )
    }

    pub(crate) fn count_history(&self, history: &mut DecoderHistory) -> Result<(), Limit> {
        history.counted_within(&self.decoder_history_held, self.largest_decoder_history)
    }

    pub(crate) const fn regenerated_reading(&self) -> &BoundedMemory {
        &self.regenerated_reading
    }

    pub(crate) fn made_again_where_extra_content_did_not_fit<T>(
        &self,
        refused: ModuleError,
        made_from_places_kept_in: impl FnOnce(&BoundedMemory) -> Result<Option<T>, ModuleError>,
    ) -> Result<T, ModuleError> {
        let memory = match (self.content_being_scanned(), &refused) {
            (
                ContentBeingScanned::Extra,
                ModuleError::Store(StoreError::Refused(Limit::ExtraSize)),
            ) => self.reading_beyond_the_reference.as_ref(),
            _ => None,
        };
        let Some(memory) = memory else {
            return Err(refused);
        };
        let Some(made) = made_from_places_kept_in(memory)? else {
            return Err(refused);
        };
        memory.a_refusal_is_answered();
        Ok(made)
    }

    pub fn regenerated_reading_charged(
        &mut self,
        most_reading_state_bytes: u64,
    ) -> Option<ReadingCharged> {
        let charged = ReadingCharged::within(&self.regenerated_reading, most_reading_state_bytes);
        if charged.is_none() {
            self.reached_silently(Limit::RegeneratedReadingMemory);
        }
        charged
    }

    pub fn hold(&self, bytes: Vec<u8>) -> Result<HeldBytes, Vec<u8>> {
        if !self.room_made_for(ObjectBytes::length(bytes.as_slice())) {
            return Err(bytes);
        }
        Ok(HeldBytes::charged_to(&self.produced_bytes_held, bytes))
    }

    pub fn hold_pieces(&self, pieces: Pieces) -> Result<HeldPieces, Pieces> {
        if !self.room_made_for(pieces.capacity()) {
            return Err(pieces);
        }
        Ok(HeldPieces::charged_to(&self.produced_bytes_held, pieces))
    }

    #[must_use]
    pub const fn facts_wanted(&self) -> bool {
        self.facts_wanted
    }

    #[must_use]
    pub const fn records_wanted(&self) -> bool {
        self.records_wanted
    }

    #[must_use]
    pub const fn current_kind(&self) -> ObjectKind {
        self.current_kind
    }

    #[must_use]
    pub const fn text_normalised_in_pieces_of(&self) -> Option<u64> {
        self.text_normalised_in_pieces_of
    }

    #[must_use]
    pub fn work(&self) -> WorkMeter {
        self.work.clone()
    }

    #[must_use]
    pub const fn last_part(&self) -> Option<PartOutcome> {
        self.last_part
    }

    pub fn hold_scan_room(&mut self, bytes: u64) {
        match self.live_room {
            Some(live) => live.hold(bytes),
            None => self.held_without_a_live_room = bytes,
        }
    }

    pub fn keep_beyond_a_handed_on_part(&mut self, bytes: u64) {
        match self.live_room {
            Some(live) => live.keep_beyond_a_handed_on_part(bytes),
            None => self.kept_beyond_without_a_live_room = bytes,
        }
    }

    #[must_use]
    pub fn room_to_hold(&self) -> Option<u64> {
        match self.live_room {
            Some(live) => live.room_to_hold(),
            None => self.room.scan_bytes_left.map(|left| {
                left.saturating_add(LARGEST_WRITE_PAST_A_LIMIT)
                    .saturating_sub(self.held_without_a_live_room)
                    .saturating_sub(self.kept_beyond_without_a_live_room)
            }),
        }
    }

    pub fn set_aside_for_later_views(&self, units: u64) {
        if let Some(live) = self.live_room {
            live.set_aside_for_later_views(units);
        }
    }

    pub fn take_up_what_was_set_aside(&self) {
        if let Some(live) = self.live_room {
            live.take_up_what_was_set_aside();
        }
    }

    fn room(&self) -> Room {
        let room = self.live_room.map_or(self.room, ScanRoom::room);
        Room {
            scan_time_spent: room.scan_time_spent || self.work.ran_out(),
            ..room
        }
    }

    fn name_the_memory_that_refused(&mut self) {
        let Some(of_extra_content) = self.reading_beyond_the_reference().cloned() else {
            return;
        };
        let of_extra_content = of_extra_content.counts();
        if of_extra_content.refused_ever() && !self.regenerated_reading.counts().refused_ever() {
            for reached in std::mem::take(&mut self.refusals) {
                self.record(reached.told_of(Limit::RegeneratedReadingMemory, Limit::ExtraSize));
            }
        }
        if of_extra_content.take_any_refusal_unanswered() && !self.has_recorded(Limit::ExtraSize) {
            self.reached_beyond_the_reference(Limit::ExtraSize);
        }
    }

    #[must_use]
    pub fn into_refusals(mut self) -> Vec<Reached> {
        self.name_the_memory_that_refused();
        let damaged = self
            .damaged_in_the_lines_at
            .into_iter()
            .map(|place| Reached::InTheLinesAt {
                limit: Limit::DamagedStructure,
                place,
            });
        damaged.chain(self.refusals).collect()
    }
}
