use std::ops::Range;
use std::rc::Rc;

use debar_formats::{
    Accounts, BoundedMemory, ChargedRoom, ExecutableFacts, LeftOutOfAFind, Object, ObjectOrigin,
    ObjectWindow, PlacesOnceDecoded, ReadAs, Regenerable, ReleasedLater, TablesRead,
    ToldByItsListing, ViewOf,
};
use debar_image::{ObjectKind, SignatureProgramId};
use debar_matching::{DigestNeed, ObjectDigests, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::account_of_an_object::AccountOfAnObject;
use crate::carried_bytes::{BytesPartsCarry, EmbeddedObjectFound, OwnBytesSearch};
use crate::evidence::Evidence;
use crate::noted_by_offset::NotedByOffset;
use crate::object_bytes::{ObjectBytes, digests_of};
use crate::opened_stretches::OpenedInPlace;
use crate::program_runs::{BlocksRead, GlobalsOfPrograms};
use crate::readings_of_other_parts::ReadingId;
use crate::report::{LayerId, Verdict};
use crate::sightings::{Sight, Sighting};
use crate::texts_read::{TextId, Within};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Embedding {
    FragmentOfAMemberAPartScanned,
    InBytesAPartWasScannedFrom,
    MemberToldOfByItsListing(ToldByItsListing),
    ObjectOfItsOwn,
    TheObjectAsAnotherFormat,
    WhatStandsBehindAnEnd,
}

impl Embedding {
    pub(crate) const fn was_found_by_marks_inside_another(self) -> bool {
        match self {
            Self::FragmentOfAMemberAPartScanned
            | Self::InBytesAPartWasScannedFrom
            | Self::MemberToldOfByItsListing(_)
            | Self::ObjectOfItsOwn => true,
            Self::TheObjectAsAnotherFormat | Self::WhatStandsBehindAnEnd => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    TopLevel,
    Part,
    RawDataOfItsParent,
    OwnBytesOnly,
    PartAnotherOpensAs(ObjectKind),
    NormalisedPart,
    View(ViewOf),
    MatchedAlone,
    Embedded(Embedding),
    Retyped,
    ReadAgain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FoundThrough {
    PatternsAlone,
    ALogicalSignature,
    AnythingElse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LayerOfAFind {
    TheCurrent,
    TheOneAround,
}

impl LayerOfAFind {
    pub(crate) const fn levels_up(self) -> usize {
        match self {
            Self::TheCurrent => 0,
            Self::TheOneAround => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FoundByItsBeginning {
    AsNothingElse,
    PerhapsAsAnotherKind,
}

impl Arrival {
    const fn taken_up(self) -> SetupWork {
        match self {
            Self::View(_) | Self::MatchedAlone => SetupWork::ViewTakenUp,
            Self::TopLevel
            | Self::Part
            | Self::RawDataOfItsParent
            | Self::OwnBytesOnly
            | Self::PartAnotherOpensAs(_)
            | Self::NormalisedPart
            | Self::Embedded(_)
            | Self::ReadAgain
            | Self::Retyped => SetupWork::ObjectTakenUp,
        }
    }

    const fn gives_the_layer_bytes_of_its_own(self) -> bool {
        match self {
            Self::Part
            | Self::RawDataOfItsParent
            | Self::PartAnotherOpensAs(_)
            | Self::OwnBytesOnly
            | Self::NormalisedPart
            | Self::View(_)
            | Self::MatchedAlone => true,
            Self::TopLevel | Self::Embedded(_) | Self::Retyped | Self::ReadAgain => false,
        }
    }

    const fn holds_text_made_from_a_layer(self) -> bool {
        matches!(self, Self::View(_) | Self::NormalisedPart)
    }

    const fn is_held_by_the_layer_it_was_taken_from(self) -> bool {
        !matches!(
            self,
            Self::View(ViewOf::TheObject | ViewOf::TheObjectMatchedInIt)
                | Self::NormalisedPart
                | Self::ReadAgain
        )
    }

    pub(crate) const fn brings_bytes_no_other_layer_searches(self) -> bool {
        match self {
            Self::TopLevel
            | Self::Part
            | Self::RawDataOfItsParent
            | Self::PartAnotherOpensAs(_)
            | Self::Retyped => true,
            Self::Embedded(_)
            | Self::OwnBytesOnly
            | Self::View(_)
            | Self::MatchedAlone
            | Self::NormalisedPart
            | Self::ReadAgain => false,
        }
    }

    pub(crate) const fn is_an_object_of_its_own(self) -> bool {
        !matches!(self, Self::RawDataOfItsParent)
    }

    const fn layer_a_find_is_made_in(self, found: FoundThrough) -> LayerOfAFind {
        match (self, found) {
            (
                Self::View(ViewOf::TheObjectMatchedInIt),
                FoundThrough::PatternsAlone | FoundThrough::ALogicalSignature,
            )
            | (Self::MatchedAlone, FoundThrough::PatternsAlone) => LayerOfAFind::TheOneAround,
            _ => LayerOfAFind::TheCurrent,
        }
    }

    pub(crate) const fn has_its_hashes_looked_up(self) -> bool {
        !matches!(self, Self::MatchedAlone)
    }

    const fn runs_its_owners_programs(self) -> bool {
        matches!(self, Self::View(_) | Self::MatchedAlone)
    }

    pub(crate) const fn brings_data_alone(self) -> bool {
        matches!(
            self,
            Self::Embedded(Embedding::MemberToldOfByItsListing(ToldByItsListing {
                read_as: ReadAs::DataAlone { .. },
                ..
            }))
        )
    }

    pub(crate) const fn listing(self) -> Option<ToldByItsListing> {
        match self {
            Self::Embedded(Embedding::MemberToldOfByItsListing(told)) => Some(told),
            Self::TopLevel
            | Self::Part
            | Self::RawDataOfItsParent
            | Self::OwnBytesOnly
            | Self::PartAnotherOpensAs(_)
            | Self::NormalisedPart
            | Self::View(_)
            | Self::MatchedAlone
            | Self::Embedded(_)
            | Self::ReadAgain
            | Self::Retyped => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Naming {
    NothingYet,
    SomethingLeftOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnBytesPass {
    NotRun,
    NotRunForThisKind,
    Finished,
}

impl OwnBytesPass {
    pub(crate) const fn is_over(self) -> bool {
        match self {
            Self::NotRun => false,
            Self::NotRunForThisKind | Self::Finished => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LedTo {
    Nothing,
    Something,
}

pub(crate) type StartOfAMember = u64;
pub(crate) type MemberLeftOut = (StartOfAMember, LeftOutOfAFind);

pub(crate) struct Layer<'o> {
    pub(crate) id: LayerId,
    pub(crate) parent: Option<LayerId>,
    pub(crate) depth: u32,
    pub(crate) arrival: Arrival,
    pub(crate) origin: ObjectOrigin,
    pub(crate) kind: Option<ObjectKind>,
    pub(crate) hooks_reached_as: Option<ObjectKind>,
    pub(crate) opened_at_a_mark_as: Vec<ObjectKind>,
    pub(crate) laid_out_as: Vec<ObjectKind>,
    pub(crate) tables_read: TablesRead,
    pub(crate) programs_waiting_at_its_hook_points: Vec<SignatureProgramId>,
    pub(crate) bytes: Object<'o>,
    pub(crate) evidence: Evidence,
    pub(crate) trusted: bool,
    pub(crate) trusted_by_its_signature: bool,
    pub(crate) own_bytes_pass: OwnBytesPass,
    pub(crate) do_not_cache: bool,
    pub(crate) its_last_pass_led_to: LedTo,
    pub(crate) digests: ObjectDigests,
    pub(crate) digests_paid_beyond_the_reference: ObjectDigests,
    pub(crate) section_bytes_hashed: u64,
    pub(crate) picture_fingerprint: Option<u64>,
    pub(crate) own_bytes_search: Option<OwnBytesSearch>,
    pub(crate) bytes_its_parts_carry: BytesPartsCarry,
    pub(crate) objects_its_search_found: Vec<EmbeddedObjectFound>,
    pub(crate) installers_its_search_answers_for: NotedByOffset<()>,
    pub(crate) holds_the_mark_ending_archives: Option<bool>,
    pub(crate) windows_of_parts_waiting: NotedByOffset<u64>,
    pub(crate) members_left_out: Vec<MemberLeftOut>,
    pub(crate) members_scanned_where_they_start: Vec<StartOfAMember>,
    pub(crate) fragments_of_what_its_parts_scanned: NotedByOffset<()>,
    pub(crate) found_by_its_beginning: FoundByItsBeginning,
    pub(crate) account: Option<AccountOfAnObject>,
    pub(crate) account_of_every_run: Option<Accounts>,
    pub(crate) naming: Naming,
    pub(crate) broken_unless_opened_as: Option<BrokenUnlessOpenedAs>,
    pub(crate) reading_of_other_parts: Option<ReadingId>,
    pub(crate) within: Within,
    pub(crate) places_once_decoded: Option<PlacesOnceDecoded>,
    place: Option<Rc<PlaceInTheTree>>,
    pub(crate) program_executable: ProgramExecutable,
    pub(crate) blocks_programs_read: Option<Rc<BlocksRead>>,
    pub(crate) globals_of_programs: GlobalsOfPrograms,
    pub(crate) work_at_its_document_points: WorkAtDocumentPoints,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkAtDocumentPoints {
    MayBeDone,
    NoProgramWaitingCanDoAny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BrokenUnlessOpenedAs {
    pub(crate) kind: ObjectKind,
    pub(crate) at: u64,
}

pub(crate) struct PlaceInTheTree {
    parent: LayerId,
    pub(crate) parent_depth: u32,
    nearest_object: LayerId,
    origin: ObjectOrigin,
    kinds_above: Vec<ObjectKind>,
    reading_of_other_parts: Option<ReadingId>,
    within: Within,
}

impl PlaceInTheTree {
    pub(crate) const fn parent(&self) -> LayerId {
        self.parent
    }
}

#[derive(Clone)]
pub(crate) enum ProgramExecutable {
    NotRead,
    Read(Option<Rc<ExecutableFacts>>),
}

#[derive(Clone, Default)]
pub(crate) struct Begins {
    pub(crate) tables_read: TablesRead,
    pub(crate) reading_of_other_parts: Option<ReadingId>,
    pub(crate) text: Option<TextId>,
    pub(crate) origin: Option<ObjectOrigin>,
}

impl Begins {
    pub(crate) fn with_its_tables_alone(self) -> Self {
        Self {
            tables_read: self.tables_read,
            ..Self::default()
        }
    }
}

pub(crate) struct FoundChild<'o> {
    pub(crate) arrival: Arrival,
    pub(crate) kind: Option<ObjectKind>,
    pub(crate) bytes: Object<'o>,
    pub(crate) held: Option<ChargedRoom>,
    pub(crate) begins: Begins,
}

impl<'o> FoundChild<'o> {
    pub(crate) fn embedded(
        embedding: Embedding,
        kind: ObjectKind,
        opened: OpenedInPlace<'o>,
    ) -> Self {
        Self {
            arrival: Arrival::Embedded(embedding),
            kind: Some(kind),
            bytes: opened.into_bytes(),
            held: None,
            begins: Begins {
                origin: (kind == ObjectKind::WindowsExecutable)
                    .then_some(ObjectOrigin::FoundInsideAnother),
                ..Begins::default()
            },
        }
    }
}

impl<'o> Layer<'o> {
    fn new(id: LayerId, parent: Option<&Self>, arrival: Arrival, bytes: Object<'o>) -> Self {
        Self {
            id,
            parent: parent.map(Self::object_its_children_lie_in),
            depth: parent.map_or(0, |parent| parent.depth.saturating_add(1)),
            arrival,
            origin: parent.map_or(ObjectOrigin::AsGiven, |parent| parent.origin),
            kind: None,
            hooks_reached_as: None,
            opened_at_a_mark_as: Vec::new(),
            laid_out_as: Vec::new(),
            tables_read: TablesRead::default(),
            programs_waiting_at_its_hook_points: Vec::new(),
            bytes,
            evidence: Evidence::default(),
            trusted: false,
            trusted_by_its_signature: false,
            own_bytes_pass: OwnBytesPass::NotRun,
            do_not_cache: false,
            its_last_pass_led_to: LedTo::Something,
            digests: ObjectDigests::default(),
            digests_paid_beyond_the_reference: ObjectDigests::default(),
            section_bytes_hashed: 0,
            picture_fingerprint: None,
            own_bytes_search: None,
            bytes_its_parts_carry: BytesPartsCarry::default(),
            objects_its_search_found: Vec::new(),
            installers_its_search_answers_for: NotedByOffset::default(),
            holds_the_mark_ending_archives: None,
            windows_of_parts_waiting: NotedByOffset::default(),
            members_left_out: Vec::new(),
            members_scanned_where_they_start: Vec::new(),
            fragments_of_what_its_parts_scanned: NotedByOffset::default(),
            found_by_its_beginning: FoundByItsBeginning::AsNothingElse,
            account: None,
            account_of_every_run: None,
            naming: Naming::NothingYet,
            broken_unless_opened_as: None,
            reading_of_other_parts: parent.and_then(|parent| parent.reading_of_other_parts),
            within: parent.map_or(Within::Nothing, |parent| match arrival {
                Arrival::Retyped => parent.within,
                Arrival::TopLevel
                | Arrival::Part
                | Arrival::RawDataOfItsParent
                | Arrival::OwnBytesOnly
                | Arrival::PartAnotherOpensAs(_)
                | Arrival::NormalisedPart
                | Arrival::View(_)
                | Arrival::ReadAgain
                | Arrival::MatchedAlone
                | Arrival::Embedded(_) => parent.within.of_a_part(),
            }),
            places_once_decoded: None,
            place: None,
            program_executable: ProgramExecutable::NotRead,
            blocks_programs_read: None,
            globals_of_programs: GlobalsOfPrograms::default(),
            work_at_its_document_points: WorkAtDocumentPoints::MayBeDone,
        }
    }

    fn object_its_children_lie_in(&self) -> LayerId {
        self.parent
            .filter(|_| matches!(self.arrival, Arrival::ReadAgain))
            .unwrap_or(self.id)
    }

    pub(crate) fn verdict(&self) -> Verdict {
        if self.trusted {
            Verdict::Trusted
        } else {
            self.evidence.verdict()
        }
    }

    pub(crate) fn digests(&mut self, need: DigestNeed) -> Result<ObjectDigests, InputError> {
        let missing = self.digests.missing_from(need);
        if !missing.is_empty() {
            self.digests =
                self.digests
                    .joined_with(digests_of(&self.bytes, missing, self.bytes.work())?);
        }
        Ok(self.digests)
    }

    pub(crate) fn a_part_waits_in(&mut self, windows: &[ObjectWindow], memory: &BoundedMemory) {
        let mut stretch: Option<Range<u64>> = None;
        for window in windows {
            let window_ends = window.end();
            let starts_at = stretch
                .filter(|before| before.end == window.offset)
                .map_or(window.offset, |before| before.start);
            stretch = Some(starts_at..window_ends);
            self.windows_of_parts_waiting
                .note(starts_at, window_ends, memory);
        }
    }

    pub(crate) fn objects_its_search_opened_as(&self, kind: ObjectKind) -> Vec<u64> {
        let mut opened_at: Vec<u64> = self
            .objects_its_search_found
            .iter()
            .filter(|found| found.scanned_as == kind)
            .map(|found| found.starts_at)
            .collect();
        opened_at.sort_unstable();
        opened_at
    }

    pub(crate) fn its_search_opened_any_as(&self, kind: ObjectKind) -> bool {
        self.objects_its_search_found
            .iter()
            .any(|found| found.scanned_as == kind)
    }

    pub(crate) fn members_left_out_by_name_at(&self) -> Vec<u64> {
        let mut left_out_at: Vec<u64> = self
            .members_left_out
            .iter()
            .filter(|(_, left_out)| matches!(left_out, LeftOutOfAFind::NamedBy(_)))
            .map(|(starts_at, _)| *starts_at)
            .collect();
        left_out_at.sort_unstable();
        left_out_at
    }

    pub(crate) fn the_part_waiting_around(&self, sought: &Range<u64>) -> Option<Range<u64>> {
        self.windows_of_parts_waiting
            .last_noted_up_to(sought.start)
            .filter(|(_, ends_at)| sought.end <= **ends_at)
            .map(|(starts_at, ends_at)| starts_at..*ends_at)
    }

    fn trust(&mut self) {
        self.trusted = true;
        self.evidence.clear();
    }
}

pub(crate) struct Layers<'o> {
    top_level: Layer<'o>,
    nested: Vec<Layer<'o>>,
    pushed: u64,
    popped_producers: Vec<ReleasedLater<'o>>,
}

impl<'o> Layers<'o> {
    pub(crate) fn each(&self) -> impl Iterator<Item = &Layer<'o>> {
        std::iter::once(&self.top_level).chain(&self.nested)
    }

    pub(crate) fn with_top_level(bytes: &'o dyn ObjectBytes, work: WorkMeter) -> Self {
        work.charge_setup(Arrival::TopLevel.taken_up());
        Self {
            top_level: Layer::new(
                LayerId(0),
                None,
                Arrival::TopLevel,
                Object::of_the_scanned_file(bytes, work),
            ),
            nested: Vec::new(),
            pushed: 0,
            popped_producers: Vec::new(),
        }
    }

    pub(crate) fn top_level(&self) -> &Layer<'o> {
        &self.top_level
    }

    pub(crate) fn current(&self) -> &Layer<'o> {
        self.nested.last().unwrap_or(&self.top_level)
    }

    pub(crate) fn current_mut(&mut self) -> &mut Layer<'o> {
        self.nested.last_mut().unwrap_or(&mut self.top_level)
    }

    pub(crate) fn push(&mut self, arrival: Arrival, bytes: Object<'o>, work: &WorkMeter) {
        self.pushed = self.pushed.saturating_add(1);
        let child = Layer::new(LayerId(self.pushed), Some(self.current()), arrival, bytes);
        self.take_up(child, work);
    }

    pub(crate) fn push_in_its_place(
        &mut self,
        arrival: Arrival,
        bytes: Object<'o>,
        place: Rc<PlaceInTheTree>,
        work: &WorkMeter,
    ) {
        self.pushed = self.pushed.saturating_add(1);
        let mut child = Layer::new(LayerId(self.pushed), None, arrival, bytes);
        child.parent = Some(place.parent);
        child.depth = if matches!(arrival, Arrival::ReadAgain) {
            place.parent_depth
        } else {
            place.parent_depth.saturating_add(1)
        };
        child.reading_of_other_parts = place.reading_of_other_parts;
        child.within = place.within;
        child.origin = place.origin;
        child.place = Some(place);
        self.take_up(child, work);
    }

    fn take_up(&mut self, child: Layer<'o>, work: &WorkMeter) {
        work.charge_setup(child.arrival.taken_up());
        self.nested.push(child);
    }

    pub(crate) fn push_read_again(&mut self, bytes: Object<'o>, work: &WorkMeter) {
        let depth = self.current().depth;
        self.push(Arrival::ReadAgain, bytes, work);
        self.current_mut().depth = depth;
    }

    pub(crate) fn pop(&mut self) -> Option<Layer<'o>> {
        let popped = self.nested.pop()?;
        if !popped.trusted {
            self.current_mut().evidence.merge(popped.evidence);
        }
        if popped.arrival.gives_the_layer_bytes_of_its_own() {
            popped.bytes.release_reading_state();
            self.keep_to_release_later(&popped.bytes);
        }
        Some(popped)
    }

    fn keep_to_release_later(&mut self, bytes: &Object<'o>) {
        let Some(producer) = bytes.released_later() else {
            return;
        };
        if self.popped_producers.len() == self.popped_producers.capacity() {
            self.popped_producers.retain(ReleasedLater::is_still_held);
        }
        self.popped_producers.push(producer);
    }

    pub(crate) fn release_every_popped_reading_state(&self) {
        for popped in &self.popped_producers {
            popped.release_if_still_held();
        }
    }

    pub(crate) fn current_is_a_fragment(&self) -> bool {
        self.current().arrival == Arrival::Embedded(Embedding::FragmentOfAMemberAPartScanned)
    }

    pub(crate) fn current_lies_in_bytes_a_part_was_scanned_from(&self) -> bool {
        self.current().arrival == Arrival::Embedded(Embedding::InBytesAPartWasScannedFrom)
    }

    pub(crate) fn place_of_a_child(&self, origin: Option<ObjectOrigin>) -> PlaceInTheTree {
        let current = self.current();
        let chain = self.chain();
        PlaceInTheTree {
            parent: current.object_its_children_lie_in(),
            parent_depth: current.depth,
            nearest_object: self.nearest_object(),
            origin: origin.unwrap_or(current.origin),
            kinds_above: chain.kinds_holding_each_other_up().collect(),
            reading_of_other_parts: current.reading_of_other_parts,
            within: current.within.of_a_part(),
        }
    }

    pub(crate) fn layer_a_find_is_made_in(&self, found: FoundThrough) -> LayerOfAFind {
        self.current().arrival.layer_a_find_is_made_in(found)
    }

    pub(crate) fn layer_of_a_find(&mut self, made_in: LayerOfAFind) -> &mut Layer<'o> {
        let position = self
            .nested
            .len()
            .checked_sub(made_in.levels_up().saturating_add(1));
        match position.and_then(|position| self.nested.get_mut(position)) {
            Some(layer) => layer,
            None => &mut self.top_level,
        }
    }

    pub(crate) fn nearest_object(&self) -> LayerId {
        let (nearest, _) = self.nearest_object_and_its_parent();
        nearest
    }

    pub(crate) fn sighting_from(&self, levels_up: usize, sight: Sight) -> Sighting {
        let kept = self.nested.len().saturating_sub(levels_up);
        let chain = Chain {
            top_level: &self.top_level,
            nested: self.nested.get(..kept).unwrap_or(&[]),
        };
        let here = chain.nested.last().unwrap_or(&self.top_level);
        let (object, parent) = chain.nearest_object_and_its_parent();
        let mut kinds = chain.object_kinds_up();
        let within = kinds.next().unwrap_or(ObjectKind::Untyped);
        Sighting {
            object,
            parent,
            depth: here.depth,
            ancestors: kinds.collect(),
            within,
            kind: here.kind.unwrap_or(ObjectKind::Untyped),
            sight,
        }
    }

    pub(crate) fn nearest_object_and_its_parent(&self) -> (LayerId, Option<LayerId>) {
        self.chain().nearest_object_and_its_parent()
    }

    pub(crate) fn ancestor_kinds(&self) -> Vec<ObjectKind> {
        self.chain().kinds_holding_each_other_up().skip(1).collect()
    }

    pub(crate) fn kinds_around_a_part(&self) -> Vec<ObjectKind> {
        self.chain().kinds_holding_each_other_up().collect()
    }

    pub(crate) fn kind_the_current_was_taken_from(&self) -> Option<ObjectKind> {
        self.chain().kinds_holding_each_other_up().nth(1)
    }

    pub(crate) fn each_from_the_current_up(&mut self) -> impl Iterator<Item = &mut Layer<'o>> {
        let placed_at = self.chain().placed_at();
        let top_level = placed_at.is_none().then_some(&mut self.top_level);
        self.nested
            .get_mut(placed_at.unwrap_or(0)..)
            .unwrap_or_default()
            .iter_mut()
            .rev()
            .chain(top_level)
    }

    fn chain(&self) -> Chain<'_, 'o> {
        Chain {
            top_level: &self.top_level,
            nested: &self.nested,
        }
    }

    pub(crate) fn leave_waiting_at_a_hook_point(&mut self, program: SignatureProgramId) {
        if let Some(owner) = self
            .each_from_the_current_up()
            .find(|layer| !layer.arrival.runs_its_owners_programs())
            && !owner.programs_waiting_at_its_hook_points.contains(&program)
        {
            owner.programs_waiting_at_its_hook_points.push(program);
            owner.work_at_its_document_points = WorkAtDocumentPoints::MayBeDone;
        }
    }

    pub(crate) fn trust_the_current_by_its_signature(&mut self) {
        let current = self.current_mut();
        current.trust();
        current.trusted_by_its_signature = true;
    }

    pub(crate) fn trust_each_from_the_current_up_to(&mut self, highest: LayerId) {
        for layer in self.each_from_the_current_up() {
            layer.trust();
            if layer.id == highest {
                break;
            }
        }
    }

    pub(crate) fn mark_each_from_the_current_up_not_to_be_cached(&mut self) {
        for layer in self.each_from_the_current_up() {
            layer.do_not_cache = true;
        }
    }
}

struct Chain<'a, 'o> {
    top_level: &'a Layer<'o>,
    nested: &'a [Layer<'o>],
}

impl<'a, 'o> Chain<'a, 'o> {
    fn nearest_object_and_its_parent(&self) -> (LayerId, Option<LayerId>) {
        let above = self.place().map(|place| place.nearest_object);
        let mut objects = self.objects_up().map(|layer| layer.id).chain(above);
        let nearest = objects.next().unwrap_or(self.top_level.id);
        (nearest, objects.next())
    }

    fn object_kinds_up(&self) -> impl Iterator<Item = ObjectKind> + use<'a, 'o> {
        self.kinds_up_of(self.objects_up())
    }

    fn kinds_holding_each_other_up(&self) -> impl Iterator<Item = ObjectKind> + use<'a, 'o> {
        self.kinds_up_of(
            self.layers_up()
                .filter(|layer| layer.arrival.is_held_by_the_layer_it_was_taken_from()),
        )
    }

    fn kinds_up_of<L>(&self, layers: L) -> impl Iterator<Item = ObjectKind> + use<'a, 'o, L>
    where
        L: Iterator<Item = &'a Layer<'o>>,
    {
        let above = self
            .place()
            .into_iter()
            .flat_map(|place| place.kinds_above.iter().copied());
        layers
            .map(|layer| layer.kind.unwrap_or(ObjectKind::Untyped))
            .chain(above)
    }

    fn objects_up(&self) -> impl Iterator<Item = &'a Layer<'o>> + use<'a, 'o> {
        self.layers_up().filter(|layer| {
            !layer.arrival.holds_text_made_from_a_layer() && layer.arrival != Arrival::ReadAgain
        })
    }

    fn layers_up(&self) -> impl Iterator<Item = &'a Layer<'o>> + use<'a, 'o> {
        let placed_at = self.placed_at();
        let top_level = placed_at.is_none().then_some(self.top_level);
        self.nested
            .get(placed_at.unwrap_or(0)..)
            .unwrap_or_default()
            .iter()
            .rev()
            .chain(top_level)
    }

    fn placed_at(&self) -> Option<usize> {
        self.nested.iter().rposition(|layer| layer.place.is_some())
    }

    fn place(&self) -> Option<&'a PlaceInTheTree> {
        self.placed_at()
            .and_then(|at| self.nested.get(at))
            .and_then(|layer| layer.place.as_deref())
    }
}
