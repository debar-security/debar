use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use debar_image::{FoundBy, Image, ObjectKind, OffsetAction, OffsetsRecorded, SignatureGroup};

use crate::pattern_scan::{PatternScanError, PatternSettings, Recording, TypeFound};

const FEWEST_HELD_BEFORE_SETTLING: usize = 256;

pub(crate) struct TypesFound {
    host: ObjectKind,
    most_files: Option<u64>,
    most_held: usize,
    held_bound_reached: bool,
    left_out: bool,
    beyond_the_reference: HeldBeyondTheReference,
    kinds: Vec<FoundOfOneKind>,
    awaiting_earlier_starts: BTreeMap<PlaceInOrder, AwaitingEarlierStarts>,
    recorded_in_the_host: Option<RecordedInTheHost>,
    may_be_taken: BTreeMap<Place, (ObjectKind, u64)>,
    past_the_count: BTreeMap<Place, (ObjectKind, u64)>,
    furthest_of_several: BTreeSet<Place>,
    recognition_groups: RecognitionGroups,
    furthest_offset: u64,
    settled_below: u64,
    settled_finds_changed: bool,
    settle_when_more_than: usize,
    arrivals: u64,
    #[cfg(test)]
    held_finds_visited: u64,
    #[cfg(test)]
    refused: u64,
}

pub type AdmitsBeyondTheReference<'a> = dyn FnMut(ObjectKind, u64) -> bool + 'a;

#[derive(Debug, Clone, Copy)]
pub(crate) struct MarkFound {
    pub group: SignatureGroup,
    pub signature: u32,
    pub kind: ObjectKind,
    pub no_later_mark_starts_before: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PlaceInOrder {
    start: u64,
    signature: u32,
    arrival: u64,
}

struct AwaitingEarlierStarts {
    kind: ObjectKind,
    starts: MarkStarts,
    recognised: Place,
    most_recorded: usize,
}

#[derive(Debug, Clone)]
pub(crate) enum MarkStarts {
    OnePart(u64),
    EachHeld {
        starts: Vec<u64>,
        recognised_at: u64,
    },
}

impl MarkStarts {
    const fn recognised_at(&self) -> u64 {
        match self {
            Self::OnePart(offset) => *offset,
            Self::EachHeld { recognised_at, .. } => *recognised_at,
        }
    }

    fn starts(&self) -> &[u64] {
        match self {
            Self::OnePart(offset) => std::slice::from_ref(offset),
            Self::EachHeld { starts, .. } => starts,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TypeFindsHeld {
    pub bound_reached: bool,
    pub left_out: bool,
    pub extra_files_reached: bool,
}

struct HeldBeyondTheReference {
    finds: BTreeMap<Place, ObjectKind>,
    most: usize,
    extra_files_reached: bool,
}

impl HeldBeyondTheReference {
    fn hold(&mut self, place: Place, kind: ObjectKind) {
        if self.finds.len() >= self.most {
            self.extra_files_reached = true;
            return;
        }
        self.finds.insert(place, kind);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecognitionGroups {
    NotYetRead,
    Read {
        recognition: Option<SignatureGroup>,
        beyond_the_reference: Option<SignatureGroup>,
    },
}

impl RecognitionGroups {
    fn read_from(image: &Image<'_>) -> Result<Self, PatternScanError> {
        let typing = image.object_kinds()?.map(|kinds| kinds.typing_rules());
        Ok(Self::Read {
            recognition: typing.and_then(|typing| typing.recognition_group),
            beyond_the_reference: typing.and_then(|typing| typing.recognition_beyond_the_reference),
        })
    }
}

#[derive(Clone, Copy)]
struct RecordedInTheHost {
    count: NonZeroUsize,
    highest: u64,
}

struct FoundOfOneKind {
    first: Place,
    last: Place,
    finds: KindFinds,
}

#[derive(Clone, Copy)]
enum KindFinds {
    BeyondTheReference {
        kind: ObjectKind,
        taken_from: u64,
    },
    NotActedOnAtAnOffset {
        kind: ObjectKind,
    },
    ActedOnAtAnOffset {
        kind: ObjectKind,
        most_recorded: usize,
    },
}

impl KindFinds {
    const fn kind(self) -> ObjectKind {
        match self {
            Self::BeyondTheReference { kind, .. }
            | Self::NotActedOnAtAnOffset { kind }
            | Self::ActedOnAtAnOffset { kind, .. } => kind,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    offset: u64,
    order: u64,
}

impl Place {
    const fn first_at(offset: u64) -> Self {
        Self { offset, order: 0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stretch {
    EndsAt(Place),
    Open,
}

impl TypesFound {
    pub(crate) fn new(
        host: ObjectKind,
        most_files: Option<u64>,
        most_extra_files: Option<u64>,
        most_held: Option<u64>,
    ) -> Self {
        Self {
            host,
            most_files,
            most_held: as_a_count(most_held),
            held_bound_reached: false,
            left_out: false,
            beyond_the_reference: HeldBeyondTheReference {
                finds: BTreeMap::new(),
                most: as_a_count(most_extra_files),
                extra_files_reached: false,
            },
            kinds: Vec::new(),
            awaiting_earlier_starts: BTreeMap::new(),
            recorded_in_the_host: None,
            may_be_taken: BTreeMap::new(),
            past_the_count: BTreeMap::new(),
            furthest_of_several: BTreeSet::new(),
            recognition_groups: RecognitionGroups::NotYetRead,
            furthest_offset: 0,
            settled_below: 0,
            settled_finds_changed: false,
            settle_when_more_than: FEWEST_HELD_BEFORE_SETTLING,
            arrivals: 0,
            #[cfg(test)]
            held_finds_visited: 0,
            #[cfg(test)]
            refused: 0,
        }
    }

    pub(crate) fn for_settings(host: ObjectKind, settings: &PatternSettings<'_>) -> Self {
        Self::new(
            host,
            settings.most_files,
            settings.most_extra_files,
            settings.bounds.held_type_finds,
        )
    }

    pub(crate) const fn ended(&self) -> TypeFindsHeld {
        TypeFindsHeld {
            bound_reached: self.held_bound_reached,
            left_out: self.left_out,
            extra_files_reached: self.beyond_the_reference.extra_files_reached,
        }
    }

    #[cfg(test)]
    pub(crate) fn found(
        &mut self,
        image: &Image<'_>,
        group: SignatureGroup,
        kind: ObjectKind,
        offset: u64,
        reorder_reach: impl Fn() -> u64,
    ) -> Result<(), PatternScanError> {
        let mark = MarkFound {
            group,
            signature: 0,
            kind,
            no_later_mark_starts_before: u64::MAX,
        };
        self.found_where_admitted(
            image,
            mark,
            MarkStarts::OnePart(offset),
            reorder_reach,
            None,
        )
    }

    pub(crate) fn found_where_admitted(
        &mut self,
        image: &Image<'_>,
        mark: MarkFound,
        starts: MarkStarts,
        reorder_reach: impl Fn() -> u64,
        admits_beyond_the_reference: Option<&mut AdmitsBeyondTheReference<'_>>,
    ) -> Result<(), PatternScanError> {
        if self.recognition_groups == RecognitionGroups::NotYetRead {
            self.recognition_groups = RecognitionGroups::read_from(image)?;
        }
        let RecognitionGroups::Read {
            recognition,
            beyond_the_reference,
        } = self.recognition_groups
        else {
            return Ok(());
        };
        if recognition != Some(mark.group) && beyond_the_reference != Some(mark.group) {
            self.left_out = true;
            return Ok(());
        }
        let kind = mark.kind;
        let recognised_at = starts.recognised_at();
        let recognised = self.next_place(recognised_at);
        let index = self.index_of(image, kind, recognised)?;
        let Some(found) = self.kinds.get_mut(index) else {
            return Ok(());
        };
        found.first = found.first.min(recognised);
        found.last = found.last.max(recognised);
        let finds = found.finds;
        match finds {
            KindFinds::BeyondTheReference { taken_from, .. } => {
                if recognised_at >= taken_from
                    && admits_beyond_the_reference.is_none_or(|admits| admits(kind, recognised_at))
                {
                    self.beyond_the_reference.hold(recognised, kind);
                }
                Ok(())
            }
            KindFinds::NotActedOnAtAnOffset { .. } => Ok(()),
            KindFinds::ActedOnAtAnOffset { most_recorded, .. } => {
                self.awaiting_earlier_starts.insert(
                    PlaceInOrder {
                        start: recognised_at,
                        signature: mark.signature,
                        arrival: recognised.order,
                    },
                    AwaitingEarlierStarts {
                        kind,
                        starts,
                        recognised,
                        most_recorded,
                    },
                );
                self.record_those_starting_before(mark.no_later_mark_starts_before, &reorder_reach);
                Ok(())
            }
        }
    }

    pub(crate) fn record_all_waiting(&mut self, reorder_reach: impl Fn() -> u64) {
        self.record_those_starting_before(u64::MAX, &reorder_reach);
    }

    fn record_those_starting_before(&mut self, bound: u64, reorder_reach: &impl Fn() -> u64) {
        while let Some(first) = self.awaiting_earlier_starts.first_entry()
            && first.key().start < bound
        {
            let found = first.remove();
            self.recorded(
                found.kind,
                (&found.starts, found.recognised),
                found.most_recorded,
                reorder_reach,
            );
        }
    }

    fn next_place(&mut self, offset: u64) -> Place {
        let place = Place {
            offset,
            order: self.arrivals,
        };
        self.arrivals = self.arrivals.saturating_add(1);
        place
    }

    fn place_of(&mut self, start: u64, (starts, recognised): (&MarkStarts, Place)) -> Place {
        match starts {
            MarkStarts::OnePart(_) => recognised,
            MarkStarts::EachHeld { .. } => self.next_place(start),
        }
    }

    fn recorded(
        &mut self,
        kind: ObjectKind,
        (starts, recognised): (&MarkStarts, Place),
        most_recorded: usize,
        reorder_reach: &impl Fn() -> u64,
    ) {
        let recognised_at = starts.recognised_at();
        let within_the_count = self
            .recorded_in_the_host
            .is_none_or(|recorded| recorded.count.get() < most_recorded);
        if !within_the_count {
            let above = || {
                let starts = starts.starts().iter().copied();
                starts.filter(|start| self.above_the_highest_recorded(*start))
            };
            let is_one_of_several = above().nth(1).is_some();
            if let Some(start) = above().max() {
                let place = self.place_of(start, (starts, recognised));
                self.furthest_offset = self.furthest_offset.max(start);
                self.held_past_the_count(place, (kind, recognised_at), reorder_reach);
                if is_one_of_several && self.past_the_count.contains_key(&place) {
                    self.furthest_of_several.insert(place);
                }
            }
            return;
        }
        let counted = self
            .recorded_in_the_host
            .map_or(0, |recorded| recorded.count.get())
            .saturating_add(starts.starts().len());
        let Some(count) = NonZeroUsize::new(counted) else {
            return;
        };
        if let Some(recorded) = self.recorded_in_the_host.as_mut() {
            recorded.count = count;
        }
        for start in starts.starts() {
            let place = self.place_of(*start, (starts, recognised));
            if !self.above_the_highest_recorded(*start) {
                continue;
            }
            self.recorded_in_the_host = Some(RecordedInTheHost {
                count,
                highest: *start,
            });
            self.furthest_offset = self.furthest_offset.max(*start);
            if self.most_files.is_none() && self.may_be_taken.len() >= self.most_held {
                self.refused_past_the_count();
                continue;
            }
            self.hold_one_that_may_be_taken(place, (kind, recognised_at));
            self.settle_when_due(reorder_reach);
        }
    }

    fn above_the_highest_recorded(&self, start: u64) -> bool {
        self.recorded_in_the_host
            .is_none_or(|recorded| start > recorded.highest)
    }

    fn held_past_the_count(
        &mut self,
        place: Place,
        found: (ObjectKind, u64),
        reorder_reach: &impl Fn() -> u64,
    ) {
        if self.held_bound_reached {
            self.refused_past_the_count();
            return;
        }
        self.settle_when_due(reorder_reach);
        if self.admitted_past_the_count(reorder_reach) {
            self.hold_past_the_count(place, found);
        }
    }

    pub(crate) fn in_offset_order(&mut self) -> Vec<TypeFound> {
        let with = |recording| {
            move |(place, (kind, recognised_at)): (Place, (ObjectKind, u64))| {
                (place, (kind, recording, recognised_at))
            }
        };
        let furthest_of_several = std::mem::take(&mut self.furthest_of_several);
        let mut kept: Vec<(Place, (ObjectKind, Recording, u64))> = Vec::with_capacity(
            self.may_be_taken
                .len()
                .saturating_add(self.past_the_count.len())
                .saturating_add(self.beyond_the_reference.finds.len())
                .saturating_add(self.kinds.len().saturating_mul(2)),
        );
        kept.extend(
            std::mem::take(&mut self.may_be_taken)
                .into_iter()
                .map(with(Recording::WithinTheCount))
                .chain(std::mem::take(&mut self.past_the_count).into_iter().map(
                    |(place, (kind, recognised_at))| {
                        let recording = if furthest_of_several.contains(&place) {
                            Recording::PastTheCountForSeveral
                        } else {
                            Recording::PastTheCount
                        };
                        (place, (kind, recording, recognised_at))
                    },
                ))
                .chain(
                    std::mem::take(&mut self.beyond_the_reference.finds)
                        .into_iter()
                        .map(|(place, kind)| {
                            (place, (kind, Recording::WithinTheCount, place.offset))
                        }),
                ),
        );
        for found in std::mem::take(&mut self.kinds) {
            if matches!(found.finds, KindFinds::BeyondTheReference { .. }) {
                continue;
            }
            for place in [found.first, found.last] {
                kept.push((
                    place,
                    (found.finds.kind(), Recording::NotRecorded, place.offset),
                ));
            }
        }
        kept.sort_by_key(|(place, _)| *place);
        kept.dedup_by_key(|(place, _)| *place);
        kept.into_iter()
            .map(|(place, (kind, recording, recognised_at))| TypeFound {
                kind,
                offset: place.offset,
                recognised_at,
                recording,
            })
            .collect()
    }

    fn index_of(
        &mut self,
        image: &Image<'_>,
        kind: ObjectKind,
        place: Place,
    ) -> Result<usize, PatternScanError> {
        if let Some(index) = self
            .kinds
            .iter()
            .position(|found| found.finds.kind() == kind)
        {
            return Ok(index);
        }
        let finds = match taken_at_an_offset(image, kind, self.host, self.most_files)? {
            TakenAtAnOffset::Never => KindFinds::NotActedOnAtAnOffset { kind },
            TakenAtAnOffset::BeyondTheReference { taken_from } => {
                KindFinds::BeyondTheReference { kind, taken_from }
            }
            TakenAtAnOffset::UpTo(most_recorded) => KindFinds::ActedOnAtAnOffset {
                kind,
                most_recorded,
            },
        };
        self.kinds.push(FoundOfOneKind {
            first: place,
            last: place,
            finds,
        });
        Ok(self.kinds.len().saturating_sub(1))
    }

    fn stretch_of(&self, place: Place) -> Stretch {
        self.may_be_taken
            .range(place..)
            .next()
            .map_or(Stretch::Open, |(end, _)| Stretch::EndsAt(*end))
    }

    fn hold_one_that_may_be_taken(&mut self, place: Place, found: (ObjectKind, u64)) {
        if place.offset < self.settled_below {
            let stretch = self.stretch_of(place);
            let splits_a_settled_stretch =
                self.furthest_of_several.range(place..).next().is_some_and(
                    |merged| match stretch {
                        Stretch::EndsAt(end) => *merged < end,
                        Stretch::Open => true,
                    },
                );
            self.left_out |= splits_a_settled_stretch;
        }
        self.may_be_taken.insert(place, found);
    }

    fn hold_past_the_count(&mut self, place: Place, found: (ObjectKind, u64)) {
        self.settled_finds_changed |= place.offset < self.settled_below;
        self.past_the_count.insert(place, found);
    }

    fn settle_when_due(&mut self, reorder_reach: &impl Fn() -> u64) {
        if self.past_the_count.len() > self.settle_when_more_than {
            self.settle_with(reorder_reach);
        }
    }

    fn settle_with(&mut self, reorder_reach: &impl Fn() -> u64) {
        self.settle(reorder_reach());
    }

    fn admitted_past_the_count(&mut self, reorder_reach: &impl Fn() -> u64) -> bool {
        if !self.held_bound_reached && self.past_the_count.len() >= self.most_held {
            self.settle_with(reorder_reach);
            let held = self.past_the_count.len();
            if held >= self.most_held || held > self.most_held / 2 {
                self.held_bound_reached = true;
            }
        }
        if self.held_bound_reached {
            self.refused_past_the_count();
            return false;
        }
        true
    }

    fn refused_past_the_count(&mut self) {
        self.held_bound_reached = true;
        #[cfg(test)]
        {
            self.refused = self.refused.saturating_add(1);
        }
    }

    fn settle(&mut self, reach: u64) {
        let settled_below = self
            .furthest_offset
            .saturating_sub(reach)
            .max(self.settled_below);
        let newly_settled = self
            .past_the_count
            .range(Place::first_at(self.settled_below)..Place::first_at(settled_below))
            .next()
            .is_some();
        if newly_settled || self.settled_finds_changed {
            self.merge_settled_finds(settled_below);
            self.settled_finds_changed = false;
        }
        self.settled_below = settled_below;
        self.settle_when_more_than = self
            .past_the_count
            .len()
            .saturating_mul(2)
            .max(FEWEST_HELD_BEFORE_SETTLING);
    }

    fn merge_settled_finds(&mut self, settled_below: u64) {
        let mut stretch = None;
        let mut furthest_in_stretch: Vec<(ObjectKind, Place)> = Vec::new();
        let mut merged_away = Vec::new();
        let mut merged_into = Vec::new();
        #[cfg(test)]
        let mut visited: u64 = 0;
        for (&place, &(kind, _)) in self.past_the_count.range(..Place::first_at(settled_below)) {
            #[cfg(test)]
            {
                visited = visited.saturating_add(1);
            }
            let its_stretch = self.stretch_of(place);
            if stretch != Some(its_stretch) {
                stretch = Some(its_stretch);
                furthest_in_stretch.clear();
            }
            match furthest_in_stretch
                .iter_mut()
                .find(|(furthest_kind, _)| *furthest_kind == kind)
            {
                Some((_, furthest)) => {
                    merged_away.push(*furthest);
                    *furthest = place;
                    merged_into.push(place);
                }
                None => furthest_in_stretch.push((kind, place)),
            }
        }
        #[cfg(test)]
        {
            self.held_finds_visited = self.held_finds_visited.saturating_add(visited);
        }
        for place in merged_away {
            self.past_the_count.remove(&place);
            self.furthest_of_several.remove(&place);
        }
        for place in merged_into {
            if self.past_the_count.contains_key(&place) {
                self.furthest_of_several.insert(place);
            }
        }
    }
}

enum TakenAtAnOffset {
    Never,
    BeyondTheReference { taken_from: u64 },
    UpTo(usize),
}

fn taken_at_an_offset(
    image: &Image<'_>,
    kind: ObjectKind,
    host: ObjectKind,
    most_files: Option<u64>,
) -> Result<TakenAtAnOffset, PatternScanError> {
    let Some(kinds) = image.object_kinds()? else {
        return Ok(TakenAtAnOffset::Never);
    };
    let Some(description) = kinds.describe(kind).map_err(PatternScanError::Kinds)? else {
        return Ok(TakenAtAnOffset::Never);
    };
    let by_the_typing_rules = Some(u64::from(kinds.typing_rules().most_found_at_offsets));
    let most_taken = match description.offset_action {
        None => return Ok(TakenAtAnOffset::Never),
        Some(action) if description.recognition.found_by == FoundBy::DebarAlone => {
            let taken_from = match action {
                OffsetAction::Embedded(embedded) => u64::from(embedded.starts_before_the_match)
                    .saturating_add(u64::from(!kind.may_start_the_object_it_is_found_in())),
                OffsetAction::Recorded | OffsetAction::RetypesTheObject => 0,
            };
            return Ok(TakenAtAnOffset::BeyondTheReference { taken_from });
        }
        Some(OffsetAction::Embedded(embedded)) => match embedded.recorded {
            OffsetsRecorded::UpToTheFileCount => most_files,
            OffsetsRecorded::OnlyInItsHostsUpToTheFileCountInItsOwnKind
                if !description.acts_in(host) =>
            {
                return Ok(TakenAtAnOffset::Never);
            }
            OffsetsRecorded::OnlyInItsHostsUpToTheFileCountInItsOwnKind
                if embedded.scanned_as == host =>
            {
                most_files
            }
            OffsetsRecorded::UpToTheTypingRulesCount
            | OffsetsRecorded::OnlyInItsHostsUpToTheFileCountInItsOwnKind => by_the_typing_rules,
        },
        Some(OffsetAction::Recorded | OffsetAction::RetypesTheObject) => by_the_typing_rules,
    };
    Ok(TakenAtAnOffset::UpTo(as_a_count(most_taken).max(1)))
}

fn as_a_count(most: Option<u64>) -> usize {
    most.and_then(|most| usize::try_from(most).ok())
        .unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_image::{
        ByteSet, EmbeddedObject, FoundAtAnOffset, HeldStarts, Hosts, Image, ImageBuilder,
        KindDescription, ObjectKind, OffsetsRecorded, OwnBytes, RecognitionRank, SignatureGroup,
        TypingRules,
    };

    use super::{MarkFound, MarkStarts, TypeFindsHeld, TypesFound};
    use crate::pattern_scan::{Recording, TypeFound};

    const TAKEN_AT_MOST_ONCE: ObjectKind = ObjectKind::RarSelfExtracting;
    const COUNTED_AGAINST_THE_FILES: ObjectKind = ObjectKind::ZipSelfExtracting;
    const REACH: u64 = 10;
    const RECOGNITION: SignatureGroup = SignatureGroup(15);

    fn found_after(
        finds: &[(ObjectKind, u64)],
        most_held: Option<u64>,
    ) -> (Vec<(ObjectKind, u64)>, TypeFindsHeld) {
        types_found_after(finds, most_held, REACH)
    }

    fn types_found_after(
        finds: &[(ObjectKind, u64)],
        most_held: Option<u64>,
        reach: u64,
    ) -> (Vec<(ObjectKind, u64)>, TypeFindsHeld) {
        let (mut found, ended) = collection_after(finds, most_held, reach);
        let kept = found
            .in_offset_order()
            .iter()
            .map(|found| (found.kind, found.offset))
            .collect();
        (kept, ended)
    }

    fn collection_after(
        finds: &[(ObjectKind, u64)],
        most_held: Option<u64>,
        reach: u64,
    ) -> (TypesFound, TypeFindsHeld) {
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut found = TypesFound::new(ObjectKind::BinaryData, Some(3), None, most_held);
        for (kind, offset) in finds {
            found
                .found(&image, RECOGNITION, *kind, *offset, || reach)
                .unwrap();
        }
        let ended = found.ended();
        (found, ended)
    }

    fn kept_after(finds: &[(ObjectKind, u64)]) -> Vec<(ObjectKind, u64)> {
        let (kept, ended) = found_after(finds, None);
        assert_eq!(
            ended,
            TypeFindsHeld {
                bound_reached: false,
                left_out: false,
                extra_files_reached: false,
            }
        );
        kept
    }

    #[test]
    fn a_find_that_may_be_taken_arriving_late_keeps_every_find_within_the_reach_where_it_was() {
        let kept = kept_after(&[
            (TAKEN_AT_MOST_ONCE, 2),
            (TAKEN_AT_MOST_ONCE, 12),
            (TAKEN_AT_MOST_ONCE, 18),
            (COUNTED_AGAINST_THE_FILES, 8),
        ]);

        assert_eq!(
            kept,
            [
                (TAKEN_AT_MOST_ONCE, 2),
                (COUNTED_AGAINST_THE_FILES, 8),
                (TAKEN_AT_MOST_ONCE, 12),
                (TAKEN_AT_MOST_ONCE, 18),
            ]
        );
    }

    #[test]
    fn settled_finds_past_the_count_keep_only_the_furthest_of_each_stretch() {
        let mut finds = vec![(TAKEN_AT_MOST_ONCE, 0)];
        finds.extend((1..=300).map(|offset| (TAKEN_AT_MOST_ONCE, offset)));

        let kept = kept_after(&finds);

        assert!(kept.len() < 64, "{} kept", kept.len());
        assert_eq!(kept.first(), Some(&(TAKEN_AT_MOST_ONCE, 0)));
        assert_eq!(kept.last(), Some(&(TAKEN_AT_MOST_ONCE, 300)));
        assert!(kept.windows(2).all(|pair| pair[0].1 < pair[1].1));
    }

    #[test]
    fn a_find_kept_for_several_past_the_count_is_told_from_one_kept_for_itself() {
        let one_every_other_place = |finds: u64| {
            let finds: Vec<_> = (0..=finds)
                .map(|find| (TAKEN_AT_MOST_ONCE, 2 * find))
                .collect();
            collection_after(&finds, None, REACH).0.in_offset_order()
        };
        let past_the_count = |found: &[TypeFound], recording: Recording| {
            found
                .iter()
                .filter(|found| found.recording == recording)
                .map(|found| found.offset)
                .collect::<Vec<_>>()
        };
        for finds in [256, 300] {
            let found = one_every_other_place(finds);
            let for_several = past_the_count(&found, Recording::PastTheCountForSeveral);
            let for_itself = past_the_count(&found, Recording::PastTheCount);
            let merged = if finds > 256 { 2 * 258 - REACH } else { 0 };
            assert!(for_several.iter().all(|offset| *offset < merged));
            assert_eq!(for_several.len(), usize::from(finds > 256));
            assert!(for_itself.iter().all(|offset| *offset >= merged));
            assert_eq!(for_itself.last(), Some(&(2 * finds)));
        }
    }

    #[test]
    fn a_mark_past_the_count_with_several_starts_is_kept_for_all_of_them() {
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        for (starts, recording) in [
            (vec![20], Recording::PastTheCount),
            (vec![5, 20], Recording::PastTheCount),
            (vec![15, 20], Recording::PastTheCountForSeveral),
        ] {
            let mut found = TypesFound::new(ObjectKind::BinaryData, Some(3), None, None);
            found
                .found(&image, RECOGNITION, TAKEN_AT_MOST_ONCE, 10, || REACH)
                .unwrap();
            let mark = MarkFound {
                group: RECOGNITION,
                signature: 0,
                kind: TAKEN_AT_MOST_ONCE,
                no_later_mark_starts_before: u64::MAX,
            };
            let starts = MarkStarts::EachHeld {
                starts,
                recognised_at: 20,
            };
            found
                .found_where_admitted(&image, mark, starts, || REACH, None)
                .unwrap();
            let last = found.in_offset_order().pop().unwrap();
            assert_eq!((last.offset, last.recording), (20, recording));
        }
    }

    #[test]
    fn a_find_that_may_be_taken_behind_a_settled_stretch_is_kept_and_named_left_out() {
        let mut finds = vec![(TAKEN_AT_MOST_ONCE, 0)];
        finds.extend((1..=300).map(|offset| (TAKEN_AT_MOST_ONCE, offset)));
        finds.push((COUNTED_AGAINST_THE_FILES, 50));

        let (kept, ended) = found_after(&finds, None);

        assert!(kept.contains(&(COUNTED_AGAINST_THE_FILES, 50)));
        assert!(ended.left_out);
    }

    #[test]
    fn finds_past_the_count_beyond_the_held_bound_are_not_held_and_name_it() {
        let finds: Vec<(ObjectKind, u64)> =
            (0..9).map(|offset| (TAKEN_AT_MOST_ONCE, offset)).collect();

        let (kept, ended) = found_after(&finds, Some(4));

        assert_eq!(
            kept,
            [0, 1, 2, 3, 4, 8].map(|offset| (TAKEN_AT_MOST_ONCE, offset))
        );
        assert!(ended.bound_reached);
        assert!(!ended.left_out);
    }

    #[test]
    fn finds_arriving_while_the_held_bound_is_full_are_turned_away_without_settling_again() {
        let finds: Vec<(ObjectKind, u64)> = (0..10_000)
            .map(|offset| (TAKEN_AT_MOST_ONCE, offset))
            .collect();

        let (found, ended) = collection_after(&finds, Some(8), 1 << 40);

        assert!(ended.bound_reached);
        assert!(
            found.held_finds_visited <= 16,
            "{} finds visited settling",
            found.held_finds_visited
        );
    }

    #[test]
    fn the_last_find_of_each_kind_is_kept_beyond_the_held_bound() {
        let finds = [
            (TAKEN_AT_MOST_ONCE, 2),
            (COUNTED_AGAINST_THE_FILES, 12),
            (TAKEN_AT_MOST_ONCE, 22),
            (TAKEN_AT_MOST_ONCE, 32),
        ];

        let (kept, ended) = found_after(&finds, Some(0));

        assert!(ended.bound_reached);
        assert_eq!(
            kept,
            [
                (TAKEN_AT_MOST_ONCE, 2),
                (COUNTED_AGAINST_THE_FILES, 12),
                (TAKEN_AT_MOST_ONCE, 32),
            ]
        );
    }

    #[test]
    fn finds_that_may_be_taken_never_spend_the_held_bound() {
        let finds = [
            (COUNTED_AGAINST_THE_FILES, 1),
            (COUNTED_AGAINST_THE_FILES, 2),
            (COUNTED_AGAINST_THE_FILES, 3),
            (COUNTED_AGAINST_THE_FILES, 4),
        ];

        let (kept, ended) = found_after(&finds, Some(1));

        assert_eq!(kept.len(), 4);
        assert!(!ended.bound_reached);
    }

    struct Step {
        held: usize,
        past_the_count: usize,
        bound_reached: bool,
    }

    fn steps_of(finds: &[(ObjectKind, u64)], most_held: u64, reach: u64) -> Vec<Step> {
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut found = TypesFound::new(ObjectKind::BinaryData, Some(3), None, Some(most_held));
        finds
            .iter()
            .map(|(kind, offset)| {
                found
                    .found(&image, RECOGNITION, *kind, *offset, || reach)
                    .unwrap();
                Step {
                    held: found
                        .may_be_taken
                        .len()
                        .saturating_add(found.past_the_count.len()),
                    past_the_count: found.past_the_count.len(),
                    bound_reached: found.held_bound_reached,
                }
            })
            .collect()
    }

    fn as_tuples(steps: &[Step]) -> Vec<(usize, usize, bool)> {
        steps
            .iter()
            .map(|step| (step.held, step.past_the_count, step.bound_reached))
            .collect()
    }

    #[test]
    fn a_find_past_the_count_below_the_highest_recorded_is_not_held() {
        let steps = steps_of(
            &[
                (TAKEN_AT_MOST_ONCE, 100),
                (TAKEN_AT_MOST_ONCE, 110),
                (TAKEN_AT_MOST_ONCE, 50),
            ],
            1,
            REACH,
        );

        assert_eq!(
            as_tuples(&steps),
            [(1, 0, false), (2, 1, false), (2, 1, false)]
        );
    }

    #[test]
    fn a_find_arriving_after_settling_when_due_is_admitted_against_the_bound() {
        let mut finds = vec![(TAKEN_AT_MOST_ONCE, 0)];
        finds.extend((1..=300).map(|offset| (TAKEN_AT_MOST_ONCE, offset)));

        let steps = steps_of(&finds, 256, 1 << 40);

        for (arrived, step) in steps.iter().enumerate() {
            let past = arrived.min(256);
            assert_eq!(
                (step.held, step.past_the_count, step.bound_reached),
                (past + 1, past, arrived > 256),
                "after {arrived} finds past the count"
            );
        }
    }

    #[test]
    fn held_finds_past_the_count_never_exceed_the_bound_and_a_refusal_names_it() {
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        for round in 0..200 {
            let most_held = next(9);
            let reach = 1 + next(64);
            let mut found = TypesFound::new(ObjectKind::BinaryData, Some(3), None, Some(most_held));
            for _ in 0..400 {
                let kind = if next(2) == 0 {
                    TAKEN_AT_MOST_ONCE
                } else {
                    COUNTED_AGAINST_THE_FILES
                };
                found
                    .found(&image, RECOGNITION, kind, next(2_000), || reach)
                    .unwrap();
                let held_past = found.past_the_count.len();
                assert!(
                    u64::try_from(held_past).unwrap() <= most_held,
                    "round {round}: {held_past} held past a bound of {most_held}"
                );
                assert_eq!(
                    found.refused > 0,
                    found.held_bound_reached,
                    "round {round}: a refusal and the named bound go together"
                );
            }
        }
    }

    #[test]
    fn a_type_found_outside_the_recognition_group_is_not_held_and_named_left_out() {
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut found = TypesFound::new(ObjectKind::BinaryData, Some(3), None, None);

        found
            .found(&image, SignatureGroup(0), TAKEN_AT_MOST_ONCE, 4, || REACH)
            .unwrap();

        assert!(found.ended().left_out);
        assert_eq!(found.in_offset_order(), []);
    }

    #[test]
    fn a_settling_pass_visits_only_finds_past_the_count_however_many_may_be_taken() {
        const MAY_BE_TAKEN: u64 = 10_000;
        const PAST_THE_COUNT: u64 = 1_000;
        const MOST_HELD: u64 = 4;
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut found = TypesFound::new(
            ObjectKind::BinaryData,
            Some(MAY_BE_TAKEN),
            None,
            Some(MOST_HELD),
        );
        for offset in 0..MAY_BE_TAKEN {
            found
                .found(
                    &image,
                    RECOGNITION,
                    COUNTED_AGAINST_THE_FILES,
                    offset,
                    || REACH,
                )
                .unwrap();
        }
        for arrival in 0..PAST_THE_COUNT {
            found
                .found(
                    &image,
                    RECOGNITION,
                    TAKEN_AT_MOST_ONCE,
                    2 * MAY_BE_TAKEN + 100 * arrival,
                    || REACH,
                )
                .unwrap();
        }

        assert_eq!(found.may_be_taken.len(), 10_000);
        assert!(!found.ended().bound_reached);
        assert!(
            found.held_finds_visited <= MOST_HELD * PAST_THE_COUNT,
            "{} finds visited settling",
            found.held_finds_visited
        );
    }

    #[test]
    fn finds_arriving_in_reverse_order_up_to_the_bound_cost_constant_work_each() {
        const MAY_BE_TAKEN: u64 = 10_000;
        const MOST_HELD: u64 = 4_096;
        const WORK_PER_FIND: u64 = 4;
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut found = TypesFound::new(
            ObjectKind::BinaryData,
            Some(MAY_BE_TAKEN),
            None,
            Some(MOST_HELD),
        );
        for offset in (0..MAY_BE_TAKEN).rev() {
            found
                .found(
                    &image,
                    RECOGNITION,
                    COUNTED_AGAINST_THE_FILES,
                    offset,
                    || REACH,
                )
                .unwrap();
        }
        let first_past_the_count = 2 * MAY_BE_TAKEN;
        for offset in (first_past_the_count..first_past_the_count + MOST_HELD).rev() {
            found
                .found(&image, RECOGNITION, TAKEN_AT_MOST_ONCE, offset, || REACH)
                .unwrap();
        }

        let arrivals = MAY_BE_TAKEN + MOST_HELD;
        assert_eq!(found.may_be_taken.len(), 1);
        assert!(
            found.held_finds_visited <= WORK_PER_FIND * arrivals,
            "{} held finds visited for {arrivals} finds",
            found.held_finds_visited
        );
    }

    fn image_taking_one_of_each_typed_kind() -> Vec<u8> {
        let mut builder = ImageBuilder::new();
        builder.set_typing(TypingRules {
            prefix_length: 16,
            recognition_group: Some(RECOGNITION),
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 1,
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
        });
        for (kind, recorded) in [
            (TAKEN_AT_MOST_ONCE, OffsetsRecorded::UpToTheTypingRulesCount),
            (COUNTED_AGAINST_THE_FILES, OffsetsRecorded::UpToTheFileCount),
        ] {
            builder.describe_object_kind(
                kind,
                KindDescription {
                    format_name: "embedded".to_owned(),
                    groups: vec![SignatureGroup(0)],
                    recognition: RecognitionRank::default(),
                    own_bytes: OwnBytes::NotMatched,
                    matched_again_as: None,
                    found_in_full_scan_retypes: Vec::new(),
                    found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                        object: EmbeddedObject {
                            scanned_as: ObjectKind::Rar,
                            starts_before_the_match: 0,
                            recorded,
                            held_starts: HeldStarts::CompletingStartFirst,
                        },
                        hosts: Hosts::Any,
                    }),
                    executable: false,
                },
            );
        }
        builder.finish().unwrap()
    }
}
