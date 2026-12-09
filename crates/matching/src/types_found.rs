use debar_image::{Image, ObjectKind, OffsetAction};

use crate::pattern_scan::{PatternScanError, TypeFound};

pub(crate) struct TypesFound {
    most_files: Option<u64>,
    kinds: Vec<FoundOfOneKind>,
    acted_on: Vec<HeldFind>,
    arrivals: u64,
}

struct FoundOfOneKind {
    kind: ObjectKind,
    finds: KindFinds,
}

enum KindFinds {
    NotActedOnAtAnOffset {
        first: Place,
        last: Place,
    },
    ActedOnAtAnOffset {
        most_that_may_be_taken: usize,
        earliest: Vec<Place>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    offset: u64,
    order: u64,
}

impl Place {
    const fn just_before(self) -> Self {
        Self {
            offset: self.offset,
            order: self.order.saturating_sub(1),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HeldFind {
    place: Place,
    kind: ObjectKind,
    role: Role,
}

enum Holding {
    MayBeTaken { pushing: Option<Place> },
    PastTheCount,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    MayBeTaken,
    PastTheCount { furthest_of_several: bool },
}

const FURTHEST_OF_SEVERAL: Role = Role::PastTheCount {
    furthest_of_several: true,
};
const ALONE_PAST_THE_COUNT: Role = Role::PastTheCount {
    furthest_of_several: false,
};

impl TypesFound {
    pub(crate) const fn new(most_files: Option<u64>) -> Self {
        Self {
            most_files,
            kinds: Vec::new(),
            acted_on: Vec::new(),
            arrivals: 0,
        }
    }

    pub(crate) fn found(
        &mut self,
        image: &Image<'_>,
        kind: ObjectKind,
        offset: u64,
    ) -> Result<(), PatternScanError> {
        let place = Place {
            offset,
            order: self.arrivals.saturating_mul(2).saturating_add(1),
        };
        self.arrivals = self.arrivals.saturating_add(1);
        let index = self.index_of(image, kind, place)?;
        let Some(found) = self.kinds.get_mut(index) else {
            return Ok(());
        };
        let holding = match &mut found.finds {
            KindFinds::NotActedOnAtAnOffset { first, last } => {
                *first = (*first).min(place);
                *last = (*last).max(place);
                return Ok(());
            }
            KindFinds::ActedOnAtAnOffset {
                most_that_may_be_taken,
                earliest,
            } => {
                let at = earliest.partition_point(|kept| *kept < place);
                if earliest.len() < *most_that_may_be_taken {
                    earliest.insert(at, place);
                    Holding::MayBeTaken { pushing: None }
                } else if at < earliest.len() {
                    earliest.insert(at, place);
                    Holding::MayBeTaken {
                        pushing: earliest.pop(),
                    }
                } else {
                    Holding::PastTheCount
                }
            }
        };
        match holding {
            Holding::MayBeTaken { pushing } => {
                self.hold_one_that_may_be_taken(place, kind);
                if let Some(pushed) = pushing {
                    self.pushed_past_the_count(pushed);
                }
            }
            Holding::PastTheCount => self.hold_one_past_the_count(place, kind),
        }
        Ok(())
    }

    fn index_of(
        &mut self,
        image: &Image<'_>,
        kind: ObjectKind,
        place: Place,
    ) -> Result<usize, PatternScanError> {
        if let Some(index) = self.kinds.iter().position(|found| found.kind == kind) {
            return Ok(index);
        }
        let finds = most_that_may_be_taken(image, kind, self.most_files)?.map_or(
            KindFinds::NotActedOnAtAnOffset {
                first: place,
                last: place,
            },
            |most_that_may_be_taken| KindFinds::ActedOnAtAnOffset {
                most_that_may_be_taken,
                earliest: Vec::new(),
            },
        );
        self.kinds.push(FoundOfOneKind { kind, finds });
        Ok(self.kinds.len().saturating_sub(1))
    }

    pub(crate) fn in_offset_order(&mut self) -> Vec<TypeFound> {
        let mut kept: Vec<(Place, ObjectKind)> = std::mem::take(&mut self.acted_on)
            .into_iter()
            .map(|held| (held.place, held.kind))
            .collect();
        for found in std::mem::take(&mut self.kinds) {
            if let KindFinds::NotActedOnAtAnOffset { first, last } = found.finds {
                kept.push((first, found.kind));
                if last != first {
                    kept.push((last, found.kind));
                }
            }
        }
        kept.sort_by_key(|(place, _)| *place);
        kept.into_iter()
            .map(|(place, kind)| TypeFound {
                kind,
                offset: place.offset,
            })
            .collect()
    }

    fn hold_one_that_may_be_taken(&mut self, place: Place, kind: ObjectKind) {
        let at = self.acted_on.partition_point(|held| held.place < place);
        let stand_ins: Vec<HeldFind> = self
            .acted_on
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take_while(|held| held.role != Role::MayBeTaken)
            .filter(|held| held.role == FURTHEST_OF_SEVERAL)
            .map(|held| HeldFind {
                place: place.just_before(),
                kind: held.kind,
                role: FURTHEST_OF_SEVERAL,
            })
            .collect();
        let taken = HeldFind {
            place,
            kind,
            role: Role::MayBeTaken,
        };
        self.acted_on
            .splice(at..at, stand_ins.into_iter().chain([taken]));
    }

    fn hold_one_past_the_count(&mut self, place: Place, kind: ObjectKind) {
        let at = self.acted_on.partition_point(|held| held.place < place);
        let (start, end) = self.stretch_around(at);
        let same_kind = (start..end).find(|index| {
            self.acted_on
                .get(*index)
                .is_some_and(|held| held.kind == kind)
        });
        let Some(index) = same_kind else {
            self.acted_on.insert(
                at,
                HeldFind {
                    place,
                    kind,
                    role: ALONE_PAST_THE_COUNT,
                },
            );
            return;
        };
        if index >= at {
            if let Some(held) = self.acted_on.get_mut(index) {
                held.role = FURTHEST_OF_SEVERAL;
            }
            return;
        }
        let Some(nearer) = self.acted_on.get_mut(index..at) else {
            return;
        };
        nearer.rotate_left(1);
        if let Some(last) = nearer.last_mut() {
            *last = HeldFind {
                place,
                kind,
                role: FURTHEST_OF_SEVERAL,
            };
        }
    }

    fn pushed_past_the_count(&mut self, pushed: Place) {
        let Ok(at) = self
            .acted_on
            .binary_search_by_key(&pushed, |held| held.place)
        else {
            return;
        };
        if let Some(held) = self.acted_on.get_mut(at) {
            held.role = ALONE_PAST_THE_COUNT;
        }
        let (start, mut end) = self.stretch_around(at);
        let mut index = start;
        while index < end {
            let Some(kind) = self.acted_on.get(index).map(|held| held.kind) else {
                break;
            };
            let further = (index.saturating_add(1)..end).find(|later| {
                self.acted_on
                    .get(*later)
                    .is_some_and(|held| held.kind == kind)
            });
            match further.and_then(|later| self.acted_on.get_mut(later)) {
                Some(held) => {
                    held.role = FURTHEST_OF_SEVERAL;
                    self.acted_on.remove(index);
                    end = end.saturating_sub(1);
                }
                None => index = index.saturating_add(1),
            }
        }
    }

    fn stretch_around(&self, at: usize) -> (usize, usize) {
        let before = self.acted_on.get(..at).unwrap_or_default();
        let start = before
            .iter()
            .rposition(|held| held.role == Role::MayBeTaken)
            .map_or(0, |taken| taken.saturating_add(1));
        let after = self.acted_on.get(at..).unwrap_or_default();
        let end = after
            .iter()
            .position(|held| held.role == Role::MayBeTaken)
            .map_or(self.acted_on.len(), |taken| at.saturating_add(taken));
        (start, end)
    }
}

fn most_that_may_be_taken(
    image: &Image<'_>,
    kind: ObjectKind,
    most_files: Option<u64>,
) -> Result<Option<usize>, PatternScanError> {
    let Some(kinds) = image.object_kinds()? else {
        return Ok(None);
    };
    let offset_action = kinds
        .describe(kind)
        .map_err(PatternScanError::Kinds)?
        .and_then(|description| description.offset_action);
    let most_taken = match offset_action {
        None => return Ok(None),
        Some(OffsetAction::Embedded(embedded)) if embedded.recorded_up_to_the_file_count => {
            most_files
        }
        Some(
            OffsetAction::Recorded | OffsetAction::RetypesTheObject | OffsetAction::Embedded(_),
        ) => Some(u64::from(kinds.typing_rules().most_found_at_offsets)),
    };
    Ok(Some(
        most_taken
            .and_then(|most| usize::try_from(most).ok())
            .unwrap_or(usize::MAX),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_image::{
        ByteSet, EmbeddedObject, FoundAtAnOffset, Hosts, Image, ImageBuilder, KindDescription,
        ObjectKind, OwnBytes, RecognitionRank, SignatureGroup, TypingRules,
    };

    use super::TypesFound;

    const TAKEN_AT_MOST_ONCE: ObjectKind = ObjectKind::RarSelfExtracting;
    const COUNTED_AGAINST_THE_FILES: ObjectKind = ObjectKind::ZipSelfExtracting;

    #[test]
    fn a_find_that_may_be_taken_arriving_late_leaves_a_find_past_the_count_on_each_side_of_it() {
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut found = TypesFound::new(Some(3));
        for (kind, offset) in [
            (TAKEN_AT_MOST_ONCE, 2),
            (TAKEN_AT_MOST_ONCE, 12),
            (TAKEN_AT_MOST_ONCE, 18),
            (COUNTED_AGAINST_THE_FILES, 8),
        ] {
            found.found(&image, kind, offset).unwrap();
        }

        let kept: Vec<(ObjectKind, u64)> = found
            .in_offset_order()
            .iter()
            .map(|found| (found.kind, found.offset))
            .collect();

        assert_eq!(
            kept,
            [
                (TAKEN_AT_MOST_ONCE, 2),
                (TAKEN_AT_MOST_ONCE, 8),
                (COUNTED_AGAINST_THE_FILES, 8),
                (TAKEN_AT_MOST_ONCE, 18),
            ]
        );
    }

    #[test]
    fn a_find_pushed_past_the_count_joins_the_stretch_it_bounded() {
        let image_bytes = image_taking_one_of_each_typed_kind();
        let image = Image::open(&image_bytes).unwrap();
        let mut found = TypesFound::new(Some(3));
        for (kind, offset) in [
            (TAKEN_AT_MOST_ONCE, 10),
            (TAKEN_AT_MOST_ONCE, 20),
            (TAKEN_AT_MOST_ONCE, 30),
            (TAKEN_AT_MOST_ONCE, 2),
        ] {
            found.found(&image, kind, offset).unwrap();
        }

        let kept: Vec<(ObjectKind, u64)> = found
            .in_offset_order()
            .iter()
            .map(|found| (found.kind, found.offset))
            .collect();

        assert_eq!(kept, [(TAKEN_AT_MOST_ONCE, 2), (TAKEN_AT_MOST_ONCE, 30)]);
    }

    fn image_taking_one_of_each_typed_kind() -> Vec<u8> {
        let mut builder = ImageBuilder::new();
        builder.set_typing(TypingRules {
            prefix_length: 16,
            recognition_group: None,
            text_bytes: ByteSet::of(0x20..=0x7e),
            wide_text_retry: None,
            most_found_at_offsets: 1,
        });
        for (kind, recorded_up_to_the_file_count) in [
            (TAKEN_AT_MOST_ONCE, false),
            (COUNTED_AGAINST_THE_FILES, true),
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
                            recorded_up_to_the_file_count,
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
