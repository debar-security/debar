use std::collections::BTreeSet;

use debar_formats::{BoundedMemory, GrowingRoom};
use debar_image::ObjectKind;
use debar_matching::{MatchingBounds, Recording, TypeFound};

use crate::peak_memory::FIND_KEPT_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActedOn {
    AtOnce,
    OnceThePartsAreScanned,
}

#[derive(Default)]
pub(crate) struct FindsKept {
    pub(crate) at_once: Vec<TypeFound>,
    once_the_parts_are_scanned: Vec<TypeFound>,
    room_for_those_past_the_count: Option<GrowingRoom>,
    pub(crate) some_found_no_room: bool,
}

pub(crate) fn room_for_finds_past_the_count(bounds: &MatchingBounds) -> BoundedMemory {
    BoundedMemory::bounded_by(
        bounds
            .held_type_finds
            .map(|finds| finds.saturating_mul(FIND_KEPT_BYTES)),
    )
}

impl FindsKept {
    pub(crate) fn of<E>(
        types_found: Vec<TypeFound>,
        room: &BoundedMemory,
        acted_on: impl Fn(&TypeFound) -> Result<ActedOn, E>,
    ) -> Result<Self, E> {
        let mut kept = Self {
            at_once: Vec::new(),
            once_the_parts_are_scanned: Vec::new(),
            room_for_those_past_the_count: None,
            some_found_no_room: false,
        };
        let mut kinds_kept = BTreeSet::new();
        for found in types_found {
            match acted_on(&found)? {
                ActedOn::OnceThePartsAreScanned => kept.once_the_parts_are_scanned.push(found),
                ActedOn::AtOnce => kept.keep_at_once(found, &mut kinds_kept, room),
            }
        }
        kept.at_once.shrink_to_fit();
        kept.once_the_parts_are_scanned.shrink_to_fit();
        Ok(kept)
    }

    pub(crate) fn left_once_the_parts_are_scanned(self) -> Vec<TypeFound> {
        self.once_the_parts_are_scanned
    }

    fn keep_at_once(
        &mut self,
        found: TypeFound,
        kinds_kept: &mut BTreeSet<ObjectKind>,
        room: &BoundedMemory,
    ) {
        let first_of_its_kind = kinds_kept.insert(found.kind);
        let is_kept = match found.recording {
            Recording::WithinTheCount => true,
            Recording::NotRecorded => first_of_its_kind,
            Recording::PastTheCount => {
                let has_room = first_of_its_kind
                    || self
                        .room_for_those_past_the_count
                        .get_or_insert_with(|| room.growing_room())
                        .grown_by(FIND_KEPT_BYTES);
                self.some_found_no_room |= !has_room;
                has_room
            }
        };
        if is_kept {
            self.at_once.push(found);
        }
    }
}
