#![allow(clippy::unwrap_used)]

use debar_formats::{Accounts, BoundedMemory, ObjectWindow, ReadBy};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;

use super::{
    ObjectBegun, ROOM_FOR_A_PLACE, ReadingId, ReadingsOfOtherParts, UNITS_FOR_A_PLACE,
    WhereAPartBegins,
};
use crate::report::LayerId;

const PLACES: [ObjectWindow; 2] = [
    ObjectWindow {
        offset: 0,
        length: 10,
    },
    ObjectWindow {
        offset: 20,
        length: 10,
    },
];

fn is_a_reading(room: u64, work: u64) -> bool {
    let accounts = Accounts::kept_apart(
        BoundedMemory::bounded_by(Some(room)),
        WorkMeter::allowing(work),
    );
    ReadingsOfOtherParts::kept_in(&accounts, &BoundedMemory::default())
        .one_read_from(LayerId(0), &PLACES, None, &accounts)
        .is_some()
}

#[test]
fn a_reading_is_kept_only_with_room_and_work_for_each_of_its_places() {
    let room = 2 * ROOM_FOR_A_PLACE;
    let work = 2 * UNITS_FOR_A_PLACE;
    assert!(is_a_reading(room, work));
    assert!(!is_a_reading(room - 1, work));
    assert!(!is_a_reading(room, work - 1));
}

const BEGINS: WhereAPartBegins = WhereAPartBegins {
    container: LayerId(0),
    offset: 4_096,
};
const CABINET: ObjectBegun = ObjectBegun {
    begins: BEGINS,
    kind: ObjectKind::MicrosoftCabinet,
};

struct FoundAndReadCutShort {
    readings: ReadingsOfOtherParts,
    accounts: Accounts,
    found_in_the_raw_bytes: ReadingId,
    read_by_the_reference_alone: ReadingId,
}

impl FoundAndReadCutShort {
    fn cabinet() -> Self {
        let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::unlimited());
        let mut readings = ReadingsOfOtherParts::kept_in(&accounts, &BoundedMemory::default());
        let found_in_the_raw_bytes = readings
            .one_of_an_object_found_where_it_begins(CABINET, None, &accounts)
            .unwrap();
        let read_by_the_reference_alone = readings
            .one_of_a_part_the_reference_alone_reads(BEGINS, None, &accounts)
            .unwrap();
        Self {
            readings,
            accounts,
            found_in_the_raw_bytes,
            read_by_the_reference_alone,
        }
    }

    fn scanned(&mut self, object: ObjectBegun, read_by: ReadBy) {
        self.readings
            .begun_and_scanned_by_itself(object, read_by, &self.accounts);
    }

    fn answered(&self) -> (bool, bool) {
        let answered = |reading| self.readings.all_of_it_was_scanned_by_other_parts(reading);
        (
            answered(self.found_in_the_raw_bytes),
            answered(self.read_by_the_reference_alone),
        )
    }
}

#[test]
fn a_part_read_as_the_format_states_answers_for_both_other_readings_of_it() {
    let mut cabinet = FoundAndReadCutShort::cabinet();
    assert_eq!(cabinet.answered(), (false, false));
    cabinet.scanned(CABINET, ReadBy::TheFormat);
    assert_eq!(cabinet.answered(), (true, true));
}

#[test]
fn a_part_the_reference_alone_reads_answers_only_once_the_format_reads_it_alike_and_never_for_itself()
 {
    let mut cabinet = FoundAndReadCutShort::cabinet();
    cabinet.scanned(CABINET, ReadBy::TheReferenceAlone);
    assert_eq!(cabinet.answered(), (false, false));
    cabinet
        .readings
        .the_format_reads_alike_what_begins_at(BEGINS);
    assert_eq!(cabinet.answered(), (true, false));
}

#[test]
fn a_part_of_another_kind_place_or_container_answers_for_no_object_found() {
    for other in [
        ObjectBegun {
            kind: ObjectKind::Text,
            ..CABINET
        },
        ObjectBegun {
            begins: WhereAPartBegins {
                offset: 8_192,
                ..BEGINS
            },
            ..CABINET
        },
        ObjectBegun {
            begins: WhereAPartBegins {
                container: LayerId(1),
                ..BEGINS
            },
            ..CABINET
        },
    ] {
        let mut cabinet = FoundAndReadCutShort::cabinet();
        cabinet.scanned(other, ReadBy::TheFormat);
        assert!(!cabinet.answered().0, "{other:?}");
    }
}

#[test]
fn what_is_read_inside_an_object_answered_for_is_answered_for() {
    let mut cabinet = FoundAndReadCutShort::cabinet();
    let elsewhere = ObjectBegun {
        begins: WhereAPartBegins {
            container: LayerId(7),
            offset: 0,
        },
        ..CABINET
    };
    let inside = cabinet
        .readings
        .one_of_an_object_found_where_it_begins(
            elsewhere,
            Some(cabinet.found_in_the_raw_bytes),
            &cabinet.accounts,
        )
        .unwrap();
    cabinet.scanned(CABINET, ReadBy::TheFormat);
    assert!(
        cabinet
            .readings
            .all_of_it_was_scanned_by_other_parts(inside)
    );
}

#[test]
fn a_mark_is_answered_for_only_by_a_part_of_its_own_container_scanned_around_it() {
    let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::unlimited());
    let mut readings = ReadingsOfOtherParts::kept_in(&accounts, &BoundedMemory::default());
    let mut mark = |container, at| {
        readings
            .one_of_a_mark_that_may_lie_in_a_part(container, at..at + 4, None, &accounts)
            .unwrap()
    };
    let (inside, beside) = (mark(LayerId(0), 600), mark(LayerId(0), 1_022));
    let of_another = mark(LayerId(1), 600);
    readings.marks_settled_in(LayerId(0), |lies| 512 <= lies.start && lies.end <= 1_024);
    let answered = |reading| readings.all_of_it_was_scanned_by_other_parts(reading);
    assert_eq!(
        [inside, beside, of_another].map(answered),
        [true, false, false]
    );
}

#[test]
fn only_what_is_met_in_an_object_read_past_its_part_is_told_to_be() {
    let mut cabinet = FoundAndReadCutShort::cabinet();
    let inside = |cabinet: &mut FoundAndReadCutShort, around| {
        cabinet
            .readings
            .one_of_a_part_the_reference_alone_reads(BEGINS, Some(around), &cabinet.accounts)
            .unwrap()
    };
    let (found, by_the_reference) = (
        cabinet.found_in_the_raw_bytes,
        cabinet.read_by_the_reference_alone,
    );
    let (in_the_one_found, in_the_other) = (
        inside(&mut cabinet, found),
        inside(&mut cabinet, by_the_reference),
    );
    let is_told = |reading| cabinet.readings.is_of_an_object_read_past_its_part(reading);
    assert_eq!(
        [found, in_the_one_found, by_the_reference, in_the_other].map(is_told),
        [true, true, false, false]
    );
}
