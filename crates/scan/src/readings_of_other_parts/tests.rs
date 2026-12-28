#![allow(clippy::unwrap_used)]

use debar_formats::{Accounts, BoundedMemory, ObjectWindow, ReadBy};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;

use super::{
    ObjectBegun, ObjectHeldWhole, ObjectMarked, PARTS_IN_THE_ROOM_OF_CONTAINERS, PartRead,
    ROOM_FOR_A_PLACE, ReadingId, ReadingsOfOtherParts, UNITS_FOR_A_PLACE,
    UNITS_FOR_FINDING_AN_OBJECT_HELD_WHOLE, WhereAPartBegins,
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
const ITSELF: ObjectHeldWhole = ObjectHeldWhole {
    starts_at: 0,
    kind: ObjectKind::MicrosoftCabinet,
};
const LENGTH: u64 = 1_500;
const BY_THE_FORMAT: PartRead = PartRead {
    begins: BEGINS,
    read_by: ReadBy::TheFormat,
};
const BY_THE_REFERENCE: PartRead = PartRead {
    begins: BEGINS,
    read_by: ReadBy::TheReferenceAlone,
};

const fn at(offset: u64) -> WhereAPartBegins {
    WhereAPartBegins {
        container: LayerId(0),
        offset,
    }
}

const fn cabinet_marked_at(offset: u64) -> ObjectMarked {
    ObjectMarked {
        begun: ObjectBegun {
            begins: at(offset),
            kind: ObjectKind::MicrosoftCabinet,
        },
        mark_ends_at: offset.saturating_add(4),
    }
}

struct Settling {
    readings: ReadingsOfOtherParts,
    accounts: Accounts,
}

impl Settling {
    fn new() -> Self {
        let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::unlimited());
        let readings = ReadingsOfOtherParts::kept_in(&accounts, &BoundedMemory::default());
        Self { readings, accounts }
    }

    fn found(&mut self, object: ObjectBegun) -> ReadingId {
        self.found_inside(object, None)
    }

    fn found_inside(&mut self, object: ObjectBegun, inside: Option<ReadingId>) -> ReadingId {
        self.readings
            .one_of_an_object_found_where_it_begins(object, inside, &self.accounts)
            .unwrap()
    }

    fn cut_short_by_the_reference(&mut self) -> ReadingId {
        self.readings
            .one_of_a_part_the_reference_alone_reads(BEGINS, None, &self.accounts)
            .unwrap()
    }

    fn marked(&mut self, mark: ObjectMarked) -> ReadingId {
        self.readings
            .one_of_a_mark_that_may_lie_in_a_part(mark, None, &self.accounts)
            .unwrap()
    }

    fn begins(&mut self, part: PartRead) {
        let its_bytes = [ObjectWindow {
            offset: part.begins.offset,
            length: LENGTH,
        }];
        self.readings
            .a_part_begins(part, &its_bytes, &self.accounts);
    }

    fn holds(&mut self, part: PartRead, object: ObjectHeldWhole) {
        if !self.readings.begun.contains_key(&part) {
            self.begins(part);
        }
        self.readings
            .holds_whole(part, object, LENGTH, &self.accounts);
    }

    fn lies(&mut self, part: PartRead, windows: &[(u64, u64)]) {
        let windows: Vec<ObjectWindow> = windows
            .iter()
            .map(|&(offset, length)| ObjectWindow { offset, length })
            .collect();
        self.readings.lies_in(part, &windows, &self.accounts);
    }

    fn is_answered(&self, reading: ReadingId) -> bool {
        self.readings.answered_by_other_parts().holds(reading)
    }
}

#[test]
fn a_part_that_holds_the_object_whole_answers_for_what_was_read_past_it() {
    let mut settling = Settling::new();
    let found = settling.found(CABINET);
    settling.begins(BY_THE_FORMAT);
    settling.readings.a_part_was_scanned(BY_THE_FORMAT);
    assert!(!settling.is_answered(found));
    settling.holds(BY_THE_FORMAT, ITSELF);
    assert!(settling.is_answered(found));
}

#[test]
fn a_part_the_format_reads_answers_for_the_reference_cutting_it_short_whatever_it_holds() {
    let mut settling = Settling::new();
    let cut_short = settling.cut_short_by_the_reference();
    settling.holds(BY_THE_REFERENCE, ITSELF);
    assert!(!settling.is_answered(cut_short));
    settling.begins(BY_THE_FORMAT);
    settling.readings.a_part_was_scanned(BY_THE_FORMAT);
    assert!(settling.is_answered(cut_short));
}

#[test]
fn a_part_the_reference_alone_reads_answers_only_once_the_format_reads_it_alike() {
    let mut settling = Settling::new();
    let found = settling.found(CABINET);
    let marked = settling.marked(cabinet_marked_at(BEGINS.offset));
    settling.holds(BY_THE_REFERENCE, ITSELF);
    settling.lies(BY_THE_REFERENCE, &[(BEGINS.offset, LENGTH)]);
    assert!(!settling.is_answered(found) && !settling.is_answered(marked));
    settling
        .readings
        .the_format_reads_alike_what_begins_at(BEGINS, &settling.accounts);
    assert!(settling.is_answered(found) && settling.is_answered(marked));
}

#[test]
fn a_part_of_another_kind_place_or_container_answers_for_no_object_found() {
    let elsewhere = |begins| PartRead {
        begins,
        ..BY_THE_FORMAT
    };
    let in_another_container = WhereAPartBegins {
        container: LayerId(1),
        ..BEGINS
    };
    for (part, object) in [
        (
            BY_THE_FORMAT,
            ObjectHeldWhole {
                kind: ObjectKind::Text,
                ..ITSELF
            },
        ),
        (
            BY_THE_FORMAT,
            ObjectHeldWhole {
                starts_at: 1,
                ..ITSELF
            },
        ),
        (elsewhere(at(8_192)), ITSELF),
        (elsewhere(in_another_container), ITSELF),
    ] {
        let mut settling = Settling::new();
        let found = settling.found(CABINET);
        settling.holds(part, object);
        assert!(!settling.is_answered(found), "{part:?} {object:?}");
    }
}

#[test]
fn what_is_read_inside_an_object_answered_for_is_answered_for() {
    let mut settling = Settling::new();
    let found = settling.found(CABINET);
    let inside = settling.found_inside(
        ObjectBegun {
            begins: at(0),
            ..CABINET
        },
        Some(found),
    );
    assert!(!settling.is_answered(inside));
    settling.holds(BY_THE_FORMAT, ITSELF);
    assert!(settling.is_answered(inside));
}

#[test]
fn a_mark_is_answered_for_only_where_a_part_holds_the_object_it_starts_whole() {
    let mut settling = Settling::new();
    let marks = [600, 1_022, 3_000, 9_000].map(|offset| settling.marked(cabinet_marked_at(offset)));
    let of_another_container = settling.marked(ObjectMarked {
        begun: ObjectBegun {
            begins: WhereAPartBegins {
                container: LayerId(1),
                offset: 600,
            },
            ..CABINET
        },
        mark_ends_at: 604,
    });
    let part = PartRead {
        begins: at(512),
        read_by: ReadBy::TheFormat,
    };
    settling.lies(part, &[(512, 512), (2_048, 512), (2_560, 512)]);
    let answered = |settling: &Settling| marks.map(|mark| settling.is_answered(mark));
    assert_eq!(answered(&settling), [false; 4]);
    for starts_at in [88, 510, 512 + 952] {
        settling.holds(
            part,
            ObjectHeldWhole {
                starts_at,
                ..ITSELF
            },
        );
    }
    assert_eq!(answered(&settling), [true, false, true, false]);
    assert!(!settling.is_answered(of_another_container));
}

#[test]
fn a_part_that_overlaps_another_takes_nothing_from_what_the_other_answers_for() {
    let part_at = |offset| PartRead {
        begins: at(offset),
        read_by: ReadBy::TheFormat,
    };
    let held_at = |starts_at| ObjectHeldWhole {
        starts_at,
        ..ITSELF
    };
    let longer = part_at(512);
    let around = part_at(1_536);
    for windows_of_the_other in [
        &[(1_024, 128)][..],
        &[(1_024, 1_536)],
        &[(8_192, 512), (512, 128)],
        &[(8_192, 512), (512, 2_048)],
    ] {
        for the_other_is_told_first in [false, true] {
            let mut settling = Settling::new();
            let mark = settling.marked(cabinet_marked_at(1_536));
            let passing = settling.found(ObjectBegun {
                begins: around.begins,
                ..CABINET
            });
            settling.readings.passed_over_a_mark(
                passing,
                cabinet_marked_at(1_600),
                &settling.accounts,
            );
            settling.holds(around, ITSELF);
            let other = part_at(windows_of_the_other[0].0);
            settling.holds(other, held_at(4));
            let mut told = [
                (longer, &[(512, 2_048)][..]),
                (around, &[(1_536, 512)]),
                (other, windows_of_the_other),
            ];
            if the_other_is_told_first {
                told.reverse();
            }
            for (part, windows) in told {
                settling.lies(part, windows);
            }
            assert!(settling.is_answered(mark));
            assert!(settling.is_answered(passing));
        }
    }

    for told_in_order in [[0, 1], [1, 0]] {
        let mut settling = Settling::new();
        let mark = settling.marked(cabinet_marked_at(1_536));
        let of_the_shorter = settling.marked(cabinet_marked_at(1_028));
        settling.holds(longer, held_at(1_024));
        settling.holds(part_at(1_024), held_at(4));
        let told = [(longer, [(512, 2_048)]), (part_at(1_024), [(1_024, 128)])];
        for number in told_in_order {
            let (part, windows) = &told[number];
            settling.lies(*part, windows);
        }
        assert!(settling.is_answered(mark));
        assert!(settling.is_answered(of_the_shorter));
    }
}

#[test]
fn a_mark_is_answered_for_only_from_the_stretch_its_object_starts_in() {
    let mut settling = Settling::new();
    let at_its_start = settling.marked(cabinet_marked_at(512));
    let at_its_second_stretch = settling.marked(cabinet_marked_at(4_096));
    let part = PartRead {
        begins: at(512),
        read_by: ReadBy::TheFormat,
    };
    settling.holds(part, ITSELF);
    settling.lies(part, &[(512, 512), (4_096, 512)]);
    assert!(settling.is_answered(at_its_start));
    assert!(!settling.is_answered(at_its_second_stretch));
}

#[test]
fn of_two_parts_holding_one_object_the_one_that_goes_on_further_answers_for_its_mark() {
    for ends_of_the_first_and_the_second in [[1_538, 2_560], [2_560, 1_538]] {
        let mut settling = Settling::new();
        let mark = settling.marked(cabinet_marked_at(1_536));
        for (begins, ends) in [512, 1_024]
            .into_iter()
            .zip(ends_of_the_first_and_the_second)
        {
            let part = PartRead {
                begins: at(begins),
                read_by: ReadBy::TheFormat,
            };
            let object = ObjectHeldWhole {
                starts_at: 1_536 - begins,
                ..ITSELF
            };
            settling.holds(part, object);
            settling.lies(part, &[(begins, ends - begins)]);
        }
        assert!(settling.is_answered(mark));
    }
}

#[test]
fn a_mark_passed_over_lies_in_the_object_only_whole_and_in_its_own_container() {
    let passing = |container: u64, offset: u64| {
        let mut settling = Settling::new();
        let found = settling.found(CABINET);
        settling.holds(BY_THE_FORMAT, ITSELF);
        settling.lies(BY_THE_FORMAT, &[(BEGINS.offset, 1_024), (8_192, 1_024)]);
        let over = ObjectMarked {
            begun: ObjectBegun {
                begins: WhereAPartBegins {
                    container: LayerId(container),
                    offset,
                },
                ..CABINET
            },
            mark_ends_at: offset + 4,
        };
        settling
            .readings
            .passed_over_a_mark(found, over, &settling.accounts);
        settling.is_answered(found)
    };
    let last_whole = BEGINS.offset + 1_024 - 4;
    assert!(passing(0, last_whole));
    assert!(!passing(0, last_whole + 1));
    assert!(!passing(1, last_whole));
}

#[test]
fn an_object_read_past_its_part_is_answered_for_only_with_every_mark_it_passed_over() {
    let passing = |over: ObjectMarked| {
        let mut settling = Settling::new();
        let found = settling.found(CABINET);
        settling.holds(BY_THE_FORMAT, ITSELF);
        settling.lies(BY_THE_FORMAT, &[(BEGINS.offset, 1_024), (8_192, 1_024)]);
        let other = PartRead {
            begins: at(6_144),
            read_by: ReadBy::TheFormat,
        };
        settling.lies(other, &[(6_144, 512)]);
        settling.holds(other, ITSELF);
        settling
            .readings
            .passed_over_a_mark(found, over, &settling.accounts);
        settling.is_answered(found)
    };
    for (offset, is_answered) in [
        (BEGINS.offset + 100, true),
        (8_192 + LENGTH - 1_024 - 1, true),
        (8_192 + LENGTH - 1_024, false),
        (6_144, true),
        (6_145, false),
        (7_168, false),
    ] {
        assert_eq!(passing(cabinet_marked_at(offset)), is_answered, "{offset}");
    }
}

#[test]
fn a_mark_passed_over_without_room_to_keep_it_leaves_its_reading_unanswered() {
    let accounts = Accounts::kept_apart(
        BoundedMemory::bounded_by(Some(ROOM_FOR_A_PLACE)),
        WorkMeter::unlimited(),
    );
    let readings = ReadingsOfOtherParts::kept_in(&accounts, &BoundedMemory::default());
    let mut settling = Settling { readings, accounts };
    let found = settling.found(CABINET);
    settling.holds(BY_THE_FORMAT, ITSELF);
    assert!(settling.is_answered(found));
    settling.readings.passed_over_a_mark(
        found,
        cabinet_marked_at(BEGINS.offset),
        &settling.accounts,
    );
    assert!(!settling.is_answered(found));
}

#[test]
fn only_what_is_met_in_an_object_read_past_its_part_is_told_to_be() {
    let mut settling = Settling::new();
    let found = settling.found(CABINET);
    let by_the_reference = settling.cut_short_by_the_reference();
    let in_the_one_found = settling.found_inside(CABINET, Some(found));
    let marked = settling.marked(cabinet_marked_at(0));
    let is_told = |reading| {
        settling
            .readings
            .is_of_an_object_read_past_its_part(reading)
    };
    assert_eq!(
        [found, in_the_one_found, by_the_reference, marked].map(is_told),
        [true, true, false, false]
    );
}

#[test]
fn neither_of_two_parts_that_begin_at_one_place_answers_for_an_object_found_there() {
    for holds_before_the_other_begins in [true, false] {
        let mut settling = Settling::new();
        let found = settling.found(CABINET);
        let marked = settling.marked(cabinet_marked_at(BEGINS.offset));
        settling.begins(BY_THE_FORMAT);
        settling.lies(BY_THE_FORMAT, &[(BEGINS.offset, LENGTH)]);
        if holds_before_the_other_begins {
            settling.holds(BY_THE_FORMAT, ITSELF);
            assert!(settling.is_answered(found) && settling.is_answered(marked));
        }
        settling.begins(BY_THE_FORMAT);
        settling.holds(BY_THE_FORMAT, ITSELF);
        assert!(!settling.is_answered(found) && !settling.is_answered(marked));
    }
}

#[test]
fn a_part_is_read_by_the_format_only_once_each_that_begins_there_was_scanned() {
    let mut settling = Settling::new();
    let cut_short = settling.cut_short_by_the_reference();
    settling.begins(BY_THE_FORMAT);
    settling.begins(BY_THE_FORMAT);
    settling.readings.a_part_was_scanned(BY_THE_FORMAT);
    assert!(!settling.is_answered(cut_short));
    settling.readings.a_part_was_scanned(BY_THE_FORMAT);
    assert!(settling.is_answered(cut_short));
}

#[test]
fn a_part_there_was_no_room_to_keep_leaves_every_reading_unanswered() {
    let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::unlimited());
    let containers = BoundedMemory::bounded_by(Some(
        2 * PARTS_IN_THE_ROOM_OF_CONTAINERS.get() * ROOM_FOR_A_PLACE,
    ));
    let readings = ReadingsOfOtherParts::kept_in(&accounts, &containers);
    let mut settling = Settling { readings, accounts };
    let found = settling.found(CABINET);
    let cut_short = settling.cut_short_by_the_reference();
    settling.holds(BY_THE_FORMAT, ITSELF);
    settling.readings.a_part_was_scanned(BY_THE_FORMAT);
    assert!(settling.is_answered(found) && settling.is_answered(cut_short));
    settling.begins(PartRead {
        begins: at(8_192),
        ..BY_THE_FORMAT
    });
    assert!(!settling.is_answered(found) && !settling.is_answered(cut_short));
}

#[test]
fn an_object_held_whole_is_kept_only_with_the_work_of_keeping_and_of_finding_it() {
    const OBJECT_PART_AND_READING: u64 = 3;
    let work = OBJECT_PART_AND_READING * UNITS_FOR_A_PLACE + UNITS_FOR_FINDING_AN_OBJECT_HELD_WHOLE;
    let is_answered_within = |work: u64| {
        let accounts = Accounts::kept_apart(BoundedMemory::default(), WorkMeter::allowing(work));
        let readings = ReadingsOfOtherParts::kept_in(&accounts, &BoundedMemory::default());
        let mut settling = Settling { readings, accounts };
        let found = settling.found(CABINET);
        settling.holds(BY_THE_FORMAT, ITSELF);
        settling.is_answered(found)
    };
    assert!(is_answered_within(work));
    assert!(!is_answered_within(work - 1));
}

#[test]
fn only_a_part_as_long_as_its_places_holds_what_was_scanned() {
    let mut settling = Settling::new();
    assert!(
        !settling
            .readings
            .reads_as_many_bytes_as(BY_THE_FORMAT, LENGTH)
    );
    settling.begins(BY_THE_FORMAT);
    assert!(
        settling
            .readings
            .reads_as_many_bytes_as(BY_THE_FORMAT, LENGTH)
    );
    assert!(
        !settling
            .readings
            .reads_as_many_bytes_as(BY_THE_FORMAT, LENGTH + 1)
    );
}
