#![allow(clippy::unwrap_used)]

use debar_formats::{
    Accounts, BoundedMemory, Decoded, Limit, LinesRead, ObjectWindow, OpenedMessage, ReadBecause,
};
use debar_matching::WorkMeter;

use super::{MetIn, Name, NamesHeldBack, ROOM_FOR_A_NAME, UNITS_FOR_A_NAME};
use crate::not_scanned::{ContentNotScanned, NotScannedCause, WhatWasNotScanned};
use crate::readings_of_other_parts::PlaceInAContainer;
use crate::report::{LayerId, LimitEvent, OmittedContent};
use crate::texts_read::{ROOM_FOR_A_TEXT, TextId};

const WHOLE: (u64, u64) = (100, 200);

struct Held {
    names: NamesHeldBack,
    accounts: Accounts,
    message: TextId,
}

impl Held {
    fn of_a_message() -> Self {
        Self::within(None, u64::MAX)
    }

    fn within(room: Option<u64>, work: u64) -> Self {
        let accounts =
            Accounts::kept_apart(BoundedMemory::bounded_by(room), WorkMeter::allowing(work));
        let mut names = NamesHeldBack::kept_in(&accounts, &BoundedMemory::bounded_by(Some(0)));
        let message = names.texts.message_within(None, &accounts).unwrap();
        Self {
            names,
            accounts,
            message,
        }
    }

    fn lines(
        &mut self,
        container: TextId,
        (from, to): (u64, u64),
        decoded: Decoded,
        because: ReadBecause,
    ) -> TextId {
        let lines = LinesRead {
            from,
            to,
            decoded,
            because,
        };
        self.names
            .texts
            .lines_of(container, lines, &self.accounts)
            .unwrap()
    }

    fn as_written(&mut self, container: TextId, stretch: (u64, u64)) -> TextId {
        self.lines(
            container,
            stretch,
            Decoded::AsWritten,
            ReadBecause::ItMayBeReadSoToo,
        )
    }

    fn as_stated(&mut self, container: TextId, stretch: (u64, u64)) -> TextId {
        self.lines(
            container,
            stretch,
            Decoded::QuotedPrintable,
            ReadBecause::TheHeadersStateOnlyThis,
        )
    }

    fn as_stated_and_scanned(&mut self, container: TextId, stretch: (u64, u64)) -> TextId {
        let text = self.as_stated(container, stretch);
        self.names.texts.was_scanned(text);
        text
    }

    fn a_block_announced_at(&mut self, container: TextId, at: u64, whole: bool) -> TextId {
        let text = self.lines(
            container,
            (at + 10, at + 20),
            Decoded::Uuencoded,
            ReadBecause::ABlockIsAnnounced { at, whole },
        );
        self.names.texts.was_scanned(text);
        text
    }

    fn holds(&mut self, met_in: MetIn, name: Name) -> bool {
        self.names.hold_back(met_in, name, &self.accounts).is_ok()
    }

    fn damage(&mut self, text: TextId, place: Option<u64>) -> bool {
        self.holds(MetIn::ATextOfAMessage { text, place }, left_out(text))
    }

    fn uuencoded_data(&mut self, text: TextId, at: u64) {
        let met_in = MetIn::ATextOfAMessage {
            text,
            place: Some(at),
        };
        assert!(self.holds(met_in, not_scanned()));
    }

    fn opened_as(&mut self, text: TextId, before: TextId, content_from: u64) {
        let before = OpenedMessage {
            opening: before.as_an_opening(),
            content_from: 0,
        };
        self.names
            .texts
            .was_opened_before(text, before, content_from);
    }

    fn named(mut self) -> usize {
        self.names.never_answered().len()
    }
}

fn left_out(TextId(text): TextId) -> Name {
    Name::LeftOut(LimitEvent {
        limit: Limit::DamagedStructure,
        layer: LayerId(u64::try_from(text).unwrap()),
        declined_trust_only: false,
        omitted: OmittedContent::Extra,
    })
}

const fn not_scanned() -> Name {
    Name::NotScanned(ContentNotScanned {
        first: LayerId(0),
        what: WhatWasNotScanned::Content("uuencoded-file"),
        cause: NotScannedCause::NotBuilt,
    })
}

#[test]
fn a_decoding_the_headers_state_answers_for_the_same_lines_as_written() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    held.as_stated_and_scanned(held.message, WHOLE);
    assert!(held.damage(written, None));
    held.uuencoded_data(written, 5);
    assert_eq!(held.named(), 0);
}

#[test]
fn a_decoding_never_scanned_or_not_of_every_line_answers_nothing() {
    for (stretch, scanned) in [(WHOLE, false), ((100, 199), true), ((101, 200), true)] {
        let mut held = Held::of_a_message();
        let written = held.as_written(held.message, WHOLE);
        let stated = held.as_stated(held.message, stretch);
        if scanned {
            held.names.texts.was_scanned(stated);
        }
        assert!(held.damage(written, None));
        assert_eq!(held.named(), 1, "{stretch:?} {scanned}");
    }
}

#[test]
fn a_decoding_nobody_stated_answers_nothing() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    let decoded = held.lines(
        held.message,
        WHOLE,
        Decoded::QuotedPrintable,
        ReadBecause::ItMayBeReadSoToo,
    );
    held.names.texts.was_scanned(decoded);
    assert!(held.damage(written, None));
    assert_eq!(held.named(), 1);
}

#[test]
fn what_is_met_in_the_decoding_the_headers_state_is_never_held_back() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    held.names.texts.was_scanned(written);
    let stated = held.as_stated_and_scanned(held.message, WHOLE);
    assert!(!held.damage(stated, None));
}

#[test]
fn an_answer_holds_for_everything_made_of_the_lines_as_written() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    held.as_stated_and_scanned(held.message, WHOLE);
    let inside = held.as_stated_and_scanned(written, (10, 20));
    assert!(held.damage(inside, None));
    assert_eq!(held.named(), 0);
}

#[test]
fn a_text_opened_before_from_another_place_is_read_there_too() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    held.as_stated_and_scanned(held.message, WHOLE);
    assert!(held.damage(written, None));
    let elsewhere = held.as_written(held.message, (300, 400));
    held.opened_as(elsewhere, written, 0);
    assert_eq!(held.named(), 1);
}

#[test]
fn texts_that_were_opened_as_one_another_do_not_answer_for_themselves() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    let stated = held.as_stated_and_scanned(held.message, WHOLE);
    held.opened_as(stated, written, 0);
    assert!(held.damage(written, None));
    assert_eq!(held.named(), 1);
}

#[test]
fn damage_in_lines_the_headers_state_as_encoded_is_answered_where_they_are_decoded() {
    let mut held = Held::of_a_message();
    held.as_stated_and_scanned(held.message, WHOLE);
    for place in [99, 100, 199, 200] {
        assert!(held.damage(held.message, Some(place)));
    }
    assert_eq!(held.named(), 2);
}

#[test]
fn each_mark_of_uuencoded_data_is_answered_only_by_the_block_it_announces() {
    let mut held = Held::of_a_message();
    held.a_block_announced_at(held.message, 40, true);
    held.uuencoded_data(held.message, 40);
    held.uuencoded_data(held.message, 70);
    assert_eq!(held.named(), 1);
}

#[test]
fn a_block_not_decoded_whole_answers_nothing() {
    let mut held = Held::of_a_message();
    held.a_block_announced_at(held.message, 40, false);
    held.uuencoded_data(held.message, 40);
    assert_eq!(held.named(), 1);
}

#[test]
fn a_block_is_found_from_the_lines_as_written_and_from_the_message_opened_before() {
    let mut held = Held::of_a_message();
    held.a_block_announced_at(held.message, 140, true);
    let written = held.as_written(held.message, WHOLE);
    held.uuencoded_data(written, 40);
    let decoded = held.lines(
        held.message,
        (300, 500),
        Decoded::Base64,
        ReadBecause::ItMayBeReadSoToo,
    );
    held.opened_as(decoded, held.message, 5);
    held.uuencoded_data(decoded, 145);
    assert_eq!(held.named(), 0);
}

#[test]
fn a_block_of_a_text_does_not_answer_for_what_the_text_was_decoded_from() {
    let mut held = Held::of_a_message();
    held.a_block_announced_at(held.message, 140, true);
    let decoded = held.lines(
        held.message,
        WHOLE,
        Decoded::Base64,
        ReadBecause::ItMayBeReadSoToo,
    );
    held.uuencoded_data(decoded, 40);
    assert_eq!(held.named(), 1);
}

#[test]
fn a_text_not_recorded_leaves_only_what_holds_it_without_an_answer() {
    let mut held = Held::of_a_message();
    let mut texts = Vec::new();
    for start in [0, 1_000] {
        let stretch = (start, start + 100);
        texts.push(held.as_written(held.message, stretch));
        held.as_stated_and_scanned(held.message, stretch);
    }
    let [of_a_missing_text, another] = texts[..] else {
        unreachable!()
    };
    held.names.texts.misses_a_text_in(of_a_missing_text);
    assert!(held.damage(of_a_missing_text, None));
    assert!(held.damage(another, None));
    assert_eq!(held.named(), 1);
}

#[test]
fn a_text_refused_for_want_of_room_is_missing_in_what_holds_it() {
    for (room, named) in [(4 * ROOM_FOR_A_TEXT, 0), (4 * ROOM_FOR_A_TEXT - 1, 1)] {
        let accounts = Accounts::kept_apart(
            BoundedMemory::bounded_by(Some(room)),
            WorkMeter::unlimited(),
        );
        let extra_content = BoundedMemory::bounded_by(Some(ROOM_FOR_A_NAME));
        let mut names = NamesHeldBack::kept_in(&accounts, &extra_content);
        let message = names.texts.message_within(None, &accounts).unwrap();
        let mut held = Held {
            names,
            accounts,
            message,
        };
        let written = held.as_written(message, WHOLE);
        held.as_stated_and_scanned(message, WHOLE);
        let inside = LinesRead {
            from: 10,
            to: 20,
            decoded: Decoded::AsWritten,
            because: ReadBecause::ItMayBeReadSoToo,
        };
        let recorded = held.names.texts.lines_of(written, inside, &held.accounts);
        assert_eq!(recorded.is_some(), named == 0);
        assert!(held.damage(written, None));
        assert_eq!(held.named(), named);
    }
}

#[test]
fn a_name_is_held_back_only_with_room_and_work_for_it() {
    for (room, work, is_held) in [(0, 0, true), (1, 0, false), (0, 1, false)] {
        let mut held = Held::within(
            Some(2 * ROOM_FOR_A_TEXT + ROOM_FOR_A_NAME - room),
            3 * UNITS_FOR_A_NAME - work,
        );
        let written = held.as_written(held.message, WHOLE);
        assert_eq!(held.damage(written, None), is_held, "{room} {work}");
    }
}

#[test]
fn damage_of_a_reading_of_other_parts_is_answered_once_each_part_is_scanned() {
    let window = ObjectWindow {
        offset: 0,
        length: 10,
    };
    for scanned in [true, false] {
        let mut held = Held::of_a_message();
        let reading = held
            .names
            .readings
            .one_read_from(LayerId(0), &[window], None, &held.accounts)
            .unwrap();
        assert!(held.holds(MetIn::AReadingOfOtherParts(reading), left_out(held.message)));
        if scanned {
            let place = PlaceInAContainer::read_from(LayerId(0), &[window]).unwrap();
            held.names.readings.scanned_by_itself(place);
        }
        assert_eq!(held.named(), usize::from(!scanned));
    }
}
