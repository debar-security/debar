#![allow(clippy::arithmetic_side_effects, clippy::unwrap_used)]

use debar_formats::{
    Accounts, BoundedMemory, Decoded, Limit, LinesRead, Object, ObjectWindow, OpenedMessage,
    PlacesOnceDecoded, ReadBecause,
};
use debar_matching::WorkMeter;

use super::{MetIn, Name, NamesHeldBack, ROOM_FOR_A_NAME, UNITS_FOR_A_NAME};
use crate::not_scanned::{ContentNotScanned, NotScannedCause, WhatWasNotScanned};
use crate::readings_of_other_parts::PlaceInAContainer;
use crate::report::{LayerId, LimitEvent, OmittedContent};
use crate::texts_read::{
    MessageOpen, Place, PlaceOfAName, ROOM_FOR_A_STRETCH_COVERED, ROOM_FOR_A_TEXT, TextId,
};

const WHOLE: (u64, u64) = (100, 200);

struct Held {
    names: NamesHeldBack,
    accounts: Accounts,
    message: TextId,
    every_text: Vec<u8>,
}

fn message_open(text: &[u8]) -> MessageOpen<'static> {
    MessageOpen {
        object: Object::held(text.to_vec(), WorkMeter::unlimited()),
        places: PlacesOnceDecoded::within(&BoundedMemory::bounded_by(None)),
    }
}

fn no_escapes() -> Vec<u8> {
    b"w".repeat(2_000)
}

impl Held {
    fn of_a_message() -> Self {
        Self::within(None, u64::MAX)
    }

    fn within(room: Option<u64>, work: u64) -> Self {
        let accounts =
            Accounts::kept_apart(BoundedMemory::bounded_by(room), WorkMeter::allowing(work));
        let mut names = NamesHeldBack::kept_in(
            &accounts,
            &BoundedMemory::bounded_by(Some(0)),
            &BoundedMemory::default(),
        );
        let message = names.texts.message_within(None, &accounts).unwrap();
        Self {
            names,
            accounts,
            message,
            every_text: no_escapes(),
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
            put_before: 0,
            because,
        };
        let mut message = message_open(&self.every_text);
        self.names
            .texts
            .lines_of(container, lines, &mut message, &self.accounts)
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

    fn met_in(&self, text: TextId, at: Option<u64>) -> PlaceOfAName {
        PlaceOfAName {
            text,
            place: at.map(|at| Place {
                at,
                after: message_open(&self.every_text).bytes_before(at),
            }),
            in_what_was_made_from_it: false,
        }
    }

    fn damage(&mut self, text: TextId, at: Option<u64>) -> bool {
        let met_in = self.met_in(text, at);
        self.holds(MetIn::a_text_of_a_message(met_in), left_out())
    }

    fn damage_in_what_was_made_from(&mut self, text: TextId) -> bool {
        let met_in = PlaceOfAName {
            in_what_was_made_from_it: true,
            ..self.met_in(text, None)
        };
        self.holds(MetIn::a_text_of_a_message(met_in), left_out())
    }

    fn goes_on(&mut self, container: TextId, (from, to): (u64, u64), put_before: u8) -> TextId {
        let lines = LinesRead {
            from,
            to,
            decoded: Decoded::AsWritten,
            put_before,
            because: ReadBecause::ItMayBeReadSoToo,
        };
        let mut message = message_open(&self.every_text);
        let text = self
            .names
            .texts
            .lines_of(container, lines, &mut message, &self.accounts)
            .unwrap();
        self.names.texts.was_scanned(text);
        text
    }

    fn ends_at_a_delimiter(&mut self, container: TextId, stretch: (u64, u64)) {
        let mut message = message_open(&self.every_text);
        self.names.texts.a_part_ends_at_its_delimiter(
            container,
            stretch,
            &mut message,
            &self.accounts,
        );
    }

    fn scanned(&mut self, container: TextId, stretch: (u64, u64), decoded: Decoded) -> TextId {
        let text = self.lines(container, stretch, decoded, ReadBecause::ItMayBeReadSoToo);
        self.names.texts.was_scanned(text);
        text
    }

    fn uuencoded_data(&mut self, text: TextId, at: u64) {
        let met_in = self.met_in(text, Some(at));
        assert!(self.holds(MetIn::a_text_of_a_message(met_in), not_scanned()));
    }

    fn opened_as(&mut self, text: TextId, before: TextId, content_from: u64) {
        let before = OpenedMessage {
            opening: before.as_an_opening(),
            content_from: 0,
        };
        let mut message = message_open(&self.every_text);
        for (text, content_from) in [(TextId::opened_as(before.opening), 0), (text, content_from)] {
            self.names
                .texts
                .content_starts_at(text, content_from, &mut message, &self.accounts);
        }
        self.names.texts.was_opened_before(text, before);
    }

    fn named(mut self) -> usize {
        self.names.never_answered().len()
    }
}

fn left_out() -> Name {
    Name::LeftOut(LimitEvent {
        limit: Limit::DamagedStructure,
        layer: LayerId(0),
        declined_trust_only: false,
        omitted: OmittedContent::Extra,
    })
}

const fn not_scanned() -> Name {
    Name::NotScanned(left_unscanned())
}

const fn left_unscanned() -> ContentNotScanned {
    ContentNotScanned {
        first: LayerId(0),
        what: WhatWasNotScanned::Content("uuencoded-file"),
        cause: NotScannedCause::NotBuilt,
    }
}

#[test]
fn a_decoding_the_headers_state_answers_for_the_same_lines_as_written() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    held.as_stated_and_scanned(held.message, WHOLE);
    assert!(held.damage(written, None));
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
fn a_decoding_answers_only_for_the_parts_it_read_at_the_same_places() {
    for (place, decoded, is_scanned, named) in [
        (10, Decoded::Base64, true, 0),
        (11, Decoded::Base64, true, 1),
        (10, Decoded::YEnc, true, 1),
        (10, Decoded::Base64, false, 1),
    ] {
        let mut held = Held::of_a_message();
        let written = held.as_written(held.message, WHOLE);
        let stated = held.as_stated_and_scanned(held.message, WHOLE);
        let part = held.scanned(written, (10, 50), Decoded::Base64StartedAgainAfterPadding);
        let the_same = held.lines(stated, (place, 50), decoded, ReadBecause::ItMayBeReadSoToo);
        if is_scanned {
            held.names.texts.was_scanned(the_same);
        }
        assert!(held.damage(part, None));
        assert!(held.damage_in_what_was_made_from(part));
        assert_eq!(held.named(), 2 * named, "{place} {decoded:?} {is_scanned}");
    }
}

fn a_part_that_ends_later_as_written(ends_at_a_delimiter: Option<(u64, u64)>) -> Held {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    let stated = held.as_stated_and_scanned(held.message, WHOLE);
    let part = held.scanned(written, (10, 90), Decoded::QuotedPrintable);
    held.scanned(stated, (10, 50), Decoded::QuotedPrintable);
    if let Some(stretch) = ends_at_a_delimiter {
        held.ends_at_a_delimiter(written, stretch);
    }
    assert!(held.damage(part, None));
    let past_the_end = held.scanned(part, (45, 70), Decoded::Base64);
    assert!(held.damage(past_the_end, None));
    held
}

#[test]
fn a_part_read_to_another_end_is_answered_only_up_to_a_delimiter_the_text_as_written_knows() {
    for (ends_at_a_delimiter, named) in [
        (None, 2),
        (Some((10, 50)), 0),
        (Some((5, 50)), 0),
        (Some((10, 51)), 2),
        (Some((11, 50)), 2),
        (Some((10, 10)), 2),
    ] {
        let held = a_part_that_ends_later_as_written(ends_at_a_delimiter);
        assert_eq!(held.named(), named, "{ends_at_a_delimiter:?}");
    }
}

#[test]
fn a_text_that_goes_on_in_another_is_answered_by_the_decoding_of_the_whole() {
    const PUT_BEFORE: u8 = 24;
    let mut held = Held::of_a_message();
    held.as_written(held.message, WHOLE);
    let stated = held.as_stated_and_scanned(held.message, WHOLE);
    held.scanned(stated, (60, 80), Decoded::Base64);
    let going_on = held.goes_on(held.message, (110, WHOLE.1), PUT_BEFORE);
    let further_on = held.goes_on(going_on, (24 + 10, 24 + 90), PUT_BEFORE);
    let the_same = held.scanned(further_on, (24 + 40, 24 + 60), Decoded::Base64);
    let another = held.scanned(further_on, (24 + 41, 24 + 60), Decoded::Base64);
    for text in [going_on, further_on, the_same, another] {
        assert!(held.damage(text, None));
    }
    assert_eq!(held.named(), 1);
}

#[test]
fn a_part_of_a_message_attached_as_written_is_answered_by_the_same_part_of_the_same_message() {
    for (inner, named) in [(20, 0), (21, 1)] {
        let mut held = Held::of_a_message();
        let written = held.as_written(held.message, WHOLE);
        let stated = held.as_stated_and_scanned(held.message, WHOLE);
        let attached = held.as_written(written, (10, 90));
        let the_same = held.scanned(stated, (10, 90), Decoded::AsWritten);
        let part = held.scanned(attached, (20, 30), Decoded::Base64);
        held.scanned(the_same, (inner, 30), Decoded::Base64);
        assert!(held.damage(part, None));
        assert_eq!(held.named(), named, "{inner}");
    }
}

#[test]
fn what_was_made_from_lines_that_are_still_encoded_is_not_answered() {
    let mut held = Held::of_a_message();
    let written = held.as_written(held.message, WHOLE);
    held.as_stated_and_scanned(held.message, WHOLE);
    assert!(held.damage_in_what_was_made_from(written));
    assert_eq!(held.named(), 1);
}

#[test]
fn a_part_of_a_message_opened_before_answers_as_the_part_of_the_message_itself() {
    let mut held = Held::of_a_message();
    let before = held.scanned(held.message, (300, 400), Decoded::AsWritten);
    held.scanned(before, (10, 50), Decoded::Base64);
    let written = held.as_written(held.message, WHOLE);
    let stated = held.as_stated_and_scanned(held.message, WHOLE);
    held.opened_as(stated, before, 5);
    let part = held.scanned(written, (15, 55), Decoded::Base64);
    assert!(held.damage(part, None));
    assert_eq!(held.named(), 0);
}

#[test]
fn base64_with_escapes_in_the_middle_of_its_data_is_not_answered() {
    for (escape, named) in [(b"=0A", 1), (b"www", 0)] {
        let mut held = Held::of_a_message();
        held.every_text.splice(30..33, escape.iter().copied());
        let written = held.as_written(held.message, WHOLE);
        let stated = held.as_stated_and_scanned(held.message, WHOLE);
        let part = held.scanned(written, (10, 50), Decoded::Base64);
        held.scanned(stated, (10, 50), Decoded::Base64);
        assert!(held.damage(part, None));
        assert_eq!(held.named(), named);
    }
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
fn damage_of_a_block_is_answered_where_the_stated_decoding_has_a_block_too() {
    let mut held = Held::of_a_message();
    let stated = held.as_stated_and_scanned(held.message, WHOLE);
    held.a_block_announced_at(stated, 40, false);
    let written = held.as_written(held.message, WHOLE);
    for place in [99, 140, 141, 200] {
        assert!(held.damage(held.message, Some(place)));
    }
    for place in [40, 41] {
        assert!(held.damage(written, Some(place)));
        held.uuencoded_data(written, place);
    }
    assert_eq!(held.named(), 3 + 2);
}

#[test]
fn a_block_of_a_part_is_found_in_the_message_that_holds_the_part() {
    let mut held = Held::of_a_message();
    let stated = held.as_stated_and_scanned(held.message, WHOLE);
    held.a_block_announced_at(stated, 40, true);
    held.scanned(stated, (30, 90), Decoded::AsWritten);
    let written = held.as_written(held.message, WHOLE);
    let part = held.as_written(written, (30, 90));
    held.uuencoded_data(part, 10);
    held.uuencoded_data(part, 11);
    assert_eq!(held.named(), 1);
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
    let [of_a_missing_text, another] = [0, 1_000].map(|start| {
        let stretch = (start, start + 100);
        held.as_stated_and_scanned(held.message, stretch);
        held.as_written(held.message, stretch)
    });
    held.names.texts.misses_a_text_in(of_a_missing_text);
    assert!(held.damage(of_a_missing_text, None));
    assert!(held.damage(another, None));
    assert_eq!(held.named(), 1);
}

#[test]
fn a_text_refused_for_want_of_room_is_missing_in_what_holds_it() {
    const ROOM_FOR_FOUR_TEXTS_ONE_STATED: u64 = 4 * ROOM_FOR_A_TEXT + ROOM_FOR_A_STRETCH_COVERED;
    for (missing, named) in [(0, 0), (1, 1)] {
        let accounts = Accounts::kept_apart(
            BoundedMemory::bounded_by(Some(ROOM_FOR_FOUR_TEXTS_ONE_STATED - missing)),
            WorkMeter::unlimited(),
        );
        let extra_content = BoundedMemory::bounded_by(Some(ROOM_FOR_A_NAME));
        let mut names =
            NamesHeldBack::kept_in(&accounts, &extra_content, &BoundedMemory::default());
        let message = names.texts.message_within(None, &accounts).unwrap();
        let mut held = Held {
            names,
            accounts,
            message,
            every_text: no_escapes(),
        };
        let written = held.as_written(message, WHOLE);
        held.as_stated_and_scanned(message, WHOLE);
        let inside = LinesRead {
            from: 10,
            to: 20,
            decoded: Decoded::AsWritten,
            put_before: 0,
            because: ReadBecause::ItMayBeReadSoToo,
        };
        let mut open = message_open(&held.every_text);
        let recorded = held
            .names
            .texts
            .lines_of(written, inside, &mut open, &held.accounts);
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
        assert!(held.holds(MetIn::a_reading_of_other_parts(reading), left_out()));
        if scanned {
            let place = PlaceInAContainer::read_from(LayerId(0), &[window]).unwrap();
            held.names.readings.scanned_by_itself(place);
        }
        assert_eq!(held.named(), usize::from(!scanned));
    }
}

#[test]
fn a_name_met_in_a_text_of_a_reading_is_answered_by_either() {
    let window = ObjectWindow {
        offset: 0,
        length: 10,
    };
    for (the_reading_is, the_text_is, named) in [
        (false, false, 1),
        (true, false, 0),
        (false, true, 0),
        (true, true, 0),
    ] {
        let mut held = Held::of_a_message();
        let reading =
            held.names
                .readings
                .one_read_from(LayerId(0), &[window], None, &held.accounts);
        let written = held.as_written(held.message, WHOLE);
        let text = Some(held.met_in(written, None));
        assert!(held.holds(MetIn { reading, text }, left_out()));
        if the_reading_is {
            let place = PlaceInAContainer::read_from(LayerId(0), &[window]).unwrap();
            held.names.readings.scanned_by_itself(place);
        }
        if the_text_is {
            held.as_stated_and_scanned(held.message, WHOLE);
        }
        assert_eq!(held.named(), named, "{the_reading_is} {the_text_is}");
    }
}

#[test]
fn a_binhex_file_opened_answers_for_the_lines_it_was_read_from() {
    let whole_part = (100, 500);
    for (place, decoded, opened, named) in [
        (150, Decoded::AsWritten, true, 0),
        (150, Decoded::Base64, true, 0),
        (150, Decoded::AsWritten, false, 1),
        (99, Decoded::AsWritten, true, 1),
        (500, Decoded::AsWritten, true, 1),
    ] {
        let mut held = Held::of_a_message();
        let part = held.scanned(held.message, whole_part, decoded);
        if opened {
            held.names
                .texts
                .was_opened_as_a_binhex_file(part, &held.accounts);
        }
        let met_in = MetIn::a_text_of_a_message(held.met_in(held.message, Some(place)));
        assert!(held.holds(met_in, Name::ABinHexFileNotOpened(left_unscanned())));
        assert_eq!(held.named(), named, "{place} {decoded:?} {opened}");
    }
}

#[test]
fn a_binhex_file_opened_in_a_part_answers_for_the_message_around_it() {
    for (place, named) in [(140, 0), (125, 1), (190, 1)] {
        let mut held = Held::of_a_message();
        let forwarded = held.as_written(held.message, (100, 200));
        let shorter = held.as_written(forwarded, (30, 40));
        let longer = held.as_written(forwarded, (30, 60));
        for part in [shorter, longer] {
            held.names
                .texts
                .was_opened_as_a_binhex_file(part, &held.accounts);
        }
        let met_in = MetIn::a_text_of_a_message(held.met_in(held.message, Some(place)));
        assert!(held.holds(met_in, Name::ABinHexFileNotOpened(left_unscanned())));
        assert_eq!(held.named(), named, "{place}");
    }
}

#[test]
fn a_name_takes_the_room_of_its_text_too() {
    const TEXT: usize = 4_096;
    let a_programs_name = || {
        let mut text = String::with_capacity(TEXT);
        text.push_str("a program");
        Name::NotScanned(ContentNotScanned {
            first: LayerId(0),
            what: WhatWasNotScanned::SignatureProgram(text),
            cause: NotScannedCause::ProgramFault,
        })
    };
    let room = ROOM_FOR_A_NAME + u64::try_from(TEXT).unwrap();
    let mut elsewhere = Held::of_a_message();
    let window = ObjectWindow {
        offset: 0,
        length: 10,
    };
    let reading = elsewhere
        .names
        .readings
        .one_read_from(LayerId(0), &[window], None, &elsewhere.accounts)
        .unwrap();
    for (short_by, held) in [(1, false), (0, true)] {
        let accounts = Accounts::kept_apart(
            BoundedMemory::bounded_by(Some(room - short_by)),
            WorkMeter::unlimited(),
        );
        let mut names = NamesHeldBack::kept_in(
            &accounts,
            &BoundedMemory::bounded_by(Some(0)),
            &BoundedMemory::default(),
        );
        assert_eq!(
            names
                .hold_back(
                    MetIn::a_reading_of_other_parts(reading),
                    a_programs_name(),
                    &accounts
                )
                .is_ok(),
            held,
            "{short_by} bytes short"
        );
    }
}
