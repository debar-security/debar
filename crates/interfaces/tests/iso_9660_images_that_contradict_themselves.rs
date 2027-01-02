#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/iso_9660_discs.rs"]
#[allow(dead_code)]
mod iso_9660_discs;
#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "modules/optical_image_scans.rs"]
#[allow(dead_code)]
mod optical_image_scans;

use iso_9660_discs::{
    BOOT, CATALOG, DESCRIPTORS, Disc, FIRST, INNER, JOLIET, NAMED, PRIMARY, ROOT, SECOND, SECTOR,
    SUPPLEMENTARY, a_directory, descriptor, directory, file, first, holds, listing, low, record,
    second, terminator, text,
};
use iso_9660_image::stored_twice;

const OTHER_ROOT: usize = 52;
const OTHER_INNER: usize = 54;
const WIDE_ROOT: usize = 56;
const OTHER_WIDE_ROOT: usize = 58;
const MOVED: usize = 60;
const OTHER_MOVED: usize = 61;
const PARENT: usize = 62;
const FIELDS: usize = 63;
const OTHER_FIELDS: usize = 64;
const TABLES: [usize; 4] = [65, 66, 67, 68];
const ONLY_IN_A_TABLE: [usize; 4] = [70, 71, 72, 73];
const FILES: usize = 80;
const EVERY_FILE: [&str; 5] = ["first", "second", "wide", "moved", "of the tables"];
const TABLE_FIELDS: [usize; 4] = [140, 144, 148, 152];

#[derive(Clone, Copy)]
struct Twin {
    of: &'static str,
    at: usize,
    bytes: usize,
    other: usize,
    leads_to: Option<&'static str>,
}

#[derive(Clone, Copy)]
enum StoredCopy {
    LowByteFirst,
    HighByteFirst,
}

fn text_at(name: &str) -> usize {
    [
        "wide",
        "moved",
        "of the tables",
        "the other root",
        "past the root",
        "the other place",
        "the other directory",
        "past the directory",
        "the other wide root",
        "the other move",
        "the parent",
        "the other fields",
        "in smaller blocks",
        "the own place",
    ]
    .iter()
    .position(|known| *known == name)
    .map(|nth| FILES + nth)
    .unwrap()
}

fn leading_to(name: &str) -> Vec<u8> {
    file("FILE.TXT;1", text_at(name), 60)
}

fn with_fields(mut record: Vec<u8>, fields: &[u8]) -> Vec<u8> {
    record.extend(fields);
    record.resize(record.len().next_multiple_of(2), 0);
    record[0] = u8::try_from(record.len()).unwrap();
    record
}

fn moved_to(sector: usize) -> Vec<u8> {
    [&b"CL\x0c\x01"[..], &twice(sector)].concat()
}

fn twice(value: usize) -> Vec<u8> {
    stored_twice(u32::try_from(value).unwrap())
}

fn table_entry(sector: usize, nth: usize) -> Vec<u8> {
    let block = u32::try_from(sector).unwrap();
    let block = if nth < 2 {
        block.to_le_bytes()
    } else {
        block.to_be_bytes()
    };
    [&[1, 0][..], &block, &[1, 1, 0, 0]].concat()
}

fn whole() -> Disc {
    let goes_on = [&b"CE\x1c\x01"[..], &twice(FIELDS), &twice(0), &twice(12)].concat();
    let records = [
        first(),
        directory("D", INNER, 1),
        with_fields(file("MOVED", FIRST, 60), &moved_to(MOVED)),
        with_fields(file("FIELDS", FIRST, 60), &goes_on),
    ];
    let mut described = descriptor(PRIMARY, b"", ROOT);
    described[132..140].copy_from_slice(&twice(10));
    for (nth, table) in TABLES.into_iter().enumerate() {
        let entry = table_entry(table, nth);
        described[TABLE_FIELDS[nth]..TABLE_FIELDS[nth] + 4].copy_from_slice(&entry[2..6]);
    }
    let mut disc = Disc(vec![0; 100 * SECTOR])
        .with(ROOT, &listing(ROOT, &records))
        .with(ROOT + 1, &leading_to("past the root"))
        .with(
            OTHER_ROOT,
            &listing(OTHER_ROOT, &[leading_to("the other root")]),
        )
        .with(INNER, &listing(INNER, &[second()]))
        .with(INNER + 1, &leading_to("past the directory"))
        .with(
            OTHER_INNER,
            &listing(OTHER_INNER, &[leading_to("the other directory")]),
        )
        .with(WIDE_ROOT, &listing(WIDE_ROOT, &[leading_to("wide")]))
        .with(
            OTHER_WIDE_ROOT,
            &listing(OTHER_WIDE_ROOT, &[leading_to("the other wide root")]),
        )
        .with(MOVED, &listing(MOVED, &[leading_to("moved")]))
        .with(
            OTHER_MOVED,
            &listing(OTHER_MOVED, &[leading_to("the other move")]),
        )
        .with(PARENT, &listing(PARENT, &[leading_to("the parent")]))
        .with(FIELDS, &moved_to(MOVED))
        .with(OTHER_FIELDS, &moved_to(PARENT))
        .with(FIRST, &text("first"))
        .with(SECOND, &text("second"))
        .with(BOOT, &text("the other place"))
        .with(
            ROOT / 2,
            &listing(
                ROOT,
                &[file("FILE.TXT;1", 2 * text_at("in smaller blocks"), 60)],
            ),
        )
        .described_at(
            DESCRIPTORS,
            &[
                described,
                descriptor(SUPPLEMENTARY, JOLIET, WIDE_ROOT),
                terminator(),
            ],
        );
    for (nth, (table, only_there)) in TABLES.into_iter().zip(ONLY_IN_A_TABLE).enumerate() {
        disc = disc.with(table, &table_entry(only_there, nth)).with(
            only_there,
            &listing(only_there, &[leading_to("of the tables")]),
        );
    }
    for name in [
        "wide",
        "moved",
        "of the tables",
        "the other root",
        "past the root",
        "the other directory",
        "past the directory",
        "the other wide root",
        "the other move",
        "the parent",
        "in smaller blocks",
    ] {
        disc = disc.with(text_at(name), &text(name));
    }
    disc
}

fn whole_without_the_places_nothing_leads_to() -> Disc {
    let other_directories = [
        ROOT / 2,
        ROOT + 1,
        OTHER_ROOT,
        INNER + 1,
        OTHER_INNER,
        OTHER_WIDE_ROOT,
        OTHER_MOVED,
        PARENT,
        OTHER_FIELDS,
        BOOT,
    ];
    let other_files = twins_in(&whole())
        .into_iter()
        .filter_map(|twin| twin.leads_to)
        .filter(|name| *name != "the other place")
        .map(text_at);
    other_directories
        .into_iter()
        .chain(other_files)
        .fold(whole(), |disc, sector| disc.with(sector, &[0; SECTOR]))
}

fn twins_in(disc: &Disc) -> Vec<Twin> {
    let of_a_record = |sector: usize, nth: usize| {
        let mut at = sector * SECTOR;
        for _ in 0..nth {
            at += usize::from(disc.0[at]);
        }
        at
    };
    let fields_of = |at: usize| at + 34 + (usize::from(disc.0[at + 32]) - 1).next_multiple_of(2);
    let twin = |of, at, other, leads_to| Twin {
        of,
        at,
        bytes: 4,
        other,
        leads_to,
    };
    let descriptor_at = DESCRIPTORS * SECTOR;
    let (named_first, inner) = (of_a_record(ROOT, 2), of_a_record(ROOT, 3));
    let (moved, going_on) = (of_a_record(ROOT, 4), of_a_record(ROOT, 5));
    let (own, parent) = (of_a_record(INNER, 0), of_a_record(INNER, 1));
    let going_on = fields_of(going_on);
    let block_size = |of, descriptor_at: usize, leads_to| Twin {
        bytes: 2,
        ..twin(of, descriptor_at + 128, 1024, leads_to)
    };
    vec![
        block_size("block size", descriptor_at, Some("in smaller blocks")),
        block_size("wide block size", descriptor_at + SECTOR, None),
        twin(
            "root",
            descriptor_at + 158,
            OTHER_ROOT,
            Some("the other root"),
        ),
        twin(
            "root size",
            descriptor_at + 166,
            2 * SECTOR,
            Some("past the root"),
        ),
        twin("table size", descriptor_at + 132, 4, None),
        twin(
            "wide root",
            descriptor_at + SECTOR + 158,
            OTHER_WIDE_ROOT,
            Some("the other wide root"),
        ),
        twin("file", named_first + 2, BOOT, Some("the other place")),
        twin("file size", named_first + 10, 20, None),
        twin(
            "directory",
            inner + 2,
            OTHER_INNER,
            Some("the other directory"),
        ),
        twin(
            "directory size",
            inner + 10,
            2 * SECTOR,
            Some("past the directory"),
        ),
        twin(
            "own place",
            own + 2,
            OTHER_INNER,
            Some("the other directory"),
        ),
        twin("own size", own + 10, 2 * SECTOR, Some("past the directory")),
        twin("parent", parent + 2, PARENT, Some("the parent")),
        twin(
            "moved to",
            fields_of(moved) + 4,
            OTHER_MOVED,
            Some("the other move"),
        ),
        twin(
            "fields elsewhere",
            going_on + 4,
            OTHER_FIELDS,
            Some("the parent"),
        ),
        twin("offset of fields", going_on + 12, 512, None),
        twin("length of fields", going_on + 20, 2, None),
    ]
}

impl Twin {
    fn changed_in(&self, disc: &mut Disc, copy: StoredCopy) {
        let low = low(self.other);
        let (at, stored): (usize, Vec<u8>) = match copy {
            StoredCopy::LowByteFirst => (self.at, low[..self.bytes].to_vec()),
            StoredCopy::HighByteFirst => (
                self.at + self.bytes,
                low[..self.bytes].iter().rev().copied().collect(),
            ),
        };
        disc.0[at..at + self.bytes].copy_from_slice(&stored);
    }
}

fn loses_nothing_in_silence(changes: &[(Twin, StoredCopy)]) {
    let mut disc = whole();
    for (twin, copy) in changes {
        twin.changed_in(&mut disc, *copy);
    }
    let found = disc.scanned();
    if found.left().iter().any(|left| left == NAMED) {
        return;
    }
    let stated_beside = changes.iter().filter_map(|(twin, _)| twin.leads_to);
    for name in EVERY_FILE.into_iter().chain(stated_beside) {
        assert!(
            holds(&found, name),
            "{name} is lost in silence where {:?} differ",
            changes.iter().map(|(twin, _)| twin.of).collect::<Vec<_>>()
        );
    }
}

#[test]
fn an_image_that_states_each_thing_twice_alike_is_wholly_scanned() {
    let found = whole_without_the_places_nothing_leads_to().scanned();

    for name in EVERY_FILE {
        assert!(holds(&found, name), "{name}");
    }
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn whatever_an_image_states_in_two_ways_is_read_in_both_or_named() {
    for twin in twins_in(&whole()) {
        for copy in [StoredCopy::LowByteFirst, StoredCopy::HighByteFirst] {
            loses_nothing_in_silence(&[(twin, copy)]);
        }
    }
}

#[test]
fn whatever_an_image_states_in_two_ways_beside_another_contradiction_is_read_or_named() {
    let twins = twins_in(&whole());
    for (nth, one) in twins.iter().enumerate() {
        for other in twins.iter().skip(nth + 1) {
            for copies in [
                (StoredCopy::LowByteFirst, StoredCopy::LowByteFirst),
                (StoredCopy::LowByteFirst, StoredCopy::HighByteFirst),
                (StoredCopy::HighByteFirst, StoredCopy::LowByteFirst),
                (StoredCopy::HighByteFirst, StoredCopy::HighByteFirst),
            ] {
                loses_nothing_in_silence(&[(*one, copies.0), (*other, copies.1)]);
            }
        }
    }
}

#[test]
fn a_thing_stated_twice_that_leads_somewhere_else_is_read_there() {
    for twin in twins_in(&whole()) {
        let Some(leads_to) = twin.leads_to else {
            continue;
        };
        for copy in [StoredCopy::LowByteFirst, StoredCopy::HighByteFirst] {
            let mut disc = whole();
            twin.changed_in(&mut disc, copy);
            let found = disc.scanned();
            assert!(
                holds(&found, leads_to) || found.left() == [NAMED],
                "{}",
                twin.of
            );
        }
    }
}

#[test]
fn a_file_is_read_at_each_of_its_two_lengths_and_what_neither_reaches_on_its_own() {
    const SHORT: usize = 8;
    const LONGER_THAN_ONE_TOO_SHORT_TO_BE_CONTENT: usize = 4;
    let whole = text("first").repeat(LONGER_THAN_ONE_TOO_SHORT_TO_BE_CONTENT);
    let of_lengths = |low_byte_first: usize, high_byte_first: usize| {
        let mut record = first();
        record[10..14].copy_from_slice(&low(low_byte_first));
        let mut stored = low(high_byte_first);
        stored.reverse();
        record[14..18].copy_from_slice(&stored);
        Disc::of(&[record, second()])
            .with(FIRST, &whole)
            .scanned()
    };
    let is_a_part = |found: &optical_image_scans::Scanned, contents: &[u8]| {
        found.handed_on.iter().any(|part| part.contents == contents)
    };
    for (low_byte_first, high_byte_first) in [(SHORT, whole.len()), (whole.len(), SHORT)] {
        let found = of_lengths(low_byte_first, high_byte_first);
        assert!(is_a_part(&found, &whole));
        assert!(is_a_part(&found, &whole[..SHORT]));
    }
    let of_the_shorter_alone = of_lengths(SHORT, SHORT);
    assert!(is_a_part(&of_the_shorter_alone, &whole[..SHORT]));
    assert!(!is_a_part(&of_the_shorter_alone, &whole));
    assert!(
        of_the_shorter_alone
            .handed_on
            .iter()
            .any(|part| part.contents.starts_with(&whole[SHORT..]))
    );
}

#[test]
fn a_directory_each_of_the_four_path_tables_alone_names_is_read() {
    for (nth, table) in TABLES.into_iter().enumerate() {
        let only_there = text_at("the own place");
        let disc = whole_without_the_places_nothing_leads_to()
            .with(table, &table_entry(CATALOG, nth))
            .with(ONLY_IN_A_TABLE[nth], &[0; SECTOR])
            .with(CATALOG, &listing(CATALOG, &[leading_to("the own place")]))
            .with(only_there, &text("the own place"));

        let found = disc.scanned();

        assert!(holds(&found, "the own place"), "table {nth}");
        assert_eq!(found.left(), Vec::<String>::new());
    }
}

#[test]
fn one_table_of_both_byte_orders_is_read_in_each() {
    let mut disc = whole();
    let at = DESCRIPTORS * SECTOR;
    let both = u32::try_from(TABLES[0]).unwrap();
    disc.0[at + 148..at + 152].copy_from_slice(&both.to_be_bytes());
    disc.0[at + 132..at + 140].copy_from_slice(&twice(20));
    let as_low = table_entry(ONLY_IN_A_TABLE[0], 0);
    let as_high = table_entry(CATALOG, 2);
    let disc = disc
        .with(TABLES[0], &[as_low, as_high].concat())
        .with(CATALOG, &listing(CATALOG, &[leading_to("the own place")]))
        .with(text_at("the own place"), &text("the own place"));

    assert!(holds(&disc.scanned(), "the own place"));
}

#[test]
fn a_whole_record_a_path_table_leads_to_that_does_not_name_its_directory_is_named() {
    let disc = whole()
        .with(TABLES[1], &table_entry(CATALOG, 1))
        .with(CATALOG, &record(b"LOST", BOOT, 60, a_directory()));

    assert_eq!(disc.scanned().left(), [NAMED]);
}
