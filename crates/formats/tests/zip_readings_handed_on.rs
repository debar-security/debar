#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::ops::Range;

use debar_formats::{
    FormatModule, IfItFails, ListedMember, MembersReadInside, Object, ReadAs, Settled, ZIP_ARCHIVES,
};
use debar_matching::WorkMeter;

const STORED: u16 = 0;
const IMPLODED: u16 = 6;
const DEFLATED: u16 = 8;
const BZIP2: u16 = 12;
const ENCRYPTED: u16 = 1;
const STREAMED: u16 = 8;
const LOCAL: [u8; 4] = *b"PK\x03\x04";
const CENTRAL: [u8; 4] = *b"PK\x01\x02";
const END: [u8; 4] = *b"PK\x05\x06";
const WIDE_END: [u8; 4] = *b"PK\x06\x06";
const LOCATOR: [u8; 4] = *b"PK\x06\x07";
const ANOTHER_MARK: [u8; 4] = *b"PK\x07\x08";
const NO_MARK: [u8; 4] = *b"PK\x03\x05";
const ELSEWHERE: u32 = u32::MAX;
const STILL_ELSEWHERE: u64 = 0xffff_ffff;
const NOWHERE: u64 = 0xfff0_0000;
const HEADER: u64 = 30;
const ZIP64_SIZES: u64 = 20;
const RECORD: u64 = 46;
const END_RECORD: u64 = 22;
const BEFORE_THE_MEMBER: &[u8] = b"any";
const MEMBER_AT: u64 = 3;
const TOO_FAR_FROM_THE_END: usize = 70_000;

#[derive(Clone)]
struct Fields {
    mark: [u8; 4],
    flags: u16,
    method: u16,
    packed: u32,
    real: u32,
    extra: Vec<u8>,
}

fn fields(method: u16, packed: u32, real: u32) -> Fields {
    Fields {
        mark: LOCAL,
        flags: 0,
        method,
        packed,
        real,
        extra: Vec::new(),
    }
}

impl Fields {
    fn marked(self, mark: [u8; 4]) -> Self {
        Self { mark, ..self }
    }

    fn flagged(self, flags: u16) -> Self {
        Self { flags, ..self }
    }

    fn telling_more(self, extra: Vec<u8>) -> Self {
        Self { extra, ..self }
    }

    fn after_the_versions(&self) -> Vec<u8> {
        [
            &self.flags.to_le_bytes()[..],
            &self.method.to_le_bytes(),
            &[0; 8],
            &self.packed.to_le_bytes(),
            &self.real.to_le_bytes(),
            &[0; 2],
            &short(&self.extra),
        ]
        .concat()
    }

    fn header(&self) -> Vec<u8> {
        [
            &self.mark[..],
            &[20, 0],
            &self.after_the_versions(),
            &self.extra,
        ]
        .concat()
    }

    fn holding(&self, data: &[u8]) -> Vec<u8> {
        [&self.header(), data].concat()
    }

    fn listed_at(&self, place: u64) -> Vec<u8> {
        self.listed_with_a_comment(place, b"")
    }

    fn listed_with_a_comment(&self, place: u64, comment: &[u8]) -> Vec<u8> {
        let mark = if self.mark == LOCAL {
            CENTRAL
        } else {
            self.mark
        };
        [
            &mark[..],
            &[20, 0, 20, 0],
            &self.after_the_versions(),
            &short(comment),
            &[0; 8],
            &u32::try_from(place).unwrap().to_le_bytes(),
            &self.extra,
            comment,
        ]
        .concat()
    }
}

fn short(bytes: &[u8]) -> [u8; 2] {
    u16::try_from(bytes.len()).unwrap().to_le_bytes()
}

fn wide(values: &[u64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap()
}

fn zip64_field(values: &[u64]) -> Vec<u8> {
    let values = wide(values);
    [&[1, 0][..], &short(&values), &values].concat()
}

fn end_record(lists: [u16; 2], length: u64, said_to_start_at: u64) -> Vec<u8> {
    [
        &END[..],
        &[0; 4],
        &lists[0].to_le_bytes(),
        &lists[1].to_le_bytes(),
        &u32::try_from(length).unwrap().to_le_bytes(),
        &u32::try_from(said_to_start_at).unwrap().to_le_bytes(),
        &[0; 2],
    ]
    .concat()
}

fn end(length: u64, said_to_start_at: u64) -> Vec<u8> {
    end_record([1, 2], length, said_to_start_at)
}

fn wide_end(length: u64, said_to_start_at: u64) -> Vec<u8> {
    wide_end_counting(44, length, said_to_start_at)
}

fn wide_end_counting(counted: u64, length: u64, said_to_start_at: u64) -> Vec<u8> {
    [
        &WIDE_END[..],
        &wide(&[counted]),
        &[0; 28],
        &wide(&[length, said_to_start_at]),
    ]
    .concat()
}

fn locator(leading_to: u64) -> Vec<u8> {
    [&LOCATOR[..], &[0; 4], &wide(&[leading_to]), &[1, 0, 0, 0]].concat()
}

#[derive(Default)]
struct Archive {
    bytes: Vec<u8>,
}

impl Archive {
    fn here(&self) -> u64 {
        length_of(&self.bytes)
    }

    fn put(&mut self, bytes: &[u8]) -> u64 {
        let at = self.here();
        self.bytes.extend_from_slice(bytes);
        at
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Reading {
    data_at: u64,
    length: u64,
    real: u64,
    method: u16,
    flags: u16,
    names_the_file: bool,
}

fn reading(header_at: u64, length: u64, real: u64, method: u16) -> Reading {
    Reading {
        data_at: header_at + HEADER,
        length,
        real,
        method,
        flags: 0,
        names_the_file: true,
    }
}

impl Reading {
    fn flagged(self, flags: u16) -> Self {
        Self { flags, ..self }
    }

    fn naming_nothing(self) -> Self {
        Self {
            names_the_file: false,
            ..self
        }
    }
}

#[derive(Default)]
struct AlreadyRead {
    opened_at: Vec<u64>,
    apart: Vec<Range<u64>>,
}

impl AlreadyRead {
    fn at_the_start() -> Self {
        Self {
            opened_at: vec![0],
            ..Self::default()
        }
    }

    fn apart(range: Range<u64>) -> Self {
        Self {
            apart: vec![range],
            ..Self::default()
        }
    }
}

struct HandedOn {
    readings: Vec<Reading>,
    behind_their_headers: usize,
    settled: Settled,
    units: u64,
}

fn handed_on(file: Vec<u8>, read: &AlreadyRead) -> HandedOn {
    let work = WorkMeter::unlimited();
    let object = Object::held(file, work.clone());
    let scanned_apart_around =
        |at: u64| read.apart.iter().find(|range| range.contains(&at)).cloned();
    let mut readings = Vec::new();
    let mut behind_their_headers = 0;
    let settled = ZIP_ARCHIVES
        .archives_inside_settled(
            &object,
            &MembersReadInside {
                opened_at: &read.opened_at,
                left_out_by_name_at: &[],
                scanned_apart_around: &scanned_apart_around,
            },
            &mut |member: ListedMember| match member.told.read_as {
                ReadAs::AMemberBehindItsHeader => behind_their_headers += 1,
                ReadAs::DataAlone { flags, if_it_fails } => {
                    assert_eq!(member.length, member.told.compressed_size);
                    readings.push(Reading {
                        data_at: member.starts_at,
                        length: member.length,
                        real: member.told.real_size,
                        method: member.told.method,
                        flags,
                        names_the_file: if_it_fails == IfItFails::TheFileIsNamed,
                    });
                }
            },
        )
        .unwrap();
    HandedOn {
        readings,
        behind_their_headers,
        settled,
        units: work.spent(),
    }
}

fn read_from(file: Vec<u8>) -> HandedOn {
    handed_on(file, &AlreadyRead::default())
}

struct Case {
    told: &'static str,
    file: Vec<u8>,
    read: AlreadyRead,
    readings: Vec<Reading>,
}

fn check(cases: Vec<Case>) {
    let otherwise: Vec<String> = cases
        .into_iter()
        .filter_map(|mut case| {
            let mut found = handed_on(case.file, &case.read).readings;
            found.sort();
            case.readings.sort();
            (found != case.readings)
                .then(|| format!("{}: {found:#?}, not {:#?}", case.told, case.readings))
        })
        .collect();
    assert!(otherwise.is_empty(), "{}", otherwise.join("\n"));
}

const DATA: [u8; 200] = [b'd'; 200];
const SECOND_AT: u64 = 230;

fn two_streamed_members_and_the_record(listed: &Fields, place: u64, comment: &[u8]) -> Vec<u8> {
    let mut archive = Archive::default();
    archive.put(&fields(DEFLATED, 0, 0).holding(&DATA));
    archive.put(&fields(DEFLATED, 0, 0).holding(&DATA));
    let record = listed.listed_with_a_comment(place, comment);
    archive.put(&record);
    archive.put(&end(length_of(&record), NOWHERE));
    archive.bytes
}

struct Listing {
    told: &'static str,
    real: u32,
    packed: u32,
    place: u64,
    extra: Vec<u8>,
    comment: Vec<u8>,
    places_and_lengths: &'static [(u64, u64)],
}

const TO_THE_END: u64 = u64::MAX;

#[test]
#[allow(clippy::too_many_lines)]
fn each_way_a_program_takes_the_zip64_fields_of_a_record_is_read() {
    let untold = |told, extra, places_and_lengths| Listing {
        told,
        real: ELSEWHERE,
        packed: ELSEWHERE,
        place: 0,
        extra,
        comment: Vec::new(),
        places_and_lengths,
    };
    let of_all_three = |told, extra, places_and_lengths| Listing {
        place: u64::from(ELSEWHERE),
        ..untold(told, extra, places_and_lengths)
    };
    let of_the_length_alone = |told, extra, places_and_lengths| Listing {
        real: 60,
        ..untold(told, extra, places_and_lengths)
    };
    let of_the_place_alone = |told, extra, places_and_lengths| Listing {
        real: 60,
        packed: 50,
        ..of_all_three(told, extra, places_and_lengths)
    };
    let listings = [
        of_the_length_alone(
            "first in the field, or at the length's own place",
            zip64_field(&[11, 12, SECOND_AT]),
            &[(0, 11), (0, 12)],
        ),
        of_the_length_alone(
            "in each of two fields",
            [zip64_field(&[31, 32]), zip64_field(&[33, 34])].concat(),
            &[(0, 31), (0, 32), (0, 33), (0, 34)],
        ),
        of_the_place_alone(
            "a place first in the field",
            zip64_field(&[SECOND_AT]),
            &[(SECOND_AT, 50)],
        ),
        of_the_place_alone(
            "a place behind the sizes",
            zip64_field(&[7, 8, SECOND_AT]),
            &[(SECOND_AT, 50)],
        ),
        untold(
            "going on in the next field",
            [zip64_field(&[STILL_ELSEWHERE]), zip64_field(&[51, 52])].concat(),
            &[(0, TO_THE_END), (0, 52)],
        ),
        of_all_three(
            "going on in the next field with what still reads ffffffff",
            [
                zip64_field(&[5, STILL_ELSEWHERE]),
                zip64_field(&[63, SECOND_AT]),
            ]
            .concat(),
            &[(SECOND_AT, 63)],
        ),
        of_all_three(
            "going on in the next field with what reads ffffffffffffffff",
            [zip64_field(&[5, u64::MAX]), zip64_field(&[63, SECOND_AT])].concat(),
            &[(SECOND_AT, 63)],
        ),
        Listing {
            comment: wide(&[82]),
            ..untold(
                "past the end of a field that is too short",
                zip64_field(&[81]),
                &[(0, TO_THE_END), (0, 82)],
            )
        },
        Listing {
            comment: wide(&[71, 72]),
            ..untold(
                "past the end of a second field with what still reads ffffffff",
                [zip64_field(&[5, STILL_ELSEWHERE]), zip64_field(&[])].concat(),
                &[(0, TO_THE_END), (0, 71), (0, 72)],
            )
        },
        untold("nowhere", Vec::new(), &[(0, TO_THE_END)]),
        untold(
            "in a field of another kind",
            [&[2, 0, 16, 0][..], &wide(&[5, 6])].concat(),
            &[(0, TO_THE_END)],
        ),
        Listing {
            packed: 50,
            real: 60,
            ..untold(
                "in the record, beside a field nothing refers to",
                zip64_field(&[5, 6, 7]),
                &[(0, 50)],
            )
        },
    ];

    let of_its_place_and_length = |file: &[u8]| {
        let mut found: Vec<(u64, u64)> = handed_on(file.to_vec(), &AlreadyRead::default())
            .readings
            .iter()
            .map(|reading| (reading.data_at - HEADER, reading.length))
            .collect();
        found.sort_unstable();
        found
    };
    for listing in listings {
        let record =
            fields(DEFLATED, listing.packed, listing.real).telling_more(listing.extra.clone());
        let file = two_streamed_members_and_the_record(&record, listing.place, &listing.comment);
        let left_of_it = length_of(&file) - HEADER;
        let mut expected: Vec<(u64, u64)> = listing
            .places_and_lengths
            .iter()
            .map(|(place, length)| (*place, (*length).min(left_of_it - place)))
            .collect();
        expected.sort_unstable();
        assert_eq!(of_its_place_and_length(&file), expected, "{}", listing.told);
    }
}

fn one_member(header: &Fields, listed: &Fields) -> Vec<u8> {
    let mut archive = Archive::default();
    archive.put(&header.holding(&DATA));
    let directory_at = archive.put(&listed.listed_at(0));
    archive.put(&end(archive.here() - directory_at, directory_at));
    archive.bytes
}

#[test]
#[allow(clippy::too_many_lines)]
fn each_method_length_and_encryption_a_header_or_its_record_tells_is_read() {
    let case = |told, header: Fields, listed: Fields, readings| Case {
        told,
        file: one_member(&header, &listed),
        read: AlreadyRead::default(),
        readings,
    };
    let where_its_header_was_read = |told, header: Fields, listed: Fields, readings| Case {
        read: AlreadyRead::at_the_start(),
        ..case(told, header, listed, readings)
    };
    let left_of_it = {
        let file = one_member(&fields(DEFLATED, 0, 0), &fields(DEFLATED, 0, 0));
        length_of(&file) - HEADER
    };
    check(vec![
        case(
            "alike in both",
            fields(DEFLATED, 40, 60),
            fields(DEFLATED, 40, 60),
            vec![reading(0, 40, 60, DEFLATED)],
        ),
        case(
            "otherwise in all three",
            fields(DEFLATED, 40, 60),
            fields(BZIP2, 50, 70).flagged(ENCRYPTED),
            [(40, 60), (50, 70)]
                .into_iter()
                .flat_map(|(length, real)| {
                    [DEFLATED, BZIP2].map(|method| reading(0, length, real, method))
                })
                .flat_map(|reading| [reading, reading.flagged(ENCRYPTED)])
                .collect(),
        ),
        case(
            "stored in the header, with two sizes",
            fields(STORED, 40, 60),
            fields(DEFLATED, 50, 70),
            vec![
                reading(0, 40, 60, DEFLATED),
                reading(0, 50, 70, DEFLATED),
                reading(0, 60, 60, DEFLATED),
                reading(0, 40, 40, STORED),
                reading(0, 50, 50, STORED),
                reading(0, 60, 60, STORED),
            ],
        ),
        case(
            "a method in the header of a streamed member, and a size in its record",
            fields(BZIP2, 0, 0).flagged(STREAMED),
            fields(DEFLATED, 50, 70),
            vec![reading(0, 50, 70, DEFLATED), reading(0, 50, 70, BZIP2)],
        ),
        case(
            "sizes in the ZIP64 field of the header",
            fields(DEFLATED, ELSEWHERE, ELSEWHERE).telling_more(zip64_field(&[80, 45])),
            fields(DEFLATED, 50, 70),
            vec![
                reading(ZIP64_SIZES, 45, 80, DEFLATED),
                reading(ZIP64_SIZES, 50, 70, DEFLATED),
            ],
        ),
        where_its_header_was_read(
            "alike in both and read",
            fields(DEFLATED, 40, 60),
            fields(DEFLATED, 40, 60),
            vec![],
        ),
        where_its_header_was_read(
            "encrypted in the record of a member read as plain",
            fields(STORED, 40, 40),
            fields(STORED, 40, 40).flagged(ENCRYPTED),
            vec![reading(0, 40, 40, STORED).flagged(ENCRYPTED)],
        ),
        where_its_header_was_read(
            "plain in the record of a member read as encrypted",
            fields(STORED, 40, 40).flagged(ENCRYPTED),
            fields(STORED, 40, 40),
            vec![reading(0, 40, 40, STORED)],
        ),
        where_its_header_was_read(
            "another shape of imploded data",
            fields(IMPLODED, 40, 60).flagged(2),
            fields(IMPLODED, 40, 60).flagged(4),
            vec![reading(0, 40, 60, IMPLODED).flagged(4)],
        ),
        where_its_header_was_read(
            "flags that change nothing in how it is read",
            fields(DEFLATED, 40, 60).flagged(2),
            fields(DEFLATED, 40, 60).flagged(4),
            vec![],
        ),
        case(
            "a length past the end of the file",
            fields(DEFLATED, 0, 0),
            fields(DEFLATED, 50_000, 70),
            vec![reading(0, left_of_it, 70, DEFLATED)],
        ),
        where_its_header_was_read(
            "two lengths past the end of the file, one of them read",
            fields(DEFLATED, 50_000, 70),
            fields(DEFLATED, 60_000, 70),
            vec![],
        ),
        case(
            "no length",
            fields(DEFLATED, 0, 0),
            fields(DEFLATED, 0, 70),
            vec![],
        ),
    ]);
}

fn member() -> Fields {
    fields(DEFLATED, 40, 60)
}

fn member_read(header_at: u64) -> Reading {
    reading(header_at, 40, 60, DEFLATED)
}

struct WideRecord {
    mark: [u8; 4],
    counts: u64,
    then: &'static [u8],
    locator_mark: [u8; 4],
    is_led_to: bool,
}

const SOUND: WideRecord = WideRecord {
    mark: WIDE_END,
    counts: 44,
    then: b"",
    locator_mark: LOCATOR,
    is_led_to: true,
};

fn told_by_a_wide_record_behind_another_mark(told: &WideRecord) -> Vec<u8> {
    let mut archive = Archive::default();
    archive.put(BEFORE_THE_MEMBER);
    archive.put(&member().holding(&DATA));
    let directory_at = archive.put(&member().marked(ANOTHER_MARK).listed_at(NOWHERE));
    archive.put(&member().listed_at(MEMBER_AT));
    let length = archive.here() - directory_at;
    let mut record = wide_end_counting(told.counts, length, directory_at);
    record.splice(..4, told.mark);
    let record_at = archive.put(&record);
    archive.put(told.then);
    let mut locator = locator(if told.is_led_to { record_at } else { 5 });
    locator.splice(..4, told.locator_mark);
    archive.put(&locator);
    archive.put(&end(0, NOWHERE));
    archive.bytes
}

#[test]
#[allow(clippy::too_many_lines)]
fn each_directory_an_end_record_leads_to_is_read_and_named_as_the_programs_that_follow_it_do() {
    let case = |told, file: Archive, readings| Case {
        told,
        file: file.bytes,
        read: AlreadyRead::default(),
        readings,
    };
    let told_twice = |the_last: fn(&mut Archive, u64)| {
        let mut archive = Archive::default();
        archive.put(&member().holding(&DATA));
        let directory_at = archive.put(&member().listed_at(0));
        archive.put(&end(RECORD, directory_at));
        the_last(&mut archive, directory_at);
        archive
    };
    let in_two_wide_records = {
        let mut archive = Archive::default();
        archive.put(&member().holding(&DATA));
        archive.put(&member().holding(&DATA));
        for place in [0, SECOND_AT] {
            let directory_at = archive.put(&member().listed_at(place));
            archive.put(&wide_end(RECORD, directory_at));
        }
        archive
    };
    let listed_from_the_start_and_from_its_directory = {
        let mut archive = Archive::default();
        archive.put(&[b'-'; 46]);
        archive.put(&member().holding(&DATA));
        let directory_at = archive.put(&member().listed_at(RECORD));
        archive.put(&member().holding(&DATA));
        archive.put(&end(archive.here() - directory_at, 0));
        archive
    };
    let before_a_directory = |ended: fn(&mut Archive, u64)| {
        let mut archive = Archive::default();
        archive.put(b"ten bytes ");
        archive.put(&member().holding(&DATA));
        archive.put(b"seven b");
        let directory_at = archive.here();
        ended(&mut archive, directory_at);
        archive
    };
    let wide_record = |told, record: &WideRecord, readings| Case {
        told,
        file: told_by_a_wide_record_behind_another_mark(record),
        read: AlreadyRead::default(),
        readings,
    };
    check(vec![
        case(
            "first by a record that names nothing, then by the last, which does",
            told_twice(|archive, directory_at| {
                archive.put(&end(RECORD + END_RECORD, directory_at));
            }),
            vec![member_read(0).naming_nothing(), member_read(0)],
        ),
        case(
            "before a last record whose length leads to no directory",
            told_twice(|archive, _| {
                archive.put(&end(0, NOWHERE));
            }),
            vec![member_read(0)],
        ),
        case(
            "before a last record whose second member is not where it says",
            told_twice(|archive, _| {
                let directory_at = archive.put(&member().listed_at(0));
                archive.put(&member().listed_at(70));
                archive.put(&end(2 * RECORD, directory_at));
            }),
            vec![member_read(0)],
        ),
        case(
            "before a last record that tells one place where a member is and one where none is",
            told_twice(|archive, _| {
                let listed = Fields {
                    mark: CENTRAL,
                    ..member().telling_more(zip64_field(&[0, 0, NOWHERE]))
                }
                .listed_at(u64::from(ELSEWHERE));
                let directory_at = archive.put(&listed);
                archive.put(&end(length_of(&listed), directory_at));
            }),
            vec![member_read(0)],
        ),
        case(
            "by a last record that says its directory is at the start and lists two members",
            listed_from_the_start_and_from_its_directory,
            vec![
                member_read(RECORD),
                member_read(RECORD + SECOND_AT + RECORD),
            ],
        ),
        case(
            "before a last record that leads nowhere beside a ZIP64 record that leads right",
            told_twice(|archive, directory_at| {
                let wide_at = archive.put(&wide_end(RECORD + END_RECORD, directory_at));
                archive.put(&locator(wide_at));
                archive.put(&end(0, NOWHERE));
            }),
            vec![member_read(0).naming_nothing(), member_read(0)],
        ),
        case(
            "each by a ZIP64 record of its own, in a file cut behind the second",
            in_two_wide_records,
            vec![member_read(0), member_read(SECOND_AT)],
        ),
        case(
            "by the next record from where a ZIP64 record says",
            before_a_directory(|archive, directory_at| {
                archive.put(&member().listed_at(3));
                archive.put(&wide_end(0, directory_at - 7));
            }),
            vec![member_read(10).naming_nothing()],
        ),
        case(
            "by the next record from where the length of an end record leads",
            before_a_directory(|archive, directory_at| {
                archive.put(&member().listed_at(20));
                archive.put(&end(RECORD + 7, directory_at + 10));
            }),
            vec![member_read(10).naming_nothing()],
        ),
        wide_record(
            "past another mark, by a ZIP64 record with all in order",
            &SOUND,
            vec![member_read(MEMBER_AT)],
        ),
        wide_record(
            "past another mark, by the ZIP64 record right before a locator that leads elsewhere",
            &WideRecord {
                is_led_to: false,
                ..SOUND
            },
            vec![member_read(MEMBER_AT)],
        ),
        wide_record(
            "past another mark, by the ZIP64 record a locator leads to, whatever length it tells",
            &WideRecord {
                counts: 7,
                then: b"between",
                ..SOUND
            },
            vec![member_read(MEMBER_AT)],
        ),
        wide_record(
            "past another mark, by a ZIP64 record that ends at a locator without its mark",
            &WideRecord {
                locator_mark: *b"none",
                ..SOUND
            },
            vec![member_read(MEMBER_AT)],
        ),
        wide_record(
            "past another mark, by a ZIP64 record without its mark that ends at its locator",
            &WideRecord {
                mark: *b"none",
                ..SOUND
            },
            vec![member_read(MEMBER_AT)],
        ),
        wide_record(
            "by bytes without a mark that do not end at the locator",
            &WideRecord {
                mark: *b"none",
                counts: 45,
                ..SOUND
            },
            vec![],
        ),
    ]);
}

const HOST: &[u8] = b"twelve bytes";

struct Carried {
    member: Fields,
    listed: Fields,
}

impl Carried {
    fn whole() -> Vec<u8> {
        Self {
            member: member(),
            listed: member(),
        }
        .bytes()
    }

    fn bytes(&self) -> Vec<u8> {
        let mut archive = Archive::default();
        archive.put(BEFORE_THE_MEMBER);
        let member_at = archive.put(&self.member.holding(&DATA));
        let directory_at = archive.put(&self.listed.listed_at(member_at));
        archive.put(&end(RECORD, directory_at));
        archive.bytes
    }
}

fn behind_a_host(part: &[u8], then: &[u8]) -> (Vec<u8>, AlreadyRead) {
    let mut archive = Archive::default();
    archive.put(HOST);
    let starts_at = archive.put(part);
    let ends_at = archive.here();
    archive.put(then);
    (archive.bytes, AlreadyRead::apart(starts_at..ends_at))
}

fn held_by_a_member(method: u16, data: &[u8]) -> (Vec<u8>, AlreadyRead) {
    let packed = u32::try_from(data.len()).unwrap();
    let file = fields(method, packed, packed).holding(data);
    (file, AlreadyRead::at_the_start())
}

fn in_a_stored_block(is_the_last: bool, bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap();
    [
        &[u8::from(is_the_last)][..],
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        bytes,
    ]
    .concat()
}

#[test]
#[allow(clippy::too_many_lines)]
fn what_lies_whole_in_data_scanned_apart_is_not_read_again_and_all_else_is() {
    let at_the_host = length_of(HOST);
    let case = |told, (file, read): (Vec<u8>, AlreadyRead), readings| Case {
        told,
        file,
        read,
        readings,
    };
    let told_from_outside = {
        let mut archive = Archive::default();
        archive.put(&member().holding(&DATA));
        let directory_at = archive.put(&member().listed_at(0));
        archive.put(&end(RECORD, directory_at));
        let ends_at = archive.here();
        (archive.bytes, AlreadyRead::apart(directory_at..ends_at))
    };
    let listed_from_outside = {
        let mut archive = Archive::default();
        let directory_at = archive.put(&member().listed_at(RECORD));
        let part_at = archive.put(&member().holding(&DATA));
        archive.put(&end(archive.here() - directory_at, directory_at));
        let ends_at = archive.here();
        (archive.bytes, AlreadyRead::apart(part_at..ends_at))
    };
    let listed_past_its_end = {
        let mut archive = Archive::default();
        archive.put(HOST);
        let part_at = archive.put(&member().holding(&DATA));
        let directory_at = archive.here();
        let ended = end(RECORD, directory_at);
        let comment = [&ended[..], b"past the part"].concat();
        archive.put(&member().listed_with_a_comment(at_the_host, &comment));
        let ends_at = directory_at + RECORD + END_RECORD;
        (archive.bytes, AlreadyRead::apart(part_at..ends_at))
    };
    let behind_another_mark = {
        let mut archive = Archive::default();
        archive.put(&member().holding(&DATA));
        archive.put(&member().holding(&DATA));
        let directory_at = archive.put(&member().listed_at(0));
        archive.put(&member().marked(ANOTHER_MARK).listed_at(NOWHERE));
        archive.put(&member().listed_at(SECOND_AT));
        archive.put(&end(3 * RECORD, directory_at));
        behind_a_host(&archive.bytes, b"")
    };
    let without_its_mark = {
        let mut archive = Archive::default();
        archive.put(HOST);
        let part_at = archive.put(&member().marked(NO_MARK).holding(&DATA));
        let directory_at = archive.put(&member().listed_at(part_at));
        archive.put(&end(RECORD, directory_at));
        let ends_at = archive.here();
        (archive.bytes, AlreadyRead::apart(part_at..ends_at))
    };
    let told_by_records_in_two_parts = {
        let mut archive = Archive::default();
        archive.put(HOST);
        let part_at = archive.put(&member().holding(&DATA));
        let directory_at = archive.put(&member().listed_at(0));
        archive.put(&wide_end(RECORD, directory_at - part_at));
        let next_part_at = archive.here();
        archive.put(&end(0, NOWHERE));
        let ends_at = archive.here();
        let read = AlreadyRead {
            apart: vec![part_at..next_part_at, next_part_at..ends_at],
            ..AlreadyRead::default()
        };
        (archive.bytes, read)
    };
    let ended_by_many = {
        let mut archive = Archive::default();
        archive.put(BEFORE_THE_MEMBER);
        archive.put(&member().holding(&DATA));
        let directory_at = archive.put(&member().listed_at(MEMBER_AT));
        for _ in 0..200 {
            archive.put(&end(archive.here() - directory_at, directory_at));
        }
        archive.bytes
    };
    let ended_again_behind_as_many_bytes_as_they_decode_to = {
        const NINE_LETTERS_AND_THE_START_OF_A_STORED_BLOCK: [u8; 5] = [0x4a, 0x84, 1, 0x40, 0];
        let ended = end(RECORD + END_RECORD + 9, MEMBER_AT + SECOND_AT);
        let block = in_a_stored_block(true, &ended);
        let (_, lengths_and_bytes) = block.split_at(1);
        [
            &in_a_stored_block(false, &Carried::whole())[..],
            &NINE_LETTERS_AND_THE_START_OF_A_STORED_BLOCK,
            lengths_and_bytes,
        ]
        .concat()
    };
    let listed_from_the_block_before = |ended_from: fn(u64) -> Vec<u8>| {
        const BLOCK_HEADER: usize = 5;
        let held = member().holding(&DATA);
        let mut first = member().listed_at(NOWHERE);
        let comment = u16::try_from(BLOCK_HEADER + held.len()).unwrap();
        first.splice(32..34, comment.to_le_bytes());
        let member_at = RECORD + 2 * length_of(&[0; BLOCK_HEADER]);
        let listed = member().listed_at(member_at);
        let length = RECORD + u64::from(comment) + RECORD;
        let last = [held, listed, ended_from(length)].concat();
        [
            in_a_stored_block(false, &first),
            in_a_stored_block(true, &last),
        ]
        .concat()
    };
    let in_the_first_block = HEADER + 5 + MEMBER_AT;

    check(vec![
        case(
            "whole, in a part scanned apart",
            behind_a_host(&Carried::whole(), b" and more"),
            vec![],
        ),
        case(
            "whole, in a stored member that was read",
            held_by_a_member(STORED, &Carried::whole()),
            vec![],
        ),
        case(
            "in the raw bytes of a compressed member that was read",
            held_by_a_member(DEFLATED, &Carried::whole()),
            vec![member_read(HEADER + MEMBER_AT)],
        ),
        case(
            "whole, in a stored block of a compressed member that was read",
            held_by_a_member(DEFLATED, &in_a_stored_block(true, &Carried::whole())),
            vec![],
        ),
        case(
            "whole, in a stored block, told by many end records",
            held_by_a_member(DEFLATED, &in_a_stored_block(true, &ended_by_many)),
            vec![],
        ),
        case(
            "in a stored block, told by an end record behind other bytes than they decode to",
            held_by_a_member(
                DEFLATED,
                &ended_again_behind_as_many_bytes_as_they_decode_to,
            ),
            vec![member_read(in_the_first_block)],
        ),
        case(
            "in the stored block of its end record, listed from the block before",
            held_by_a_member(
                DEFLATED,
                &listed_from_the_block_before(|length| end(length, 5)),
            ),
            vec![member_read(HEADER + RECORD + 10)],
        ),
        case(
            "in the stored block of its ZIP64 record, listed from the block before",
            held_by_a_member(
                DEFLATED,
                &listed_from_the_block_before(|length| {
                    [wide_end(length, 5), end(u64::from(ELSEWHERE), NOWHERE)].concat()
                }),
            ),
            vec![member_read(HEADER + RECORD + 10)],
        ),
        case(
            "in a stored block, told by an end record in the next",
            held_by_a_member(DEFLATED, &{
                let whole = Carried::whole();
                let (before, ended) = whole.split_at(whole.len() - 22);
                let mut ended = ended.to_vec();
                ended.splice(12..13, [51]);
                [
                    in_a_stored_block(false, before),
                    in_a_stored_block(true, &ended),
                ]
                .concat()
            }),
            vec![member_read(in_the_first_block)],
        ),
        case(
            "a member whose data goes on past the part",
            behind_a_host(
                &Carried {
                    member: member(),
                    listed: fields(DEFLATED, 400, 60),
                }
                .bytes(),
                &[0; 400],
            ),
            vec![
                member_read(at_the_host + MEMBER_AT),
                reading(at_the_host + MEMBER_AT, 400, 60, DEFLATED),
            ],
        ),
        case(
            "a member whose data goes on past the part as its header tells",
            behind_a_host(
                &Carried {
                    member: fields(DEFLATED, 400, 60),
                    listed: member(),
                }
                .bytes(),
                &[0; 400],
            ),
            vec![
                member_read(at_the_host + MEMBER_AT),
                reading(at_the_host + MEMBER_AT, 400, 60, DEFLATED),
            ],
        ),
        case(
            "a member that lies before the part",
            told_from_outside,
            vec![member_read(0)],
        ),
        case(
            "a member whose record lies before the part",
            listed_from_outside,
            vec![member_read(RECORD)],
        ),
        case(
            "a member whose record goes on past the part",
            listed_past_its_end,
            vec![member_read(at_the_host)],
        ),
        case(
            "a member whose record lies behind another mark",
            behind_another_mark,
            vec![member_read(at_the_host + SECOND_AT)],
        ),
        case(
            "a member without its mark",
            without_its_mark,
            vec![member_read(at_the_host).naming_nothing()],
        ),
        case(
            "whole, where the end record lies in another part than the ZIP64 record",
            told_by_records_in_two_parts,
            vec![],
        ),
    ]);
}

fn that_reads_as_a_header(directory_length: u8) -> Vec<u8> {
    let mut record = member().marked(END).holding(&DATA);
    record.splice(12..13, [directory_length]);
    record
}

fn far_from_the_end(mut archive: Archive) -> Vec<u8> {
    archive.put(&vec![0; TOO_FAR_FROM_THE_END]);
    archive.bytes
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_end_record_too_far_from_the_end_is_read_as_a_header_unless_it_ends_a_directory() {
    const DIRECTORY: u8 = 46;
    let case = |told, file, readings| Case {
        told,
        file,
        read: AlreadyRead::default(),
        readings,
    };
    let behind = |start: &[u8], record: &[u8]| {
        let mut archive = Archive::default();
        archive.put(start);
        archive.put(record);
        archive
    };
    let with_this_many_bytes_behind_its_start = |bytes: usize| {
        let mut file = far_from_the_end(behind(&LOCAL, &that_reads_as_a_header(0)));
        file.truncate(4 + bytes);
        file
    };
    let read_as_a_header = |at| member_read(at).naming_nothing();
    let directory = [member().holding(&DATA), member().listed_at(0)].concat();
    let ends_at = SECOND_AT + RECORD;
    let told_by_a_wide_record = {
        let mut archive = behind(&directory, &wide_end(RECORD, SECOND_AT));
        archive.put(&that_reads_as_a_header(0));
        far_from_the_end(archive)
    };
    let holding_a_directory = {
        let listed = member().listed_at(NOWHERE);
        behind(
            &fields(STORED, u32::from(DIRECTORY), 46).holding(&listed),
            &that_reads_as_a_header(DIRECTORY),
        )
    };
    let telling_sizes_in_eight_bytes = fields(DEFLATED, ELSEWHERE, ELSEWHERE)
        .marked(END)
        .telling_more(zip64_field(&[60, 40]))
        .holding(&DATA);
    check(vec![
        case(
            "behind the mark of a header",
            far_from_the_end(behind(&LOCAL, &that_reads_as_a_header(0))),
            vec![read_as_a_header(4)],
        ),
        case(
            "at the start of the file",
            far_from_the_end(behind(b"", &that_reads_as_a_header(0))),
            vec![read_as_a_header(0)],
        ),
        case(
            "with its sizes in a ZIP64 field",
            far_from_the_end(behind(&LOCAL, &telling_sizes_in_eight_bytes)),
            vec![read_as_a_header(4 + ZIP64_SIZES)],
        ),
        case(
            "in a file that starts otherwise",
            far_from_the_end(behind(HOST, &that_reads_as_a_header(0))),
            vec![],
        ),
        case(
            "just within the reach of the longest comment",
            with_this_many_bytes_behind_its_start(0x1_0011),
            vec![],
        ),
        case(
            "just out of the reach of the longest comment",
            with_this_many_bytes_behind_its_start(0x1_0012),
            vec![read_as_a_header(4)],
        ),
        case(
            "ending a directory",
            far_from_the_end(behind(&directory, &that_reads_as_a_header(DIRECTORY))),
            vec![member_read(0)],
        ),
        case(
            "ending a directory behind the ZIP64 record that tells of it",
            told_by_a_wide_record,
            vec![member_read(0)],
        ),
        case(
            "a byte behind the end of a directory",
            far_from_the_end(behind(
                &[&directory[..], b"-"].concat(),
                &that_reads_as_a_header(DIRECTORY + 1),
            )),
            vec![member_read(0), read_as_a_header(ends_at + 1)],
        ),
        Case {
            read: AlreadyRead::at_the_start(),
            ..case(
                "ending a directory that is the data of a member",
                far_from_the_end(holding_a_directory),
                vec![read_as_a_header(HEADER + RECORD)],
            )
        },
    ]);
}

const UNITS_FOR_A_STRUCTURE: u64 = 40;

type EndedFromTwoDirectories = fn(&mut Archive, [u64; 2]);

fn two_directories_and_a_last_of_one_record(
    count: usize,
    start: &[u8],
    ended: EndedFromTwoDirectories,
) -> (Vec<u8>, u64) {
    let mut archive = Archive::default();
    archive.put(start);
    archive.put(&vec![b'-'; TOO_FAR_FROM_THE_END]);
    let member_at = archive.put(&member().holding(&DATA));
    let directory = member().listed_at(member_at).repeat(count);
    let first_at = archive.put(&directory);
    archive.put(b"-");
    let second_at = archive.put(&directory);
    for _ in 0..count {
        ended(&mut archive, [first_at, second_at]);
    }
    let last_at = archive.put(&member().listed_at(member_at));
    let ended_at = archive.put(&end(RECORD, last_at));
    (far_from_the_end(archive), ended_at)
}

fn ended_from_the_second(archive: &mut Archive, [_, second_at]: [u64; 2]) {
    archive.put(&end(archive.here() - second_at, second_at));
}

fn ended_from_each_by_turns(archive: &mut Archive, both: [u64; 2]) {
    for directory_at in both {
        archive.put(&end(archive.here() - directory_at, directory_at));
    }
}

fn ended_from_the_second_said_to_start_elsewhere_each_time(
    archive: &mut Archive,
    [_, second_at]: [u64; 2],
) {
    archive.put(&end(archive.here() - second_at, archive.here()));
}

#[test]
fn a_directory_many_end_records_lead_to_is_walked_in_work_proportionate_to_the_file() {
    const MEMBER_AT: u64 = 70_004;
    const RECORDS: usize = 2_000;
    let cases: [(&str, EndedFromTwoDirectories, bool, bool); 3] = [
        ("one directory", ended_from_the_second, true, true),
        ("two directories", ended_from_each_by_turns, true, false),
        (
            "one said to start at many places",
            ended_from_the_second_said_to_start_elsewhere_each_time,
            false,
            false,
        ),
    ];
    for (told, ended, member_is_read, is_walked_once) in cases {
        let [once, doubled] = [2_000, 4_000].map(|count| {
            let (file, last_ended_at) =
                two_directories_and_a_last_of_one_record(count, &LOCAL, ended);
            let found = read_from(file);
            let reads_from = |header_at: u64| {
                let data_at = header_at + HEADER;
                found.readings.iter().any(|read| read.data_at == data_at)
            };
            assert!(!member_is_read || reads_from(MEMBER_AT), "{told}");
            assert!(!is_walked_once || !reads_from(last_ended_at), "{told}");
            found.units
        });
        assert!(
            doubled <= 2 * once + once / 4,
            "{told}: {once} units, then {doubled} for twice as many"
        );
    }

    let [walked, not_walked] = [&LOCAL, b"none"].map(|start| {
        let mut archive = Archive::default();
        archive.put(start);
        let member_at = archive.put(&member().holding(&DATA));
        let directory = member().listed_at(member_at).repeat(RECORDS);
        let directory_at = archive.put(&directory);
        archive.put(&end(length_of(&directory), directory_at));
        read_from(far_from_the_end(archive)).units
    });
    let charged = UNITS_FOR_A_STRUCTURE * u64::try_from(RECORDS).unwrap();
    assert!(
        walked >= not_walked + charged,
        "{walked} units, and {not_walked} where it is not walked"
    );
}

fn listed_soundly(header: &Fields, data: &[u8], times: u16) -> Vec<u8> {
    let mut archive = Archive::default();
    archive.put(&header.holding(data));
    let listed = Fields {
        mark: CENTRAL,
        extra: Vec::new(),
        ..if header.packed == ELSEWHERE {
            member()
        } else {
            header.clone()
        }
    };
    let directory_at = archive.put(&listed.listed_at(0).repeat(usize::from(times)));
    let length = archive.here() - directory_at;
    archive.put(&end_record([times; 2], length, directory_at));
    archive.bytes
}

#[test]
fn a_member_a_sound_archive_lists_is_handed_on_once_unless_it_lies_in_a_member_read() {
    for member in [member(), member().flagged(ENCRYPTED)] {
        let sound = listed_soundly(&member, &DATA, 1);
        let found = read_from(sound.clone());
        assert_eq!(found.behind_their_headers, 1);
        assert_eq!(found.readings, []);
        assert_eq!(found.settled, Settled::EveryListedMemberIsAccountedFor);

        let (carrying, read) = held_by_a_member(STORED, &sound);
        let found = handed_on(carrying, &read);
        assert_eq!(found.behind_their_headers, 0);
        assert_eq!(found.settled, Settled::EveryListedMemberIsAccountedFor);
    }
}

#[test]
fn a_long_extra_field_is_charged_for_each_record_that_leads_to_it_and_read_no_more_than_allowed() {
    const LONGEST_EXTRA: usize = 65_532;
    const BYTES_FOR_A_UNIT: usize = 256;
    let empty_field = [2, 0, 0, 0];
    let units_more = |extra: &[u8], [some, more]: [u16; 2]| {
        let header = fields(DEFLATED, ELSEWHERE, ELSEWHERE).telling_more(extra.to_vec());
        let [some, more] =
            [some, more].map(|records| read_from(listed_soundly(&header, &DATA, records)));
        (more.units - some.units, more.settled)
    };
    let long = empty_field.repeat(LONGEST_EXTRA / empty_field.len());

    let (for_a_long_one, _) = units_more(&long, [1, 2]);
    let (for_a_short_one, _) = units_more(&empty_field, [1, 2]);
    let charged = u64::try_from(LONGEST_EXTRA / BYTES_FOR_A_UNIT).unwrap();
    assert!(
        for_a_long_one >= for_a_short_one + charged,
        "{for_a_long_one} units, and {for_a_short_one} for a short one"
    );

    let (for_a_long_one, settled) = units_more(&long, [2_000, 4_000]);
    let (for_a_short_one, _) = units_more(&empty_field, [2_000, 4_000]);
    assert_eq!(settled, Settled::SomeReadingIsLeftOut { at: 0 });
    assert!(
        for_a_long_one <= 2 * for_a_short_one,
        "{for_a_long_one} units, and {for_a_short_one} for a short one"
    );
}

#[test]
fn each_length_a_header_tells_is_charged_and_no_more_is_read_than_is_allowed() {
    const LENGTHS: u64 = 300;
    let telling = |lengths: &mut dyn Iterator<Item = u64>, data: usize| {
        let extra: Vec<u8> = lengths
            .flat_map(|length| zip64_field(&[60, length]))
            .collect();
        let header = fields(DEFLATED, ELSEWHERE, ELSEWHERE).telling_more(extra);
        listed_soundly(&header, &vec![b'd'; data], 1)
    };

    let one = read_from(telling(&mut (0..LENGTHS).map(|_| 400), 400));
    let each = read_from(telling(&mut (0..LENGTHS).map(|less| 400 - less), 400));
    assert_eq!(u64::try_from(one.readings.len()), Ok(1));
    assert_eq!(u64::try_from(each.readings.len()), Ok(LENGTHS));
    let charged = 2 * UNITS_FOR_A_STRUCTURE * (LENGTHS - 1);
    assert!(
        each.units >= one.units + charged,
        "{} units, and {} where all are alike",
        each.units,
        one.units
    );

    let file = telling(&mut (0..LENGTHS).map(|less| 60_000 - less), 60_000);
    let allowed = 5 * length_of(&file);
    let data_at = HEADER + LENGTHS * ZIP64_SIZES;
    let read = read_from(file);
    let bytes_read: u64 = read.readings.iter().map(|read| read.length).sum();
    assert!((1..=allowed).contains(&bytes_read), "{bytes_read}");
    assert_eq!(read.settled, Settled::SomeReadingIsLeftOut { at: data_at });
}
