#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::ops::Range;

use debar_formats::{
    AfterTheWindow, BoundedMemory, FormatModule, IfItFails, JudgedBytesInNoMember, ListedMember,
    MembersReadInside, Object, ReadAs, Settled, ZIP_ARCHIVES,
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
const NOTHING_SO_LONG: u32 = 0x7fff_0000;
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
    beside_listed_passwords: bool,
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
    told_of_each: Vec<usize>,
    behind_their_headers: usize,
    settled: Settled,
    units: u64,
}

fn handed_on(file: Vec<u8>, read: &AlreadyRead) -> HandedOn {
    let work = WorkMeter::unlimited();
    let object = Object::held(file, work.clone());
    let scanned_apart_around = |record: &Range<u64>| {
        read.apart
            .iter()
            .find(|range| range.start <= record.start && record.end <= range.end)
            .cloned()
    };
    let memory = BoundedMemory::default();
    let mut readings = Vec::new();
    let mut told_of_each = Vec::new();
    let mut behind_their_headers = 0;
    let settled = ZIP_ARCHIVES
        .archives_inside_settled(
            &object,
            &MembersReadInside {
                opened_at: &read.opened_at,
                left_out_by_name_at: &[],
                scanned_apart_around: &scanned_apart_around,
                bytes_in_no_member: JudgedBytesInNoMember {
                    memory: &memory,
                    each: &|_| AfterTheWindow::GoOn,
                    not_learned: &|| {},
                },
                passwords_are_listed: read.beside_listed_passwords,
            },
            &mut |member: ListedMember| match member.told.read_as {
                ReadAs::AMemberBehindItsHeader => behind_their_headers += 1,
                ReadAs::DataAlone { flags, if_it_fails } => {
                    assert_eq!(member.length, member.told.compressed_size);
                    told_of_each.push(member.told.contents.len());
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
        told_of_each,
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
            "otherwise in all three, each once as it is and once encrypted",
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
                reading(0, 40, 60, STORED).naming_nothing(),
                reading(0, 50, 50, STORED),
                reading(0, 50, 70, STORED).naming_nothing(),
                reading(0, 60, 60, STORED),
            ],
        ),
        where_its_header_was_read(
            "stored and encrypted behind a header of twelve bytes",
            fields(STORED, 52, 40).flagged(ENCRYPTED),
            fields(STORED, 52, 40).flagged(ENCRYPTED),
            Vec::new(),
        ),
        where_its_header_was_read(
            "stored in fewer bytes than its size and read",
            fields(STORED, 40, 60),
            fields(STORED, 40, 70),
            vec![reading(0, 60, 60, STORED)],
        ),
        where_its_header_was_read(
            "stored in fewer bytes than its size in its record alone",
            fields(STORED, 40, 40),
            fields(STORED, 40, 60),
            vec![reading(0, 40, 60, STORED).naming_nothing()],
        ),
        case(
            "stored in fewer bytes than its size, past the end of the file",
            fields(STORED, 50_000, 70_000),
            fields(STORED, 50_000, 70_000),
            vec![reading(0, left_of_it, left_of_it, STORED)],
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
            vec![
                reading(0, 40, 28, STORED).flagged(ENCRYPTED),
                reading(0, 40, 40, STORED)
                    .flagged(ENCRYPTED)
                    .naming_nothing(),
            ],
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
    let beside_a_wide_record_that_leads_right = {
        let mut archive = Archive::default();
        archive.put(BEFORE_THE_MEMBER);
        archive.put(&member().holding(&DATA));
        let first_at = archive.put(&member().listed_at(MEMBER_AT));
        archive.put(&end(RECORD, first_at));
        let directory_at = archive.put(&member().listed_at(MEMBER_AT));
        let wide_at = archive.put(&wide_end(RECORD, directory_at));
        archive.put(&locator(wide_at));
        archive.put(&end(0, NOWHERE));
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
            beside_a_wide_record_that_leads_right,
            vec![
                member_read(MEMBER_AT).naming_nothing(),
                member_read(MEMBER_AT),
            ],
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
            "by bytes without a mark that do not end at the locator that leads to them",
            &WideRecord {
                mark: *b"none",
                counts: 45,
                ..SOUND
            },
            vec![member_read(MEMBER_AT)],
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
    let listed_behind_a_short_field = {
        let mut archive = Archive::default();
        archive.put(BEFORE_THE_MEMBER);
        archive.put(&member().holding(&DATA));
        let short = member().telling_more(zip64_field(&[5]));
        let directory_at = archive.put(&short.listed_at(NOWHERE));
        archive.put(&[b'-'; 20]);
        archive.put(&member().listed_at(MEMBER_AT));
        archive.put(&end(archive.here() - directory_at, directory_at));
        archive.bytes
    };
    let in_the_first_block = HEADER + 5 + MEMBER_AT;

    check(vec![
        case(
            "whole, in a part scanned apart",
            behind_a_host(&Carried::whole(), b" and more"),
            vec![],
        ),
        case(
            "whole, in a part scanned apart, listed behind a ZIP64 field that is too short",
            behind_a_host(&listed_behind_a_short_field, b" and more"),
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
    let listed = if header.packed == ELSEWHERE {
        member()
    } else {
        header.clone()
    };
    listed_as(&listed, header, data, times)
}

fn listed_as(listed: &Fields, header: &Fields, data: &[u8], times: u16) -> Vec<u8> {
    let mut archive = Archive::default();
    archive.put(&header.holding(data));
    let listed = Fields {
        mark: CENTRAL,
        extra: Vec::new(),
        ..listed.clone()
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
fn a_listed_member_is_read_again_as_its_record_tells_where_its_header_tells_otherwise() {
    const ANOTHER_ENCRYPTION: u16 = 0x0040;
    const FIELDS_ENCRYPTED: u16 = 0x2000;
    let encrypted = member().flagged(ENCRYPTED);
    let imploded = |flags| fields(IMPLODED, 40, 60).flagged(flags);
    for (told, header, listed, again) in [
        (
            "another encryption",
            encrypted.clone(),
            encrypted.clone().flagged(ENCRYPTED | ANOTHER_ENCRYPTION),
            ENCRYPTED | ANOTHER_ENCRYPTION,
        ),
        (
            "encrypted fields",
            encrypted.clone(),
            encrypted.clone().flagged(ENCRYPTED | FIELDS_ENCRYPTED),
            ENCRYPTED | FIELDS_ENCRYPTED,
        ),
        (
            "another shape of imploded data",
            imploded(2),
            imploded(4),
            4,
        ),
    ] {
        let file = listed_as(&listed, &header, &DATA, 1);
        let found = read_from(file);
        assert_eq!(found.behind_their_headers, 1, "{told}");
        assert!(
            found.readings.iter().any(|reading| reading.flags == again),
            "{told}: {:?}",
            found.readings
        );
    }
}

fn beside_listed_passwords(file: Vec<u8>) -> HandedOn {
    let read = AlreadyRead {
        beside_listed_passwords: true,
        ..AlreadyRead::at_the_start()
    };
    handed_on(file, &read)
}

#[test]
fn each_record_that_tells_of_an_encrypted_member_is_read_beside_listed_passwords() {
    let encrypted = member().flagged(ENCRYPTED);
    let header_and_data = encrypted.holding(&DATA);
    let another = Fields {
        method: BZIP2,
        ..encrypted.clone()
    };
    let with = |record: &[u8]| [&header_and_data[..], record].concat();

    let alike = beside_listed_passwords(with(&encrypted.listed_at(0)));
    assert_eq!(alike.readings, []);
    assert_eq!(alike.settled, Settled::EveryListedMemberIsAccountedFor);

    let otherwise = beside_listed_passwords(with(&another.listed_at(0)));
    assert!(
        otherwise
            .readings
            .iter()
            .any(|reading| (reading.method, reading.flags) == (BZIP2, ENCRYPTED)),
        "{:?}",
        otherwise.readings
    );
    let at = length_of(&header_and_data);
    assert_eq!(otherwise.settled, Settled::SomeReadingIsLeftOut { at });

    let end_leading_nowhere = [end_record([1, 1], 1, 1), vec![0; 40]].concat();
    for record in [
        another.listed_at(NOWHERE),
        another.listed_at(0)[..40].to_vec(),
        end_leading_nowhere,
    ] {
        let found = beside_listed_passwords(with(&record));
        assert_eq!(found.readings, []);
        assert_eq!(found.settled, Settled::SomeReadingIsLeftOut { at });

        let plain = [&member().holding(&DATA)[..], &record].concat();
        let beside_a_plain_member = beside_listed_passwords(plain);
        assert_eq!(beside_a_plain_member.readings, []);
        assert_eq!(
            beside_a_plain_member.settled,
            Settled::EveryListedMemberIsAccountedFor
        );
    }

    let marks_a_program_knows_archives_by = [
        b"\x7fELF".to_vec(),
        fields(DEFLATED, NOTHING_SO_LONG, 0)
            .flagged(ENCRYPTED)
            .header(),
        another.listed_at(NOWHERE),
        vec![0; 40],
    ]
    .concat();
    let in_a_program = AlreadyRead {
        beside_listed_passwords: true,
        ..AlreadyRead::default()
    };
    let found = handed_on(marks_a_program_knows_archives_by, &in_a_program);
    assert_eq!(found.readings, []);
    assert_eq!(found.settled, Settled::EveryListedMemberIsAccountedFor);

    let without_passwords = handed_on(with(&another.listed_at(0)), &AlreadyRead::at_the_start());
    assert_eq!(without_passwords.readings, []);
    assert_eq!(
        without_passwords.settled,
        Settled::EveryListedMemberIsAccountedFor
    );
}

#[test]
fn records_that_tell_otherwise_of_the_same_encrypted_bytes_are_handed_on_as_one_reading() {
    const MODIFIED_AT: usize = 13;
    const CHECK: usize = 16;
    const LENGTH: usize = 24;
    let header = fields(STORED, 50, 60).flagged(ENCRYPTED);
    let listed = Fields {
        method: DEFLATED,
        ..header.clone()
    }
    .listed_at(0);
    let changed_at = |at: usize| {
        let mut record = listed.clone();
        record[at] ^= 1;
        record
    };
    let records = [
        listed.clone(),
        changed_at(MODIFIED_AT),
        changed_at(CHECK),
        changed_at(LENGTH),
        listed.clone(),
    ]
    .concat();
    let member = header.holding(&DATA);
    let ends = end_record([5, 5], length_of(&records), length_of(&member));
    let found = read_from([member, records, ends].concat());
    let of_the_records: Vec<usize> = found
        .readings
        .iter()
        .zip(&found.told_of_each)
        .filter(|(reading, _)| (reading.method, reading.length) == (DEFLATED, 50))
        .map(|(_, told)| *told)
        .collect();
    assert_eq!(of_the_records, [4], "{:?}", found.readings);
}

#[test]
fn encrypted_bytes_told_of_in_two_ways_are_read_again_as_the_record_alone_tells() {
    let header = fields(DEFLATED, 50, 60).flagged(ENCRYPTED);
    let mut told_alike = header.listed_at(0);
    let member = header.holding(&DATA);
    let read_alone = |record: &[u8]| {
        let ends = end_record([1, 1], length_of(record), length_of(&member));
        let found = read_from([&member[..], record, &ends].concat());
        assert_eq!(found.behind_their_headers, 1);
        let as_told = reading(0, 50, 60, DEFLATED).flagged(ENCRYPTED);
        found.readings.contains(&as_told)
    };
    assert!(!read_alone(&told_alike));
    told_alike[16] ^= 1;
    assert!(read_alone(&told_alike));
}

#[test]
fn records_found_by_their_mark_are_charged_for_as_their_number_grows() {
    let encrypted = member().flagged(ENCRYPTED);
    let units = |records: usize| {
        let directory = encrypted.listed_at(0).repeat(records);
        beside_listed_passwords([encrypted.holding(&DATA), directory].concat()).units
    };
    let [some, twice, four_times] = [2_000, 4_000, 8_000].map(units);
    let more = twice - some;
    assert!(more > 2_000, "{more}");
    let again = four_times - twice;
    assert!(
        (more * 19 / 10..=more * 21 / 10).contains(&again),
        "{more}, then {again}"
    );
}

#[test]
fn an_encrypted_member_told_to_hold_nothing_is_read_as_its_record_tells() {
    let file = listed_soundly(&fields(DEFLATED, 14, 0).flagged(ENCRYPTED), &DATA[..14], 1);
    assert_eq!(
        read_from(file).readings,
        [reading(0, 14, 0, DEFLATED).flagged(ENCRYPTED)]
    );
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

#[test]
fn a_member_stored_in_fewer_bytes_than_its_size_is_counted_for_each_way_it_is_read() {
    const RECORDS: u32 = 5;
    const PACKED: u32 = 60_000;
    let records: Vec<Vec<u8>> = (0..RECORDS)
        .map(|less| fields(STORED, PACKED - less, PACKED + 1).listed_at(0))
        .collect();
    let mut archive = Archive::default();
    let data = vec![b'd'; usize::try_from(PACKED).unwrap()];
    archive.put(&fields(STORED, PACKED, PACKED + 1).holding(&data));
    let directory_at = archive.put(&records.concat());
    archive.put(&end(archive.here() - directory_at, NOWHERE));
    let allowed = 5 * length_of(&archive.bytes);
    let readings = read_from(archive.bytes).readings;
    let [as_stored, decoded] = [true, false].map(|names_the_file| {
        readings
            .iter()
            .filter(|reading| reading.names_the_file == names_the_file)
            .count()
    });
    assert!(as_stored > 0 && decoded > 0, "{as_stored}, {decoded}");
    let bytes_read: u64 = readings.iter().map(|reading| reading.length).sum();
    assert!(bytes_read <= allowed, "{bytes_read}, not {allowed}");
}

const UNITS_FOR_A_FIELD: u64 = 12;

struct Directory {
    headers: [Fields; 2],
    records: Vec<Vec<u8>>,
    counted_from: Option<u64>,
    then: Vec<u8>,
}

impl Directory {
    fn of(records: Vec<Vec<u8>>) -> Self {
        Self {
            headers: [fields(DEFLATED, 0, 0), fields(DEFLATED, 0, 0)],
            records,
            counted_from: None,
            then: Vec::new(),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut archive = Archive::default();
        for header in &self.headers {
            archive.put(&header.holding(&DATA));
        }
        let directory_at = archive.put(&self.records.concat());
        let said = self
            .counted_from
            .map_or(NOWHERE, |place| directory_at - place);
        archive.put(&end(archive.here() - directory_at, said));
        archive.put(&self.then);
        archive.bytes
    }
}

struct Told {
    how: &'static str,
    by: Directory,
    places_and_lengths: Vec<(u64, u64)>,
}

fn told(how: &'static str, by: Directory, places_and_lengths: &[(u64, u64)]) -> Told {
    Told {
        how,
        by,
        places_and_lengths: places_and_lengths.to_vec(),
    }
}

fn check_places_and_lengths(cases: Vec<Told>) {
    let otherwise: Vec<String> = cases
        .into_iter()
        .filter_map(|mut case| {
            let mut found: Vec<(u64, u64)> = read_from(case.by.bytes())
                .readings
                .iter()
                .map(|reading| (reading.data_at - HEADER, reading.length))
                .collect();
            found.sort_unstable();
            found.dedup();
            case.places_and_lengths.sort_unstable();
            (found != case.places_and_lengths)
                .then(|| format!("{}: {found:?}, not {:?}", case.how, case.places_and_lengths))
        })
        .collect();
    assert!(otherwise.is_empty(), "{}", otherwise.join("\n"));
}

fn listed(packed: u32, real: u32, extra: Vec<u8>) -> Fields {
    fields(DEFLATED, packed, real).telling_more(extra)
}

const PLACE_ELSEWHERE: u64 = 0xffff_ffff;

#[test]
fn the_sizes_of_a_member_are_taken_again_from_each_further_zip64_field_and_its_place_is_kept() {
    let of_two_fields = |packed, real, one: &[u64], another: &[u64]| {
        let extra = [zip64_field(one), zip64_field(another)].concat();
        Directory::of(vec![listed(packed, real, extra).listed_at(PLACE_ELSEWHERE)])
    };
    check_places_and_lengths(vec![
        told(
            "sizes that both fields tell",
            of_two_fields(ELSEWHERE, ELSEWHERE, &[5, 61, SECOND_AT], &[6, 62]),
            &[(SECOND_AT, 61), (SECOND_AT, 62)],
        ),
        told(
            "a place that both fields tell",
            of_two_fields(ELSEWHERE, ELSEWHERE, &[5, 61, SECOND_AT], &[6, 62, 0]),
            &[(SECOND_AT, 61), (SECOND_AT, 62), (0, 62)],
        ),
        told(
            "sizes the record tells itself",
            of_two_fields(50, 60, &[SECOND_AT], &[NOWHERE << 32 | NOWHERE, 78]),
            &[(SECOND_AT, 50)],
        ),
        told(
            "a field told longer than its extra field goes",
            Directory::of(vec![
                listed(ELSEWHERE, 60, [&[1, 0, 24, 0][..], &wide(&[77])].concat())
                    .listed_at(SECOND_AT),
            ]),
            &[(SECOND_AT, 77), (SECOND_AT, 280)],
        ),
    ]);
}

#[test]
fn a_whole_zip64_field_tells_all_three_values_in_an_archive_with_a_zip64_end_record_alone() {
    let whole = zip64_field(&[60, 90, SECOND_AT]);
    let longer = zip64_field(&[60, 90, SECOND_AT, 7]);
    let a_byte_short = {
        let values = wide(&[60, 90, SECOND_AT]);
        let (last, short_of_it) = values.split_last().unwrap();
        [&[1, 0, 23, 0][..], short_of_it, &[*last, 2, 0, 0]].concat()
    };
    let behind_another = [zip64_field(&[5]), whole.clone()].concat();
    let told_of = |extra: &[u8], then: Vec<u8>| Directory {
        then,
        ..Directory::of(vec![listed(50, 60, extra.to_vec()).listed_at(0)])
    };
    let zip64_record = wide_end(0, NOWHERE);
    check_places_and_lengths(vec![
        told(
            "a whole field",
            told_of(&whole, zip64_record.clone()),
            &[(0, 50), (SECOND_AT, 90)],
        ),
        told(
            "a longer field",
            told_of(&longer, zip64_record.clone()),
            &[(0, 50), (SECOND_AT, 90)],
        ),
        told(
            "a second field",
            told_of(&behind_another, zip64_record.clone()),
            &[(0, 50), (SECOND_AT, 90)],
        ),
        told(
            "a field a byte short",
            told_of(&a_byte_short, zip64_record.clone()),
            &[(0, 50)],
        ),
        told(
            "a whole field in an archive without such a record",
            told_of(&whole, Vec::new()),
            &[(0, 50)],
        ),
        told(
            "a place counted from further on",
            Directory {
                counted_from: Some(10),
                then: zip64_record,
                ..Directory::of(vec![
                    listed(50, 60, zip64_field(&[60, 90, SECOND_AT - 10])).listed_at(NOWHERE),
                ])
            },
            &[(SECOND_AT, 90)],
        ),
    ]);
}

#[test]
fn a_place_is_moved_unless_it_tells_of_a_zip64_field_only_once_it_is_moved() {
    const MOVED_BY: u64 = 10;
    let counted_further_on = |packed, extra: Vec<u8>, place| Directory {
        counted_from: Some(MOVED_BY),
        ..Directory::of(vec![listed(packed, 60, extra).listed_at(place)])
    };
    let of_two_fields = |place_in_the_first| {
        let extra = [
            zip64_field(&[71, place_in_the_first]),
            zip64_field(&[SECOND_AT - MOVED_BY]),
        ]
        .concat();
        counted_further_on(ELSEWHERE, extra, PLACE_ELSEWHERE)
    };
    let elsewhere_once_moved = PLACE_ELSEWHERE - MOVED_BY;
    check_places_and_lengths(vec![
        told(
            "a place in the record",
            counted_further_on(50, Vec::new(), SECOND_AT - MOVED_BY),
            &[(SECOND_AT, 50)],
        ),
        told(
            "a place in the field",
            counted_further_on(50, zip64_field(&[SECOND_AT - MOVED_BY]), PLACE_ELSEWHERE),
            &[(SECOND_AT, 50)],
        ),
        told(
            "a place at its own place in the field",
            counted_further_on(
                50,
                zip64_field(&[7, 8, SECOND_AT - MOVED_BY]),
                PLACE_ELSEWHERE,
            ),
            &[(SECOND_AT, 50)],
        ),
        told(
            "a place in the field of a record that reads ffffffff once moved",
            counted_further_on(50, zip64_field(&[SECOND_AT]), elsewhere_once_moved),
            &[(SECOND_AT, 50)],
        ),
        told(
            "a field that reads ffffffff, and then the next",
            of_two_fields(STILL_ELSEWHERE),
            &[(SECOND_AT, 71)],
        ),
        told(
            "a field that reads ffffffff only once it is moved",
            of_two_fields(elsewhere_once_moved),
            &[],
        ),
    ]);
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_size_one_record_or_header_leaves_untold_is_taken_from_the_field_of_another() {
    let leaving = |packed, real, extra| listed(packed, real, extra).listed_at(NOWHERE);
    let nothing_untold = || leaving(50, 60, Vec::new());
    let the_length = || leaving(ELSEWHERE, 60, Vec::new());
    let the_real_size = || leaving(50, ELSEWHERE, Vec::new());
    let both = || leaving(ELSEWHERE, ELSEWHERE, Vec::new());
    let second = |extra| listed(50, 60, extra).listed_at(SECOND_AT);
    let second_placed_by_its_field = |extra| listed(50, 60, extra).listed_at(PLACE_ELSEWHERE);
    let with_a_second_header = |header: Fields, records| Directory {
        headers: [fields(DEFLATED, 0, 0), header],
        ..Directory::of(records)
    };
    let telling = || zip64_field(&[72, 73]);
    let of_its_field = &[(SECOND_AT, 50), (SECOND_AT, 72), (SECOND_AT, 73)];
    let header_telling = |method| fields(method, 40, 45).telling_more(telling());
    let behind_its_field = SECOND_AT + ZIP64_SIZES;
    let of_its_header = &[
        (behind_its_field, 40),
        (behind_its_field, 50),
        (behind_its_field, 72),
        (behind_its_field, 73),
    ];
    let behind_a_first_header_that_leaves_the_length = |second_header, extra| Directory {
        headers: [fields(DEFLATED, ELSEWHERE, 60), second_header],
        ..Directory::of(vec![listed(20, 60, Vec::new()).listed_at(0), second(extra)])
    };
    let to_the_end_of_the_first = |file: &Directory| (0, length_of(&file.bytes()) - HEADER);
    let to_a_record =
        behind_a_first_header_that_leaves_the_length(fields(DEFLATED, 0, 0), telling());
    let to_a_header =
        behind_a_first_header_that_leaves_the_length(header_telling(DEFLATED), Vec::new());
    let the_first = [
        &[(0, 20), to_the_end_of_the_first(&to_a_record)][..],
        of_its_field,
    ]
    .concat();
    let the_first_and_its_header = [
        &[(0, 20), to_the_end_of_the_first(&to_a_header)][..],
        of_its_header,
    ]
    .concat();
    let behind_a_header_whose_field_is_too_short = Directory {
        headers: [
            listed(ELSEWHERE, 60, zip64_field(&[7])),
            fields(DEFLATED, 0, 0),
        ],
        ..Directory::of(vec![
            listed(20, 60, Vec::new()).listed_at(0),
            listed(50, 60, telling()).listed_at(SECOND_AT + 12),
        ])
    };
    let to_the_end = length_of(&behind_a_header_whose_field_is_too_short.bytes()) - 42;
    check_places_and_lengths(vec![
        told(
            "the length, by a header that takes both sizes from a field too short for them",
            behind_a_header_whose_field_is_too_short,
            &[
                (12, 7),
                (12, 20),
                (12, to_the_end),
                (SECOND_AT + 12, 50),
                (SECOND_AT + 12, 72),
                (SECOND_AT + 12, 73),
            ],
        ),
        told(
            "nothing, to a record",
            Directory::of(vec![nothing_untold(), second(telling())]),
            &[(SECOND_AT, 50)],
        ),
        told(
            "nothing, to a header",
            with_a_second_header(
                header_telling(DEFLATED),
                vec![nothing_untold(), second(Vec::new())],
            ),
            &[(behind_its_field, 40), (behind_its_field, 50)],
        ),
        told(
            "the length, by a record to the next",
            Directory::of(vec![the_length(), second(telling())]),
            of_its_field,
        ),
        told(
            "the length, by a record to the one before",
            Directory::of(vec![second(telling()), the_length()]),
            of_its_field,
        ),
        told(
            "the length, by a record whose field is too short",
            Directory::of(vec![
                leaving(ELSEWHERE, ELSEWHERE, zip64_field(&[5])),
                second(telling()),
            ]),
            of_its_field,
        ),
        told(
            "the length, by a record whose field reads ffffffff",
            Directory::of(vec![
                leaving(ELSEWHERE, 60, zip64_field(&[STILL_ELSEWHERE])),
                second(telling()),
            ]),
            of_its_field,
        ),
        told(
            "the length, by a record whose first field is taken to go on past its end",
            Directory::of(vec![
                leaving(
                    ELSEWHERE,
                    ELSEWHERE,
                    [
                        zip64_field(&[]),
                        [&[2, 0, 12, 0, 0, 0, 0, 0][..], &wide(&[STILL_ELSEWHERE])].concat(),
                        zip64_field(&[STILL_ELSEWHERE, 7]),
                    ]
                    .concat(),
                ),
                second(telling()),
            ]),
            of_its_field,
        ),
        told(
            "the real size, by a record to another whose field then tells its place",
            Directory::of(vec![
                the_real_size(),
                second_placed_by_its_field(zip64_field(&[5, SECOND_AT])),
            ]),
            &[(SECOND_AT, 50)],
        ),
        told(
            "the length, by a record to another whose field then tells its place",
            Directory::of(vec![
                the_length(),
                second_placed_by_its_field(zip64_field(&[74, SECOND_AT])),
            ]),
            &[(SECOND_AT, 74)],
        ),
        told(
            "the real size, by a record whose field reads ffffffff",
            Directory::of(vec![
                leaving(50, ELSEWHERE, zip64_field(&[STILL_ELSEWHERE])),
                second_placed_by_its_field(zip64_field(&[5, SECOND_AT])),
            ]),
            &[(SECOND_AT, 50)],
        ),
        told(
            "both, by a record to another whose field then tells one and its place",
            Directory::of(vec![
                both(),
                second_placed_by_its_field(zip64_field(&[5, SECOND_AT])),
            ]),
            &[(SECOND_AT, 5), (SECOND_AT, 50)],
        ),
        told(
            "both, by a record to another that tells its place in a second field",
            Directory::of(vec![
                both(),
                second_placed_by_its_field(
                    [zip64_field(&[5, 75]), zip64_field(&[SECOND_AT])].concat(),
                ),
            ]),
            &[(SECOND_AT, 50), (SECOND_AT, 75)],
        ),
        told(
            "the length, by a record to a header",
            with_a_second_header(
                header_telling(DEFLATED),
                vec![the_length(), second(Vec::new())],
            ),
            of_its_header,
        ),
        told(
            "the real size, by a record to the header of a stored member",
            with_a_second_header(
                header_telling(STORED),
                vec![the_real_size(), second(Vec::new())],
            ),
            &[
                (behind_its_field, 40),
                (behind_its_field, 45),
                (behind_its_field, 50),
                (behind_its_field, 72),
            ],
        ),
        told(
            "the length, by a header to a record",
            to_a_record,
            &the_first,
        ),
        told(
            "the length, by a header to another",
            to_a_header,
            &the_first_and_its_header,
        ),
    ]);
}

#[test]
fn an_archive_is_followed_again_only_where_a_size_is_left_untold() {
    const RECORDS: usize = 1_000;
    let of_a_last_record = |packed| {
        let mut records = vec![listed(50, 60, Vec::new()).listed_at(0); RECORDS];
        records.push(listed(packed, 60, Vec::new()).listed_at(NOWHERE));
        read_from(Directory::of(records).bytes()).units
    };
    let [sound, left_untold] = [50, ELSEWHERE].map(of_a_last_record);
    let charged = 2 * UNITS_FOR_A_STRUCTURE * u64::try_from(RECORDS).unwrap();
    assert!(
        left_untold >= sound + charged,
        "{left_untold} units, and {sound} where no size is left untold"
    );
}

#[test]
fn a_record_that_lies_where_a_zip64_field_of_28_bytes_would_lead_is_read() {
    let first_with = |extra: Vec<u8>| listed(20, 60, extra).listed_at(0);
    let second = listed(50, 60, Vec::new()).listed_at(SECOND_AT);
    let with_a_short_field = || first_with(zip64_field(&[5]));
    let behind_a_short_field = |records: &[&[u8]]| {
        let mut directory = vec![with_a_short_field()];
        directory.extend(records.iter().map(|record| [&[b'-'; 20], *record].concat()));
        Directory::of(directory)
    };
    let from_within_a_long_field = {
        let (within, rest) = second.split_at(8);
        let value = [&[b'-'; 28][..], within].concat();
        let field = [&[1, 0][..], &short(&value), &value].concat();
        Directory::of(vec![first_with(field), rest.to_vec()])
    };
    let from_within_each_of_two = || {
        let holding = |packed, within| {
            let within = listed(within, 60, Vec::new()).listed_at(SECOND_AT);
            let value = [&[b'-'; 28][..], &within, b"and more"].concat();
            let field = [&[1, 0][..], &short(&value), &value].concat();
            listed(packed, 60, field).listed_at(0)
        };
        Directory::of(vec![holding(20, 50), holding(21, 51)])
    };
    let of_28_bytes = {
        let field = [&[1, 0, 28, 0][..], &[b'-'; 28]].concat();
        Directory::of(vec![first_with(field), [&[b'-'; 20], &second[..]].concat()])
    };
    let another_mark = listed(50, 60, Vec::new())
        .marked(ANOTHER_MARK)
        .listed_at(NOWHERE);
    check_places_and_lengths(vec![
        told(
            "behind a shorter field",
            behind_a_short_field(&[&second]),
            &[(0, 20), (SECOND_AT, 50)],
        ),
        told(
            "behind a shorter field, as its header tells",
            Directory {
                headers: [fields(DEFLATED, 0, 0), fields(DEFLATED, 40, 45)],
                ..behind_a_short_field(&[&second])
            },
            &[(0, 20), (SECOND_AT, 40), (SECOND_AT, 50)],
        ),
        told(
            "behind a shorter field, its place counted from further on",
            Directory {
                counted_from: Some(10),
                ..behind_a_short_field(&[&listed(50, 60, Vec::new()).listed_at(SECOND_AT - 10)])
            },
            &[(0, 20), (SECOND_AT, 50)],
        ),
        told(
            "from within a longer field",
            from_within_a_long_field,
            &[(0, 20), (SECOND_AT, 50)],
        ),
        told(
            "from within each of two longer fields that lie in turn",
            from_within_each_of_two(),
            &[(0, 20), (0, 21), (SECOND_AT, 50), (SECOND_AT, 51)],
        ),
        told(
            "by the first of two fields",
            Directory::of(vec![
                first_with([zip64_field(&[5]), zip64_field(&[5, 6])].concat()),
                [&[b'-'; 20], &second[..]].concat(),
            ]),
            &[(0, 20), (SECOND_AT, 50)],
        ),
        told(
            "one after another",
            behind_a_short_field(&[&listed(30, 60, zip64_field(&[5])).listed_at(0), &second]),
            &[(0, 20), (0, 30), (SECOND_AT, 50)],
        ),
        told(
            "right behind a field of that length alone",
            of_28_bytes,
            &[(0, 20)],
        ),
        told(
            "behind a field of another kind",
            Directory::of(vec![
                first_with([&[2, 0, 8, 0][..], &[0; 8]].concat()),
                [&[b'-'; 20], &second[..]].concat(),
            ]),
            &[(0, 20)],
        ),
        told(
            "where another mark lies",
            behind_a_short_field(&[&[&another_mark[..], &second].concat()]),
            &[(0, 20)],
        ),
    ]);
}

#[test]
fn a_header_with_one_size_in_a_zip64_field_takes_both_from_it() {
    let of_a_header = |packed, real| Directory {
        headers: [
            listed(packed, real, zip64_field(&[80, 45])),
            fields(DEFLATED, 0, 0),
        ],
        ..Directory::of(vec![listed(50, 60, Vec::new()).listed_at(0)])
    };
    check_places_and_lengths(vec![
        told(
            "the real size",
            of_a_header(40, ELSEWHERE),
            &[(ZIP64_SIZES, 40), (ZIP64_SIZES, 45), (ZIP64_SIZES, 50)],
        ),
        told(
            "the length",
            of_a_header(ELSEWHERE, 60),
            &[(ZIP64_SIZES, 45), (ZIP64_SIZES, 50), (ZIP64_SIZES, 80)],
        ),
    ]);
}

#[test]
fn each_zip64_field_looked_at_is_charged_in_a_record_and_in_a_header() {
    const FIELDS: usize = 10_000;
    let of_one_kind = |kind: u8| [kind, 0, 0, 0].repeat(FIELDS);
    let in_a_record = |kind| {
        let record = listed(ELSEWHERE, 60, of_one_kind(kind)).listed_at(NOWHERE);
        read_from(Directory::of(vec![record]).bytes()).units
    };
    let in_a_whole_archive = |kind| {
        let directory = Directory {
            then: wide_end(0, NOWHERE),
            ..Directory::of(vec![listed(50, 60, of_one_kind(kind)).listed_at(NOWHERE)])
        };
        read_from(directory.bytes()).units
    };
    let in_a_header = |kind| {
        let header = listed(ELSEWHERE, 60, of_one_kind(kind));
        read_from(listed_soundly(&header, &DATA, 1)).units
    };
    let charged = UNITS_FOR_A_FIELD * u64::try_from(FIELDS).unwrap();
    let where_a_field_may_tell_all = |then| {
        let record = listed(ELSEWHERE, 60, of_one_kind(1)).listed_at(NOWHERE);
        let directory = Directory {
            then,
            ..Directory::of(vec![record])
        };
        read_from(directory.bytes()).units
    };
    assert!(
        where_a_field_may_tell_all(wide_end(0, NOWHERE))
            >= where_a_field_may_tell_all(vec![0; 56]) + charged
    );
    let each: [(&str, &dyn Fn(u8) -> u64); 3] = [
        ("a record", &in_a_record),
        ("a record that may tell all", &in_a_whole_archive),
        ("a header", &in_a_header),
    ];
    for (told, units_of) in each {
        let [of_zip64, of_another] = [1, 2].map(units_of);
        assert!(
            of_zip64 >= of_another + charged,
            "{told}: {of_zip64} units, and {of_another} for fields of another kind"
        );
    }
}

#[test]
fn each_place_looked_at_to_tell_whether_a_length_misleads_is_charged() {
    const LENGTHS: u64 = 100;
    const TIMES_LOOKED_AT: u64 = 2;
    let telling_many = (0..LENGTHS)
        .flat_map(|length| zip64_field(&[60, 1 + length]))
        .collect();
    let many = listed(ELSEWHERE, ELSEWHERE, telling_many).listed_at(0);
    let misleading = listed(50, 60, Vec::new()).listed_at(NOWHERE);
    let units_of = |records| {
        let directory = Directory {
            counted_from: Some(0),
            ..Directory::of(records)
        };
        read_from(directory.bytes()).units
    };
    let not_looked_at = units_of(vec![misleading.clone(), many.clone()]);
    let looked_at = units_of(vec![many, misleading]);
    let charged = TIMES_LOOKED_AT * LENGTHS * (UNITS_FOR_A_STRUCTURE + UNITS_FOR_A_FIELD);
    assert!(
        looked_at >= not_looked_at + charged,
        "{looked_at} units, and {not_looked_at} where the first record misleads"
    );
}

#[test]
fn a_look_for_a_record_behind_a_zip64_field_of_28_bytes_is_charged() {
    const RECORDS: usize = 1_000;
    let units_of = |length: u8| {
        let field = [&[1, 0, length, 0][..], &vec![b'-'; usize::from(length)]].concat();
        let records = vec![listed(50, 60, field).listed_at(0); RECORDS];
        read_from(Directory::of(records).bytes()).units
    };
    let [looked_for, not_looked_for] = [27, 28].map(units_of);
    let charged = UNITS_FOR_A_STRUCTURE * u64::try_from(RECORDS).unwrap();
    assert!(
        looked_for >= not_looked_for + charged,
        "{looked_for} units, and {not_looked_for} where the next record lies there"
    );
}

#[test]
fn a_long_extra_field_is_charged_where_another_record_leaves_a_size_untold() {
    const LONGEST_EXTRA: usize = 65_532;
    const BYTES_FOR_A_UNIT: usize = 256;
    const RECORDS: usize = 4;
    let units_of = |[packed, extra]: [u32; 2]| {
        let empty_fields = [2, 0, 0, 0].repeat(usize::try_from(extra).unwrap() / 4);
        let mut records = vec![listed(50, 60, Vec::new()).listed_at(0); RECORDS];
        records.push(listed(packed, 60, Vec::new()).listed_at(NOWHERE));
        let directory = Directory {
            headers: [listed(40, 45, empty_fields), fields(DEFLATED, 0, 0)],
            ..Directory::of(records)
        };
        read_from(directory.bytes()).units
    };
    let longest = u32::try_from(LONGEST_EXTRA).unwrap();
    let for_its_length = |packed| units_of([packed, longest]) - units_of([packed, 4]);
    let [untold, told] = [ELSEWHERE, 50].map(for_its_length);
    let charged = u64::try_from(RECORDS * (LONGEST_EXTRA / BYTES_FOR_A_UNIT)).unwrap();
    assert!(
        untold >= told + charged,
        "{untold} units, and {told} where every size is told"
    );
}

#[test]
fn records_that_long_zip64_fields_lead_to_in_many_ways_are_each_read_once_from_there() {
    const RECORDS: u32 = 20;
    let records = (0..RECORDS)
        .map(|number| {
            let within = listed(50 + number, 60, Vec::new()).listed_at(SECOND_AT);
            let value = [&[b'-'; 28][..], &within].concat();
            let field = [&[1, 0][..], &short(&value), &value].concat();
            listed(20, 60, field).listed_at(0)
        })
        .collect();
    let handed = read_from(Directory::of(records).bytes());
    let lengths: Vec<u64> = handed
        .readings
        .iter()
        .filter(|reading| reading.data_at == SECOND_AT + HEADER)
        .map(|reading| reading.length)
        .collect();
    assert_eq!(lengths.len(), usize::try_from(RECORDS).unwrap());
    let from_each_to_the_last = u64::from(RECORDS * (RECORDS + 1));
    let most = 4 * UNITS_FOR_A_STRUCTURE * from_each_to_the_last;
    assert!(handed.units <= most, "{} units, not {most}", handed.units);
}

struct FollowedOrNot {
    told: &'static str,
    file: Vec<u8>,
    left_out_at: Option<u64>,
}

fn followed(told: &'static str, file: Vec<u8>) -> FollowedOrNot {
    FollowedOrNot {
        told,
        file,
        left_out_at: None,
    }
}

fn left_out(told: &'static str, file: Vec<u8>, at: u64) -> FollowedOrNot {
    FollowedOrNot {
        told,
        file,
        left_out_at: Some(at),
    }
}

fn check_what_is_left_out(cases: Vec<FollowedOrNot>) {
    let otherwise: Vec<String> = cases
        .into_iter()
        .filter_map(|case| {
            let expected = case
                .left_out_at
                .map_or(Settled::EveryListedMemberIsAccountedFor, |at| {
                    Settled::SomeReadingIsLeftOut { at }
                });
            let found = handed_on(case.file, &AlreadyRead::at_the_start()).settled;
            (found != expected).then(|| format!("{}: {found:?}, not {expected:?}", case.told))
        })
        .collect();
    assert!(otherwise.is_empty(), "{}", otherwise.join("\n"));
}

fn in_a_member_read(archive: &[u8]) -> Vec<u8> {
    let length = u32::try_from(archive.len()).unwrap();
    fields(STORED, length, length).holding(archive)
}

const LISTED_FROM: u64 = HEADER;

struct Placed {
    record: Vec<u8>,
    said_past_its_start: i64,
}

impl Placed {
    fn file(&self) -> Vec<u8> {
        let said = LISTED_FROM.strict_add_signed(self.said_past_its_start);
        in_a_member_read(&[&self.record[..], &end(length_of(&self.record), said)].concat())
    }
}

fn placed(record: Vec<u8>) -> Placed {
    Placed {
        record,
        said_past_its_start: 0,
    }
}

fn placed_by_a_field(values: &[u64]) -> Vec<u8> {
    listed(50, 60, zip64_field(values)).listed_at(PLACE_ELSEWHERE)
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_record_of_the_last_directory_that_places_a_member_outside_the_file_is_left_out() {
    const MOVED: u64 = 10;
    const MOVED_ON: i64 = -10;
    const MOVED_BACK: i64 = 10;
    const FARTHEST: u64 = i64::MAX.cast_unsigned();
    let in_four_bytes = |place| listed(50, 60, Vec::new()).listed_at(place);
    let length = HEADER + RECORD + END_RECORD;
    let last_place = length - HEADER;
    let wide_length = length + 12;
    let last_wide_place = wide_length - HEADER;
    let counted_from = |record, said_past_its_start| {
        Placed {
            record,
            said_past_its_start,
        }
        .file()
    };
    let with_fixed_places = |place: u64| {
        let behind_the_field = [&[2, 0, 12, 0, 0, 0, 0, 0][..], &wide(&[place])].concat();
        let extra = [zip64_field(&[5]), behind_the_field].concat();
        placed(listed(50, 60, extra).listed_at(PLACE_ELSEWHERE)).file()
    };
    let of_an_earlier_end_record = {
        let record = in_four_bytes(NOWHERE);
        let archive = [&record[..], &end(RECORD, LISTED_FROM), &end(0, NOWHERE)].concat();
        in_a_member_read(&archive)
    };
    let where_it_is_said_to_be_alone = {
        let archive = [&in_four_bytes(NOWHERE)[..], &end(0, LISTED_FROM)].concat();
        in_a_member_read(&archive)
    };
    let behind_another = |mark| {
        let records = [
            in_four_bytes(5),
            listed(50, 60, Vec::new()).marked(mark).listed_at(NOWHERE),
        ]
        .concat();
        placed(records).file()
    };
    let sound = |place| {
        let nothing = fields(STORED, 0, 0);
        let archive = [
            nothing.header(),
            nothing.listed_at(place),
            end_record([1, 1], RECORD, HEADER),
        ];
        archive.concat()
    };
    check_what_is_left_out(vec![
        followed(
            "the last whole header",
            placed(in_four_bytes(last_place)).file(),
        ),
        left_out(
            "a byte further",
            placed(in_four_bytes(last_place + 1)).file(),
            LISTED_FROM,
        ),
        followed(
            "the last whole header of a sound archive",
            sound(last_place),
        ),
        left_out(
            "a byte further in a sound archive",
            sound(last_place + 1),
            HEADER,
        ),
        followed(
            "the last whole header, by a field",
            placed(placed_by_a_field(&[last_wide_place])).file(),
        ),
        left_out(
            "a byte further, by a field",
            placed(placed_by_a_field(&[last_wide_place + 1])).file(),
            LISTED_FROM,
        ),
        left_out(
            "in a field there is none of",
            placed(in_four_bytes(PLACE_ELSEWHERE)).file(),
            LISTED_FROM,
        ),
        left_out(
            "in a field of another kind",
            placed(listed(50, 60, vec![2, 0, 0, 0]).listed_at(PLACE_ELSEWHERE)).file(),
            LISTED_FROM,
        ),
        left_out(
            "the farthest place that is not negative",
            placed(placed_by_a_field(&[FARTHEST])).file(),
            LISTED_FROM,
        ),
        followed(
            "the lowest negative place",
            placed(placed_by_a_field(&[FARTHEST + 1])).file(),
        ),
        left_out(
            "right before the file",
            placed(placed_by_a_field(&[1_u64.wrapping_neg()])).file(),
            LISTED_FROM,
        ),
        left_out(
            "as far before the file as it is long",
            placed(placed_by_a_field(&[wide_length.wrapping_neg()])).file(),
            LISTED_FROM,
        ),
        followed(
            "a byte further before the file",
            placed(placed_by_a_field(&[(wide_length + 1).wrapping_neg()])).file(),
        ),
        followed(
            "before the file by where its places count from",
            counted_from(in_four_bytes(5), MOVED_BACK),
        ),
        followed(
            "the last whole header once moved",
            counted_from(in_four_bytes(last_place - MOVED), MOVED_ON),
        ),
        left_out(
            "a byte further once moved",
            counted_from(in_four_bytes(last_place - MOVED + 1), MOVED_ON),
            LISTED_FROM,
        ),
        left_out(
            "a byte further unless it is moved",
            counted_from(in_four_bytes(last_place + 1), MOVED_BACK),
            LISTED_FROM,
        ),
        left_out(
            "where the directory is said to be, whatever its length",
            where_it_is_said_to_be_alone,
            LISTED_FROM,
        ),
        followed("by an earlier end record", of_an_earlier_end_record),
        followed(
            "a place alone in its field, and bytes behind it",
            with_fixed_places(NOWHERE),
        ),
        followed(
            "a place taken from behind a field too short for it",
            placed(
                listed(50, 60, [zip64_field(&[]), vec![0; 8]].concat()).listed_at(PLACE_ELSEWHERE),
            )
            .file(),
        ),
        left_out(
            "a place that reads ffffffff once moved, by a program that looks at it before",
            counted_from(
                listed(50, 60, zip64_field(&[5])).listed_at(PLACE_ELSEWHERE - MOVED),
                MOVED_ON,
            ),
            LISTED_FROM,
        ),
        followed(
            "a place in a field, in an archive bytes were put before",
            counted_from(placed_by_a_field(&[5]), MOVED_ON),
        ),
        followed("a record with another mark", behind_another(ANOTHER_MARK)),
        left_out(
            "a second record",
            behind_another(CENTRAL),
            LISTED_FROM + RECORD,
        ),
    ]);
}

#[test]
fn a_zip64_locator_or_record_that_leads_outside_the_file_is_left_out() {
    const BEFORE: u64 = 100;
    const LOCATOR_LENGTH: u64 = 20;
    const WIDE: u64 = 56;
    let nothing = vec![0; usize::try_from(BEFORE).unwrap()];
    let last = || end(0, NOWHERE);
    let with_a_locator = |locator: Vec<u8>, then: Vec<u8>| {
        in_a_member_read(&[nothing.clone(), locator, last(), then].concat())
    };
    let length = HEADER + BEFORE + LOCATOR_LENGTH + END_RECORD;
    let locator_at = HEADER + BEFORE;
    let last_place = length - WIDE;
    let mut without_its_mark = locator(last_place + 1);
    without_its_mark[..4].copy_from_slice(&NO_MARK);
    let with_records = |[first, second]: [u64; 2], leading_to| {
        let archive = [
            wide_end(0, first),
            wide_end(0, second),
            locator(leading_to),
            last(),
        ];
        in_a_member_read(&archive.concat())
    };
    let whole = HEADER + 2 * WIDE + LOCATOR_LENGTH + END_RECORD;
    let [first_at, second_at] = [HEADER, HEADER + WIDE];
    let lacking_its_mark = {
        let mut file = with_records([whole + 1, 0], first_at);
        file[30..34].copy_from_slice(&NO_MARK);
        file
    };
    check_what_is_left_out(vec![
        followed(
            "a locator to the last place a record fits",
            with_a_locator(locator(last_place), Vec::new()),
        ),
        left_out(
            "a locator a byte further",
            with_a_locator(locator(last_place + 1), Vec::new()),
            locator_at,
        ),
        left_out(
            "a locator to the farthest place",
            with_a_locator(locator(u64::MAX), Vec::new()),
            locator_at,
        ),
        followed(
            "a locator without its mark",
            with_a_locator(without_its_mark, Vec::new()),
        ),
        followed(
            "a locator before an earlier end record",
            with_a_locator(locator(u64::MAX), last()),
        ),
        followed(
            "directories said to start at the end",
            with_records([whole, whole], first_at),
        ),
        left_out(
            "a directory said to start past the end, by the record the locator leads to",
            with_records([whole + 1, 0], first_at),
            first_at,
        ),
        left_out(
            "a directory said to start past the end, by the record before the locator",
            with_records([0, whole + 1], first_at),
            second_at,
        ),
        followed(
            "a directory said to start past the end, by a record nothing leads to",
            with_records([whole + 1, 0], second_at),
        ),
        followed(
            "a directory said to start past the end, by what lacks the mark",
            lacking_its_mark,
        ),
    ]);
}

#[test]
fn an_end_record_cut_short_is_left_out_where_it_starts_in_a_whole_block_of_the_file() {
    const BLOCK: u64 = 8192;
    let with_a_mark = |at: u64, length: u64| {
        let mut file = vec![0; usize::try_from(length).unwrap()];
        let at = usize::try_from(at).unwrap();
        file[at..at + END.len()].copy_from_slice(&END);
        file
    };
    let settled_at = |[at, length]: [u64; 2]| read_from(with_a_mark(at, length)).settled;
    for [at, length] in [
        [BLOCK - 21, BLOCK],
        [BLOCK - 4, BLOCK],
        [BLOCK - 1, BLOCK + 3],
        [BLOCK - 1, BLOCK + 20],
        [2 * BLOCK - 21, 2 * BLOCK],
    ] {
        assert_eq!(
            settled_at([at, length]),
            Settled::SomeReadingIsLeftOut { at },
            "at {at} of {length}"
        );
    }
    for [at, length] in [
        [BLOCK - 22, BLOCK],
        [BLOCK - 1, BLOCK + 21],
        [BLOCK, BLOCK + 4],
        [BLOCK, BLOCK + 21],
        [BLOCK - 22, BLOCK - 1],
        [2 * BLOCK - 21, 2 * BLOCK - 1],
    ] {
        assert_eq!(
            settled_at([at, length]),
            Settled::EveryListedMemberIsAccountedFor,
            "at {at} of {length}"
        );
    }
}

#[test]
fn a_zip64_end_record_a_marked_locator_leads_to_is_followed_without_its_mark_wherever_it_ends() {
    const MISCOUNTED: u64 = 7;
    const RIGHTLY_COUNTED: u64 = 44;
    let whole = zip64_field(&[60, 90, SECOND_AT]);
    let led_to_by = |mark: [u8; 4], counted, extra: Vec<u8>| {
        let mut archive = Archive::default();
        for _ in 0..2 {
            archive.put(&fields(DEFLATED, 0, 0).holding(&DATA));
        }
        let directory_at = archive.put(&listed(50, 60, extra).listed_at(0));
        let mut record = wide_end_counting(counted, 0, directory_at);
        record[..4].copy_from_slice(&NO_MARK);
        let record_at = archive.put(&record);
        let mut locator = locator(record_at);
        locator[..4].copy_from_slice(&mark);
        archive.put(&locator);
        archive.put(&end(0, NOWHERE));
        archive.bytes
    };
    for (told, file, expected) in [
        (
            "miscounted, by a marked locator",
            led_to_by(LOCATOR, MISCOUNTED, Vec::new()),
            vec![(HEADER, 50)],
        ),
        (
            "ending at a locator without its mark",
            led_to_by(NO_MARK, RIGHTLY_COUNTED, Vec::new()),
            vec![(HEADER, 50)],
        ),
        (
            "miscounted, by a locator without its mark",
            led_to_by(NO_MARK, MISCOUNTED, Vec::new()),
            vec![],
        ),
        (
            "in an archive whose record has a whole ZIP64 field",
            led_to_by(LOCATOR, MISCOUNTED, whole),
            vec![(HEADER, 50), (SECOND_AT + HEADER, 90)],
        ),
    ] {
        let mut found: Vec<(u64, u64)> = read_from(file)
            .readings
            .iter()
            .map(|reading| (reading.data_at, reading.length))
            .collect();
        found.sort_unstable();
        assert_eq!(found, expected, "{told}");
    }
}

#[test]
fn a_directory_the_length_in_the_last_zip64_record_leads_to_goes_on_past_an_end_records_mark() {
    const MOVED: u64 = 10;
    let archive = |mark, place: u64, ends: &dyn Fn(u64, u64) -> Vec<u8>| {
        let first = listed(50, 60, Vec::new()).marked(mark).listed_at(NOWHERE);
        let records = [&first[..], &listed(50, 60, Vec::new()).listed_at(place)].concat();
        let mut file = [&fields(DEFLATED, 0, 0).holding(&DATA)[..]; 2].concat();
        let directory_at = length_of(&file);
        file.extend_from_slice(&records);
        file.extend_from_slice(&ends(directory_at, length_of(&records)));
        file
    };
    let wide_and_last = |at: u64, length: u64, said, leading_to: Option<u64>| {
        [
            wide_end(length, said),
            leading_to.map_or_else(Vec::new, |further| locator(at + length + further)),
            end(0, NOWHERE),
        ]
        .concat()
    };
    for (told, file, expected) in [
        (
            "by the last ZIP64 record",
            archive(END, SECOND_AT, &|at, length| {
                wide_and_last(at, length, NOWHERE, Some(0))
            }),
            vec![(SECOND_AT + HEADER, 50)],
        ),
        (
            "by the last ZIP64 record, its places counted from further on",
            archive(END, SECOND_AT - MOVED, &|at, length| {
                wide_and_last(at, length, at - MOVED, Some(0))
            }),
            vec![(SECOND_AT + HEADER, 50)],
        ),
        (
            "by a ZIP64 record no locator leads to",
            archive(END, SECOND_AT, &|at, length| {
                wide_and_last(at, length, NOWHERE, None)
            }),
            vec![],
        ),
        (
            "by the last ZIP64 record, past what has no mark",
            archive(NO_MARK, SECOND_AT, &|at, length| {
                wide_and_last(at, length, NOWHERE, Some(0))
            }),
            vec![],
        ),
        (
            "by the last end record",
            archive(END, SECOND_AT, &|_, length| end(length, NOWHERE)),
            vec![],
        ),
    ] {
        let found: Vec<(u64, u64)> = read_from(file)
            .readings
            .iter()
            .map(|reading| (reading.data_at, reading.length))
            .collect();
        assert_eq!(found, expected, "{told}");
    }
}

#[test]
fn an_extra_field_is_read_as_far_as_it_is_told_to_go_and_the_file_goes() {
    let mut record = listed(ELSEWHERE, 60, zip64_field(&[77])).listed_at(SECOND_AT);
    record[30..32].copy_from_slice(&500_u16.to_le_bytes());
    let before_a_field_in_a_comment = listed(ELSEWHERE, 60, vec![2, 0, 0, 0])
        .listed_with_a_comment(SECOND_AT, &zip64_field(&[77]));
    let lengths_told_by = |record: &[u8]| {
        let mut archive = Archive::default();
        for _ in 0..2 {
            archive.put(&fields(DEFLATED, 0, 0).holding(&DATA));
        }
        archive.put(&end(0, archive.here() + END_RECORD));
        archive.put(record);
        let to_the_end = archive.here() - SECOND_AT - HEADER;
        read_from(archive.bytes)
            .readings
            .iter()
            .map(|reading| (reading.length < to_the_end).then_some(reading.length))
            .collect::<Vec<Option<u64>>>()
    };
    assert_eq!(lengths_told_by(&record), [Some(77), None]);
    assert_eq!(lengths_told_by(&before_a_field_in_a_comment), [None]);
}

#[test]
fn a_first_header_with_a_name_or_a_method_some_program_does_not_take_may_be_passed_over() {
    let named = |method, length: usize| {
        let mut header = fields(method, 200, 200).header();
        let name = vec![b'n'; length];
        header[26..28].copy_from_slice(&short(&name));
        [header, name, DATA.to_vec()].concat()
    };
    let settled = |file| handed_on(file, &AlreadyRead::at_the_start()).settled;
    for (method, name) in [(STORED, 16_384), (256, 1)] {
        assert_eq!(
            settled(named(method, name)),
            Settled::EveryListedMemberIsAccountedFor,
            "method {method}, a name of {name} bytes"
        );
    }
    for (method, name) in [(STORED, 16_385), (257, 1)] {
        assert_eq!(
            settled(named(method, name)),
            Settled::ItsFirstHeaderMayBePassedOver { at: 0 },
            "method {method}, a name of {name} bytes"
        );
    }
}
