#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use std::io::Write as _;

use debar_matching::WorkMeter;
use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::DocumentParts;
use super::tests::context_after;
use crate::BoundedMemory;
use crate::byte_store::StoreInMemory;
use crate::context::{
    HookPoints, PartOutcome, ScannedFor, UnprovedExtraContent, WorkBeyondTheReference,
};
use crate::document_at_a_hook_point::DocumentPhase::{
    AnObjectIsExtracted, BeforeItsObjectsAreFound, ItsExtractionEnded, ItsObjectsAreFound,
};
use crate::document_at_a_hook_point::{DocumentAtAHookPoint, DocumentPhase};
use crate::facts::Fact;
use crate::held_bytes::ProducedBytesHeld;
use crate::limits::Reached;
use crate::module::{ModuleOutput, PartBytes, PartSource};
use crate::object::Object;
use crate::pdf::document_flags::DocumentFlags;
use crate::pdf::objects::Marks;

pub(super) const COMPARED: ScannedFor =
    ScannedFor::AComparisonReport(UnprovedExtraContent::LeftOut);
const ROOM: u64 = 16 * 1024 * 1024;
const OBJECTS_OF_THE_COUNT: usize = 64 * 1024;
pub(super) const FORCED: u32 = 1 << 20;
pub(super) const STREAM: u32 = 1;
pub(super) const URI: u32 = 1 << 25;
pub(super) const CONTENTS: u32 = 1 << 24;
const UNKNOWN_FLAG: u32 = 1 << 30;
pub(super) const ENCRYPTED: u32 = 1 << 17;
pub(super) const DECRYPTABLE: u32 = 1 << 19;
const ESCAPED: u32 = 1 << 11;

pub(super) type Words = (u32, Vec<u32>);

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Seen {
    pub(super) found: Words,
    pub(super) after_each: Vec<Words>,
    pub(super) ended: Words,
}

pub(super) struct Read {
    pub(super) points: Vec<(DocumentPhase, Words)>,
    pub(super) parts: Vec<Vec<u8>>,
    pub(super) facts: Vec<Fact>,
    pub(super) named: Vec<Reached>,
    pub(super) work: u64,
    pub(super) extra_work: u64,
}

struct ExtraWork(WorkMeter);

impl WorkBeyondTheReference for ExtraWork {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

pub(super) type AtAPoint<'c> = &'c mut dyn FnMut(DocumentPhase, &dyn DocumentAtAHookPoint) -> Told;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Told {
    GoOn,
    Stop,
}

fn words(document: &dyn DocumentAtAHookPoint) -> Words {
    let marks = (0..document.object_count())
        .map(|index| document.object(index).unwrap().flags)
        .collect();
    (document.flags(), marks)
}

fn bytes_of(part: PartBytes<'_>, document: &[u8]) -> Vec<u8> {
    match part {
        PartBytes::Window { offset, length } => {
            let start = usize::try_from(offset).unwrap();
            let end = start.saturating_add(usize::try_from(length).unwrap());
            document.get(start..end).unwrap().to_vec()
        }
        PartBytes::Kept(kept) => {
            let mut bytes = vec![0; usize::try_from(kept.length()).unwrap()];
            kept.read_at(0, &mut bytes).unwrap();
            bytes
        }
        _ => panic!("a PDF hands on no other part"),
    }
}

fn read(document: &[u8], given: HookPoints, at_a_point: AtAPoint<'_>) -> Read {
    read_for(COMPARED, document, given, at_a_point)
}

pub(super) fn read_for(
    scanned_for: ScannedFor,
    document: &[u8],
    given: HookPoints,
    at_a_point: AtAPoint<'_>,
) -> Read {
    let extra_work = ExtraWork(WorkMeter::unlimited());
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let mut parts = DocumentParts::Unopened(Object::held(document.to_vec(), work.clone()));
    let mut read = Read {
        points: Vec::new(),
        parts: Vec::new(),
        facts: Vec::new(),
        named: Vec::new(),
        work: 0,
        extra_work: 0,
    };
    let mut last_part = None;
    loop {
        let mut context = context_after(&held, last_part, ROOM, work.clone())
            .giving_its_hook_points(given)
            .reading_beyond_the_reference_within(BoundedMemory::default())
            .keeping_bytes_beyond_the_reference_in(&StoreInMemory)
            .metering_work_beyond_the_reference_by(&extra_work)
            .scanned_for(scanned_for);
        let output = parts.next(&mut context).unwrap();
        read.named.extend(context.into_refusals());
        let Some(output) = output else {
            read.work = work.spent();
            read.extra_work = extra_work.0.spent();
            return read;
        };
        last_part = None;
        match output {
            ModuleOutput::Part(part) => {
                read.parts.push(bytes_of(part.bytes, document));
                last_part = Some(PartOutcome::Scanned);
            }
            ModuleOutput::Fact(fact) => read.facts.push(fact),
            ModuleOutput::DocumentHookPoint { reached, document } => {
                let phase = reached.phase();
                read.points.push((phase, words(&*document)));
                if at_a_point(phase, &*document) == Told::Stop {
                    last_part = Some(PartOutcome::StoppedByAProgram);
                }
            }
            _ => panic!("a PDF gives nothing else"),
        }
    }
}

pub(super) fn read_changing(
    document: &[u8],
    change: impl FnMut(DocumentPhase, &dyn DocumentAtAHookPoint),
) -> Read {
    let mut change = change;
    read(document, HookPoints::Given, &mut |phase, document| {
        change(phase, document);
        Told::GoOn
    })
}

fn flags_before_the_end_is_known(document: &[u8]) -> Words {
    let left_with_a_flag = |phase, document: &dyn DocumentAtAHookPoint| {
        if phase == ItsObjectsAreFound {
            document.set_flags(document.flags() | UNKNOWN_FLAG);
        }
    };
    let (_, (flags, marks)) = read_changing(document, left_with_a_flag)
        .points
        .pop()
        .unwrap();
    (flags & !UNKNOWN_FLAG, marks)
}

fn seen_after(document: &[u8], change: impl FnOnce(&dyn DocumentAtAHookPoint)) -> Seen {
    let mut change = Some(change);
    let read = read_changing(document, |phase, document| {
        if phase == ItsObjectsAreFound {
            change.take().unwrap()(document);
        }
    });
    let at = |wanted| {
        read.points
            .iter()
            .filter(move |(phase, _)| *phase == wanted)
            .map(|(_, words)| words.clone())
    };
    Seen {
        found: at(ItsObjectsAreFound).next().unwrap(),
        after_each: at(AnObjectIsExtracted).collect(),
        ended: at(ItsExtractionEnded)
            .next()
            .unwrap_or_else(|| flags_before_the_end_is_known(document)),
    }
}

pub(super) fn seen(document: &[u8]) -> Seen {
    seen_after(document, |_| {})
}

pub(super) struct Written {
    pub(super) before: Vec<u8>,
    pub(super) header: &'static [u8],
    pub(super) trailer: &'static [u8],
    pub(super) start_of_the_table: Option<&'static [u8]>,
    pub(super) end_mark: &'static [u8],
}

impl Default for Written {
    fn default() -> Self {
        Self {
            before: Vec::new(),
            header: b"%PDF-1.4\n",
            trailer: b"<< /Root 1 0 R >>",
            start_of_the_table: None,
            end_mark: b"%%EOF\n",
        }
    }
}

impl Written {
    pub(super) fn with(&self, objects: &[&[u8]]) -> Vec<u8> {
        let mut document = self.header.to_vec();
        for (number, object) in (1..).zip(objects) {
            document.extend(format!("{number} 0 obj\n").bytes());
            document.extend_from_slice(object);
            document.extend_from_slice(b"\nendobj\n");
        }
        let table = document.len();
        document.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \ntrailer\n");
        document.extend_from_slice(self.trailer);
        document.extend_from_slice(b"\nstartxref\n");
        match self.start_of_the_table {
            Some(stated) => document.extend_from_slice(stated),
            None => document.extend(table.to_string().bytes()),
        }
        document.push(b'\n');
        document.extend_from_slice(self.end_mark);
        [self.before.clone(), document].concat()
    }
}

pub(super) fn pdf(objects: &[&[u8]]) -> Vec<u8> {
    Written::default().with(objects)
}

pub(super) fn stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    stream_of_length(dictionary, data, data.len())
}

pub(super) fn stream_of_length(dictionary: &str, data: &[u8], length: usize) -> Vec<u8> {
    [
        format!("<< {dictionary} /Length {length}>>\nstream\n").as_bytes(),
        data,
        b"\nendstream",
    ]
    .concat()
}

pub(super) fn flate(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn long_text() -> Vec<u8> {
    let mut state = 7u32;
    (0..14_000)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            b'a'.saturating_add(state.to_le_bytes()[2] & 15)
        })
        .collect()
}

fn damaged_at(mut data: Vec<u8>, at: usize) -> Vec<u8> {
    for byte in data.iter_mut().skip(at).take(4) {
        *byte ^= 0xff;
    }
    data
}

fn documents_and_what_is_seen() -> Vec<(&'static str, Vec<u8>, Seen)> {
    let plain = stream("", b"plain stream");
    let sound = |found: Words, runs: usize| Seen {
        after_each: vec![found.clone(); runs],
        ended: found.clone(),
        found,
    };
    let once = |found: u32, after: u32, ended: u32, marks: u32| Seen {
        found: (found, vec![marks]),
        after_each: vec![(after, vec![marks])],
        ended: (ended, vec![marks]),
    };
    let written = |written: Written| written.with(&[&plain]);
    let of = |object: &[u8]| pdf(&[object]);
    vec![
        ("nothing unusual", of(&plain), sound((0, vec![0x3]), 1)),
        (
            "another version",
            written(Written {
                header: b"%PDF-2.0\n",
                ..Written::default()
            }),
            sound((1, vec![0x3]), 1),
        ),
        (
            "bytes before the header",
            written(Written {
                before: b"before\n".to_vec(),
                ..Written::default()
            }),
            sound((1 << 1, vec![0x3]), 1),
        ),
        (
            "no end mark",
            written(Written {
                end_mark: b"",
                ..Written::default()
            }),
            sound((1 << 2, vec![0x3]), 1),
        ),
        (
            "a table stated elsewhere",
            written(Written {
                start_of_the_table: Some(b"99999"),
                ..Written::default()
            }),
            sound((1 << 2, vec![0x3]), 1),
        ),
        (
            "all three",
            written(Written {
                before: b"x".to_vec(),
                header: b"%PDF-3.1\n",
                start_of_the_table: Some(b"-5"),
                ..Written::default()
            }),
            sound((7, vec![0x3]), 1),
        ),
        (
            "an encrypt key in the trailer",
            written(Written {
                trailer: b"<< /Root 1 0 R /Encrypt 9 0 R >>",
                ..Written::default()
            }),
            sound((1 << 17, vec![0x3]), 1),
        ),
        (
            "a filter named twice",
            of(&stream(
                "/Filter [/FlateDecode /FlateDecode]",
                &flate(&flate(b"twice")),
            )),
            sound((1 << 4, vec![0x1_0023]), 1),
        ),
        (
            "an unknown filter",
            of(&stream("/Filter /Mystery", b"unknown")),
            sound((1 << 13, vec![0x1_2003]), 0),
        ),
        (
            "an unknown filter beside a known one",
            of(&stream("/Filter [/Mystery /ASCIIHexDecode]", b"4d41524b>")),
            sound((0, vec![0x1_000b]), 1),
        ),
        (
            "an escaped name",
            of(b"<< /S /J#61vaScript /JS (script) >>"),
            sound((1 << 11, vec![0x4002]), 0),
        ),
        (
            "an open action and a launch action",
            of(b"<< /OpenAction << /S /Launch /F (command) >> >>"),
            sound((1 << 15 | 1 << 20, vec![0x40_8002]), 1),
        ),
        (
            "a reference to no object",
            of(b"<< /JavaScript 9 0 R >>"),
            sound((1 << 9, vec![0x4002]), 0),
        ),
        (
            "linearized",
            of(b"<< /Linearized 1 >>"),
            sound((1 << 18, vec![0x2]), 0),
        ),
        (
            "a length too short",
            of(&stream_of_length("", &b"short ".repeat(9), 5)),
            once(0, 1 << 16, 1 << 16, 0x3),
        ),
        (
            "a length twenty bytes short",
            of(&stream_of_length("", &[b's'; 40], 21)),
            sound((0, vec![0x3]), 1),
        ),
        (
            "flate damaged in its middle",
            of(&stream(
                "/Filter /FlateDecode",
                &damaged_at(flate(&long_text()), 6000),
            )),
            once(0, 1 << 5, 1 << 5, 0x1_0023),
        ),
        (
            "flate damaged at its start",
            of(&stream(
                "/Filter /FlateDecode",
                &damaged_at(flate(&long_text()), 0),
            )),
            once(0, 1 << 6, 1 << 6, 0x1_0023),
        ),
        (
            "flate after a carriage return",
            of(&[
                b"<< /Filter /FlateDecode /Length 40>>\nstream\r".as_slice(),
                &flate(b"after a return"),
                b"\nendstream",
            ]
            .concat()),
            once(0, 1 << 7, 1 << 7, 0x1_0023),
        ),
        (
            "damaged hexadecimal digits",
            of(&stream("/Filter /ASCIIHexDecode", b"QQQQ4d>")),
            once(0, 1 << 8, 1 << 8, 0x1_000b),
        ),
        (
            "damaged hexadecimal digits of an image",
            of(&stream(
                "/Subtype /Image /Filter [/DCTDecode /ASCIIHexDecode]",
                b"QQQQ4d>",
            )),
            sound((1 << 14, vec![0x5_040b]), 1),
        ),
        (
            "damaged base 85 digits",
            of(&stream("/Filter /ASCII85Decode", b"\x7f\x7f87cUR~>")),
            once(0, 1 << 8, 1 << 8, 0x1_0013),
        ),
        (
            "damage in an encrypted document",
            Written {
                trailer: b"<< /Root 1 0 R /Encrypt 9 0 R >>",
                ..Written::default()
            }
            .with(&[&stream("/Filter /ASCIIHexDecode", b"QQQQ4d>")]),
            once(1 << 17, 1 << 17 | 1 << 8, 1 << 17, 0x1_000b),
        ),
        (
            "an object the end cuts",
            [
                pdf(&[]).as_slice(),
                b"8 0 obj\n<< /S /JavaScript /JS (tail) >>",
            ]
            .concat(),
            sound((0, vec![0x8_4002]), 1),
        ),
    ]
}

#[test]
fn each_run_reads_the_words_as_they_stand_when_it_runs() {
    for (name, document, expected) in documents_and_what_is_seen() {
        assert_eq!(seen(&document), expected, "{name}");
    }
}

#[test]
fn what_decoding_an_object_tells_is_seen_from_that_object_on() {
    let document = pdf(&[
        &stream("", b"first plain stream"),
        &stream("/Filter /ASCIIHexDecode", b"QQQQ4d>"),
        &stream_of_length("", &[b's'; 90], 5),
    ]);
    let marks = vec![0x3, 0x1_000b, 0x3];

    let flags: Vec<Words> = [0, 1 << 8, 1 << 8 | 1 << 16]
        .into_iter()
        .map(|flags| (flags, marks.clone()))
        .collect();

    let seen = seen(&document);
    assert_eq!(seen.found, (0, marks));
    assert_eq!(seen.after_each, flags);
}

#[test]
fn the_objects_of_an_object_stream_are_seen_once_it_is_read() {
    let members = b"10 0 << /S /L#61unch /F (inner) >>";
    let document = pdf(&[
        b"<< /Note (outer) >>",
        &stream("/Type/ObjStm /N 1 /First 5", members),
        &stream("", b"after it"),
    ]);

    let seen = seen(&document);

    assert_eq!(seen.found, (0, vec![0x2, 0x3, 0x3]));
    let with_the_member = (1 << 11 | 1 << 20, vec![0x2, 0x3, 0x3, 0x40_0002]);
    assert_eq!(seen.after_each, vec![with_the_member.clone(); 3]);
    assert_eq!(seen.ended, with_the_member);
}

#[test]
fn too_many_objects_are_told_of_when_one_is_sought_past_the_count() {
    for (objects, flags) in [
        (OBJECTS_OF_THE_COUNT - 1, 1 << 2),
        (OBJECTS_OF_THE_COUNT, 1 << 2 | 1 << 3),
        (OBJECTS_OF_THE_COUNT + 1, 1 << 2 | 1 << 3),
    ] {
        let mut document = b"%PDF-1.4\n".to_vec();
        for number in 1..=objects {
            document.extend(format!("{number} 0 obj<<>>endobj\n").bytes());
        }
        assert_eq!(seen(&document).ended.0, flags, "{objects} objects");
    }
}

#[test]
fn what_lies_past_the_count_changes_no_word() {
    let mut document = b"%PDF-1.4\n".to_vec();
    for number in 1..=OBJECTS_OF_THE_COUNT {
        document.extend(format!("{number} 0 obj<<>>endobj\n").bytes());
    }
    document.extend_from_slice(b"70000 0 obj<</OpenAction<</S/L#61unch>>>>endobj\n");

    for scanned_for in [COMPARED, ScannedFor::NativeMode] {
        let read = read_for(scanned_for, &document, HookPoints::Given, &mut |_, _| {
            Told::GoOn
        });
        let (phase, (flags, marks)) = read.points.last().unwrap();
        assert_eq!(*phase, ItsExtractionEnded);
        assert_eq!(*flags, 1 << 2 | 1 << 3);
        assert_eq!(marks.len(), OBJECTS_OF_THE_COUNT);
    }
}

#[test]
fn a_stop_at_the_end_leaves_an_escaped_name_past_the_count_untold() {
    let mut document = b"%PDF-1.4\n".to_vec();
    for number in 1..=OBJECTS_OF_THE_COUNT {
        document.extend(format!("{number} 0 obj<<>>endobj\n").bytes());
    }
    document.extend_from_slice(b"70000 0 obj<</S/J#61vaScript/JS(a script)>>endobj\n");
    let facts = |told| {
        read_for(
            ScannedFor::NativeMode,
            &document,
            HookPoints::Given,
            &mut |phase, _| {
                if phase == ItsExtractionEnded {
                    told
                } else {
                    Told::GoOn
                }
            },
        )
        .facts
    };
    assert_eq!(facts(Told::GoOn), [Fact::ObfuscatedNames]);
    assert_eq!(facts(Told::Stop), []);
}

fn runs_after_marking(object: &[u8], change: impl Fn(u32) -> u32) -> usize {
    seen_after(&pdf(&[object]), |document| {
        let marks = document.object(0).unwrap().flags;
        document.set_object_flags(0, change(marks)).unwrap();
    })
    .after_each
    .len()
}

#[test]
fn forced_extraction_hands_on_what_nothing_else_asks_for_but_no_address() {
    let note: &[u8] = b"<< /Note (nothing asks for it) >>";
    let run_length = stream("/Filter /RunLengthDecode", b"\x02abc\x80");

    assert_eq!(runs_after_marking(note, |marks| marks), 0);
    assert_eq!(runs_after_marking(note, |marks| marks | FORCED), 1);
    assert_eq!(runs_after_marking(note, |marks| marks | FORCED | URI), 0);
    assert_eq!(runs_after_marking(&run_length, |marks| marks), 0);
    assert_eq!(runs_after_marking(&run_length, |marks| marks | FORCED), 1);
}

#[test]
fn a_stream_mark_on_an_object_without_a_stream_extracts_nothing() {
    let note: &[u8] = b"<< /Note (neither) >>";
    let script: &[u8] = b"<< /S /JavaScript /JS (a script) >>";

    assert_eq!(runs_after_marking(note, |marks| marks | FORCED | STREAM), 0);
    assert_eq!(runs_after_marking(script, |marks| marks), 1);
    assert_eq!(runs_after_marking(script, |marks| marks | STREAM), 0);
    assert_eq!(runs_after_marking(note, |_| !URI), 0);
}

#[test]
fn a_word_keeps_the_bits_no_one_knows() {
    for word in [0, 1 << 9, 1 << 31, 0xa5a5_5a5a, u32::MAX] {
        assert_eq!(u32::from(Marks::from(word)), word);
        assert_eq!(u32::from(DocumentFlags::from(word)), word);
    }
}

fn phases(read: &Read) -> Vec<DocumentPhase> {
    read.points.iter().map(|(phase, _)| *phase).collect()
}

fn two_streams_and_an_escaped_name() -> Vec<u8> {
    pdf(&[
        &stream("", b"first stream"),
        &stream("", b"second stream"),
        b"<< /S /J#61vaScript >>",
    ])
}

#[test]
fn a_document_reaches_its_points_in_order_and_its_end_only_with_a_flag() {
    let with_a_flag = two_streams_and_an_escaped_name();
    assert_eq!(
        phases(&read_changing(&with_a_flag, |_, _| {})),
        [
            BeforeItsObjectsAreFound,
            ItsObjectsAreFound,
            AnObjectIsExtracted,
            AnObjectIsExtracted,
            ItsExtractionEnded,
        ]
    );
    let without_one = pdf(&[&stream("", b"first stream")]);
    let up_to_the_object = [
        BeforeItsObjectsAreFound,
        ItsObjectsAreFound,
        AnObjectIsExtracted,
    ];
    assert_eq!(
        phases(&read_changing(&without_one, |_, _| {})),
        up_to_the_object
    );
    let cleared = read_changing(&with_a_flag, |phase, document| {
        if phase == AnObjectIsExtracted {
            document.set_flags(0);
        }
    });
    assert_eq!(cleared.points.len(), 4);
    assert_eq!(cleared.facts, []);
}

#[test]
fn a_document_whose_points_are_not_wanted_gives_none_and_the_same_parts() {
    for (name, document, _) in documents_and_what_is_seen() {
        let without = read(&document, HookPoints::Passed, &mut |_, _| {
            panic!("no point is wanted")
        });
        let with = read_changing(&document, |_, _| {});
        assert_eq!(without.parts, with.parts, "{name}");
        assert_eq!(without.facts, with.facts, "{name}");
    }
}

#[test]
fn before_its_objects_are_found_a_document_shows_what_its_header_and_trailer_tell() {
    let document = Written {
        before: b"before\n".to_vec(),
        header: b"%PDF-2.0\n",
        trailer: b"<< /Encrypt 9 0 R >>",
        start_of_the_table: Some(b"99999"),
        ..Written::default()
    }
    .with(&[b"<< /S /J#61vaScript >>"]);

    let read = read_changing(&document, |_, _| {});

    let told = 1 | 1 << 1 | 1 << 2 | ENCRYPTED;
    assert_eq!(read.points[0], (BeforeItsObjectsAreFound, (told, vec![])));
    assert_eq!(read.points[1].1.0, told | ESCAPED);
}

#[test]
fn a_stop_before_or_after_the_objects_are_found_leaves_the_rest_unread() {
    for stopped_at in [BeforeItsObjectsAreFound, ItsObjectsAreFound] {
        let mut stop = |phase, _: &dyn DocumentAtAHookPoint| {
            if phase == stopped_at {
                Told::Stop
            } else {
                Told::GoOn
            }
        };
        let read = read(
            &two_streams_and_an_escaped_name(),
            HookPoints::Given,
            &mut stop,
        );
        assert_eq!(read.points.last().unwrap().0, stopped_at);
        assert_eq!(read.parts, <[Vec<u8>; 0]>::default());
        assert_eq!(read.facts, []);
    }
}

#[test]
fn a_stop_at_the_end_leaves_the_escaped_name_untold() {
    let facts = |told| {
        read(
            &two_streams_and_an_escaped_name(),
            HookPoints::Given,
            &mut |phase, _| {
                if phase == ItsExtractionEnded {
                    told
                } else {
                    Told::GoOn
                }
            },
        )
        .facts
    };
    assert_eq!(facts(Told::GoOn), [Fact::ObfuscatedNames]);
    assert_eq!(facts(Told::Stop), []);
}

#[test]
fn the_escaped_name_is_told_as_programs_left_its_flag() {
    let changed_at = |document: &[u8], at, change: fn(u32) -> u32| {
        read_changing(document, |phase, document| {
            if phase == at {
                document.set_flags(change(document.flags()));
            }
        })
        .facts
    };
    let escaped = two_streams_and_an_escaped_name();
    let plain = pdf(&[&stream("", b"first stream")]);
    let cleared: fn(u32) -> u32 = |flags| flags & !ESCAPED;
    let set: fn(u32) -> u32 = |flags| flags | ESCAPED;
    for at in [ItsObjectsAreFound, AnObjectIsExtracted, ItsExtractionEnded] {
        assert_eq!(changed_at(&escaped, at, cleared), [], "{at:?}");
    }
    assert_eq!(
        changed_at(&escaped, BeforeItsObjectsAreFound, cleared),
        [Fact::ObfuscatedNames]
    );
    for at in [
        BeforeItsObjectsAreFound,
        ItsObjectsAreFound,
        AnObjectIsExtracted,
    ] {
        assert_eq!(changed_at(&plain, at, set), [Fact::ObfuscatedNames]);
    }
}

#[test]
fn a_program_at_an_objects_own_point_decides_whether_its_page_text_is_read() {
    let text = b"BT (words of a page) Tj ET";
    let document = pdf(&[&stream("", text), b"<< /Type /Page /Contents 1 0 R >>"]);
    let parts_with = |change: fn(u32) -> u32| {
        read_changing(&document, |phase, document| {
            if phase == AnObjectIsExtracted {
                let marks = document.object(0).unwrap().flags;
                document.set_object_flags(0, change(marks)).unwrap();
            }
        })
        .parts
        .len()
    };
    let all = parts_with(|marks| marks);
    assert_eq!(parts_with(|marks| marks & !CONTENTS), all - 1);
    let unmarked = pdf(&[&stream("", text)]);
    let marked = read_changing(&unmarked, |phase, document| {
        if phase == AnObjectIsExtracted {
            document.set_object_flags(0, STREAM | CONTENTS).unwrap();
        }
    });
    assert_eq!(marked.parts.len(), 2);
}

#[test]
fn without_a_key_a_decryptable_flag_leaves_streams_encoded_and_undoes_the_escapes_of_scripts() {
    let encoded = flate(b"compressed text");
    let document = pdf(&[
        &stream("/Filter /FlateDecode", &encoded),
        b"<< /S /JavaScript /JS (a \\(script\\)) >>",
    ]);
    let as_read = read_changing(&document, |_, _| {});
    assert_eq!(
        as_read.parts,
        [b"compressed text".to_vec(), b"a \\(script\\)".to_vec()]
    );
    for at in [BeforeItsObjectsAreFound, ItsObjectsAreFound] {
        let decryptable = read_changing(&document, |phase, document| {
            if phase == at {
                document.set_flags(document.flags() | DECRYPTABLE);
            }
        });
        assert_eq!(decryptable.parts, [encoded.clone(), b"a (script)".to_vec()]);
    }
}

#[test]
fn a_program_may_have_scripts_deciphered_by_a_key_the_password_check_refuses() {
    let hex = "41".repeat(32);
    let handler =
        format!("<< /Filter /Standard /V 2 /R 3 /Length 128 /O <{hex}> /U <{hex}> /P -4 >>");
    let ciphertext = b"bytes enciphered with another key".as_slice();
    let document = Written {
        trailer: b"<< /Root 1 0 R /Encrypt 2 0 R /ID [<0123456789abcdef> <0123456789abcdef>] >>",
        ..Written::default()
    }
    .with(&[
        &[b"<< /S /JavaScript /JS (", ciphertext, b") >>"].concat(),
        handler.as_bytes(),
    ]);
    let parts_when = |change: fn(u32) -> u32| {
        read_changing(&document, |phase, document| {
            if phase == ItsObjectsAreFound {
                document.set_flags(change(document.flags()));
            }
        })
        .parts
    };
    assert_eq!(parts_when(|flags| flags), [ciphertext.to_vec()]);
    let [deciphered] = parts_when(|flags| flags | DECRYPTABLE).try_into().unwrap();
    assert_eq!(deciphered.len(), ciphertext.len());
    assert_ne!(deciphered, ciphertext);
}

#[test]
fn an_encryption_is_told_as_a_program_left_the_flags_before_the_objects_are_found() {
    let told = |document: &[u8], at, change: fn(u32) -> u32| {
        read_changing(document, |phase, document| {
            if phase == at {
                document.set_flags(change(document.flags()));
            }
        })
        .facts
        .iter()
        .any(|fact| matches!(fact, Fact::Encrypted { .. }))
    };
    let encrypted = Written {
        trailer: b"<< /Root 1 0 R /Encrypt 9 0 R >>",
        ..Written::default()
    }
    .with(&[&stream("", b"ciphertext")]);
    let plain = pdf(&[&stream("", b"plain")]);
    for at in [ItsObjectsAreFound, ItsExtractionEnded] {
        assert!(told(&encrypted, at, |_| 0));
        assert!(!told(&plain, at, |_| ENCRYPTED));
    }
    let before = BeforeItsObjectsAreFound;
    assert!(told(&encrypted, before, |flags| flags));
    assert!(told(&encrypted, before, |flags| flags | UNKNOWN_FLAG));
    assert!(!told(&encrypted, before, |flags| flags & !ENCRYPTED));
    assert!(!told(&encrypted, before, |flags| flags | DECRYPTABLE));
    assert!(told(&plain, before, |flags| flags | ENCRYPTED));
    assert!(!told(&plain, before, |flags| flags
        | ENCRYPTED
        | DECRYPTABLE));
}

#[test]
fn an_object_of_no_bytes_has_no_point() {
    let document = [pdf(&[]).as_slice(), b"8 0 obj"].concat();
    let read = read_changing(&document, |phase, document| {
        if phase == ItsObjectsAreFound {
            document.set_object_flags(0, FORCED).unwrap();
        }
    });
    assert!(!phases(&read).contains(&AnObjectIsExtracted));
}
