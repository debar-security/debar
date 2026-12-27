#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::io::Write as _;

use debar_matching::WorkMeter;
use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::tests::context_within;
use super::{Next, OpenDocument, Waiting, open};
use crate::held_bytes::ProducedBytesHeld;
use crate::module::{ModuleOutput, PartBytes};
use crate::object::Object;
use crate::pdf::document_flags::DocumentFlags;
use crate::pdf::objects::{Marks, ObjectTable};

const ROOM: u64 = 16 * 1024 * 1024;
const OBJECTS_OF_THE_COUNT: usize = 64 * 1024;
const FORCED: u32 = 1 << 20;
const STREAM: u32 = 1;
const URI: u32 = 1 << 25;

type Words = (u32, Vec<u32>);

#[derive(Debug, PartialEq, Eq)]
struct Seen {
    found: Words,
    after_each: Vec<Words>,
    ended: Words,
}

fn words(open: &OpenDocument<'_>) -> Words {
    (u32::from(open.flags), marks_of(&open.table))
}

fn marks_of(table: &ObjectTable) -> Vec<u32> {
    table
        .objects()
        .iter()
        .map(|object| u32::from(object.marks))
        .collect()
}

fn holds_bytes(bytes: &PartBytes<'_>) -> bool {
    match bytes {
        PartBytes::Window { length, .. } => *length > 0,
        PartBytes::Kept(kept) => kept.length() > 0,
        _ => false,
    }
}

fn seen_after(document: &[u8], change: impl FnOnce(&mut ObjectTable)) -> Seen {
    let held = ProducedBytesHeld::default();
    let mut context = context_within(&held, None, ROOM, WorkMeter::unlimited());
    let object = Object::held(document.to_vec(), WorkMeter::unlimited());
    let mut open = open(&object, true, &mut context).unwrap().unwrap();
    let found = words(&open);
    change(&mut open.table);
    let mut after_each = Vec::new();
    loop {
        match open.next_output(&mut context).unwrap() {
            Next::Output(ModuleOutput::Part(part)) => {
                if matches!(open.waiting, Waiting::ForTheObject(_)) && holds_bytes(&part.bytes) {
                    after_each.push(words(&open));
                }
            }
            Next::Output(_) => {}
            Next::Stopped | Next::Ended => break,
        }
    }
    Seen {
        found,
        after_each,
        ended: words(&open),
    }
}

fn seen(document: &[u8]) -> Seen {
    seen_after(document, |_| {})
}

struct Written {
    before: Vec<u8>,
    header: &'static [u8],
    trailer: &'static [u8],
    start_of_the_table: Option<&'static [u8]>,
    end_mark: &'static [u8],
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
    fn with(&self, objects: &[&[u8]]) -> Vec<u8> {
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

fn pdf(objects: &[&[u8]]) -> Vec<u8> {
    Written::default().with(objects)
}

fn stream(dictionary: &str, data: &[u8]) -> Vec<u8> {
    stream_of_length(dictionary, data, data.len())
}

fn stream_of_length(dictionary: &str, data: &[u8], length: usize) -> Vec<u8> {
    [
        format!("<< {dictionary} /Length {length}>>\nstream\n").as_bytes(),
        data,
        b"\nendstream",
    ]
    .concat()
}

fn flate(data: &[u8]) -> Vec<u8> {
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

    assert_eq!(seen(&document).ended.0, 1 << 2 | 1 << 3);
}

fn runs_after_marking(object: &[u8], change: impl Fn(u32) -> u32) -> usize {
    seen_after(&pdf(&[object]), |table| {
        let object = table.get_mut(0).unwrap();
        object.marks = Marks::from(change(u32::from(object.marks)));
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
