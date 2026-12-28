#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use md5::{Digest as _, Md5};

use super::words_a_program_reads::{
    COMPARED, DECRYPTABLE, Read, Told, Written, flate, pdf, read_for, stream,
};
use crate::context::{HookPoints, ScannedFor};
use crate::document_at_a_hook_point::DocumentPhase::{
    AnObjectIsExtracted, BeforeItsObjectsAreFound, ItsExtractionEnded, ItsObjectsAreFound,
};
use crate::document_at_a_hook_point::{DocumentAtAHookPoint, DocumentPhase};
use crate::limits::{Limit, Reached};

const NATIVE: ScannedFor = ScannedFor::NativeMode;
const BITS_OF_A_WORD: u32 = 32;
const PASSWORD_PADDING: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08,
    0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];

fn hashed(pieces: &[&[u8]]) -> [u8; 16] {
    let mut hash = Md5::new();
    for piece in pieces {
        hash.update(piece);
    }
    hash.finalize().into()
}

fn enciphered(key: &[u8], text: &[u8]) -> Vec<u8> {
    let mut state: [u8; 256] = std::array::from_fn(|at| u8::try_from(at).unwrap());
    let mut other = 0u8;
    for at in 0..256 {
        other = other
            .wrapping_add(*state.get(at).unwrap())
            .wrapping_add(*key.get(at % key.len()).unwrap());
        state.swap(at, usize::from(other));
    }
    let (mut at, mut other) = (0u8, 0u8);
    text.iter()
        .map(|byte| {
            at = at.wrapping_add(1);
            let first = *state.get(usize::from(at)).unwrap();
            other = other.wrapping_add(first);
            let second = *state.get(usize::from(other)).unwrap();
            state.swap(usize::from(at), usize::from(other));
            byte ^ state.get(usize::from(first.wrapping_add(second))).unwrap()
        })
        .collect()
}

fn in_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").unwrap();
        hex
    })
}

pub(super) fn encrypted_document() -> Vec<u8> {
    const ID: [u8; 16] = [7; 16];
    const OWNER: [u8; 32] = [9; 32];
    let key = (0..50).fold(
        hashed(&[&PASSWORD_PADDING, &OWNER, &(-4i32).to_le_bytes(), &ID]),
        |key, _| hashed(&[&key]),
    );
    let user = (0..20u8).fold(hashed(&[&PASSWORD_PADDING, &ID]).to_vec(), |user, round| {
        enciphered(&key.map(|byte| byte ^ round), &user)
    });
    let of_object =
        |number: u8, text: &[u8]| enciphered(&hashed(&[&key, &[number, 0, 0, 0, 0]]), text);
    let mut script = b"<< /S /JavaScript /JS (".to_vec();
    for byte in of_object(1, b"this script in cipher") {
        script.extend(format!("\\{byte:03o}").bytes());
    }
    script.extend_from_slice(b") >>");
    let handler = format!(
        "<< /Filter /Standard /V 4 /R 4 /Length 128 /P -4 /O <{}> /U <{}{}> \
         /CF << /StdCF << /CFM /V2 /Length 16 >> >> /StmF /StdCF /StrF /StdCF /EFF /Identity >>",
        in_hex(&OWNER),
        in_hex(&user),
        "00".repeat(16)
    );
    Written {
        trailer: b"<< /Root 1 0 R /Encrypt 5 0 R \
                   /ID [<07070707070707070707070707070707> <07070707070707070707070707070707>] >>",
        ..Written::default()
    }
    .with(&[
        &script,
        &stream(
            "/Filter /FlateDecode",
            &of_object(2, &flate(b"an enciphered stream")),
        ),
        &stream("", &of_object(3, b"an enciphered stream without a filter")),
        &stream(
            "/Type /EmbeddedFile /Filter /FlateDecode",
            &flate(b"a file left as it is"),
        ),
        handler.as_bytes(),
    ])
}

fn numbered_and_joined(numbers_and_bodies: &[(u32, &str)]) -> (String, Vec<u8>) {
    let mut pairs = String::new();
    let mut bodies = String::new();
    for (number, body) in numbers_and_bodies {
        write!(pairs, "{number} {} ", bodies.len()).unwrap();
        bodies.push_str(body);
        bodies.push(' ');
    }
    (
        format!(
            "/Type/ObjStm /N {} /First {}",
            numbers_and_bodies.len(),
            pairs.len()
        ),
        [pairs, bodies].concat().into_bytes(),
    )
}

fn object_stream(numbers_and_bodies: &[(u32, &str)]) -> Vec<u8> {
    let (dictionary, text) = numbered_and_joined(numbers_and_bodies);
    stream(&format!("{dictionary} /Filter /FlateDecode"), &flate(&text))
}

fn object_stream_as_it_is_stored(numbers_and_bodies: &[(u32, &str)]) -> Vec<u8> {
    let (dictionary, text) = numbered_and_joined(numbers_and_bodies);
    stream(&dictionary, &text)
}

fn documents() -> Vec<(&'static str, Vec<u8>)> {
    let page_text: &[u8] = b"BT\n[(words drawn in) ( two pieces)] TJ\nET";
    vec![
        (
            "scripts",
            pdf(&[
                b"<< /S /JavaScript /JS (a \\(script\\)) >>",
                b"<< /S /JavaScript /JS <6120736372697074> >>",
                b"<< /JavaScript 4 0 R >>",
                b"<< /JS (a script another object names) >>",
                b"<< /S /JavaScript /JS 6 0 R >>",
                &stream("", b"a script in a stream"),
            ]),
        ),
        (
            "page texts",
            pdf(&[
                b"<< /Type /Page /Contents 2 0 R >>",
                &stream("/Filter /FlateDecode", &flate(page_text)),
                b"<< /Type /Page /Contents 4 0 R >>",
                &stream("", page_text),
                b"<< /Type /Page /Contents 6 0 R >>",
                b"<< /Note (a page's text without a stream) >>",
            ]),
        ),
        (
            "streams",
            pdf(&[
                &stream("/Filter /FlateDecode", &flate(b"an inflated stream")),
                &stream("/Filter /ASCIIHexDecode", b"6120737472656d20696e20686578>"),
                &stream(
                    "/Type /EmbeddedFile /Filter /FlateDecode",
                    &flate(b"a file"),
                ),
                &stream("/Subtype /Image /Filter /FlateDecode", &flate(b"an image")),
                &stream(
                    "/Type /EmbeddedFile /Filter /RunLengthDecode",
                    b"\x02abc\x80",
                ),
                &stream("", b"a stream as it is stored"),
                b"<< /Filter /FlateDecode /Length 0>>\nstream\nof no length\nendstream",
                b"<< /S /URI /URI (an address) >>",
                b"<< /S /Launch /F (a program) >>",
                b"<< /OpenAction 11 0 R >>",
                b"<< /Note (an action) >>",
            ]),
        ),
        (
            "object streams",
            pdf(&[
                &object_stream(&[
                    (10, "<< /S /JavaScript /JS (a script inside) >>"),
                    (12, "<< /JS (a script named inside) >>"),
                    (11, "<< /JavaScript 12 0 R >>"),
                ]),
                &object_stream(&[
                    (20, "<< /JavaScript 11 0 R /OpenAction 3 0 R >>"),
                    (21, "<< /S /Launch /F (inside) >>"),
                ]),
                b"<< /Note (an action an object inside names) >>",
                &object_stream(&[
                    (31, "<< /S /JavaScript /JS (the last script) >>"),
                    (30, "<< /JavaScript 31 0 R /Contents 3 0 R >>"),
                ]),
            ]),
        ),
        (
            "an object stream as it is stored",
            pdf(&[&object_stream_as_it_is_stored(&[
                (10, "<< /S /JavaScript /JS (a script in the open) >>"),
                (11, "<< /Note (after it) >>"),
            ])]),
        ),
        ("an encrypted document", encrypted_document()),
    ]
}

type Change = (String, fn(u32, u32) -> u32, u32);

fn every_change_of_marks() -> Vec<Change> {
    let keep_only: fn(u32, u32) -> u32 = |marks, word| marks & word;
    let clear: fn(u32, u32) -> u32 = |marks, bit| marks & !bit;
    let set: fn(u32, u32) -> u32 = |marks, bit| marks | bit;
    let mut changes = vec![
        ("no mark".to_owned(), keep_only, 0),
        ("every mark".to_owned(), set, u32::MAX),
    ];
    for bit in 0..BITS_OF_A_WORD {
        changes.push((format!("mark {bit} cleared"), clear, 1 << bit));
        changes.push((format!("mark {bit} set"), set, 1 << bit));
    }
    changes
}

fn read_with(
    scanned_for: ScannedFor,
    document: &[u8],
    mut change: impl FnMut(DocumentPhase, &dyn DocumentAtAHookPoint),
) -> Read {
    read_for(
        scanned_for,
        document,
        HookPoints::Given,
        &mut |phase, document| {
            change(phase, document);
            Told::GoOn
        },
    )
}

fn counted(parts: &[Vec<u8>]) -> BTreeMap<&[u8], usize> {
    let mut counts = BTreeMap::new();
    for part in parts {
        *counts.entry(part.as_slice()).or_default() += 1;
    }
    counts
}

fn assert_nothing_is_lost_or_doubled(
    happening: &str,
    document: &[u8],
    change: &dyn Fn(DocumentPhase, &dyn DocumentAtAHookPoint),
) {
    let unchanged = read_with(NATIVE, document, |_, _| {});
    let native = read_with(NATIVE, document, change);
    let compared = read_with(COMPARED, document, change);
    let extracted = counted(&compared.parts);
    let without_programs = read_with(COMPARED, document, |_, _| {});
    let keys_in_use = |read: &Read| -> Vec<bool> {
        read.points
            .iter()
            .map(|(_, (flags, _))| flags & DECRYPTABLE != 0)
            .collect()
    };
    let is_deciphered_otherwise = keys_in_use(&without_programs).contains(&true)
        || keys_in_use(&compared) != keys_in_use(&without_programs);
    let as_read = counted(&without_programs.parts);
    let (read, expected) = (counted(&native.parts), counted(&unchanged.parts));
    if extracted == as_read && !is_deciphered_otherwise {
        assert_eq!(read, expected, "{happening}: nothing is read twice");
    }
    assert!(compared.parts.len() <= native.parts.len(), "{happening}");
    let count = |counts: &BTreeMap<&[u8], usize>, part| counts.get(part).copied().unwrap_or(0);
    for part in read.keys().chain(expected.keys()).chain(extracted.keys()) {
        let (by_programs, by_the_reader) = (count(&extracted, *part), count(&expected, *part));
        let fewest = by_programs.max(by_the_reader);
        assert!(
            (fewest..=by_programs + by_the_reader).contains(&count(&read, *part)),
            "{happening}: {}",
            String::from_utf8_lossy(part)
        );
    }
    assert_eq!(native.points, compared.points, "{happening}");
    assert_eq!(native.named, unchanged.named, "{happening}");
    let something_is_lost = as_read
        .iter()
        .any(|(part, count)| extracted.get(part).is_none_or(|left| left < count));
    if something_is_lost {
        assert!(
            compared
                .named
                .contains(&Reached::Silently(Limit::DamagedStructure)),
            "{happening}: what is left out is named"
        );
    }
}

#[test]
fn the_documents_of_these_tests_give_what_they_are_named_for() {
    for (document, texts) in [
        ("scripts", &["a script in a stream"][..]),
        ("page texts", &["words drawn in two pieces"]),
        ("streams", &["an inflated stream", "a file"]),
        ("object streams", &["a script inside", "the last script"]),
        (
            "an object stream as it is stored",
            &["a script in the open"],
        ),
        (
            "an encrypted document",
            &[
                "this script in cipher",
                "an enciphered stream",
                "a file left as it is",
            ],
        ),
    ] {
        let (_, written) = documents()
            .into_iter()
            .find(|(name, _)| *name == document)
            .unwrap();
        let read = read_with(NATIVE, &written, |_, _| {});
        for text in texts {
            assert!(
                read.parts.contains(&text.as_bytes().to_vec()),
                "{document}: {text}"
            );
        }
    }
}

#[test]
fn a_document_no_program_changed_is_read_as_one_without_programs_and_never_walked_again() {
    for (name, document) in documents() {
        for scanned_for in [NATIVE, COMPARED] {
            let without_points =
                read_for(scanned_for, &document, HookPoints::Passed, &mut |_, _| {
                    Told::GoOn
                });
            assert_eq!(without_points.points, []);
            let marked_as_it_was = read_with(scanned_for, &document, |_, document| {
                document.set_flags(document.flags());
                for index in 0..document.object_count() {
                    let marks = document.object(index).unwrap().flags;
                    document.set_object_flags(index, marks).unwrap();
                }
            });
            for read in [
                read_with(scanned_for, &document, |_, _| {}),
                marked_as_it_was,
            ] {
                assert_eq!(read.parts, without_points.parts, "{name}");
                assert_eq!(read.named, without_points.named, "{name}");
                assert_eq!(read.work, without_points.work, "{name}");
                assert_eq!(read.extra_work, without_points.extra_work, "{name}");
            }
        }
    }
}

#[test]
fn no_change_of_a_mark_loses_or_doubles_what_the_reader_would_have_extracted() {
    for (name, document) in documents() {
        for (what, change, word) in every_change_of_marks() {
            for at in [ItsObjectsAreFound, AnObjectIsExtracted] {
                assert_nothing_is_lost_or_doubled(
                    &format!("{name}, {what}, {at:?}"),
                    &document,
                    &|phase, document| {
                        if phase == at {
                            for index in 0..document.object_count() {
                                let marks = document.object(index).unwrap().flags;
                                document
                                    .set_object_flags(index, change(marks, word))
                                    .unwrap();
                            }
                        }
                    },
                );
            }
        }
    }
}

#[test]
fn no_change_of_the_marks_of_one_object_alone_loses_what_others_need_of_it() {
    for (name, document) in documents() {
        for alone in 0..12 {
            for (what, change, word) in every_change_of_marks() {
                assert_nothing_is_lost_or_doubled(
                    &format!("{name}, object {alone}, {what}"),
                    &document,
                    &|phase, document| {
                        if phase == ItsObjectsAreFound
                            && let Some(object) = document.object(alone)
                        {
                            let marks = change(object.flags, word);
                            document.set_object_flags(alone, marks).unwrap();
                        }
                    },
                );
            }
        }
    }
}

#[test]
fn no_change_of_a_flag_of_the_document_loses_or_doubles_what_the_reader_would_have_extracted() {
    let clear: fn(u32) -> u32 = |flags| flags & !DECRYPTABLE;
    let set: fn(u32) -> u32 = |flags| flags | DECRYPTABLE;
    let nothing: fn(u32) -> u32 = |_| 0;
    let everything: fn(u32) -> u32 = |_| u32::MAX;
    for (name, document) in documents() {
        for (what, change) in [
            ("cleared", clear),
            ("set", set),
            ("no flag", nothing),
            ("every flag", everything),
        ] {
            for at in [
                BeforeItsObjectsAreFound,
                ItsObjectsAreFound,
                AnObjectIsExtracted,
                ItsExtractionEnded,
            ] {
                assert_nothing_is_lost_or_doubled(
                    &format!("{name}, {what}, {at:?}"),
                    &document,
                    &|phase, document| {
                        if phase == at {
                            document.set_flags(change(document.flags()));
                        }
                    },
                );
            }
        }
    }
}
