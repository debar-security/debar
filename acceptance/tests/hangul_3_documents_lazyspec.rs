#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod hangul_scan;

use acceptance::hangul_document::raw_deflate;
use acceptance::hangul3_document::{
    BOOKING_BLOCK, HEADERS_END_AT, Hangul3Document, LINK_MACRO_BYTES, OLE2_BLOCK,
    PRESENTATION_BLOCK, PREVIEW_PICTURE_BLOCK, SIGNATURE, background_picture, block, body,
    checksum_and_length, drawing, end_of_a_list, links, paragraph, picture, special_character,
    text_box,
};
use acceptance::ole2_document::{Node, ole2_document};
use hangul_scan::{Scanned, hashes, noise, text};

const FILE_TYPES: &str = "\
0:0:48575020446f63756d656e742046696c652056332e3030201a0102030405:HWP3:CL_TYPE_ANY:CL_TYPE_HWP3
0:0:d0cf11e0a1b11ae1:OLE2 container:CL_TYPE_ANY:CL_TYPE_MSOLE2
";
const DAMAGED: &str = "damaged-structure";
const MOST_TIMES_THE_WORK_FOR_TWICE_THE_FILE: f64 = 2.5;
const TABLE_BLOCK: u32 = 0x100;
const PRESS_BLOCK: u32 = 0x101;
const UNKNOWN_BLOCK: u32 = 0x200;
const FIELD: u16 = 5;
const DEEPEST_BOXES: usize = 15;
const BYTES_BEFORE_THE_BLOCKS_OF_AN_EMPTY_BODY: usize = 59;

fn macro_named(name: &str) -> [u8; LINK_MACRO_BYTES] {
    text(name, LINK_MACRO_BYTES).try_into().unwrap()
}

fn every_special_character_of_a_fixed_length() -> Vec<u8> {
    [
        (6, 42),
        (7, 84),
        (8, 96),
        (9, 8),
        (14, 92),
        (18, 8),
        (19, 8),
        (20, 8),
        (21, 8),
        (22, 24),
        (23, 10),
        (24, 6),
        (25, 6),
        (26, 246),
        (28, 64),
        (30, 4),
        (31, 4),
    ]
    .into_iter()
    .flat_map(|(character, length)| {
        [
            special_character(character, &vec![0; length - 2]),
            b"a ".to_vec(),
        ]
        .concat()
    })
    .collect()
}

fn note(character: u16, bytes: usize) -> Vec<u8> {
    [
        special_character(character, &vec![0; bytes - 2]),
        paragraph(b"n o t e "),
        end_of_a_list(),
    ]
    .concat()
}

fn varied_text() -> Vec<Vec<u8>> {
    let table = text_box(&[
        paragraph(b"i n  a  c e l l "),
        paragraph(&text_box(&[vec![], paragraph(b"d e e p ")])),
    ]);
    vec![
        paragraph(b"t e x t "),
        paragraph(&every_special_character_of_a_fixed_length()),
        paragraph(&[table, note(15, 16), note(16, 18), note(17, 22)].concat()),
    ]
}

#[test]
fn what_an_hwp_3_document_holds_is_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "What An HWP 3 Document Holds Is Scanned As Objects Of Their Own";
    let scanned = Scanned::by(FILE_TYPES, "hangul-3-objects");
    let ole2 = ole2_document(&[Node::stream("Contents", &text("the object", 500))]);
    let [photo, back, strange] =
        ["a picture", "a background", "a strange block"].map(|name| noise(name, 700));
    let [first, second] = ["first link", "second link"].map(macro_named);
    let blocks = [
        picture(&photo),
        BOOKING_BLOCK.to_le_bytes().to_vec(),
        block(OLE2_BLOCK, &ole2),
        links(&[first, second]),
        block(PRESENTATION_BLOCK, &noise("a presentation", 50)),
        background_picture(&back),
        block(UNKNOWN_BLOCK, &strange),
    ];
    let whole = body(&varied_text(), &blocks);
    let of_the_reference = [&photo, &ole2, &first[..], &second, &back, &strange, &whole];
    for compressed in [true, false] {
        for first_block in [vec![], noise("the first block", 90)] {
            let document = Hangul3Document {
                compressed,
                first_block,
                body: whole.clone(),
                ..Hangul3Document::default()
            }
            .file();
            assert_eq!(
                scanned.children(&document, &[]),
                of_the_reference.map(hash),
                "{REQUIREMENT}: compressed: {compressed}"
            );
            assert_eq!(
                scanned.findings(&document),
                Vec::<String>::new(),
                "{REQUIREMENT}"
            );
        }
    }

    let stored = raw_deflate(&whole);
    let undamaged = whole.len() / 2;
    let mut damaged_midway = stored_blocks(&whole[..undamaged]);
    damaged_midway.push(0xff);
    let damaged = [
        Hangul3Document::compressed(vec![]).headers(),
        damaged_midway,
        stored,
    ]
    .concat();
    assert_eq!(
        scanned.as_the_reference(&damaged),
        hashes(&[&whole[..undamaged]]),
        "{REQUIREMENT}"
    );
}

fn stored_blocks(contents: &[u8]) -> Vec<u8> {
    contents
        .chunks(1000)
        .flat_map(|stored| {
            let length = u16::try_from(stored.len()).unwrap();
            [
                &[0],
                &length.to_le_bytes()[..],
                &(!length).to_le_bytes(),
                stored,
            ]
            .concat()
        })
        .collect()
}

fn hash(object: &[u8]) -> String {
    hashes(&[object]).remove(0)
}

const BYTES_INFLATED_AT_ONCE: usize = 8_192;
const EVERYTHING: &str = "Everything An HWP 3 Document Holds Is Scanned Or Named In Native Mode";

#[test]
fn everything_an_hwp_3_document_holds_is_scanned_or_named_in_native_mode() {
    let scanned = Scanned::by(FILE_TYPES, "hangul-3-everything");
    let [
        drawn,
        field,
        presentation,
        table,
        press,
        behind_blocks,
        first_block,
        preview,
    ] = [
        "a drawing",
        "a field",
        "a presentation",
        "a table",
        "a press frame",
        "behind the blocks",
        "the first block",
        "the preview",
    ]
    .map(|name| noise(name, 200));
    let field_character = special_character(
        FIELD,
        &[&200u32.to_le_bytes()[..], &FIELD.to_le_bytes(), &field].concat(),
    );
    let blocks = [
        block(PRESENTATION_BLOCK, &presentation),
        block(TABLE_BLOCK, &table),
        block(PRESS_BLOCK, &press),
    ];
    let parsed = body(
        &[
            paragraph(&field_character),
            paragraph(&drawing(&drawn)),
            paragraph(b"t e x t "),
        ],
        &blocks,
    );
    let whole = [&parsed[..], &behind_blocks].concat();
    let behind_the_body = [
        checksum_and_length(&whole),
        block(PREVIEW_PICTURE_BLOCK, &preview),
    ]
    .concat();
    let document = Hangul3Document {
        first_block: first_block.clone(),
        behind_the_body: behind_the_body.clone(),
        ..Hangul3Document::compressed(whole.clone())
    };
    let file = document.file();
    let headers = &file[SIGNATURE.len()..HEADERS_END_AT];
    assert_eq!(scanned.as_the_reference(&file), hashes(&[&parsed]));
    assert_eq!(
        scanned.natively(&file),
        hashes(&[
            headers,
            &first_block,
            &drawn,
            &field,
            &presentation,
            &table,
            &press,
            &parsed,
            &behind_blocks,
            &behind_the_body,
            &preview,
        ]),
        "{EVERYTHING}"
    );
    assert_eq!(
        scanned.findings(&file),
        Vec::<String>::new(),
        "{EVERYTHING}"
    );

    let cut_short = &file[..HEADERS_END_AT + first_block.len() + 300];
    let without_a_body = &document.headers()[..];
    for damaged in [cut_short, without_a_body, &file[..500]] {
        assert!(
            scanned.findings(damaged).contains(&DAMAGED.to_owned()),
            "{EVERYTHING}"
        );
    }
    a_body_not_as_the_format_says_is_scanned_whole_and_named(&scanned);
    a_whole_body_is_whole_wherever_its_last_copy_ends(&scanned);
}

fn a_whole_body_is_whole_wherever_its_last_copy_ends(scanned: &Scanned) {
    let read = body(&[paragraph(b"t e x t ")], &[]);
    for past in [1usize, 7, 64, 129, 200, 257] {
        let behind = vec![0; BYTES_INFLATED_AT_ONCE + past - read.len()];
        let file = Hangul3Document::compressed([read.as_slice(), &behind].concat()).file();
        assert!(
            scanned.natively(&file).contains(&hash(&behind)),
            "{EVERYTHING}: {past} bytes past what is inflated at once"
        );
        assert_eq!(
            scanned.findings(&file),
            Vec::<String>::new(),
            "{EVERYTHING}: {past} bytes past what is inflated at once"
        );
    }
}

fn a_body_not_as_the_format_says_is_scanned_whole_and_named(scanned: &Scanned) {
    let broken = [
        (
            "a list that never ends",
            body(&[paragraph(b"t e x t ")], &[])[..90].to_vec(),
        ),
        (
            "a block past the end",
            [
                &body(&[], &[])[..BYTES_BEFORE_THE_BLOCKS_OF_AN_EMPTY_BODY],
                &7u32.to_le_bytes(),
                &u32::MAX.to_le_bytes(),
            ]
            .concat(),
        ),
        (
            "boxes nested deeper than any document",
            body(&[nested_boxes(DEEPEST_BOXES + 1)], &[]),
        ),
    ];
    for (what, contents) in broken {
        for compressed in [true, false] {
            let document = Hangul3Document {
                compressed,
                body: contents.clone(),
                ..Hangul3Document::default()
            };
            let file = document.file();
            assert_eq!(scanned.as_the_reference(&file), hashes(&[]), "{what}");
            assert!(
                scanned.natively(&file).contains(&hash(&contents)),
                "{EVERYTHING}: {what}"
            );
            assert_eq!(scanned.findings(&file), [DAMAGED], "{EVERYTHING}: {what}");
        }
    }
    let deepest = Hangul3Document::compressed(body(&[nested_boxes(DEEPEST_BOXES)], &[])).file();
    assert_eq!(
        scanned.findings(&deepest),
        Vec::<String>::new(),
        "{EVERYTHING}"
    );
}

fn nested_boxes(depth: usize) -> Vec<u8> {
    (0..depth).fold(paragraph(b"d e e p "), |within, _| {
        paragraph(&text_box(&[within]))
    })
}

#[test]
fn an_hwp_3_document_with_a_password_is_named_as_encrypted() {
    const REQUIREMENT: &str = "An HWP 3 Document With A Password Is Named As Encrypted";
    let scanned = Scanned::by(FILE_TYPES, "hangul-3-password");
    let document = Hangul3Document {
        password: 7,
        ..Hangul3Document::compressed(noise("ciphered", 500))
    }
    .file();
    assert_eq!(scanned.as_the_reference(&document), hashes(&[]));
    assert_eq!(
        scanned.findings(&document),
        ["encrypted-document"],
        "{REQUIREMENT}"
    );
}

type BodyOf = fn(usize) -> Vec<u8>;

fn bodies_that_multiply_work() -> [(&'static str, BodyOf); 8] {
    [
        ("text", |scale| {
            body(&[paragraph(&b"a ".repeat(200_000 * scale))], &[])
        }),
        ("empty paragraphs", |scale| {
            body(&vec![paragraph(&[]); 5_000 * scale], &[])
        }),
        ("special characters", |scale| {
            body(&[paragraph(&[30, 0, 0, 0].repeat(50_000 * scale))], &[])
        }),
        ("boxes in boxes", |scale| {
            body(&vec![nested_boxes(DEEPEST_BOXES); 50 * scale], &[])
        }),
        ("boxes of many cells", |scale| {
            body(&[paragraph(&text_box(&vec![vec![]; 5_000 * scale]))], &[])
        }),
        ("blocks of nothing", |scale| {
            body(&[], &vec![block(UNKNOWN_BLOCK, &[]); 20_000 * scale])
        }),
        ("bookings", |scale| {
            let bookings = BOOKING_BLOCK.to_le_bytes().repeat(40_000 * scale);
            body(&[], &[bookings])
        }),
        ("blocks of a few bytes", |scale| {
            body(&[], &vec![block(UNKNOWN_BLOCK, b"some text"); 100 * scale])
        }),
    ]
}

#[test]
fn work_on_an_hwp_3_document_grows_with_the_file_whatever_it_holds() {
    const REQUIREMENT: &str = "Work On An HWP 3 Document Grows With The File, Whatever It Holds";
    let scanned = Scanned::by(FILE_TYPES, "hangul-3-work");
    for (what, body_of) in bodies_that_multiply_work() {
        let [one, two, four] = [1, 2, 4]
            .map(|scale| scanned.work(&Hangul3Document::compressed(body_of(scale)).file()));
        for (less, more) in [(one, two), (two, four)] {
            assert!(
                more <= less * MOST_TIMES_THE_WORK_FOR_TWICE_THE_FILE,
                "{REQUIREMENT}: {what}: {one}, {two}, {four} units"
            );
        }
    }
}
