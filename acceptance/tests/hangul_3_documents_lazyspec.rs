#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod hangul_scan;

use acceptance::hangul_document::raw_deflate;
use acceptance::hangul3_document::{
    BOOKING_BLOCK, Characters, HEADERS_END_AT, Hangul3Document, LINK_MACRO_BYTES, LINKS_BLOCK,
    OLE2_BLOCK, PICTURE_BLOCK, PRESENTATION_BLOCK, PREVIEW_PICTURE_BLOCK, SIGNATURE,
    background_picture, block, body, checksum_and_length, drawing, end_of_a_list, links, paragraph,
    picture, special_character, text_box,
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
const END_BEHIND_THE_BODY: u32 = 0x8000_0000;
const BOOKING_BYTES: usize = 476;
const BOOKING_ENDS_FOR_THE_REFERENCE: [u8; 20] = [
    5, 0, 0, 0, 0xdc, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const CODE_OF_A_DATE: u16 = 7;
const FIELD: u16 = 5;
const DEEPEST_BOXES: usize = 15;
const BYTES_BEFORE_THE_BLOCKS_OF_AN_EMPTY_BODY: usize = 59;

fn macro_named(name: &str) -> [u8; LINK_MACRO_BYTES] {
    text(name, LINK_MACRO_BYTES).try_into().unwrap()
}

fn every_special_character_of_a_fixed_length() -> Characters {
    let characters: Vec<Characters> = [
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
            Characters::from(b"a "),
        ]
    })
    .collect();
    Characters::of(&characters)
}

fn note(character: u16, bytes: usize) -> Characters {
    let mut note = special_character(character, &vec![0; bytes - 2]);
    note.bytes.extend(paragraph(b"n o t e "));
    note.bytes.extend(end_of_a_list());
    note
}

fn varied_text() -> Vec<Vec<u8>> {
    let table = text_box(&[
        paragraph(b"i n  a  c e l l "),
        paragraph(text_box(&[vec![], paragraph(b"d e e p ")])),
    ]);
    vec![
        paragraph(b"t e x t "),
        paragraph(every_special_character_of_a_fixed_length()),
        paragraph(Characters::of(&[
            table,
            note(15, 16),
            note(16, 18),
            note(17, 22),
        ])),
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

    what_the_reference_makes_of_odd_blocks(&scanned, REQUIREMENT);
    let without_the_last_block = [
        Hangul3Document::compressed(vec![]).headers(),
        stored_blocks(&whole),
    ]
    .concat();
    assert_eq!(
        scanned.children(&without_the_last_block, &[]),
        of_the_reference.map(hash),
        "{REQUIREMENT}: compressed data without its last block"
    );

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

type Odd<'a> = (&'static str, Vec<u8>, Vec<&'a [u8]>);

fn what_the_reference_makes_of_odd_blocks(scanned: &Scanned, requirement: &str) {
    let mut of_another_shape = paragraph(b"t e x t ");
    of_another_shape[5] = 1;
    of_another_shape.splice(57..57, [1, 1, 1, 1, 2]);
    let wrapping = special_character(FIELD, &(u32::MAX - 3).to_le_bytes());
    let holds = |blocks: &[Vec<u8>]| body(&[paragraph(b"t e x t ")], blocks);
    let of_no_picture = holds(&[picture(b"")]);
    let wrapped = body(&[paragraph(wrapping)], &[]);
    let odd: [Odd; 5] = [
        (
            "a picture block of no picture",
            of_no_picture.clone(),
            vec![&[0; 8], &of_no_picture],
        ),
        ("a length that wraps", wrapped.clone(), vec![&wrapped]),
        (
            "links of another length",
            holds(&[block(LINKS_BLOCK, &[0; 618])]),
            vec![],
        ),
        (
            "an end with a length",
            holds(&[block(0, b"no end")]),
            vec![],
        ),
        (
            "a character of an unknown shape",
            body(&[of_another_shape], &[]),
            vec![],
        ),
    ];
    for (what, contents, objects) in odd {
        let file = Hangul3Document {
            body: contents,
            ..Hangul3Document::default()
        }
        .file();
        let found: Vec<String> = objects.into_iter().map(hash).collect();
        assert_eq!(scanned.children(&file, &[]), found, "{requirement}: {what}");
    }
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
            paragraph(field_character),
            paragraph(drawing(&drawn)),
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
    assert_eq!(scanned.findings(&file), [DAMAGED], "{EVERYTHING}");

    let cut_short = &file[..HEADERS_END_AT + first_block.len() + 300];
    let without_a_body = &document.headers()[..];
    for damaged in [cut_short, without_a_body, &file[..500]] {
        assert!(
            scanned.findings(damaged).contains(&DAMAGED.to_owned()),
            "{EVERYTHING}"
        );
    }
    let large = Hangul3Document::compressed(vec![0; 3_000_000]).file();
    for (setting, named) in [
        ("--limits.file-size=1MiB", "file-size"),
        ("--limits.scan-size=1MiB", "scan-size"),
    ] {
        assert!(
            scanned
                .findings_under(&[setting], &large)
                .contains(&named.to_owned()),
            "{EVERYTHING}: a body larger than a limit"
        );
    }
    a_body_not_as_the_format_says_is_scanned_whole_and_named(&scanned);
    a_whole_body_is_whole_wherever_its_last_copy_ends(&scanned);
    blocks_behind_a_booking_are_objects_too(&scanned);
    no_byte_is_read_into_two_objects_behind_a_booking(&scanned);
    what_no_reader_of_the_format_passes_over_is_named(&scanned);
    what_real_documents_hold_behind_their_ends_names_nothing(&scanned);
}

fn blocks_behind_a_booking_are_objects_too(scanned: &Scanned) {
    let [photo, back] = ["a picture", "a background"].map(|name| noise(name, 700));
    let ole2 = ole2_document(&[Node::stream("Contents", &text("the object", 500))]);
    let link = macro_named("a link");
    let booking = block(BOOKING_BLOCK, &[0; BOOKING_BYTES]);
    let whole = body(
        &[paragraph(b"t e x t ")],
        &[
            picture(&photo),
            booking.clone(),
            block(OLE2_BLOCK, &ole2),
            links(&[link]),
            booking,
            background_picture(&back),
        ],
    );
    for compressed in [true, false] {
        let file = Hangul3Document {
            compressed,
            body: whole.clone(),
            ..Hangul3Document::default()
        }
        .file();
        let found = scanned.natively(&file);
        for behind in [&photo, &ole2, &link[..], &back] {
            assert!(found.contains(&hash(behind)), "{EVERYTHING}: a booking");
        }
        let [ole2_at, link_at, back_at] =
            [&ole2[..], &link, &back].map(|object| place_of(object, &whole));
        let the_reference_ends_at = place_of(&BOOKING_ENDS_FOR_THE_REFERENCE, &whole)
            + BOOKING_ENDS_FOR_THE_REFERENCE.len();
        for between in [
            ole2_at - 8..ole2_at,
            ole2_at + ole2.len()..link_at,
            back_at + back.len()..whole.len(),
        ] {
            assert!(
                found.contains(&hash(&whole[between])),
                "{EVERYTHING}: what lies between the blocks behind a booking"
            );
        }
        assert_eq!(
            scanned.findings(&file),
            Vec::<String>::new(),
            "{EVERYTHING}: a booking"
        );
        assert!(
            scanned.detects(&holding_a_marked_object(compressed)),
            "{EVERYTHING}: a booking"
        );
        assert_eq!(
            scanned.children(&file, &[]),
            [&photo[..], &whole[..the_reference_ends_at]].map(hash),
            "{EVERYTHING}: a booking in a comparison report"
        );
    }
}

fn place_of(part: &[u8], whole: &[u8]) -> usize {
    whole
        .windows(part.len())
        .position(|window| window == part)
        .unwrap()
}

fn no_byte_is_read_into_two_objects_behind_a_booking(scanned: &Scanned) {
    let photo = noise("a picture", 700);
    let text = paragraph(b"t e x t ");
    let in_step = body(
        std::slice::from_ref(&text),
        &[booking_both_readings_leave_together(), picture(&photo)],
    );
    let file = Hangul3Document::compressed(in_step).file();
    let found = scanned.natively(&file);
    assert_eq!(
        found.iter().filter(|each| **each == hash(&photo)).count(),
        1,
        "{EVERYTHING}: a block both readings reach"
    );

    let link = macro_named("a link");
    let read_alike = body(
        std::slice::from_ref(&text),
        &[
            block(BOOKING_BLOCK, &[0; 4]),
            picture(&photo),
            links(&[link]),
        ],
    );
    let file = Hangul3Document::compressed(read_alike).file();
    let found = scanned.natively(&file);
    for object in [&photo[..], &link] {
        assert_eq!(
            found.iter().filter(|each| **each == hash(object)).count(),
            1,
            "{EVERYTHING}: a block both readings read alike"
        );
    }
    assert_eq!(
        scanned.findings(&file),
        Vec::<String>::new(),
        "{EVERYTHING}: blocks both readings read alike"
    );

    let hidden = noise("a picture", 90);
    let header_of_another = [&[0; 20][..], &7u32.to_le_bytes(), &90u32.to_le_bytes()].concat();
    let across = [&header_of_another[..], &[0; 4], &hidden].concat();
    let out_of_step = body(
        std::slice::from_ref(&text),
        &[
            block(
                BOOKING_BLOCK,
                &[&36u32.to_le_bytes()[..], &[0; 8], &[1; 8]].concat(),
            ),
            block(PICTURE_BLOCK, &across),
        ],
    );
    assert_eq!(
        scanned.findings(&Hangul3Document::compressed(out_of_step).file()),
        [DAMAGED],
        "{EVERYTHING}: blocks the two readings share in part"
    );

    let empty = block(BOOKING_BLOCK, &[0; BOOKING_BYTES]);
    let never_ends = body(&[text], &[]);
    let without_an_end = &never_ends[..never_ends.len() - 8];
    for odd in [&[9, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f][..], &[0; 0]] {
        let reference_fails = block(BOOKING_BLOCK, &[0xff; 44]);
        let contents = [
            without_an_end,
            &reference_fails,
            &empty,
            &picture(&photo),
            &[0; 8],
            odd,
        ]
        .concat();
        let file = Hangul3Document::compressed(contents.clone()).file();
        let found = scanned.natively(&file);
        for object in [&photo, &contents] {
            assert_eq!(
                found.iter().filter(|each| **each == hash(object)).count(),
                1,
                "{EVERYTHING}: a booking the reference scanner fails behind"
            );
        }
        assert_eq!(
            scanned.findings(&file).is_empty(),
            odd.is_empty(),
            "{EVERYTHING}: behind a booking the reference scanner fails behind"
        );
    }
}

fn booking_both_readings_leave_together() -> Vec<u8> {
    block(BOOKING_BLOCK, &[&4u32.to_le_bytes()[..], &[0; 4]].concat())
}

fn holding_a_marked_object(compressed: bool) -> Vec<u8> {
    let marked = ole2_document(&[Node::stream("Contents", b"BODYTOFIND")]);
    Hangul3Document {
        compressed,
        body: body(
            &[],
            &[
                block(BOOKING_BLOCK, &[0; BOOKING_BYTES]),
                block(OLE2_BLOCK, &marked),
            ],
        ),
        ..Hangul3Document::default()
    }
    .file()
}

fn what_no_reader_of_the_format_passes_over_is_named(scanned: &Scanned) {
    let mut too_few = paragraph(b"t e x t ");
    too_few[1] -= 1;
    let mut too_many = paragraph(b"t e x t ");
    too_many[1] += 1;
    let mut around_a_box = paragraph(text_box(&[paragraph(b"c e l l ")]));
    around_a_box[1] += 1;
    let mut not_closed = special_character(CODE_OF_A_DATE, &[0; 82]);
    not_closed.bytes[82] ^= 1;
    let text = paragraph(b"t e x t ");
    let bodies = [
        ("fewer characters stated", body(&[too_few], &[])),
        ("more characters stated", body(&[too_many], &[])),
        ("around a box", body(&[around_a_box], &[])),
        (
            "a character not closed",
            body(&[paragraph(not_closed)], &[]),
        ),
        (
            "a block behind the end",
            [
                body(std::slice::from_ref(&text), &[]),
                block(OLE2_BLOCK, b"an object"),
            ]
            .concat(),
        ),
        (
            "far behind the end",
            [
                body(std::slice::from_ref(&text), &[]),
                vec![0; 20_000],
                vec![1],
            ]
            .concat(),
        ),
        (
            "a booking without its length",
            body(
                std::slice::from_ref(&text),
                &[BOOKING_BLOCK.to_le_bytes().to_vec(), picture(b"a picture")],
            ),
        ),
    ];
    for (what, contents) in bodies {
        let file = Hangul3Document::compressed(contents).file();
        assert_eq!(scanned.findings(&file), [DAMAGED], "{EVERYTHING}: {what}");
    }
    let whole = body(&[text], &[]);
    let preview = noise("a preview", 90);
    let without_a_checksum = Hangul3Document {
        behind_the_body: block(PREVIEW_PICTURE_BLOCK, &preview),
        ..Hangul3Document::compressed(whole.clone())
    }
    .file();
    assert!(
        scanned
            .natively(&without_a_checksum)
            .contains(&hash(&preview)),
        "{EVERYTHING}: a block straight behind the compressed data"
    );
    let mut past_the_end = block(PREVIEW_PICTURE_BLOCK, b"a preview");
    past_the_end[4] += 1;
    for behind in [
        past_the_end,
        block(END_BEHIND_THE_BODY, b"a preview"),
        block(PREVIEW_PICTURE_BLOCK - 3, b"a preview"),
    ] {
        let file = Hangul3Document {
            behind_the_body: [checksum_and_length(&whole), behind].concat(),
            ..Hangul3Document::compressed(whole.clone())
        }
        .file();
        assert_eq!(
            scanned.findings(&file),
            [DAMAGED],
            "{EVERYTHING}: behind the body"
        );
    }
}

fn what_real_documents_hold_behind_their_ends_names_nothing(scanned: &Scanned) {
    let whole = [
        body(&[paragraph(b"t e x t ")], &[]),
        block(TABLE_BLOCK, &[]),
        vec![0; 24],
    ]
    .concat();
    let preview = block(PREVIEW_PICTURE_BLOCK, b"a preview");
    for behind in [
        [preview.clone(), block(END_BEHIND_THE_BODY, &[1; 4])].concat(),
        [preview, block(END_BEHIND_THE_BODY, &[]), b"\r\n".to_vec()].concat(),
        vec![0; 40],
    ] {
        let file = Hangul3Document {
            behind_the_body: [checksum_and_length(&whole), behind].concat(),
            ..Hangul3Document::compressed(whole.clone())
        }
        .file();
        assert_eq!(
            scanned.findings(&file),
            Vec::<String>::new(),
            "{EVERYTHING}: behind the ends"
        );
    }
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
        paragraph(text_box(&[within]))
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

fn behind_a_picture_the_reference_reads_to_the_end(depth: usize) -> Vec<u8> {
    const BYTES_OF_THE_PICTURE: usize = 24;
    (0..depth).fold(body(&[paragraph(b"d e e p ")], &[]), |within, _| {
        let within = Hangul3Document {
            body: within,
            ..Hangul3Document::default()
        };
        body(
            &[],
            &[
                block(PICTURE_BLOCK, &[0; BYTES_OF_THE_PICTURE]),
                block(BOOKING_BLOCK, &within.file()),
            ],
        )
    })
}

fn documents_in_documents(depth: usize) -> Vec<u8> {
    (0..depth).fold(body(&[paragraph(b"d e e p ")], &[]), |within, _| {
        let within = Hangul3Document {
            body: within,
            ..Hangul3Document::default()
        };
        body(
            &[],
            &[
                booking_both_readings_leave_together(),
                block(UNKNOWN_BLOCK, &within.file()),
            ],
        )
    })
}

fn bodies_that_multiply_work() -> [(&'static str, BodyOf); 11] {
    [
        ("documents in documents, behind bookings", |scale| {
            documents_in_documents(3 * scale)
        }),
        ("documents in bookings behind a picture", |scale| {
            behind_a_picture_the_reference_reads_to_the_end(2 * scale)
        }),
        ("pictures of nothing behind a booking", |scale| {
            let mut blocks = vec![block(BOOKING_BLOCK, &[0; BOOKING_BYTES])];
            blocks.extend(vec![block(PICTURE_BLOCK, &[1; 6]); 500 * scale]);
            body(&[], &blocks)
        }),
        ("text", |scale| {
            body(&[paragraph(&b"a ".repeat(200_000 * scale))], &[])
        }),
        ("empty paragraphs", |scale| {
            body(&vec![paragraph(&[]); 5_000 * scale], &[])
        }),
        ("special characters", |scale| {
            body(&[paragraph(&[30, 0, 30, 0].repeat(50_000 * scale))], &[])
        }),
        ("boxes in boxes", |scale| {
            body(&vec![nested_boxes(DEEPEST_BOXES); 50 * scale], &[])
        }),
        ("boxes of many cells", |scale| {
            body(&[paragraph(text_box(&vec![vec![]; 5_000 * scale]))], &[])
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
