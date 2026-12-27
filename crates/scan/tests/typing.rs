#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_image::{
    ByteSet, Category, Image, ImageBuilder, KindDescription, MagicTable, MaskedByte, ObjectKind,
    OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypeFinding, TypingRules, WideTextRetry,
};
use debar_matching::{Recording, TypeFound};
use debar_scan::{kind_after_full_scan, kind_from_first_bytes};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);

fn exact(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn rank(priority: u32) -> RecognitionRank {
    RecognitionRank {
        priority,
        ..RecognitionRank::default()
    }
}

fn describe(
    builder: &mut ImageBuilder,
    kind: ObjectKind,
    recognition: RecognitionRank,
    retypes: Vec<ObjectKind>,
) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition,
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: retypes,
            found_at_an_offset: None,
            executable: false,
        },
    );
}

const MAGICS_OF_KINDS_READ_FOR_PATTERNS: [(&[u8], ObjectKind); 5] = [
    (b"[text]", ObjectKind::Text),
    (b"[utf-8]", ObjectKind::TextUtf8),
    (b"[utf-16-le]", ObjectKind::TextUtf16LittleEndian),
    (b"[utf-16-be]", ObjectKind::TextUtf16BigEndian),
    (b"[binary]", ObjectKind::BinaryData),
];

fn describe_the_kinds_read_for_patterns(builder: &mut ImageBuilder) {
    for (magic, kind) in MAGICS_OF_KINDS_READ_FOR_PATTERNS {
        builder.add_type_magic(MagicTable::Files, 0, magic, kind);
        describe(builder, kind, rank(500), Vec::new());
    }
}

fn image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    for (text, found) in [
        (&b"<html>"[..], ObjectKind::Html),
        (b"From: ", ObjectKind::Mail),
        (b"PK\x03\x04", ObjectKind::ZipSelfExtracting),
        (b"%PDF-", ObjectKind::Pdf),
        (b"/RGB\nID", ObjectKind::Ignored),
        (b"PE\x00\x00", ObjectKind::WindowsExecutable),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(text),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    describe_the_kinds_read_for_patterns(&mut builder);
    describe(
        &mut builder,
        ObjectKind::WindowsExecutable,
        RecognitionRank {
            priority: 506,
            always_replaces: true,
            left_for_the_full_scan: false,
            ends_recognition: false,
            ..RecognitionRank::default()
        },
        Vec::new(),
    );
    describe(&mut builder, ObjectKind::Pdf, rank(536), Vec::new());
    describe(
        &mut builder,
        ObjectKind::Html,
        rank(561),
        vec![ObjectKind::Text],
    );
    describe(
        &mut builder,
        ObjectKind::Mail,
        rank(562),
        vec![ObjectKind::Text],
    );
    describe(
        &mut builder,
        ObjectKind::ZipSelfExtracting,
        RecognitionRank {
            priority: 564,
            always_replaces: true,
            left_for_the_full_scan: true,
            ends_recognition: false,
            ..RecognitionRank::default()
        },
        Vec::new(),
    );
    describe(
        &mut builder,
        ObjectKind::Ignored,
        RecognitionRank {
            priority: 587,
            always_replaces: true,
            left_for_the_full_scan: false,
            ends_recognition: true,
            ..RecognitionRank::default()
        },
        Vec::new(),
    );
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(
            (0..=u8::MAX).filter(
                |byte| !matches!(byte, 0x00..=0x06 | 0x0b | 0x0e..=0x1a | 0x1c..=0x1f | 0x7f),
            ),
        ),
        wide_text_retry: Some(WideTextRetry {
            found: ObjectKind::Html,
            becomes: ObjectKind::HtmlUtf16,
            in_a_marked_encoding_becomes: Some(ObjectKind::Html),
        }),
        most_found_at_offsets: 10,
    });
    builder.finish().unwrap()
}

fn kind_of(object: &[u8]) -> ObjectKind {
    let bytes = image();
    kind_from_first_bytes(
        &Image::open(&bytes).unwrap(),
        object,
        &debar_matching::MatchingBounds::DEFAULT,
        &debar_matching::WorkMeter::unlimited(),
    )
    .unwrap()
    .kind
}

fn utf16_little_endian(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[test]
fn magic_types_an_object_before_its_bytes_are_classed() {
    assert_eq!(kind_of(b"MZ <html> text"), ObjectKind::WindowsExecutable);
}

#[test]
fn a_magic_that_gives_a_text_or_binary_kind_leaves_the_object_read_for_patterns() {
    for (magic, kind) in MAGICS_OF_KINDS_READ_FOR_PATTERNS {
        assert_eq!(kind_of(&[magic, b" and more"].concat()), kind);
        assert_eq!(
            kind_of(&[magic, b" <html> more"].concat()),
            ObjectKind::Html,
            "{kind:?}"
        );
    }
}

#[test]
fn text_and_binary_are_told_apart_by_the_bytes_text_never_holds() {
    assert_eq!(kind_of(b"hello world\n\x80\xff"), ObjectKind::Text);
    assert_eq!(kind_of(&[0, 0, 0, 0, 1, 2, 3, 0]), ObjectKind::BinaryData);
}

#[test]
fn wide_text_is_judged_from_its_third_byte_and_its_order_mark() {
    assert_eq!(
        kind_of(b"hello\x01world and more text"),
        ObjectKind::TextUtf16BigEndian
    );
    let mut marked = vec![0xff, 0xfe];
    marked.extend(utf16_little_endian("plain words"));
    assert_eq!(kind_of(&marked), ObjectKind::TextUtf16LittleEndian);
}

#[test]
fn a_recognised_type_in_the_first_bytes_replaces_text_unless_it_is_left_for_the_full_scan() {
    assert_eq!(kind_of(b"text <html> more"), ObjectKind::Html);
    assert_eq!(kind_of(b"<html>\nFrom: x\n"), ObjectKind::Mail);
    assert_eq!(kind_of(b"From: x\n<html>\n"), ObjectKind::Mail);
    assert_eq!(
        kind_of(b"<html> then PK\x03\x04 later"),
        ObjectKind::TextUtf16BigEndian
    );
    assert_eq!(kind_of(b"\x00\x01binary %PDF-1.4"), ObjectKind::Pdf);
    assert_eq!(kind_of(b"/RGB\nID\n<html>"), ObjectKind::Ignored);
}

#[test]
fn every_offset_of_a_recognised_type_in_the_first_bytes_is_weighed_in_order() {
    assert_eq!(
        kind_of(b"From: x\nthen PE\x00\x00 and From: y\n"),
        ObjectKind::Mail
    );
    assert_eq!(
        kind_of(b"PK\x03\x04 then PE\x00\x00 and PK\x03\x04 again"),
        ObjectKind::BinaryData
    );
    assert_eq!(
        kind_of(b"From: x\nthen PE\x00\x00 and nothing more\n"),
        ObjectKind::WindowsExecutable
    );
}

#[test]
fn little_endian_wide_html_is_recognised_after_narrowing() {
    assert_eq!(
        kind_of(&utf16_little_endian("<html><body>hi</body></html>")),
        ObjectKind::HtmlUtf16
    );
}

fn utf32(text: &str, bytes_of: fn(u32) -> [u8; 4]) -> Vec<u8> {
    text.chars()
        .flat_map(|character| bytes_of(u32::from(character)))
        .collect()
}

fn utf16_big_endian(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

#[test]
fn wide_html_whose_first_bytes_show_its_encoding_is_recognised_in_it() {
    for page in [
        "\u{feff}<html>",
        "\u{feff}words <html>",
        "\u{feff}\u{1f600}<html>",
    ] {
        for wide in [
            utf16_big_endian(page),
            utf32(page, u32::to_be_bytes),
            utf32(page, u32::to_le_bytes),
        ] {
            assert_eq!(kind_of(&wide), ObjectKind::Html, "{page:?} {wide:x?}");
        }
    }
    assert_eq!(
        kind_of(&utf16_big_endian("<?xml?><html>")),
        ObjectKind::Html
    );
    for bytes_of in [u32::to_be_bytes, u32::to_le_bytes] {
        assert_eq!(kind_of(&utf32("<html>", bytes_of)), ObjectKind::Html);
    }
}

#[test]
fn wide_text_after_bytes_that_are_no_character_is_not_read_for_html() {
    let lone_surrogate = [0xd8, 0x00, 0x00, b'a'];
    for (before, found) in [
        (false, ObjectKind::Html),
        (true, ObjectKind::TextUtf16BigEndian),
    ] {
        let mut wide = utf16_big_endian("\u{feff}a");
        if before {
            wide.extend(lone_surrogate);
        }
        wide.extend(utf16_big_endian("<html>"));
        if !before {
            wide.extend(lone_surrogate);
        }
        assert_eq!(kind_of(&wide), found);
    }
}

#[test]
fn a_four_byte_unit_that_is_no_character_ends_what_is_read_for_html() {
    for bytes_of in [u32::to_be_bytes, u32::to_le_bytes] {
        for no_character in [0x0011_0000, 0xd800, 0x7fff_ffff] {
            let page = [
                utf32("\u{feff}a", bytes_of),
                bytes_of(no_character).to_vec(),
                utf32("<html>", bytes_of),
            ]
            .concat();
            assert_ne!(kind_of(&page), ObjectKind::Html, "{no_character:x}");
        }
    }
}

#[test]
fn characters_narrowed_to_a_zero_byte_are_left_out_of_what_is_read_for_html() {
    for page in ["\u{feff}<ht\0ml>", "\u{feff}<\u{1000}html>"] {
        for wide in [
            utf16_big_endian(page),
            utf32(page, u32::to_be_bytes),
            utf32(page, u32::to_le_bytes),
        ] {
            assert_eq!(kind_of(&wide), ObjectKind::Html, "{page:?} {wide:x?}");
        }
    }
}

#[test]
fn wide_text_that_shows_no_encoding_is_not_read_for_html() {
    let swapped = |code: u32| {
        let [first, second, third, fourth] = code.to_be_bytes();
        [second, first, fourth, third]
    };
    for wide in [
        utf16_big_endian("<html>"),
        utf32("\u{feff}<html>", swapped),
        utf32(" <html>", u32::to_be_bytes),
    ] {
        assert_ne!(kind_of(&wide), ObjectKind::Html);
    }
}

#[test]
fn a_kind_found_in_the_full_scan_retypes_only_the_kinds_it_names() {
    let bytes = image();
    let image = Image::open(&bytes).unwrap();
    let found = |kind| TypeFound {
        kind,
        offset: 2100,
        recognised_at: 2100,
        recording: Recording::NotRecorded,
    };

    assert_eq!(
        kind_after_full_scan(&image, ObjectKind::Text, None, &[found(ObjectKind::Html)]).unwrap(),
        ObjectKind::Html
    );
    assert_eq!(
        kind_after_full_scan(
            &image,
            ObjectKind::BinaryData,
            None,
            &[found(ObjectKind::Html)]
        )
        .unwrap(),
        ObjectKind::BinaryData
    );
    assert_eq!(
        kind_after_full_scan(
            &image,
            ObjectKind::Text,
            None,
            &[found(ObjectKind::Mail), found(ObjectKind::Html)]
        )
        .unwrap(),
        ObjectKind::Mail
    );
}

#[test]
fn text_taken_from_a_compiled_autoit_script_is_not_made_a_page_by_the_full_scan() {
    let bytes = image();
    let image = Image::open(&bytes).unwrap();
    let after = |taken_from, found| {
        let found = TypeFound {
            kind: found,
            offset: 2100,
            recognised_at: 2100,
            recording: Recording::NotRecorded,
        };
        kind_after_full_scan(&image, ObjectKind::Text, taken_from, &[found]).unwrap()
    };

    assert_eq!(
        after(Some(ObjectKind::AutoIt), ObjectKind::Html),
        ObjectKind::Text
    );
    assert_eq!(
        after(Some(ObjectKind::AutoIt), ObjectKind::Mail),
        ObjectKind::Mail
    );
    assert_eq!(
        after(Some(ObjectKind::Zip), ObjectKind::Html),
        ObjectKind::Html
    );
}
