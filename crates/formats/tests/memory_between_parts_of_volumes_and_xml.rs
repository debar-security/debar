#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "../../../acceptance/src/hfs_plus_volume.rs"]
#[allow(dead_code)]
mod hfs_plus_volume;
#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "../../../acceptance/src/lzfse_stream.rs"]
#[allow(dead_code)]
mod lzfse_stream;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;
#[path = "../../../acceptance/tests/builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;
#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;
#[path = "../../../acceptance/src/xar_archive.rs"]
#[allow(dead_code)]
mod xar_archive;
#[path = "../../../acceptance/src/xml_document.rs"]
#[allow(dead_code)]
mod xml_document;
#[path = "../../../acceptance/src/xz_files.rs"]
#[allow(dead_code)]
mod xz_files;

use debar_formats::{
    BoundedMemory, CharacterReferences, ContentBeingScanned, EXCEL_XML_DOCUMENTS,
    HANGUL_XML_DOCUMENTS, HFS_PLUS_VOLUMES, ISO_9660_IMAGES, Limit, SoughtInAText, UDF_IMAGES,
    WORD_XML_DOCUMENTS, XAR_ARCHIVES, XML_DATA_PACKAGES, text_read_as_a_page,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use hfs_plus_volume::{
    File, HfsPlusVolume, Packed, Value, chunks_between_offsets, chunks_in_a_resource,
    hfs_plus_volume,
};
use iso_9660_image::{
    Contents, FIRST_DESCRIPTOR_AT, Fields, GOES_ON, Node, OrderOnTheDisc, SECTOR_BYTES, a_disc_of,
    iso_9660_image,
};
use lzfse_stream::{BlockKind, bare_lzvn, lzfse_stream};
use udf_image::{
    Extent, Form, UdfFile, UdfNode, Volume, sealed_again, tagged, udf_image, udf_volume_put_on,
};
use walked_between_parts::{
    ALLOCATOR, HELD_OUTSIDE_EVERY_BOUND, Module, PartSeen, Walked, measured_alone,
    walked_with_its_accounts_within_each, walked_within,
};
use xml_document::{LANGUAGES, Language, base64};

const DEFAULT_READING: u64 = 40 * 1024 * 1024;
const DEFAULT_EXTRA_CONTENT: u64 = 4 * 1024 * 1024;
const LEVELS_NESTED: u64 = 17;
const NO_ROOM: Limit = Limit::RegeneratedReadingMemory;
const MARK_OF_A_DISC: Option<u64> = Some(32_768);
const LINKS_ARE_SOUGHT_IN: usize = 100 * 1024;

fn text(name: usize, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| {
            format!(
                "{name} line {line} of {}\n",
                line.wrapping_mul(2_654_435_761)
            )
            .into_bytes()
        })
        .take(length)
        .collect()
}

fn xml_module(language: Language) -> Module {
    match language {
        Language::Word => (&WORD_XML_DOCUMENTS, ObjectKind::XmlWord, None),
        Language::Excel => (&EXCEL_XML_DOCUMENTS, ObjectKind::XmlSpreadsheet, None),
        Language::Hangul => (&HANGUL_XML_DOCUMENTS, ObjectKind::XmlHangul, None),
        Language::Package => (&XML_DATA_PACKAGES, ObjectKind::XmlDataPackage, None),
    }
}

const XAR: Module = (&XAR_ARCHIVES, ObjectKind::Xar, None);
const HFS_PLUS: Module = (&HFS_PLUS_VOLUMES, ObjectKind::HfsPlusPartition, None);
const ISO_9660: Module = (&ISO_9660_IMAGES, ObjectKind::Iso9660, MARK_OF_A_DISC);
const UDF: Module = (&UDF_IMAGES, ObjectKind::Udf, MARK_OF_A_DISC);

fn attributes(count: usize) -> String {
    let each: Vec<String> = (0..count)
        .map(|nth| format!(" a{nth}=\"v{nth}\""))
        .collect();
    each.concat()
}

fn levels(count: usize, within: &str) -> String {
    let opened: Vec<String> = (0..count).map(|nth| format!("<e{nth}>")).collect();
    let closed: Vec<String> = (0..count).rev().map(|nth| format!("</e{nth}>")).collect();
    format!("{}{within}{}", opened.concat(), closed.concat())
}

fn a_word_document_of_a_tag_with(short_attributes: usize) -> Vec<u8> {
    let contents = base64(&text(1, 6000));
    let tag = format!(
        "<q gfxdata=\"{contents}\"{}/>",
        " gfxdata=\"QUJD\"".repeat(short_attributes)
    );
    Language::Word.document(&format!("{tag}{}", Language::Word.holding(&text(2, 3000))))
}

fn an_archive_of(members: usize, before_the_files: &str) -> Vec<u8> {
    let contents = text(1, 9000);
    let mut archive = xar_archive::Members::default();
    for nth in 0..members {
        let method = xar_archive::Method::ALL[nth % xar_archive::Method::ALL.len()];
        archive.add(method, &contents[nth..nth + 900]).unwrap();
    }
    archive.files = format!("{before_the_files}{}", archive.files);
    archive.archive().unwrap()
}

fn a_volume_of_files_compressed_in_each_way(contents: &[u8]) -> Vec<u8> {
    let in_chunks = |packed: fn(&[u8]) -> Vec<u8>| -> Vec<Vec<u8>> {
        contents.chunks(65_536).map(packed).collect()
    };
    let zlib = in_chunks(|chunk| xar_archive::zlib(chunk).unwrap());
    let lzvn = in_chunks(bare_lzvn);
    let lzfse = in_chunks(|chunk| lzfse_stream(chunk, &[BlockKind::PackedWeights], 30_000));
    let packed = [
        (4, chunks_in_a_resource(&zlib)),
        (8, chunks_between_offsets(&lzvn)),
        (12, chunks_between_offsets(&lzfse)),
    ];
    let mut files: Vec<File> = (0..100)
        .map(|nth| {
            File::holding(&format!("f{nth:05}"), &text(nth, 300))
                .with_an_attribute("other", Value::InTheRecord(text(nth, 200)))
        })
        .collect();
    files.extend(packed.map(|(method, fork)| {
        let name = format!("packed{method}");
        File::compressed(
            &name,
            method,
            contents.len(),
            Packed::InTheResourceFork(fork),
        )
    }));
    hfs_plus_volume(&HfsPlusVolume::of(files)).bytes
}

fn a_disc_of_udf_files(files: usize, letters_of_a_name: usize) -> Vec<u8> {
    let nodes: Vec<UdfNode> = (0..files)
        .map(|nth| {
            let name = format!("{nth:0letters_of_a_name$}");
            let mut file = UdfFile::new(&name, &text(nth, 100));
            file.form = Form::Embedded;
            UdfNode::File(file)
        })
        .collect();
    udf_image(Volume::default(), &nodes)
}

fn filled_with(opened: &str, piece: &str) -> Vec<u8> {
    let mut text: Vec<u8> = opened
        .bytes()
        .chain(piece.bytes().cycle())
        .take(LINKS_ARE_SOUGHT_IN)
        .collect();
    text.shrink_to_fit();
    text
}

#[test]
fn the_contents_in_the_attributes_of_one_tag_are_held_in_the_reading() {
    let _alone = measured_alone();
    for most in [None, Some(1 << 20)] {
        let walked = walked_within(
            xml_module(Language::Word),
            a_word_document_of_a_tag_with(20_000),
            most,
        );

        walked.holds_only_what_it_charges(&format!("20,000 attributes within {most:?}"));
        assert!(walked.holds(&text(1, 6000)));
        assert!(walked.holds(&text(2, 3000)));
    }
}

#[test]
fn what_a_reader_of_an_xml_document_holds_is_held_in_the_reading() {
    let _alone = measured_alone();
    for language in LANGUAGES {
        let held = language.holding(&text(1, 5000));
        let tag = format!("<q{}/>", attributes(4000));
        let body = format!("{held}{}{held}", levels(240, &format!("{held}{tag}{held}")));

        let walked = walked_within(xml_module(language), language.document(&body), None);

        walked.holds_only_what_it_charges(&format!("{language:?}"));
        assert!(walked.holds(&text(1, 5000)));
    }
}

#[test]
fn what_a_reader_of_an_archives_table_holds_is_held_in_the_reading() {
    let _alone = measured_alone();
    let before = format!("<x{}/>{}", attributes(4000), levels(240, ""));

    walked_within(XAR, an_archive_of(200, &before), None).holds_only_what_it_charges("xar");
}

#[test]
fn what_a_volume_and_its_decoders_hold_is_held_in_the_reading() {
    let _alone = measured_alone();
    let contents = text(9, 200_000);

    let walked = walked_within(
        HFS_PLUS,
        a_volume_of_files_compressed_in_each_way(&contents),
        None,
    );

    walked.holds_only_what_it_charges("hfs plus");
    let whole = walked
        .parts
        .iter()
        .filter(|part| **part == PartSeen::of(&contents));
    assert_eq!(whole.count(), 3);
}

#[test]
fn the_files_listed_of_a_disc_are_held_in_the_reading_in_whichever_order_they_lie() {
    let _alone = measured_alone();
    for order in [
        OrderOnTheDisc::Ascending,
        OrderOnTheDisc::Descending,
        OrderOnTheDisc::Scattered,
    ] {
        for files in [1, 12, 80, 500, 12_000] {
            let walked = walked_within(ISO_9660, a_disc_of(files, order, false), None);

            walked.holds_only_what_it_charges(&format!("{files} files {order:?}"));
            assert!(walked.parts.len() >= files);
        }
    }
}

#[test]
fn what_is_joined_at_the_end_of_a_disc_is_held_one_at_a_time() {
    let _alone = measured_alone();
    let disc = a_disc_of(8000, OrderOnTheDisc::Ascending, true);

    let walked = walked_within(ISO_9660, disc, None);

    walked.holds_only_what_it_charges("joined at the end");
    assert_eq!(
        walked.parts.iter().filter(|part| part.length == 91).count(),
        4000
    );
}

#[test]
fn what_a_udf_volume_holds_is_held_in_the_reading() {
    let _alone = measured_alone();
    for (files, letters) in [(2, 5), (45, 230)] {
        let walked = walked_within(UDF, a_disc_of_udf_files(files, letters), None);

        walked.holds_only_what_it_charges(&format!("{files} UDF files"));
        assert!(walked.holds(&text(1, 100)));
    }
}

#[test]
fn the_links_of_a_text_and_the_text_are_held_in_the_reading() {
    let _alone = measured_alone();
    let long = format!(
        "<html><form action={}><a href={}>",
        "q".repeat(2000),
        "x".repeat(2000)
    );
    for (opened, piece) in [
        ("", "ftp: "),
        ("", "no links are here, "),
        ("<html>", "<a href=x title=y>"),
        ("<html><form action=q><a href=x>", "<img src=y>"),
        (long.as_str(), "<img src=y>"),
    ] {
        let memory = BoundedMemory::bounded_by(None);
        let text = filled_with(opened, piece);
        let before = ALLOCATOR.allocated();

        let links = text_read_as_a_page(
            text,
            SoughtInAText::StyleImagesAndLinks,
            CharacterReferences::NamedAndNumeric,
            ContentBeingScanned::Required,
            &WorkMeter::unlimited(),
            &memory,
        )
        .unwrap()
        .links;

        let held = (ALLOCATOR.allocated() + LINKS_ARE_SOUGHT_IN).saturating_sub(before);
        let charged = usize::try_from(memory.held()).unwrap();
        assert!(held <= charged + HELD_OUTSIDE_EVERY_BOUND, "{piece}");
        assert!(links.had_room());
        drop(links);
        assert_eq!(memory.held(), 0);
    }
}

#[test]
fn links_there_is_no_room_for_are_left_out_by_name_and_those_before_them_are_kept() {
    let _alone = measured_alone();
    let links_within = |most: Option<u64>| {
        let links = text_read_as_a_page(
            filled_with("<html>", "<a href=x title=y>"),
            SoughtInAText::StyleImagesAndLinks,
            CharacterReferences::NamedAndNumeric,
            ContentBeingScanned::Required,
            &WorkMeter::unlimited(),
            &BoundedMemory::bounded_by(most),
        )
        .unwrap()
        .links;
        (links.had_room(), links.count())
    };

    let (had_room, every) = links_within(Some(DEFAULT_READING));
    assert!(had_room);
    let (had_room, some) = links_within(Some(400 * 1024));
    assert!(!had_room);
    assert!(some > 0 && some < every);
    assert_eq!(links_within(Some(1024)), (false, 0));
}

fn every_format_with_its_contents() -> Vec<(&'static str, Module, Vec<u8>)> {
    let word = Language::Word;
    let held = word.holding(&text(1, 5000));
    let tag = format!("<q{}/>", attributes(4000));
    vec![
        (
            "word",
            xml_module(word),
            word.document(&format!("{held}{tag}{held}")),
        ),
        (
            "attributes",
            xml_module(word),
            a_word_document_of_a_tag_with(20_000),
        ),
        ("xar", XAR, an_archive_of(200, &tag)),
        (
            "hfs plus",
            HFS_PLUS,
            a_volume_of_files_compressed_in_each_way(&text(9, 200_000)),
        ),
        (
            "iso",
            ISO_9660,
            a_disc_of(2000, OrderOnTheDisc::Scattered, true),
        ),
        ("udf", UDF, a_disc_of_udf_files(45, 230)),
    ]
}

fn each_part_once(walked: &Walked) -> Vec<PartSeen> {
    let mut parts = walked.parts.clone();
    parts.sort_unstable();
    parts.dedup();
    parts
}

#[test]
fn a_reading_there_is_no_room_for_names_the_limit_and_leaves_what_it_found_scanned() {
    let _alone = measured_alone();
    for (name, module, file) in every_format_with_its_contents() {
        let whole = walked_within(module, file.clone(), None);
        assert!(!whole.limits.contains(&NO_ROOM), "{name}");
        let mut some_was_cut_short_after_a_part = false;
        for most in (8..22).flat_map(|power| [1u64 << power, 3u64 << (power - 1)]) {
            let walked = walked_within(module, file.clone(), Some(most));

            assert!(walked.most_charged_to_the_reading <= most, "{name}");
            let had_room = [NO_ROOM, Limit::ExtraSize]
                .iter()
                .all(|limit| !walked.limits.contains(limit));
            if had_room {
                assert_eq!(
                    each_part_once(&walked),
                    each_part_once(&whole),
                    "{name} within {most}"
                );
            }
            some_was_cut_short_after_a_part |= !had_room && !walked.parts.is_empty();
        }
        assert!(some_was_cut_short_after_a_part, "{name}");
    }
}

#[test]
fn ordinary_containers_nested_as_deep_as_a_scan_goes_fit_the_default_reading_and_extra_content() {
    let _alone = measured_alone();
    let held = |language: Language| language.holding(&text(1, 60_000));
    let mut ordinary: Vec<_> = LANGUAGES
        .map(|language| {
            let document = language.document(&held(language).repeat(3));
            ("xml", xml_module(language), document)
        })
        .to_vec();
    ordinary.push(("xar", XAR, an_archive_of(200, "")));
    ordinary.push(("udf", UDF, a_disc_of_udf_files(45, 230)));
    ordinary.push((
        "iso",
        ISO_9660,
        a_disc_of(2000, OrderOnTheDisc::Ascending, false),
    ));
    ordinary.push((
        "hfs plus",
        HFS_PLUS,
        a_volume_of_files_compressed_in_each_way(&text(9, 200_000)),
    ));
    for (name, module, file) in ordinary {
        let walked = walked_within(module, file, Some(DEFAULT_READING / LEVELS_NESTED));

        assert!(!walked.limits.contains(&NO_ROOM), "{name}");
        assert!(!walked.limits.contains(&Limit::ExtraSize), "{name}");
        assert!(
            walked.most_charged_to_the_extra <= DEFAULT_EXTRA_CONTENT / LEVELS_NESTED,
            "{name}: {} bytes",
            walked.most_charged_to_the_extra,
        );
    }
}

fn every_part_left_out_is_named(name: &str, module: Module, file: &[u8], up_to: u64) {
    let whole = walked_within(module, file.to_vec(), None);
    for most in (0..up_to).step_by(16) {
        let walked = walked_with_its_accounts_within_each(
            module,
            file.to_vec(),
            [Some(most), None],
            ContentBeingScanned::Required,
        );
        assert!(
            walked.limits.contains(&NO_ROOM) || each_part_once(&walked) == each_part_once(&whole),
            "{name} within {most}: {:?}",
            walked.limits
        );
    }
}

#[test]
fn contents_with_markup_inside_them_are_left_out_by_name_at_whatever_room() {
    let _alone = measured_alone();
    let held = Language::Word.holding(&text(1, 301));
    let body = held.replace(
        "</w:binData>",
        &format!("<!--x-->{}</w:binData>", base64(&text(2, 302))),
    );

    every_part_left_out_is_named(
        "markup inside contents",
        xml_module(Language::Word),
        &Language::Word.document(&body),
        32 * 1024,
    );
}

#[test]
fn a_udf_image_no_file_of_which_is_listed_for_want_of_room_names_it() {
    let _alone = measured_alone();

    for most in (0..1024).step_by(8) {
        let walked = walked_within(UDF, a_disc_of_udf_files(2, 5), Some(most));

        assert!(
            walked.limits.contains(&NO_ROOM),
            "within {most}: {:?}",
            walked.limits
        );
    }
}

fn a_disc_whose_second_tree_lists(nodes: Vec<Node>) -> Vec<u8> {
    iso_9660_image(&Contents {
        primary: vec![Node::file("FIRST", &text(1, 100))],
        joliet: nodes,
        ..Contents::default()
    })
}

fn files_of_two_extents(files: usize) -> Vec<Node> {
    let goes_on = Fields {
        flags: GOES_ON,
        ..Fields::default()
    };
    (0..files)
        .flat_map(|nth| {
            let name = format!("F{nth}");
            [
                Node::file_with(&name, &text(nth, 100), goes_on),
                Node::file(&name, &text(nth, 100 + nth)),
            ]
        })
        .collect()
}

fn a_disc_of_files_in_a_directory_the_reference_does_not_open() -> Vec<u8> {
    const FLAGS_AND_UNIT_BEFORE_A_NAME: usize = 7;
    let files = (0..40)
        .map(|nth| Node::file(&format!("F{nth}"), &text(nth, 100 + nth)))
        .collect();
    let mut disc = iso_9660_image(&Contents {
        primary: vec![Node::directory("INNER", files)],
        ..Contents::default()
    });
    let name_at = disc
        .windows(6)
        .position(|bytes| bytes == b"\x05INNER")
        .unwrap();
    disc[name_at + 1 - FLAGS_AND_UNIT_BEFORE_A_NAME] = 1;
    disc
}

fn packed_by_zisofs(contents: &[u8]) -> Vec<u8> {
    let packed = xar_archive::zlib(contents).unwrap();
    let length = u32::try_from(contents.len()).unwrap();
    let ends_at = 24 + u32::try_from(packed.len()).unwrap();
    [
        b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07".as_slice(),
        &length.to_le_bytes(),
        &[4, 15, 0, 0],
        &24u32.to_le_bytes(),
        &ends_at.to_le_bytes(),
        &packed,
    ]
    .concat()
}

fn a_disc_of_packed_files() -> Vec<u8> {
    let primary = (0..12)
        .map(|nth| {
            let packed = packed_by_zisofs(&text(nth, 1000 + nth));
            Node::file(&format!("P{nth}"), &packed)
        })
        .collect();
    iso_9660_image(&Contents {
        primary,
        ..Contents::default()
    })
}

fn a_disc_with_a_udf_volume_beside(nodes: &[UdfNode]) -> Vec<u8> {
    let disc = iso_9660_image(&Contents {
        primary: vec![Node::file("FIRST", &text(1, 100))],
        sectors_after_the_descriptors: 3,
        ..Contents::default()
    });
    udf_volume_put_on(
        &disc,
        Volume::default(),
        FIRST_DESCRIPTOR_AT + 2 * SECTOR_BYTES,
        nodes,
    )
}

fn udf_files(files: usize) -> Vec<UdfNode> {
    (0..files)
        .map(|nth| UdfNode::file(&format!("u{nth}"), &text(nth + 2, 100 + nth)))
        .collect()
}

fn udf_files_one_of_which_lies_in_pieces() -> Vec<UdfNode> {
    let in_pieces = UdfNode::File(UdfFile {
        extents: vec![
            Extent::Recorded(SECTOR_BYTES),
            Extent::Hole(SECTOR_BYTES),
            Extent::Recorded(100),
        ],
        ..UdfFile::new("pieces", &text(90, 2 * SECTOR_BYTES + 100))
    });
    let mut files = udf_files(12);
    files.push(in_pieces);
    files
}

fn a_udf_image_with_content_in_blocks_it_calls_free() -> Vec<u8> {
    const PARTITION_AT: usize = 257 * SECTOR_BYTES;
    const PARTITION_DESCRIPTOR_AT: usize = 131 * SECTOR_BYTES;
    const BITMAP_BLOCK: usize = 127;
    const SPACE_BITMAP: u16 = 264;
    let mut disc = udf_image(
        Volume {
            reserve_sequence: false,
            ..Volume::default()
        },
        &udf_files(1),
    );
    let mut bits = [0u8; 16];
    for block in (40..BITMAP_BLOCK).step_by(2) {
        bits[block / 8] |= 1 << (block % 8);
        let at = PARTITION_AT + block * SECTOR_BYTES;
        disc[at..at + 200].copy_from_slice(&text(block, 200));
    }
    let body = [&128u32.to_le_bytes()[..], &16u32.to_le_bytes(), &bits].concat();
    let bitmap = tagged(SPACE_BITMAP, &body, BITMAP_BLOCK);
    let at = PARTITION_AT + BITMAP_BLOCK * SECTOR_BYTES;
    disc[at..at + bitmap.len()].copy_from_slice(&bitmap);
    let partition = &mut disc[PARTITION_DESCRIPTOR_AT..][..SECTOR_BYTES];
    partition[64..68].copy_from_slice(&2048u32.to_le_bytes());
    partition[68..72].copy_from_slice(&127u32.to_le_bytes());
    sealed_again(partition);
    disc
}

#[test]
fn a_file_of_a_disc_left_out_for_want_of_room_is_named_at_whatever_room() {
    let _alone = measured_alone();
    for (name, disc) in [
        (
            "one run",
            a_disc_of_files_in_a_directory_the_reference_does_not_open(),
        ),
        (
            "several runs",
            a_disc_whose_second_tree_lists(files_of_two_extents(40)),
        ),
        ("packed", a_disc_of_packed_files()),
        (
            "udf beside",
            a_disc_with_a_udf_volume_beside(&udf_files_one_of_which_lies_in_pieces()),
        ),
    ] {
        every_part_left_out_is_named(name, ISO_9660, &disc, 24 * 1024);
    }
}

#[test]
fn a_file_of_a_udf_volume_left_out_for_want_of_room_is_named_at_whatever_room() {
    let _alone = measured_alone();
    let directories = (0..12)
        .map(|nth| {
            let file = UdfNode::file("held", &text(nth, 100 + nth));
            UdfNode::directory(&format!("d{nth}"), vec![file])
        })
        .collect::<Vec<_>>();
    let of = |nodes: Vec<UdfNode>| udf_image(Volume::default(), &nodes);
    for (name, image) in [
        ("directories", of(directories)),
        ("in pieces", of(udf_files_one_of_which_lies_in_pieces())),
        (
            "content in free blocks",
            a_udf_image_with_content_in_blocks_it_calls_free(),
        ),
    ] {
        every_part_left_out_is_named(name, UDF, &image, 16 * 1024);
    }
}

fn a_disc_of_directories(directories: usize) -> Vec<u8> {
    let primary = (0..directories)
        .map(|nth| Node::directory(&format!("D{nth:05}"), Vec::new()))
        .chain([Node::file("LAST", &text(1, 100))])
        .collect();
    iso_9660_image(&Contents {
        primary,
        ..Contents::default()
    })
}

#[test]
fn the_directory_blocks_a_disc_was_seen_to_hold_are_held_in_the_reading() {
    let _alone = measured_alone();

    let walked = walked_within(ISO_9660, a_disc_of_directories(1000), None);

    walked.holds_only_what_it_charges("directories");
    assert!(walked.holds(&text(1, 100)));
}
