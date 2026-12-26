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
    BoundedMemory, CharacterReferences, EXCEL_XML_DOCUMENTS, HANGUL_XML_DOCUMENTS,
    HFS_PLUS_VOLUMES, ISO_9660_IMAGES, Limit, UDF_IMAGES, WORD_XML_DOCUMENTS, XAR_ARCHIVES,
    XML_DATA_PACKAGES, links_in,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use hfs_plus_volume::{
    File, HfsPlusVolume, Packed, Value, chunks_between_offsets, chunks_in_a_resource,
    hfs_plus_volume,
};
use iso_9660_image::{OrderOnTheDisc, a_disc_of};
use lzfse_stream::{BlockKind, bare_lzvn, lzfse_stream};
use udf_image::{Form, UdfFile, UdfNode, Volume, udf_image};
use walked_between_parts::{
    ALLOCATOR, HELD_OUTSIDE_EVERY_BOUND, Module, PartSeen, Walked, measured_alone, walked_within,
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

        let links = links_in(
            text,
            CharacterReferences::NamedAndNumeric,
            &WorkMeter::unlimited(),
            &memory,
        )
        .unwrap();

        let held = ALLOCATOR.allocated() + LINKS_ARE_SOUGHT_IN - before;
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
        let links = links_in(
            filled_with("<html>", "<a href=x title=y>"),
            CharacterReferences::NamedAndNumeric,
            &WorkMeter::unlimited(),
            &BoundedMemory::bounded_by(most),
        )
        .unwrap();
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
        let walked = walked_within(module, file.to_vec(), Some(most));
        let named = [NO_ROOM, Limit::ExtraSize]
            .iter()
            .any(|limit| walked.limits.contains(limit));
        assert!(
            named || each_part_once(&walked) == each_part_once(&whole),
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

fn a_disc_of_directories(directories: usize) -> Vec<u8> {
    let primary = (0..directories)
        .map(|nth| iso_9660_image::Node::directory(&format!("D{nth:05}"), Vec::new()))
        .chain([iso_9660_image::Node::file("LAST", &text(1, 100))])
        .collect();
    iso_9660_image::iso_9660_image(&iso_9660_image::Contents {
        primary,
        ..iso_9660_image::Contents::default()
    })
}

#[test]
fn the_directory_blocks_a_disc_was_seen_to_hold_are_held_in_the_reading() {
    let _alone = measured_alone();

    let walked = walked_within(ISO_9660, a_disc_of_directories(1000), None);

    walked.holds_only_what_it_charges("directories");
    assert!(walked.holds(&text(1, 100)));
}
