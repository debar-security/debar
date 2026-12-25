#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;

use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_scan,
    scratch_directory, write_file,
};
use iso_9660_image::{Contents, FIRST_DESCRIPTOR_AT, Fields, Node, SECTOR_BYTES, iso_9660_image};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use udf_image::{
    DELETED, DIRECTORY, Extent, FIRST_FILE_SECTOR, Form, HIDDEN, PartitionKind, UdfFile, UdfNode,
    Volume, sealed_again, tagged, udf_image, udf_volume_put_on,
};

const FILE_TYPES: &str = "\
1:*:014344303031{2043-2443}4344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
1:0,32768:004245413031:UDF:CL_TYPE_ANY:CL_TYPE_UDF
";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
";
const FIRST_BODY: &[u8] = b"FIRSTBODY";
const SECOND_BODY: &[u8] = b"SECONDBODY";

fn databases(test: &str) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, contents) in [("types.ftm", FILE_TYPES), ("local.ndb", BODIES)] {
        write_file(&databases.join(name), contents.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn objects(directory: &Path, image: &Path, disc: &[u8]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, disc).unwrap();
    comparison_report_objects(image, &["--every-match"], &input, directory).unwrap()
}

fn detected_natively(directory: &Path, image: &Path, disc: &[u8]) -> (Vec<String>, Value) {
    let input = directory.join("input");
    write_file(&input, disc).unwrap();
    let record = native_scan(image, &["--matching.every-match=true"], &input).unwrap();
    let mut names: Vec<String> = record["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|detection| detection["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    (names, record["findings"].clone())
}

fn text_holding(body: &[u8], tag: &str, repeated: usize) -> Vec<u8> {
    let mut text = Vec::new();
    for line in 0..repeated {
        text.extend_from_slice(format!("line {line} of {tag}, words and words\n").as_bytes());
    }
    text.extend_from_slice(body);
    text.push(b'\n');
    text
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn members(found: &[Value]) -> Vec<&Value> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect()
}

fn hashes(found: &[Value]) -> Vec<String> {
    members(found)
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names.dedup();
    names
}

#[test]
fn a_udf_images_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A UDF Image's Files Are Scanned As Objects Of Their Own";
    let first = text_holding(FIRST_BODY, "the first file", 9);
    let second = text_holding(SECOND_BODY, "the second file", 300);
    let disc = udf_image(
        Volume::default(),
        &[
            UdfNode::file("first.txt", &first),
            UdfNode::file("second.txt", &second),
        ],
    );
    let (directory, compiled) = databases("udf-files");

    let found = objects(&directory, &compiled.image, &disc);

    let files = members(&found);
    assert_eq!(found[0]["type"], "CL_TYPE_UDF", "{REQUIREMENT}");
    assert_eq!(
        hashes(&found),
        [sha256(&first), sha256(&second)],
        "{REQUIREMENT}"
    );
    for (file, name) in files
        .iter()
        .zip(["Test.First.UNOFFICIAL", "Test.Second.UNOFFICIAL"])
    {
        assert_eq!(file["depth"], 1, "{REQUIREMENT}");
        assert_eq!(distinct(file), [name], "{REQUIREMENT}");
    }
    assert_eq!(found[0]["limits"], json!([]), "{REQUIREMENT}");
}

fn the_first_body_stored_in_every_way() -> Vec<(&'static str, Vec<u8>)> {
    let contents = text_holding(FIRST_BODY, "a file of several extents", 100);
    let body_at = contents.len() - 1 - FIRST_BODY.len();
    let across_the_body = body_at / 2048 * 2048;
    let split = UdfFile {
        extents: vec![
            Extent::Recorded(2048),
            Extent::Recorded(contents.len() - 2048),
        ],
        ..UdfFile::new("split", &contents)
    };
    let listed_elsewhere = UdfFile {
        extents: vec![
            Extent::Recorded(2048),
            Extent::GoesOnInAnotherBlock,
            Extent::Recorded(contents.len() - 2048),
        ],
        ..UdfFile::new("listed elsewhere", &contents)
    };
    let mut with_a_hole = contents.clone();
    with_a_hole[..across_the_body].fill(0);
    let holed = UdfFile {
        extents: vec![
            Extent::Hole(across_the_body),
            Extent::Recorded(contents.len() - across_the_body),
        ],
        ..UdfFile::new("holed", &with_a_hole)
    };
    let short = text_holding(FIRST_BODY, "a short file", 2);
    let embedded = UdfFile {
        form: Form::Embedded,
        ..UdfFile::new("embedded", &short)
    };
    let named = |characteristics| UdfFile {
        characteristics,
        ..UdfFile::new("named", &short)
    };
    let with_a_stream = UdfFile {
        streams: vec![UdfFile::new("stream", &short)],
        ..UdfFile::new("streamed", b"a file with a stream")
    };
    let on_a_plain_volume = |file| udf_image(Volume::default(), &[UdfNode::File(file)]);
    let on = |volume| {
        let nested = UdfNode::directory("inner", vec![UdfNode::file("file", &short)]);
        udf_image(volume, &[UdfNode::directory("outer", vec![nested])])
    };
    let of_partition = |partition| {
        on(Volume {
            partition,
            extended_entries: true,
            ..Volume::default()
        })
    };
    let of_sectors = |sector_bytes| {
        on(Volume {
            sector_bytes,
            ..Volume::default()
        })
    };
    vec![
        ("several extents", on_a_plain_volume(split)),
        ("listed elsewhere", on_a_plain_volume(listed_elsewhere)),
        ("never recorded", on_a_plain_volume(holed)),
        ("in its entry", on_a_plain_volume(embedded)),
        ("hidden", on_a_plain_volume(named(HIDDEN))),
        ("deleted", on_a_plain_volume(named(DELETED))),
        ("a stream", on_a_plain_volume(with_a_stream)),
        ("directories", on(Volume::default())),
        ("sparing table", of_partition(PartitionKind::Spared)),
        ("virtual table", of_partition(PartitionKind::Virtual)),
        (
            "virtual table of the first revision",
            of_partition(PartitionKind::VirtualByTheFirstRevision),
        ),
        ("metadata file", of_partition(PartitionKind::Metadata)),
        ("sectors of 512 bytes", of_sectors(512)),
        ("sectors of 1,024 bytes", of_sectors(1024)),
        ("sectors of 4,096 bytes", of_sectors(4096)),
    ]
}

#[test]
fn what_a_udf_image_holds_beside_those_files_is_scanned_as_extra_content() {
    const REQUIREMENT: &str =
        "What A UDF Image Holds Beside Those Files Is Scanned As Extra Content";
    let (directory, compiled) = databases("udf-extra-content");
    for (named, disc) in the_first_body_stored_in_every_way() {
        let (names, findings) = detected_natively(&directory, &compiled.image, &disc);

        assert_eq!(names, ["Test.First.UNOFFICIAL"], "{REQUIREMENT} {named}");
        assert_eq!(findings, json!([]), "{REQUIREMENT} {named}");
    }
}

#[test]
fn damage_to_a_udf_image_is_named_and_what_is_left_of_it_is_scanned() {
    const REQUIREMENT: &str = "Damage To A UDF Image Is Named And What Is Left Of It Is Scanned";
    let first = text_holding(FIRST_BODY, "the first file", 20);
    let last = [
        SECOND_BODY.to_vec(),
        text_holding(b"nothing", "the last file", 100),
    ]
    .concat();
    let volume = Volume {
        reserve_sequence: false,
        ..Volume::default()
    };
    let disc = udf_image(
        volume,
        &[UdfNode::file("first", &first), UdfNode::file("last", &last)],
    );
    let last_at = disc
        .windows(last.len())
        .position(|window| window == last)
        .unwrap();
    let (directory, compiled) = databases("udf-damage");
    let damage = json!([{"kind": "extra-not-scanned", "limit": "damaged-structure"}]);

    let cut_in_a_file = detected_natively(&directory, &compiled.image, &disc[..last_at + 1_000]);
    let cut_before_the_volume =
        detected_natively(&directory, &compiled.image, &disc[..100 * SECTOR_BYTES]);

    assert_eq!(
        cut_in_a_file,
        (
            vec![
                "Test.First.UNOFFICIAL".to_owned(),
                "Test.Second.UNOFFICIAL".to_owned()
            ],
            damage.clone()
        ),
        "{REQUIREMENT}"
    );
    assert_eq!(cut_before_the_volume, (Vec::new(), damage), "{REQUIREMENT}");
}

fn descriptors_of(disc: &[u8], identifier: u16) -> Vec<usize> {
    disc.as_chunks::<SECTOR_BYTES>()
        .0
        .iter()
        .enumerate()
        .filter(|(nth, sector)| {
            sector[..2] == identifier.to_le_bytes()
                && sector[12..16] == u32::try_from(*nth).unwrap().to_le_bytes()
        })
        .map(|(nth, _)| nth * SECTOR_BYTES)
        .collect()
}

#[test]
fn what_a_udf_image_states_in_several_ways_is_read_in_each_or_named() {
    const REQUIREMENT: &str = "What A UDF Image States In Several Ways Is Read In Each Or Named";
    const PRIMARY_DESCRIPTOR: u16 = 1;
    const PARTITION_DESCRIPTOR: u16 = 5;
    const STARTS_AT: usize = 188;
    const PARTITION: usize = 257;
    let first = text_holding(FIRST_BODY, "a file where one sequence says", 9);
    let second = text_holding(SECOND_BODY, "a file where the other says", 9);
    let with = |file: UdfNode| udf_image(Volume::default(), &[file]);
    let mut disc = with(UdfNode::file("first", &first));
    let of_the_other_place = with(UdfNode::file("second", &second));
    let other_place = disc.len() / SECTOR_BYTES;
    let end_of_the_other = descriptors_of(&of_the_other_place, PRIMARY_DESCRIPTOR)
        .pop()
        .unwrap();
    disc[(other_place - 1) * SECTOR_BYTES..].fill(0);
    disc.extend(&of_the_other_place[PARTITION * SECTOR_BYTES..end_of_the_other]);
    let of_the_reserve = descriptors_of(&disc[..other_place * SECTOR_BYTES], PARTITION_DESCRIPTOR)
        .pop()
        .unwrap();
    let descriptor = &mut disc[of_the_reserve..of_the_reserve + SECTOR_BYTES];
    descriptor[STARTS_AT..STARTS_AT + 4]
        .copy_from_slice(&u32::try_from(other_place).unwrap().to_le_bytes());
    sealed_again(descriptor);
    let (directory, compiled) = databases("udf-stated-in-several-ways");

    let two_places = detected_natively(&directory, &compiled.image, &disc);

    let both = vec![
        "Test.First.UNOFFICIAL".to_owned(),
        "Test.Second.UNOFFICIAL".to_owned(),
    ];
    assert_eq!(two_places, (both, json!([])), "{REQUIREMENT}");

    let called_a_directory = with(UdfNode::File(UdfFile {
        characteristics: DIRECTORY,
        ..UdfFile::new("first", &first)
    }));

    let named = detected_natively(&directory, &compiled.image, &called_a_directory);

    let damage = json!([{"kind": "extra-not-scanned", "limit": "damaged-structure"}]);
    let only_the_first = vec!["Test.First.UNOFFICIAL".to_owned()];
    assert_eq!(named, (only_the_first, damage), "{REQUIREMENT}");
}

#[test]
fn a_file_an_iso_9660_volume_and_a_udf_one_in_one_image_both_list_is_scanned_once() {
    const REQUIREMENT: &str =
        "A File An ISO 9660 Volume And A UDF One In One Image Both List Is Scanned Once";
    let both = text_holding(FIRST_BODY, "a file in both volumes", 9);
    let only_udf = text_holding(SECOND_BODY, "a file only the UDF volume lists", 60);
    let placed = Fields {
        placed: Some((
            u32::try_from(FIRST_FILE_SECTOR).unwrap(),
            u32::try_from(both.len()).unwrap(),
        )),
        ..Fields::default()
    };
    let iso = iso_9660_image(&Contents {
        primary: vec![Node::file_with("BOTH.TXT;1", &[], placed)],
        sectors_after_the_descriptors: 3,
        ..Contents::default()
    });
    let disc = udf_volume_put_on(
        &iso,
        Volume::default(),
        FIRST_DESCRIPTOR_AT + 2 * SECTOR_BYTES,
        &[
            UdfNode::file("both.txt", &both),
            UdfNode::file("only here.txt", &only_udf),
        ],
    );
    let (directory, compiled) = databases("udf-beside-iso-9660");

    let found = objects(&directory, &compiled.image, &disc);
    let natively = detected_natively(&directory, &compiled.image, &disc);

    assert_eq!(found[0]["type"], "CL_TYPE_ISO9660", "{REQUIREMENT}");
    assert_eq!(hashes(&found), [sha256(&both)], "{REQUIREMENT}");
    assert_eq!(
        natively,
        (
            vec![
                "Test.First.UNOFFICIAL".to_owned(),
                "Test.Second.UNOFFICIAL".to_owned()
            ],
            json!([])
        ),
        "{REQUIREMENT}"
    );
}

#[test]
fn what_nothing_in_a_udf_image_leads_to_is_named() {
    const REQUIREMENT: &str = "What Nothing In A UDF Image Leads To Is Named";
    const FREE_BLOCK: usize = 100;
    const BITMAP_BLOCK: usize = 101;
    const BLOCKS_AT_SECTOR: usize = 257;
    const PARTITION_DESCRIPTORS_AT: usize = 131;
    const INTEGRITY_AT_SECTOR: usize = 160;
    let listed = text_holding(b"nothing", "a file of the image", 9);
    let unlisted = text_holding(FIRST_BODY, "a file no directory lists", 9);
    let disc = udf_image(
        Volume {
            reserve_sequence: false,
            ..Volume::default()
        },
        &[UdfNode::file("listed.txt", &listed)],
    );
    let (directory, compiled) = databases("udf-unlisted");
    let with = |disc: &[u8], at: usize, bytes: &[u8]| {
        let mut disc = disc.to_vec();
        disc[at..at + bytes.len()].copy_from_slice(bytes);
        disc
    };
    let found_in = |disc: &[u8]| detected_natively(&directory, &compiled.image, disc);
    let nothing = (Vec::<String>::new(), json!([]));
    let scanned = (vec!["Test.First.UNOFFICIAL".to_owned()], json!([]));
    let is_named = |disc: &[u8]| {
        let (_, findings) = found_in(disc);
        assert_eq!(findings[0]["what"], "bytes-in-use", "{REQUIREMENT}");
        assert_eq!(findings[0]["cause"], "not-accounted-for", "{REQUIREMENT}");
    };
    let free_block = (BLOCKS_AT_SECTOR + FREE_BLOCK) * SECTOR_BYTES;

    assert_eq!(found_in(&disc), nothing, "{REQUIREMENT}");
    let with_a_file_nothing_lists = with(&disc, free_block, &unlisted);
    is_named(&with_a_file_nothing_lists);
    let before_the_volume = with(&disc, SECTOR_BYTES, &unlisted);
    assert_eq!(found_in(&before_the_volume), scanned, "{REQUIREMENT}");
    let listed_at = disc
        .windows(listed.len())
        .position(|bytes| bytes == listed)
        .unwrap();
    let behind_its_end = with(&disc, listed_at + listed.len(), b"old bytes");
    assert_eq!(found_in(&behind_its_end), nothing, "{REQUIREMENT}");
    let content_behind_its_end = with(&disc, listed_at + listed.len(), &unlisted);
    assert_eq!(found_in(&content_behind_its_end), scanned, "{REQUIREMENT}");

    let mut kept_for_the_writer = disc.clone();
    let integrity = &mut kept_for_the_writer[INTEGRITY_AT_SECTOR * SECTOR_BYTES..][..SECTOR_BYTES];
    integrity[76..80].copy_from_slice(&u32::try_from(unlisted.len()).unwrap().to_le_bytes());
    integrity[88..88 + unlisted.len()].copy_from_slice(&unlisted);
    sealed_again(integrity);
    assert_eq!(found_in(&kept_for_the_writer), scanned, "{REQUIREMENT}");

    let mut around_what_is_not_stated = disc.clone();
    let entry = around_what_is_not_stated
        .chunks_mut(SECTOR_BYTES)
        .find(|sector| sector[..2] == [5, 1] && sector[27] == 5)
        .unwrap();
    let kept = [FIRST_BODY, &[b'k'; 91]].concat();
    entry[64..112].copy_from_slice(&kept[..48]);
    entry[116..168].copy_from_slice(&kept[48..100]);
    sealed_again(entry);
    assert_eq!(
        found_in(&around_what_is_not_stated),
        scanned,
        "{REQUIREMENT}"
    );

    let mut bits = [0u8; 16];
    bits[FREE_BLOCK / 8] = 1 << (FREE_BLOCK % 8);
    let body = [&128u32.to_le_bytes()[..], &16u32.to_le_bytes(), &bits].concat();
    let bitmap = tagged(264, &body, BITMAP_BLOCK);
    let bitmap_at = (BLOCKS_AT_SECTOR + BITMAP_BLOCK) * SECTOR_BYTES;
    let mut called_free = with(&with_a_file_nothing_lists, bitmap_at, &bitmap);
    let partition = PARTITION_DESCRIPTORS_AT * SECTOR_BYTES;
    called_free[partition + 64..partition + 68].copy_from_slice(&2048u32.to_le_bytes());
    called_free[partition + 68..partition + 72].copy_from_slice(&101u32.to_le_bytes());
    sealed_again(&mut called_free[partition..partition + SECTOR_BYTES]);
    assert_eq!(found_in(&called_free), scanned, "{REQUIREMENT}");

    let iso = iso_9660_image(&Contents {
        primary: vec![Node::file("LISTED.TXT;1", &listed)],
        sectors_after_the_descriptors: 3,
        ..Contents::default()
    });
    let both = udf_volume_put_on(
        &iso,
        Volume::default(),
        FIRST_DESCRIPTOR_AT + 2 * SECTOR_BYTES,
        &[UdfNode::file(
            "other.txt",
            &text_holding(b"nothing", "another", 60),
        )],
    );
    assert_eq!(found_in(&both), nothing, "{REQUIREMENT}");
    is_named(&with(&both, free_block, &unlisted));
}
