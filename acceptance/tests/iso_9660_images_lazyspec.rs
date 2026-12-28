#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;

use std::io::Write as _;
use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, native_scan,
    scratch_directory, write_file,
};
use iso_9660_image::{
    Contents, FIRST_DESCRIPTOR_AT, Fields, GOES_ON, Node, SECTOR_BYTES, in_raw_sectors,
    iso_9660_image, shared_out_between_a_plain_and_a_raw_volume,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
1:*:014344303031{2043-2443}4344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
";
const ZISOFS_BLOCK_LOG: u8 = 15;

fn databases(
    test: &str,
    container_signatures: &str,
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    let mut files = vec![("types.ftm", FILE_TYPES), ("local.ndb", BODIES)];
    if !container_signatures.is_empty() {
        files.push(("local.cdb", container_signatures));
    }
    for (name, contents) in files {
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

fn hashes(objects: &[&Value]) -> Vec<String> {
    objects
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

fn limits(found: &[Value]) -> Vec<&str> {
    found[0]["limits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|limit| limit.as_str().unwrap())
        .collect()
}

fn split_across_two_extents(body: &[u8], tag: &str) -> (Vec<u8>, Vec<u8>) {
    let half = body.len() / 2;
    let mut first = text_holding(b"", tag, 200);
    first.truncate(2 * SECTOR_BYTES - half);
    first.extend_from_slice(&body[..half]);
    let mut second = body[half..].to_vec();
    second.extend(text_holding(b"", tag, 20));
    (first, second)
}

fn packed_by_zisofs(contents: &[u8]) -> Vec<u8> {
    let block_bytes = 1usize << ZISOFS_BLOCK_LOG;
    let blocks: Vec<Vec<u8>> = contents
        .chunks(block_bytes)
        .map(|block| {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(block).unwrap();
            encoder.finish().unwrap()
        })
        .collect();
    let mut packed = vec![0x37, 0xe4, 0x53, 0x96, 0xc9, 0xdb, 0xd6, 0x07];
    packed.extend(u32::try_from(contents.len()).unwrap().to_le_bytes());
    packed.extend([4, ZISOFS_BLOCK_LOG, 0, 0]);
    let mut at = u32::try_from(packed.len() + 4 * (blocks.len() + 1)).unwrap();
    packed.extend(at.to_le_bytes());
    for block in &blocks {
        at += u32::try_from(block.len()).unwrap();
        packed.extend(at.to_le_bytes());
    }
    packed.extend(blocks.concat());
    packed
}

#[test]
fn an_iso_9660_images_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "An ISO 9660 Image's Files Are Scanned As Objects Of Their Own";
    let first = text_holding(b"FIRSTBODY", "a file in both trees", 9);
    let inner = text_holding(b"nothing", "a file in a directory", 300);
    let only_joliet = text_holding(b"SECONDBODY", "a file only the Joliet tree lists", 9);
    let disc = iso_9660_image(&Contents {
        primary: vec![
            Node::file("FIRST.TXT;1", &first),
            Node::directory("INNER", vec![Node::file("INNER.TXT;1", &inner)]),
            Node::file("AGAIN.TXT;1", &first),
        ],
        joliet: vec![
            Node::file("the first file.txt", &first),
            Node::file("only here.txt", &only_joliet),
        ],
        boot_image: None,
        ..Contents::default()
    });
    let (directory, compiled) = databases("iso-9660-files", "");
    let behind = [vec![0; 4_321], disc.clone()].concat();
    for (named, disc) in [
        ("alone", disc.clone()),
        ("behind other bytes", behind),
        ("sectors of 2,336 bytes", in_raw_sectors(&disc, 2_336, 8)),
        ("sectors of 2,352 bytes", in_raw_sectors(&disc, 2_352, 16)),
        ("sectors of 2,448 bytes", in_raw_sectors(&disc, 2_448, 24)),
    ] {
        let found = objects(&directory, &compiled.image, &disc);

        let files = members(&found);
        assert_eq!(found[0]["type"], "CL_TYPE_ISO9660", "{REQUIREMENT} {named}");
        assert_eq!(
            hashes(&files),
            [sha256(&first), sha256(&inner), sha256(&only_joliet)],
            "{REQUIREMENT} {named}"
        );
        assert_eq!(files[0]["depth"], 1, "{REQUIREMENT} {named}");
        assert_eq!(
            distinct(files[0]),
            ["Test.First.UNOFFICIAL"],
            "{REQUIREMENT} {named}"
        );
        assert_eq!(
            distinct(files[2]),
            ["Test.Second.UNOFFICIAL"],
            "{REQUIREMENT} {named}"
        );
        assert_eq!(limits(&found), Vec::<&str>::new(), "{REQUIREMENT} {named}");
    }
}

#[test]
fn each_directory_record_of_an_iso_9660_image_is_tested_by_its_name_and_size() {
    const REQUIREMENT: &str = "Each Directory Record Of An ISO 9660 Image Is Tested Against Container Signatures By Its Name And Size";
    let evil = text_holding(b"nothing", "a file with two names", 5);
    let size = evil.len();
    let disc = iso_9660_image(&Contents {
        primary: vec![Node::directory(
            "INNER",
            vec![Node::file("EVIL.EXE;1", &evil)],
        )],
        joliet: vec![Node::file("zażółć evil.exe", &evil)],
        boot_image: None,
        ..Contents::default()
    });
    let signatures = format!(
        "\
Test.Primary:CL_TYPE_ISO9660:{length}:^EVIL\\.EXE$:{size}:{size}:0:0:*:
Test.Directory:CL_TYPE_ISO9660:*:^INNER$:2048:2048:0:0:*:
Test.Joliet:CL_TYPE_ISO9660:*:^zażółć evil\\.exe$:{size}:{size}:0:0:*:
Test.WithItsDirectory:CL_TYPE_ISO9660:*:INNER.EVIL:*:*:*:*:*:
Test.WithItsVersion:CL_TYPE_ISO9660:*:;:*:*:*:*:*:
Test.AsZip:CL_TYPE_ZIP:*:EVIL:*:*:*:*:*:
",
        length = disc.len(),
    );
    let (directory, compiled) = databases("iso-9660-container-signatures", &signatures);

    let found = objects(&directory, &compiled.image, &disc);

    assert_eq!(
        distinct(&found[0]),
        [
            "Test.Directory.UNOFFICIAL",
            "Test.Joliet.UNOFFICIAL",
            "Test.Primary.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );
}

fn images_a_file_is_left_out_of(packed: &[u8], interleaved: &[u8]) -> [(&'static str, Vec<u8>); 2] {
    let packed_by_the_second_version = [
        &[0xef, 0x22, 0x55, 0xa1, 0xbc, 0x1b, 0x95, 0xa0][..],
        &packed[8..],
    ]
    .concat();
    let second_version = iso_9660_image(&Contents {
        primary: vec![Node::file("PACKED.TXT;1", &packed_by_the_second_version)],
        ..Contents::default()
    });
    [
        ("undecoded-compression", second_version),
        ("not-built", in_raw_sectors(interleaved, 2_352, 16)),
    ]
}

#[test]
fn what_an_iso_9660_image_holds_beside_its_two_main_trees_is_scanned_as_extra_content() {
    const REQUIREMENT: &str =
        "What An ISO 9660 Image Holds Beside Its Two Main Trees Is Scanned As Extra Content";
    let body = b"FIRSTBODY";
    let beside = Node::file("BESIDE.TXT;1", b"a file to lie beside the others\n");
    let (first, second) = split_across_two_extents(body, "a file of two extents");
    let several_extents = iso_9660_image(&Contents {
        primary: vec![
            Node::file("SECOND.TXT;1", &second),
            Node::file_with(
                "LARGE.TXT;1",
                &first,
                Fields {
                    flags: GOES_ON,
                    ..Fields::default()
                },
            ),
            Node::file("LARGE.TXT;1", &second),
        ],
        ..Contents::default()
    });
    let (one_unit, next_unit) = split_across_two_extents(body, "an interleaved file");
    let gap = vec![b'g'; SECTOR_BYTES];
    let interleaved_length = u32::try_from(one_unit.len() + next_unit.len()).unwrap();
    let laid_out = [one_unit, gap, next_unit].concat();
    let holding = |fields| Contents {
        primary: vec![
            Node::file("LAID.OUT;1", &laid_out),
            Node::file_with("APART.TXT;1", b"", fields),
        ],
        ..Contents::default()
    };
    let unplaced = iso_9660_image(&holding(Fields {
        placed: Some((0, 0)),
        ..Fields::default()
    }));
    let laid_out_at = unplaced
        .windows(laid_out.len())
        .position(|window| window == laid_out)
        .unwrap();
    let interleaved = iso_9660_image(&holding(Fields {
        file_unit: 2,
        gap: 1,
        placed: Some((
            u32::try_from(laid_out_at / SECTOR_BYTES).unwrap(),
            interleaved_length,
        )),
        ..Fields::default()
    }));
    let packed = packed_by_zisofs(&text_holding(body, "a file packed by zisofs", 3_000));
    let zisofs = iso_9660_image(&Contents {
        primary: vec![Node::file("PACKED.TXT;1", &packed), beside.clone()],
        ..Contents::default()
    });
    let left_out = images_a_file_is_left_out_of(&packed, &interleaved);
    let (directory, compiled) = databases("iso-9660-extra-content", "");
    for (left_out, disc) in left_out {
        let (_, findings) = detected_natively(&directory, &compiled.image, &disc);
        assert!(findings.to_string().contains(left_out), "{REQUIREMENT}");
    }
    for (named, disc) in [
        ("several extents", several_extents),
        ("interleaved", interleaved),
        ("zisofs", zisofs),
    ] {
        let (names, findings) = detected_natively(&directory, &compiled.image, &disc);
        assert_eq!(names, ["Test.First.UNOFFICIAL"], "{REQUIREMENT} {named}");
        assert_eq!(findings, serde_json::json!([]), "{REQUIREMENT} {named}");
        for object in objects(&directory, &compiled.image, &disc) {
            assert_eq!(
                distinct(&object),
                Vec::<String>::new(),
                "{REQUIREMENT} {named}"
            );
        }
    }
    let boot = text_holding(b"nothing", "the boot image", 60);
    let boot_signature = format!("{}:2048:Test.Boot\n", sha256(&boot[..SECTOR_BYTES]));
    let databases = directory.join("boot");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("types.ftm"), FILE_TYPES.as_bytes()).unwrap();
    write_file(&databases.join("local.hsb"), boot_signature.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "boot").unwrap();
    let bootable = iso_9660_image(&Contents {
        primary: vec![beside],
        joliet: Vec::new(),
        boot_image: Some(boot[..SECTOR_BYTES].to_vec()),
        ..Contents::default()
    });
    let (names, findings) = detected_natively(&directory, &compiled.image, &bootable);
    assert_eq!(names, ["Test.Boot.UNOFFICIAL"], "{REQUIREMENT}");
    assert_eq!(findings, serde_json::json!([]), "{REQUIREMENT}");
}

#[test]
fn damage_to_an_iso_9660_image_is_named_and_what_is_left_of_it_is_scanned() {
    const REQUIREMENT: &str =
        "Damage To An ISO 9660 Image Is Named And What Is Left Of It Is Scanned";
    let first = text_holding(b"nothing", "the first file", 20);
    let last = text_holding(b"nothing", "the last file", 100);
    let disc = iso_9660_image(&Contents {
        primary: vec![
            Node::file("FIRST.TXT;1", &first),
            Node::file("LAST.TXT;1", &last),
            Node::file("AGAIN.TXT;1", &first[..200]),
        ],
        ..Contents::default()
    });
    let last_at = disc
        .windows(last.len())
        .position(|window| window == last)
        .unwrap();
    let (directory, compiled) = databases("iso-9660-damage", "");
    let cut = &disc[..last_at + 1_000];

    let found = objects(&directory, &compiled.image, cut);

    assert_eq!(hashes(&members(&found)), [sha256(&first)], "{REQUIREMENT}");
    let mut only_descriptors = vec![0; 40 * SECTOR_BYTES];
    for (place, kind) in [(0, 1), (1, 0xff)] {
        let at = FIRST_DESCRIPTOR_AT + place * SECTOR_BYTES;
        only_descriptors[at..at + 7].copy_from_slice(&[&[kind], b"CD001\x01".as_slice()].concat());
    }
    for (named, damaged) in [
        ("only descriptors", only_descriptors.as_slice()),
        ("cut in a file", cut),
        (
            "cut before its directories",
            &disc[..FIRST_DESCRIPTOR_AT + 2 * SECTOR_BYTES + 500],
        ),
    ] {
        let (_, findings) = detected_natively(&directory, &compiled.image, damaged);
        assert_eq!(
            findings,
            serde_json::json!([{"kind": "extra-not-scanned", "limit": "damaged-structure"}]),
            "{REQUIREMENT} {named}"
        );
    }
}

#[test]
fn what_an_iso_9660_image_states_twice_in_two_ways_is_read_both_ways_or_named() {
    const REQUIREMENT: &str =
        "What An ISO 9660 Image States Twice In Two Ways Is Read Both Ways Or Named";
    const NAME: &[u8] = b"FIRST.TXT;1";
    const NAME_AT: usize = 33;
    let first = text_holding(b"FIRSTBODY", "a file", 9);
    let second = [
        b"SECONDBODY".to_vec(),
        text_holding(b"nothing", "bytes no record leads to otherwise", 90),
    ]
    .concat();
    let mut disc = iso_9660_image(&Contents {
        primary: vec![Node::file("FIRST.TXT;1", &first)],
        ..Contents::default()
    });
    let record = disc
        .windows(NAME.len())
        .position(|window| window == NAME)
        .unwrap()
        - NAME_AT;
    let second_block = u32::try_from(disc.len() / SECTOR_BYTES).unwrap();
    disc.extend(&second[..first.len()]);
    disc.resize(disc.len().next_multiple_of(SECTOR_BYTES), 0);
    let (directory, compiled) = databases("iso-9660-stated-twice", "");
    disc[record + 6..record + 10].copy_from_slice(&second_block.to_be_bytes());

    let (names, findings) = detected_natively(&directory, &compiled.image, &disc);

    let both = ["Test.First.UNOFFICIAL", "Test.Second.UNOFFICIAL"];
    assert_eq!(names, both, "{REQUIREMENT}");
    assert_eq!(findings, serde_json::json!([]), "{REQUIREMENT}");

    disc.truncate(usize::try_from(second_block).unwrap() * SECTOR_BYTES);
    disc.extend(&second);
    disc.resize(disc.len().next_multiple_of(SECTOR_BYTES), 0);
    let second_length = u32::try_from(second.len()).unwrap();
    disc[record + 14..record + 18].copy_from_slice(&second_length.to_be_bytes());

    let (names, findings) = detected_natively(&directory, &compiled.image, &disc);

    assert_eq!(names, both, "{REQUIREMENT}");
    assert_eq!(
        findings,
        serde_json::json!([{"kind": "extra-not-scanned", "limit": "damaged-structure"}]),
        "{REQUIREMENT}"
    );
}

#[test]
fn each_session_of_an_iso_9660_image_is_read_and_no_file_is_scanned_twice() {
    const REQUIREMENT: &str = "Each Session Of An ISO 9660 Image Is Read And No File Is Scanned Twice For Two Marks Of One Volume";
    let first = text_holding(b"FIRSTBODY", "a file of the image", 9);
    let second = text_holding(b"SECONDBODY", "a file only Joliet lists", 9);
    let several_marks = iso_9660_image(&Contents {
        primary: vec![Node::file("FIRST.TXT;1", &first)],
        joliet: vec![Node::file("second.txt", &second)],
        boot_image: None,
        ..Contents::default()
    });
    let mut two_primaries = several_marks.clone();
    let primary = several_marks[FIRST_DESCRIPTOR_AT..FIRST_DESCRIPTOR_AT + SECTOR_BYTES].to_vec();
    two_primaries[FIRST_DESCRIPTOR_AT + SECTOR_BYTES..FIRST_DESCRIPTOR_AT + 2 * SECTOR_BYTES]
        .copy_from_slice(&primary);
    let (directory, compiled) = databases("iso-9660-marks", "");

    let found = objects(&directory, &compiled.image, &two_primaries);

    assert_eq!(hashes(&members(&found)), [sha256(&first)], "{REQUIREMENT}");

    let other = iso_9660_image(&Contents {
        primary: vec![Node::file("SECOND.TXT;1", &second)],
        ..Contents::default()
    });
    let two_images = [several_marks, other].concat();

    let found = objects(&directory, &compiled.image, &two_images);

    assert_eq!(
        hashes(&members(&found)),
        [sha256(&first), sha256(&second), sha256(&second)],
        "{REQUIREMENT}"
    );
}

fn starting_with_the_descriptors_of_its_disk(partition: &[u8], root_stands: bool) -> Vec<u8> {
    const DESCRIPTORS_AT: usize = 16 * SECTOR_BYTES;
    const ROOT_RECORD_AT: usize = 156;
    const PATH_TABLES: std::ops::Range<usize> = 132..156;
    let little_endian = |bytes: &[u8]| {
        let field = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        usize::try_from(field).unwrap()
    };
    let place_at = |record: &mut [u8], block: usize| {
        let block = u32::try_from(block).unwrap();
        record[2..6].copy_from_slice(&block.to_le_bytes());
        record[6..10].copy_from_slice(&block.to_be_bytes());
    };
    let mut descriptors = partition[DESCRIPTORS_AT..DESCRIPTORS_AT + 2 * SECTOR_BYTES].to_vec();
    let root_at = little_endian(&descriptors[ROOT_RECORD_AT + 2..]) * SECTOR_BYTES;
    let mut root = partition[root_at..root_at + SECTOR_BYTES].to_vec();
    let place_of_the_root = partition.len() / SECTOR_BYTES + 16;
    let mut at = 0;
    while root[at] != 0 {
        let length = usize::from(root[at]);
        let names_a_directory_itself = root[at + 33] <= 1;
        let place = if names_a_directory_itself {
            place_of_the_root
        } else {
            little_endian(&root[at + 2..]) + 16
        };
        place_at(&mut root[at..], place);
        at += length;
    }
    if !root_stands {
        root.fill(0);
    }
    place_at(&mut descriptors[ROOT_RECORD_AT..], place_of_the_root);
    descriptors[PATH_TABLES].fill(0);
    let mut both = [partition, &root].concat();
    both[..descriptors.len()].copy_from_slice(&descriptors);
    both
}

fn a_partition_described_as_a_disk_too_is_named_where_no_root_stands(
    partition: &[u8],
    found_in: &dyn Fn(&[u8]) -> Vec<String>,
) {
    let found = |root_stands| {
        found_in(&starting_with_the_descriptors_of_its_disk(
            partition,
            root_stands,
        ))
    };
    assert_eq!(found(true), [""; 0]);
    assert_eq!(found(false), ["\"bytes-in-use\" \"not-accounted-for\""]);
}

#[test]
fn what_nothing_in_an_iso_9660_image_leads_to_is_named() {
    const REQUIREMENT: &str = "What Nothing In An ISO 9660 Image Leads To Is Named";
    const LISTED: &[u8] = b"LISTED.TXT;1";
    const NAME_AT: usize = 33;
    let listed = text_holding(b"nothing", "a file of the image", 9);
    let unlisted = text_holding(b"FIRSTBODY", "a file no directory lists", 9);
    let mut disc = iso_9660_image(&Contents {
        primary: vec![Node::file("LISTED.TXT;1", &listed)],
        ..Contents::default()
    });
    let end = disc.len();
    disc.resize(end + 4 * SECTOR_BYTES, 0);
    let (directory, compiled) = databases("iso-9660-unlisted", "");
    let with = |at: usize, bytes: &[u8]| {
        let mut disc = disc.clone();
        disc[at..at + bytes.len()].copy_from_slice(bytes);
        disc
    };
    let found_in = |disc: &[u8]| {
        let (_, findings) = detected_natively(&directory, &compiled.image, disc);
        findings
            .as_array()
            .into_iter()
            .flatten()
            .map(|finding| format!("{} {}", finding["what"], finding["cause"]))
            .collect::<Vec<String>>()
    };
    let listed_at = disc
        .windows(listed.len())
        .position(|bytes| bytes == listed)
        .unwrap();
    let named = ["\"bytes-in-use\" \"not-accounted-for\""];
    let nothing = [""; 0];

    assert_eq!(found_in(&disc), nothing, "{REQUIREMENT}");
    let unlisted_at = with(end + SECTOR_BYTES, &unlisted);
    assert_eq!(found_in(&unlisted_at), named, "{REQUIREMENT}");
    let blank = with(end + SECTOR_BYTES, &[7; SECTOR_BYTES]);
    assert_eq!(found_in(&blank), nothing, "{REQUIREMENT}");
    let boots = with(SECTOR_BYTES, &text_holding(b"boots", "boot code", 9));
    assert_eq!(found_in(&boots), nothing, "{REQUIREMENT}");
    let behind_its_end = with(listed_at + listed.len(), b"old bytes");
    assert_eq!(found_in(&behind_its_end), nothing, "{REQUIREMENT}");
    let first_body = (
        vec!["Test.First.UNOFFICIAL".to_owned()],
        serde_json::json!([]),
    );
    let content_behind_its_end = with(listed_at + listed.len(), &unlisted);
    assert_eq!(
        detected_natively(&directory, &compiled.image, &content_behind_its_end),
        first_body,
        "{REQUIREMENT}"
    );
    let old_bytes = text_holding(b"nothing", "bytes around the image", 90);
    let inside = [&old_bytes[..], &disc, &old_bytes].concat();
    assert_eq!(found_in(&inside), nothing, "{REQUIREMENT}");
    a_partition_described_as_a_disk_too_is_named_where_no_root_stands(&disc, &found_in);

    let kept = [&b"FIRSTBODY"[..], &[b'k'; 91]].concat();
    let record_at = disc
        .windows(LISTED.len())
        .position(|bytes| bytes == LISTED)
        .unwrap()
        - NAME_AT;
    let behind_its_name = record_at + usize::from(disc[record_at]);
    let mut in_a_field = with(behind_its_name, &[b"AL\x68\x01", &kept[..]].concat());
    in_a_field[record_at] += 0x68;
    assert_eq!(
        detected_natively(&directory, &compiled.image, &in_a_field),
        first_body,
        "{REQUIREMENT}"
    );
    let mut in_a_short_field = with(behind_its_name, &[b"AL\x48\x01", &kept[..68]].concat());
    in_a_short_field[record_at] += 0x48;
    assert_eq!(found_in(&in_a_short_field), nothing, "{REQUIREMENT}");

    let boots = iso_9660_image(&Contents {
        primary: vec![Node::file("LISTED.TXT;1", &listed)],
        boot_image: Some(text_holding(b"nothing", "boot code", 9)),
        ..Contents::default()
    });
    let catalog = boots
        .chunks(SECTOR_BYTES)
        .position(|sector| sector[28..32] == [0xaa, 0x55, 0x55, 0xaa])
        .unwrap();
    let mut only_like_headers = boots.clone();
    for (nth, some) in kept.as_chunks::<30>().0.iter().enumerate() {
        let header = [&[0x90, 0][..], some].concat();
        let at = catalog * SECTOR_BYTES + 64 + 32 * nth;
        only_like_headers[at..at + 32].copy_from_slice(&header);
    }
    assert_eq!(found_in(&boots), nothing, "{REQUIREMENT}");
    assert_eq!(
        detected_natively(&directory, &compiled.image, &only_like_headers),
        first_body,
        "{REQUIREMENT}"
    );

    let fields = [&b"zz\x48\x01FIRSTBODY"[..], &[b'k'; 59]]
        .concat()
        .repeat(20);
    let shared_out =
        |whose| shared_out_between_a_plain_and_a_raw_volume(&fields, fields.len() / 20, whose);
    assert_eq!(found_in(&shared_out(|_| 0)), nothing, "{REQUIREMENT}");
    assert_eq!(found_in(&shared_out(|nth| nth % 2)), named, "{REQUIREMENT}");
}
