#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, TRAILER_BYTES, adc_run, apple_disk_image,
};
use acceptance::bzip2_files::bzip2_file;
use acceptance::lzfse_stream::{BlockKind, lzfse_stream};
use acceptance::xz_files::{Check, compressed_xz_file};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    scratch_directory, write_file,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
1:EOF-512:6b6f6c79:DMG:CL_TYPE_ANY:CL_TYPE_DMG
0:0:504b0304:ZIP:CL_TYPE_ANY:CL_TYPE_ZIP
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ
4:1024:482B0004:HFS+:CL_TYPE_PART_ANY:CL_TYPE_PART_HFSPLUS
";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
Test.Third:0:*:5448495244424f4459
";
const FIRST: &str = "FIRSTBODY";
const SECOND: &str = "SECONDBODY";
const THIRD: &str = "THIRDBODY";
const XZ_INPUT_PIECE: usize = 262_144;
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";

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

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
}

struct Scanned {
    verdict: String,
    detections: Vec<String>,
    named: Vec<String>,
}

const WORK_OF_A_SMALL_IMAGE: [&str; 2] =
    ["--limits.scan-work=2s", "--limits.extra-content-work=2s"];

fn scanned(directory: &Path, image: &Path, contents: &[u8]) -> Scanned {
    let input = directory.join("scanned");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["scan", "--image"])
        .arg(image)
        .arg("--matching.every-match=true")
        .args(WORK_OF_A_SMALL_IMAGE)
        .arg(&input)
        .output()
        .unwrap();
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    let texts = |field: &str, key: &str| -> Vec<String> {
        record[field]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry[key].as_str().map(str::to_owned))
            .collect()
    };
    let mut named = texts("findings", "limit");
    named.extend(texts("findings", "what"));
    Scanned {
        verdict: record["verdict"].as_str().unwrap().to_owned(),
        detections: texts("detections", "name"),
        named,
    }
}

fn text_of(body: &str, sectors: usize) -> Vec<u8> {
    let mut text = body.as_bytes().to_vec();
    let mut line = 0u32;
    while text.len() < sectors * SECTOR {
        text.extend_from_slice(format!(" line {line} after the body\n").as_bytes());
        line += 1;
    }
    text.truncate(sectors * SECTOR);
    text
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn gzip(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn one_run(name: &str, holding: Holding, contents: &[u8]) -> Partition {
    let packed = match holding {
        Holding::Zlib => zlib(contents),
        Holding::Bzip2 => bzip2_file(contents),
        Holding::Adc => adc_run(contents),
        Holding::Lzfse => lzfse_stream(
            contents,
            &[
                BlockKind::PackedWeights,
                BlockKind::Lzvn,
                BlockKind::PlainWeights,
                BlockKind::Stored,
            ],
            700,
        ),
        Holding::Lzma => compressed_xz_file(contents, Check::Crc32).unwrap(),
        _ => contents.to_vec(),
    };
    Partition::named(name)
        .followed_by(holding, contents.len() / SECTOR, packed)
        .terminated()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn first_level(found: &[Value]) -> Vec<(String, String)> {
    found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .map(|object| {
            (
                object["type"].as_str().unwrap().to_owned(),
                object["sha256"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn partition(contents: &[u8]) -> (String, String) {
    ("CL_TYPE_PART_ANY".to_owned(), sha256(contents))
}

#[test]
fn a_dmgs_property_list_and_partitions_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str =
        "A DMG's Property List And Partitions Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("dmg-partitions");
    let first = text_of(FIRST, 7);
    let second = text_of(SECOND, 40);
    let mut volume = text_of(THIRD, 9);
    volume[1024..1028].copy_from_slice(b"H+\0\x04");
    let mixed = [text_of("mixed", 2), vec![0; 3 * SECTOR], text_of("end", 5)].concat();
    let mut partitions = vec![
        Partition::named("mixed")
            .followed_by(Holding::Stored, 2, mixed[..2 * SECTOR].to_vec())
            .followed_by(Holding::Zeros, 1, Vec::new())
            .followed_by(Holding::Ignored, 2, Vec::new())
            .followed_by(Holding::Comment, 0, Vec::new())
            .followed_by(Holding::Bzip2, 5, bzip2_file(&mixed[5 * SECTOR..]))
            .terminated(),
    ];
    partitions[0].runs.swap(0, 4);
    for holding in [Holding::Stored, Holding::Adc, Holding::Zlib, Holding::Bzip2] {
        partitions.push(one_run("first", holding, &first));
        partitions.push(one_run("second", holding, &second));
    }
    partitions.push(one_run("volume", Holding::Zlib, &volume));
    let written = apple_disk_image(&DiskImage::of(partitions));

    let found = objects(&directory, &compiled.image, &written.bytes, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_DMG", "{REQUIREMENT}");
    let seen = first_level(&found);
    let list = sha256(&written.bytes[written.property_list]);
    assert_eq!(seen[0].1, list, "{REQUIREMENT}");
    let mut expected = vec![partition(&mixed)];
    for _ in 0..4 {
        expected.extend([partition(&first), partition(&second)]);
    }
    expected.push(("CL_TYPE_PART_HFSPLUS".to_owned(), sha256(&volume)));
    assert_eq!(seen[1..], expected, "{REQUIREMENT}");
    let holding_first = found
        .iter()
        .find(|object| object["sha256"] == sha256(&first))
        .unwrap();
    assert_eq!(
        detections(holding_first),
        ["Test.First.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    let inside = zip_archive(&[Member::stored("a.dmg", &written.bytes)]);
    let found = objects(&directory, &compiled.image, &inside, &[]);
    assert!(
        found
            .iter()
            .any(|object| object["depth"] == 2 && object["sha256"] == sha256(&second)),
        "{REQUIREMENT}"
    );
}

fn with_the_list(written: &[u8], list_at: usize, list: &[u8]) -> Vec<u8> {
    let mut trailer = written[written.len() - TRAILER_BYTES..].to_vec();
    trailer[224..232].copy_from_slice(&u64::try_from(list.len()).unwrap().to_be_bytes());
    [&written[..list_at], list, &trailer].concat()
}

fn described_by(list: &str, rest: &str) -> String {
    let (before, described) = list.split_once("<!DOCTYPE").unwrap();
    let (_, behind) = described.split_once('>').unwrap();
    format!("{before}<!DOCTYPE plist {rest}>{behind}")
}

fn lists_described_within(list: &str) -> [String; 3] {
    [
        "[<!ENTITY % kinds \"ANY\"><!ENTITY % kind \"<!ELEMENT dict &#37;kinds;>\">%kind;]",
        "[<!ELEMENT plist ANY><!ATTLIST plist version CDATA \"1.0\">]",
        "[<!--it's of one part--><?made by=\"hand\"?><!ENTITY name \"]>\">] ",
    ]
    .map(|within| described_by(list, within))
}

fn list_that_refers_to(list: &str, declared: &str) -> String {
    described_by(list, declared).replacen("<string>", "<string>&name;", 1)
}

fn lists_with_a_fault_at_their_start(list: &str) -> [String; 12] {
    [
        list_that_refers_to(list, "[<!ENTITY other \"text\">]"),
        list_that_refers_to(list, "[<!ENTITY name \"<text>\">]"),
        list_that_refers_to(list, "[<!ENTITY name \"&name;\">]"),
        list.replacen("version=\"1.0\"", "version=\"1<0\"", 1),
        list.replacen("<?xml ", "<?xm? ", 1),
        list.replacen("DOCTYPE plist", "DOCTYPE/plist", 1),
        list.replacen("PUBLIC", "PUB IC", 1),
        list.replacen("DTD PLIST", "DTD PL<ST", 1),
        list.replacen("<string>", "<str\"ng>", 1),
        described_by(list, "[<!ELEMENT plist>]"),
        described_by(list, "[<!ENTITY name>]"),
        list.replacen("<plist", "&amp;<plist", 1),
    ]
}

#[test]
fn a_dmgs_block_tables_are_the_data_its_property_list_holds_under_its_resource_forks_blocks() {
    const REQUIREMENT: &str = "A DMG's Block Tables Are The Data Its Property List Holds Under Its Resource Fork's Blocks";
    let (directory, compiled) = databases("dmg-tables");
    let contents: Vec<Vec<u8>> = [FIRST, SECOND, THIRD]
        .into_iter()
        .map(|body| text_of(body, 4))
        .collect();
    let written = apple_disk_image(&DiskImage::of(
        contents
            .iter()
            .map(|contents| one_run("partition", Holding::Zlib, contents))
            .collect(),
    ));
    let list = String::from_utf8(written.bytes[written.property_list.clone()].to_vec()).unwrap();
    let every = [0, 1, 2].map(|at| partition(&contents[at])).to_vec();
    let second_table = list.match_indices("bWlza").nth(1).unwrap().0;
    let third_table = list.match_indices("bWlza").nth(2).unwrap().0;
    let without = |at: usize| {
        let mut left = every.clone();
        left.remove(at);
        left
    };
    let replaced = |at: usize, with: &str| {
        let mut list = list.clone();
        list.replace_range(at..at + with.len(), with);
        list
    };
    let last_of_the_first = list
        .match_indices('=')
        .map(|(at, _)| at)
        .find(|at| *at > second_table - 700)
        .unwrap()
        - 1;
    let one_byte_short = {
        let mut list = list.clone();
        list.replace_range(last_of_the_first..=last_of_the_first, "=");
        list
    };
    let (before_the_third, third_and_on) = list.split_at(third_table);
    let cases = [
        (list.clone(), every.clone()),
        (list.replacen("bWlza", "bW *-!lza", 1), every.clone()),
        (
            list.replace("<array>", "<dict>")
                .replace("</array>", "</dict>"),
            every.clone(),
        ),
        (
            list.replace("<data>", "<xml:data>")
                .replace("</data>", "</xml:data>"),
            every.clone(),
        ),
        (
            list.replace(" version=\"1.0\">", "\r\nversion=\"1.0\"\r\n>")
                .replace("</data>", "</data\r\n>"),
            every.clone(),
        ),
        (list.replacen("bWlza", "bWlz&name;a", 1), without(0)),
        (list.replace("blkx", "cSum"), Vec::new()),
        (replaced(second_table, "AAAA"), without(1)),
        (replaced(second_table + 298, "////"), without(1)),
        (one_byte_short, without(0)),
        (
            list.replacen("bWlza", "bWlzaA==</data><data>", 1),
            without(0),
        ),
        (
            [before_the_third, "\u{1}", third_and_on].concat(),
            every[..2].to_vec(),
        ),
        (before_the_third.to_owned(), every[..2].to_vec()),
    ];
    let declared = |name: &str| list.replacen("UTF-8", name, 1);
    let in_two_bytes =
        |name: &str| -> Vec<u8> { declared(name).bytes().flat_map(|byte| [byte, 0]).collect() };
    let faults = lists_with_a_fault_at_their_start(&list);
    let described_within = lists_described_within(&list).map(|list| (list, every.clone()));
    let cases = cases
        .into_iter()
        .chain(described_within)
        .map(|(list, expected)| (list.into_bytes(), expected))
        .chain([
            (declared("Windows-1251").into_bytes(), every.clone()),
            (declared("macintosh").into_bytes(), every.clone()),
            (declared("GBK").into_bytes(), every.clone()),
            (declared("UTF-16").into_bytes(), Vec::new()),
            (declared("ISO-8859-12").into_bytes(), Vec::new()),
            (declared("a name of no encoding").into_bytes(), Vec::new()),
            (in_two_bytes("UTF-16LE"), every.clone()),
            (in_two_bytes("ISO-8859-1"), Vec::new()),
        ])
        .chain(
            faults
                .into_iter()
                .map(|fault| (fault.into_bytes(), Vec::new())),
        );
    for (case, (list, expected)) in cases.enumerate() {
        let image = with_the_list(&written.bytes, written.property_list.start, &list);
        let found = first_level(&objects(&directory, &compiled.image, &image, &[]));
        assert_eq!(found[1..], expected, "{REQUIREMENT}: {case}");
    }
}

fn partitions_that_only_look_unpackable_are_unpacked(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    let before = text_of("nothing to find", 4);
    let after = text_of("nothing either", 4);
    let whole = text_of("damaged", 60);
    let within_a_piece = text_of("longer", 17);
    let mut without_its_end = bzip2_file(&whole);
    without_its_end.truncate(without_its_end.len() - 6);
    let too_many = Partition::named("too many")
        .followed_by(Holding::Ignored, 1 << 56, Vec::new())
        .followed_by(Holding::Stored, 4, after.clone());
    let unpacked = apple_disk_image(&DiskImage::of(vec![
        Partition::named("longer")
            .followed_by(Holding::Zlib, 16, zlib(&within_a_piece))
            .terminated(),
        too_many.terminated(),
        Partition::named("cut")
            .followed_by(Holding::Bzip2, 60, without_its_end)
            .terminated(),
        one_run("before", Holding::Zlib, &before),
    ]));
    let found = objects(directory, image, &unpacked.bytes, &[]);
    assert_eq!(
        first_level(&found)[1..],
        [
            partition(&within_a_piece),
            partition(&whole[..3 * 8192]),
            partition(&before)
        ],
        "{requirement}"
    );
    let starved = Partition::named("starved")
        .followed_by(Holding::Zlib, 2, zlib(&whole)[..2].to_vec())
        .followed_by(Holding::Stored, 4, after.clone())
        .terminated();
    let goes_on = apple_disk_image(&DiskImage::of(vec![
        starved,
        one_run("before", Holding::Zlib, &before),
    ]));
    let found = objects(directory, image, &goes_on.bytes, &[]);
    assert_eq!(
        first_level(&found)[1..],
        [partition(&after), partition(&before)],
        "{requirement}"
    );
}

fn a_block_cut_where_a_piece_ends_leaves_the_piece(
    requirement: &str,
    directory: &Path,
    image: &Path,
) {
    const PIECE: usize = 8192;
    let mut contents = text_of("piece", 16);
    contents.truncate(PIECE - 40);
    contents.extend_from_slice(&[b'a'; 250]);
    let packed = zlib(&contents);
    let cut = (1..packed.len())
        .find(|cut| {
            let mut unpacked = vec![0u8; contents.len()];
            let mut decoder = flate2::Decompress::new(true);
            let flush = flate2::FlushDecompress::None;
            let _ = decoder.decompress(&packed[..*cut], &mut unpacked, flush);
            decoder.total_out() > u64::try_from(PIECE).unwrap()
        })
        .unwrap();
    let after = text_of("nothing either", 4);
    let written = apple_disk_image(&DiskImage::of(vec![
        Partition::named("cut")
            .followed_by(Holding::Zlib, 17, packed[..cut].to_vec())
            .terminated(),
        one_run("after", Holding::Zlib, &after),
    ]));
    let found = first_level(&objects(directory, image, &written.bytes, &[]));
    assert_eq!(
        found[1..],
        [partition(&contents[..PIECE]), partition(&after)],
        "{requirement}"
    );
}

#[test]
fn a_dmg_ends_at_the_first_partition_that_cannot_be_unpacked() {
    const REQUIREMENT: &str = "A DMG Ends At The First Partition That Cannot Be Unpacked";
    let (directory, compiled) = databases("dmg-damaged");
    let before = text_of("nothing to find", 4);
    let after = text_of("nothing either", 4);
    let whole = text_of("damaged", 60);
    let mut damaged = zlib(&whole);
    let middle = damaged.len() / 2;
    damaged[middle..middle + 40].fill(0xff);
    let unpackable = [
        Partition::named("damaged").followed_by(Holding::Zlib, 60, damaged),
        Partition::named("cut").followed_by(Holding::Adc, 1, vec![0x40]),
        Partition::named("no bzip2").followed_by(Holding::Bzip2, 1, whole[..300].to_vec()),
    ];
    for broken in unpackable {
        let written = apple_disk_image(&DiskImage::of(vec![
            one_run("before", Holding::Zlib, &before),
            broken.terminated(),
            one_run("after", Holding::Zlib, &after),
        ]));
        let found = objects(&directory, &compiled.image, &written.bytes, &[]);
        assert_eq!(
            first_level(&found)[1..],
            [partition(&before)],
            "{REQUIREMENT}"
        );
        let native = scanned(&directory, &compiled.image, &written.bytes);
        assert_eq!(native.verdict, "incomplete", "{REQUIREMENT}");
        assert!(
            native.named.contains(&"damaged-structure".to_owned()),
            "{REQUIREMENT}: {:?}",
            native.named
        );
    }
    partitions_that_only_look_unpackable_are_unpacked(REQUIREMENT, &directory, &compiled.image);
    a_block_cut_where_a_piece_ends_leaves_the_piece(REQUIREMENT, &directory, &compiled.image);
    let too_much = apple_disk_image(&DiskImage::of(vec![
        one_run("before", Holding::Zlib, &before),
        Partition::named("too much")
            .followed_by(Holding::Zlib, 2, zlib(&text_of(FIRST, 60)))
            .terminated(),
        one_run("after", Holding::Zlib, &after),
    ]))
    .bytes;
    let found = objects(&directory, &compiled.image, &too_much, &[]);
    assert_eq!(
        first_level(&found)[1..],
        [partition(&before)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scanned(&directory, &compiled.image, &too_much).detections,
        ["Test.First.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let whole = apple_disk_image(&DiskImage::of(vec![
        one_run("before", Holding::Stored, &before),
        one_run("after", Holding::Stored, &after),
    ]));
    let list_at = whole.property_list.start;
    let mut list_first = with_the_list(
        &whole.bytes,
        list_at,
        &whole.bytes[whole.property_list.clone()],
    );
    let trailer_at = list_first.len() - TRAILER_BYTES;
    let earlier = u64::try_from(list_at - SECTOR).unwrap();
    list_first.splice(
        list_at - SECTOR..trailer_at,
        whole.bytes[whole.property_list].iter().copied(),
    );
    let trailer_at = list_first.len() - TRAILER_BYTES;
    list_first[trailer_at + 216..trailer_at + 224].copy_from_slice(&earlier.to_be_bytes());
    let found = first_level(&objects(&directory, &compiled.image, &list_first, &[]));
    assert_eq!(found[1..], [partition(&before)], "{REQUIREMENT}");
}

#[test]
fn a_dmg_ends_at_the_first_partition_a_scan_limit_refuses() {
    const REQUIREMENT: &str = "A DMG Ends At The First Partition A Scan Limit Refuses";
    let (directory, compiled) = databases("dmg-limits");
    let small = text_of(FIRST, 4);
    let large = text_of(SECOND, 90);
    let written = apple_disk_image(&DiskImage::of(vec![
        one_run("small", Holding::Zlib, &small),
        one_run("large", Holding::Zlib, &large),
        one_run("after", Holding::Zlib, &text_of(THIRD, 4)),
    ]));
    let most = (90 * SECTOR - 1).to_string();
    let exactly = (90 * SECTOR).to_string();
    let limited = |most: &str| {
        objects(
            &directory,
            &compiled.image,
            &written.bytes,
            &["--max-file-size", most, "--alert-exceeds-max"],
        )
    };
    let found = limited(&most);
    assert_eq!(
        first_level(&found)[1..],
        [partition(&small)],
        "{REQUIREMENT}"
    );
    assert!(
        found
            .iter()
            .any(|object| detections(object).contains(&MAX_FILE_SIZE.to_owned())),
        "{REQUIREMENT}"
    );
    assert_eq!(first_level(&limited(&exactly)).len(), 4, "{REQUIREMENT}");
    let packed = |contents: &[u8]| bzip2_file(contents);
    let (one, other) = large[..40 * SECTOR].split_at(20 * SECTOR);
    let whole =
        Partition::named("whole").followed_by(Holding::Bzip2, 40, packed(&large[..40 * SECTOR]));
    let halves = Partition::named("halves")
        .followed_by(Holding::Bzip2, 20, packed(one))
        .followed_by(Holding::Bzip2, 20, packed(other));
    for (partition, expected) in [(whole, 1), (halves, 3)] {
        let written = apple_disk_image(&DiskImage::of(vec![
            partition.terminated(),
            one_run("small", Holding::Zlib, &small),
        ]));
        let limits = ["--max-file-size", "24000"];
        let found = objects(&directory, &compiled.image, &written.bytes, &limits);
        assert_eq!(first_level(&found).len(), expected, "{REQUIREMENT}");
    }
}

#[test]
fn what_the_reference_scanner_passes_over_in_a_dmg_is_scanned_too() {
    const REQUIREMENT: &str = "What The Reference Scanner Passes Over In A DMG Is Scanned Too";
    let (directory, compiled) = databases("dmg-passed-over");
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gzip.write_all(&text_of(FIRST, 4)).unwrap();
    let mut gzip = gzip.finish().unwrap();
    gzip.resize(gzip.len().next_multiple_of(SECTOR), 0);
    let first = text_of(FIRST, 4);
    let across_a_gap = Partition::named("a gap")
        .followed_by(Holding::Zlib, 2, zlib(&text_of("before", 2)))
        .followed_by(Holding::Ignored, 0, Vec::new())
        .followed_by(Holding::Lzma, 4, {
            compressed_xz_file(&first, Check::Crc32).unwrap()
        })
        .terminated();
    let mut two_streams = compressed_xz_file(&text_of("nothing", 3), Check::Crc32).unwrap();
    two_streams.resize(XZ_INPUT_PIECE, 0);
    two_streams.extend(compressed_xz_file(&first, Check::Crc32).unwrap());
    let two_streams_in_a_block = Partition::named("two streams")
        .followed_by(Holding::Lzma, 7, two_streams)
        .terminated();
    let broken = Partition::named("broken")
        .followed_by(Holding::Bzip2, 1, vec![0; 90])
        .terminated();
    let ordinary = one_run("ordinary", Holding::Zlib, &text_of("nothing", 3));
    let mut with_a_licence = DiskImage::of(vec![ordinary.clone()]);
    with_a_licence.other_resources = vec![("TEXT".to_owned(), first.clone())];
    let mut only_a_resource_fork = DiskImage::of(vec![one_run("first", Holding::Zlib, &first)]);
    only_a_resource_fork.in_a_resource_fork_too = true;
    only_a_resource_fork.without_a_property_list = true;
    let nothing = text_of("nothing", 3);
    let mut sum = flate2::Crc::new();
    sum.update(&nothing);
    let mut behind_a_block = DiskImage::of(vec![ordinary.clone().summing_to(sum.sum())]);
    behind_a_block.partitions[0].runs[0]
        .packed
        .extend_from_slice(&gzip);
    let mut behind_the_list = DiskImage::of(vec![ordinary.clone()]);
    behind_the_list.after_the_list.clone_from(&gzip);
    let across = |disk: &[u8]| {
        let (front, back) = disk.split_at(SECTOR);
        DiskImage::of(vec![
            one_run("front", Holding::Zlib, front),
            one_run("back", Holding::Zlib, back),
        ])
    };
    let cut_body = [&[b' '; SECTOR - 4][..], &first].concat();
    let mut volume_across = [&cut_body[..], &[0; 4 * SECTOR + 4]].concat();
    volume_across.truncate(8 * SECTOR);
    volume_across[2 * SECTOR + 40..2 * SECTOR + 44].copy_from_slice(&4096u32.to_be_bytes());
    volume_across[2 * SECTOR..2 * SECTOR + 4].copy_from_slice(b"H+\0\x04");
    let far_apart = {
        let zeros = [0; 4 * SECTOR];
        let mut sum = flate2::Crc::new();
        sum.update(&zeros);
        let near = one_run("near", Holding::Stored, &zeros).summing_to(sum.sum());
        let mut far = near.clone().followed_by(Holding::Comment, 0, gzip.clone());
        far.first_sector = Some(1 << 31);
        DiskImage::of(vec![near, far])
    };
    for (case, image) in [
        ("beside partitions a tebibyte apart", far_apart),
        (
            "LZFSE",
            DiskImage::of(vec![one_run("first", Holding::Lzfse, &first)]),
        ),
        ("LZMA", DiskImage::of(vec![across_a_gap])),
        (
            "LZMA of two streams",
            DiskImage::of(vec![two_streams_in_a_block]),
        ),
        (
            "after the end",
            DiskImage::of(vec![broken, one_run("first", Holding::Zlib, &first)]),
        ),
        ("a licence", with_a_licence),
        ("a volume across two partitions", across(&volume_across)),
        ("behind a block's data", behind_a_block),
        ("behind the list", behind_the_list),
        ("a resource fork", only_a_resource_fork),
        (
            "a gzip file",
            DiskImage::of(vec![ordinary, one_run("gzip", Holding::Stored, &gzip)]),
        ),
    ] {
        let written = apple_disk_image(&image).bytes;
        let compared = objects(&directory, &compiled.image, &written, &[]);
        assert!(
            compared.iter().all(|object| detections(object).is_empty()),
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            scanned(&directory, &compiled.image, &written).detections,
            ["Test.First.UNOFFICIAL"],
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn a_dmg_holding_content_debar_cannot_read_is_incomplete_naming_it() {
    const REQUIREMENT: &str = "A DMG Holding Content Debar Cannot Read Is Incomplete, Naming It";
    let (directory, compiled) = databases("dmg-named");
    let free = vec![b'.'; 30 * SECTOR];
    let ordinary = one_run("ordinary", Holding::Zlib, &free);
    let whole = DiskImage::of(vec![ordinary.clone()]);
    let first_in_lzma = DiskImage::of(vec![
        one_run("first", Holding::Lzma, &free),
        ordinary.clone(),
    ]);
    for image in [&whole, &first_in_lzma] {
        let clean = scanned(&directory, &compiled.image, &apple_disk_image(image).bytes);
        assert_eq!(clean.verdict, "clean", "{REQUIREMENT}: {:?}", clean.named);
    }

    let mut sum = flate2::Crc::new();
    sum.update(&free);
    for (left_over, verdict) in [
        (text_of("nothing", 1), "clean"),
        (gzip(&text_of(FIRST, 1)), "detected"),
    ] {
        let beside_a_block = ordinary
            .clone()
            .followed_by(Holding::Comment, 0, left_over)
            .summing_to(sum.sum());
        let written = apple_disk_image(&DiskImage::of(vec![beside_a_block])).bytes;
        let seen = scanned(&directory, &compiled.image, &written);
        assert_eq!(seen.verdict, verdict, "{REQUIREMENT}: {:?}", seen.named);
        assert_eq!(seen.named, Vec::<String>::new(), "{REQUIREMENT}");
    }

    let unknown = Partition::named("unknown")
        .followed_by(Holding::Other(0x8000_0009), 1, text_of("unknown", 1))
        .terminated();
    let mut volume = text_of("volume", 9);
    volume[1024..1028].copy_from_slice(b"H+\0\x04");
    let volume = one_run("volume", Holding::Lzfse, &volume);
    let mut overlapping = ordinary.clone();
    overlapping.runs.insert(1, overlapping.runs[0].clone());
    let mut longer = ordinary.clone();
    longer.runs[0].sectors = 20;
    let segment = DiskImage {
        segments: 3,
        ..whole.clone()
    };
    let segment_without_a_list = DiskImage {
        without_a_property_list: true,
        ..segment.clone()
    };
    let unlisted = DiskImage {
        before_the_first_run: text_of("in no block", 1),
        ..whole.clone()
    };
    let mut xz_then_what_no_block_names =
        compressed_xz_file(&text_of("nothing", 3), Check::Crc32).unwrap();
    xz_then_what_no_block_names.extend_from_slice(&text_of("in no block", 1));
    let xz_first_and_unlisted = DiskImage {
        before_the_first_run: xz_then_what_no_block_names,
        ..whole.clone()
    };
    for (image, named) in [
        (
            DiskImage::of(vec![ordinary, unknown]),
            "undecoded-compression",
        ),
        (DiskImage::of(vec![overlapping]), "damaged-structure"),
        (DiskImage::of(vec![longer]), "damaged-structure"),
        (DiskImage::of(vec![volume]), "hfs-plus-partition"),
        (segment, "missing-volume"),
        (segment_without_a_list, "missing-volume"),
        (unlisted, "bytes-in-use"),
        (xz_first_and_unlisted, "bytes-in-use"),
    ] {
        let seen = scanned(&directory, &compiled.image, &apple_disk_image(&image).bytes);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}");
        assert!(
            seen.named.contains(&named.to_owned()),
            "{REQUIREMENT}: {named} not among {:?}",
            seen.named
        );
    }

    let mark_and_no_trailer = [&[b'.'; SECTOR][..], b"koly", &[b'.'; SECTOR - 4]].concat();
    let seen = scanned(&directory, &compiled.image, &mark_and_no_trailer);
    assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}");
    let names = |named: &str| seen.named.contains(&named.to_owned());
    assert!(
        names("damaged-structure") && !names("missing-volume"),
        "{REQUIREMENT}: {:?}",
        seen.named
    );
}

#[test]
fn a_dmg_whose_first_bytes_are_an_xz_stream_is_damaged_unless_the_databases_know_a_dmg() {
    const REQUIREMENT: &str = "A DMG Holding Content Debar Cannot Read Is Incomplete, Naming It";
    let first = one_run("first", Holding::Lzma, &text_of("nothing", 3));
    let image = apple_disk_image(&DiskImage::of(vec![first])).bytes;
    let directory = scratch_directory("dmg-behind-xz").unwrap();
    let verdict_with = |types: &str, name: &str| {
        let databases = directory.join(name);
        std::fs::create_dir(&databases).unwrap();
        write_file(&databases.join("types.ftm"), types.as_bytes()).unwrap();
        write_file(&databases.join("local.ndb"), BODIES.as_bytes()).unwrap();
        let compiled = compile(&databases, &directory, name).unwrap();
        let seen = scanned(&directory, &compiled.image, &image);
        (seen.verdict, seen.named)
    };
    let without_the_mark: String = FILE_TYPES
        .lines()
        .filter(|line| !line.contains("CL_TYPE_DMG"))
        .flat_map(|line| [line, "\n"])
        .collect();

    assert_eq!(
        verdict_with(FILE_TYPES, "known"),
        ("clean".to_owned(), Vec::new()),
        "{REQUIREMENT}"
    );
    assert_eq!(
        verdict_with(&without_the_mark, "unknown"),
        (
            "incomplete".to_owned(),
            vec!["damaged-structure".to_owned()]
        ),
        "{REQUIREMENT}"
    );
}

fn hfs_plus_volume() -> Vec<u8> {
    let mut volume = vec![0; 32 * SECTOR];
    volume[1024..1028].copy_from_slice(b"H+\0\x04");
    volume[1064..1068].copy_from_slice(&4096u32.to_be_bytes());
    volume[1068..1072].copy_from_slice(&4u32.to_be_bytes());
    volume[8 * SECTOR..8 * SECTOR + 9].copy_from_slice(b"some file");
    volume
}

fn wrapped(mark: [u8; 2]) -> Vec<u8> {
    let volume = hfs_plus_volume();
    let mut wrapper = vec![0; 16 * SECTOR];
    wrapper[1024..1026].copy_from_slice(&mark);
    wrapper[1024 + 124..1024 + 126].copy_from_slice(b"H+");
    [wrapper, volume].concat()
}

#[test]
fn a_partition_debar_does_not_recognise_makes_a_dmg_incomplete() {
    const REQUIREMENT: &str = "A Partition Of A DMG Debar Does Not Recognise Is Named";
    let (directory, compiled) = databases("dmg-partition-none-recognises");
    let noise = text_of("noise", 9);
    let swapped: Vec<u8> = hfs_plus_volume()
        .as_chunks::<2>()
        .0
        .iter()
        .flat_map(|[first, second]| [*second, *first])
        .collect();
    let mut as_an_archive = swapped.clone();
    as_an_archive.extend(zip_archive(&[Member::stored("a", b"a")]));
    as_an_archive.resize(as_an_archive.len().next_multiple_of(SECTOR), 0);
    let whole: Vec<(&str, Vec<u8>)> = vec![
        (
            "behind a sector",
            [vec![0; SECTOR], hfs_plus_volume()].concat(),
        ),
        (
            "behind 4,096 zeros",
            [vec![0; 4096], hfs_plus_volume()].concat(),
        ),
        ("behind noise", [noise, hfs_plus_volume()].concat()),
        ("in a wrapper without its mark", wrapped([0, 0])),
        ("in a wrapper with its mark swapped", wrapped(*b"DB")),
        ("with its bytes swapped", swapped),
        ("beside an archive", as_an_archive),
    ];
    let mut images: Vec<(&str, DiskImage)> = Vec::new();
    for (case, partition) in &whole {
        for holding in [Holding::Zlib, Holding::Lzma] {
            images.push((
                case,
                DiskImage::of(vec![one_run("disk", holding, partition)]),
            ));
        }
    }
    let behind_a_sector = &whole[0].1;
    let in_small_pieces = behind_a_sector
        .chunks(2 * SECTOR)
        .map(|piece| one_run("piece", Holding::Zlib, piece))
        .collect();
    images.push(("across small partitions", DiskImage::of(in_small_pieces)));
    for (case, image) in images {
        let seen = scanned(&directory, &compiled.image, &apple_disk_image(&image).bytes);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert!(
            seen.named.contains(&"partition".to_owned()),
            "{REQUIREMENT}: {case}: {:?}",
            seen.named
        );
    }

    let mut map = vec![0; 63 * SECTOR];
    map[..4].copy_from_slice(b"PM\0\0");
    map[SECTOR..SECTOR + 4].copy_from_slice(b"PM\0\0");
    for (case, partition) in [
        ("free space", vec![0; 9 * SECTOR]),
        ("free space of another byte", vec![0xf6; 9 * SECTOR]),
        ("an Apple partition map", map),
        ("three sectors", text_of("short", 3)),
    ] {
        let image = DiskImage::of(vec![one_run(case, Holding::Zlib, &partition)]);
        let seen = scanned(&directory, &compiled.image, &apple_disk_image(&image).bytes);
        assert_eq!(
            seen.verdict, "clean",
            "{REQUIREMENT}: {case}: {:?}",
            seen.named
        );
    }
}
