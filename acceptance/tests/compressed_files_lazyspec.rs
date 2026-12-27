#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

#[path = "builders/lzma_symbols.rs"]
#[allow(dead_code)]
mod lzma_symbols;
#[path = "builders/randomised_bzip2.rs"]
#[allow(dead_code)]
mod randomised_bzip2;

use acceptance::produced_bytes::BYTES_NO_TEXT_HOLDS;
use acceptance::xz_files::{
    Check, lzma2_block_with_filter_properties, stored_block, stored_block_with_dictionary,
    stored_block_with_filters, xz_file, xz_stream,
};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex, release_binaries,
    run, scratch_directory, write_file,
};
use flate2::Compression;
use flate2::write::GzEncoder;
use lzma_rust2::FilterConfig;
use lzma_rust2::filter::StreamFilter;
use lzma_symbols::{LARGEST_LZMA2_CHUNK, Lzma2Chunks, lcg};
use randomised_bzip2::{
    BYTES_OF_RANDOMISED_AND_ORDINARY_BLOCKS, RANDOMISED_AND_ORDINARY_BLOCKS,
    SHA256_OF_RANDOMISED_AND_ORDINARY_BLOCKS,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:1f8b:GZip:CL_TYPE_ANY:CL_TYPE_GZ
0:0:425a68:BZip:CL_TYPE_ANY:CL_TYPE_BZ
0:0:fd377a585a00:XZ:CL_TYPE_ANY:CL_TYPE_XZ
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
Test.FarReference:0:*:585a2d4641522d5245464552454e43452d454e44
";
const BZIP2_TEXT: &[u8] = b"plain text of a bzip2 file .... MEMBERBODY ....\n";
const BZIP2_STREAM: &str = "425a6839314159265359e242556e000016df80401040011000160290203325c45020002229e2834699ea9ea1fa9a141a346832034745add85e87ea269d21110c2376687fd56a5c09b6136532e6722ee48a70a121c484aadc";
const SECOND_BZIP2_STREAM: &str = "425a68393141592653595be223a2000012d78040104001162194602e039c0020003141a3468320342234007a803430974d1e5a4a790022d31416b9df45bea7113dec3fe2ee48a70a120b7c447440";
const HARMLESS_BZIP2_STREAM: &str = "425a68393141592653590da23b5900004fd98000104000100033e5de502000705309a680d3102aaa67a29e53329ed49ea7d2c54a9a2e48d1a2093b24d1520c142e5ca0920e8c99367b305878418382c5093b3f1054e8d9c8e4c9e1b3f8bb9229c284806d11dac8";
const XZ_DAMAGED_WITHIN_ITS_BLOCK: &str = "fd377a585a0000016922de360200210116000000742fe5a3e0015900eb5d00381b084782b29cfe384729f930e79d22123b07985bedd2ee0106c54252870398580860279a882586952205d1285d6f83c378addf0503cfb3f59314fc49356b6d13906f318c06b828a1ea7d8cbcecdd299e75fbaa6f10e7c2ec3d09cf7303abade77d53c625d4d0c32e002516edbff0ec5f1173086a44a6d182a990e912e4471bec328a8619433be4ae90178ea80fc965595052ec94a105cd5bd9c0474b37d7b30a6f9e0571ccc2e972ea9583cbd632269798d01c1a09f3452c32ccdd52ffa65e341bf69ae9a0c28607e541a71f566dc4b4afa35d378fa528173b9d7ff95180bb783aa129660b53156c221e0000e86f70cd00018302da020000586cdc6b3e300d8b020000000001595a";
const EMPTY_BZIP2_STREAM: &str = "425a683917724538509000000000";
const TWO_BLOCK_STREAM: &str = "425a683131415926535928e7cfbc0061a30400300020003080291942505aa1282e6282b24ca6b3ff35926800272dbf008020800220006c052040664b88a04000a8a69a0006834d0455340d0c8d34342f2e9710a711b7711d4b4d05015094c050150a5615176a2c6687a01631224c794e0a209a7c5dc914e14242b9555930";
const FIRST_BLOCK_CHECK_AT: usize = 10;
const PIECE: usize = 8192;
const XZ_LZMA2_CRC64: &str = "fd377a585a000004e6d6b44604c08901990c21011c00000000000000b037d92be0061800815d00361a4a1f08a026034d069df003dcda668c2e6d39bd165bd53d7c0126139518a1deeb275c81d3956472c3033b82d4cbe478f75189a4626ef1274856e35362e50529232d47e0ac14c14bef4a48e428660cee68d55fb439e079c55919ae0642b56624a052301677a22a63366871ab1ed1291049185f7d763930321b1c8b6eba9fa000000000001670c88902e306d40001a501990c00007a2ab67eb1c467fb020000000004595a";
const XZ_FILTERED_BRANCHES: [(&str, &str); 8] = [
    (
        "x86",
        "fd377a585a000004e6d6b44604c15880080400210116000000000000b69dce5ae003ff00505d0074053c198dffc261c1f4db07f81ff5041a6351724054f592600cbda429a7f753d9b3d2708f26a01377887a8270b1ed950167ad28eb85f0997de96edd061ca275db10ad8f1b9fd3b8cba19fdc411fbd5c00ec995f1f0e90306b00017480080000007703b427b1c467fb020000000004595a",
    ),
    (
        "powerpc",
        "fd377a585a000004e6d6b44604c1578008050021011600000000000080f6d4cde003ff004f5d007403fc199d06216d779d4e11a30d5649a40fa670937d601e28102509ea15c43db3c5f276ca3d56f93002e1246565e509e3cadfa07e1606edbec4a380044939640b0f628251af122c6e0e80cc41ed000000ec995f1f0e90306b0001738008000000cf33b13ab1c467fb020000000004595a",
    ),
    (
        "ia64",
        "fd377a585a000004e6d6b44604c1358008060021011600000000000005db8539e003ff002d5d007403fc199d06216d779bac5b37372e3d854e6342ef314b9e03d5c1b9108cd9fd1e29ce4b30dd615c7a75b32d0000000000ec995f1f0e90306b0001518008000000f297d570b1c467fb020000000004595a",
    ),
    (
        "arm",
        "fd377a585a000004e6d6b44604c1568008070021011600000000000037aeb708e003ff004e5d007403fc198e3dc261c1f4db07f81ff5041a6351724054f592600cbda429a7f753d9b3d58f0b7e866ff8e7df1fe44f23120a13036f4984d7779727a28c079f50cb09d372a93bc03dfecea7ce4f6a00000000ec995f1f0e90306b00017280080000006ae0edf1b1c467fb020000000004595a",
    ),
    (
        "armthumb",
        "fd377a585a000004e6d6b44604c15680080800210116000000000000f15a4f9be003ff004e5d007403fc199d06216d779bac5b37372df08f705966bd453dab24d504f56f113cbfe10f69679ea93fd73aea094df501b2c7097df8fe0e6b2ca757dcb8ee816ae58a56d29cb97ab48ae4258360d64440000000ec995f1f0e90306b00017280080000006ae0edf1b1c467fb020000000004595a",
    ),
    (
        "sparc",
        "fd377a585a000004e6d6b44604c156800809002101160000000000003185c15ae003ff004e5d007403fc199d06216d779bac5aecbe46c0a56ff8fe768f15fa56d49d1d0ad473a5d5d6d86b7aa45f503cec71526ee1c4ce64bb2c22fa2341cc39ca6ffb2fceaf0958bc48b9c7d57b12ef094fda0b00000000ec995f1f0e90306b00017280080000006ae0edf1b1c467fb020000000004595a",
    ),
    (
        "delta",
        "fd377a585a000004e6d6b44604c14080080301032101160000000000e44a5bebe003ff00385d007403fc1757b445e90e9703c750c374d6c5a50970e2480a030870193b3c29bf267e731d745fec1e79505cc015d07a2c63d3e3bace2b71920000ec995f1f0e90306b00015c80080000002c844bccb1c467fb020000000004595a",
    ),
    (
        "delta then x86",
        "fd377a585a000004e6d6b44605c240800803010304002101160000000000000063c56ecbe003ff00385d007403fc1757b445e90e9703c750c374d6c5a50970e2480a030870193b3c29bf267e731d745fec1e79505cc015d07a2c63d3e3bace2b71920000ec995f1f0e90306b0001608008000000fa43f3bfb1c467fb020000000004595a",
    ),
];
const XZ_STREAM_PADDING: [u8; 4] = [0; 4];
const XZ_INPUT_PIECE: usize = 262_144;
const XZ_FOOTER_BYTES: usize = 12;
const XZ_INDEX_OF_ONE_BLOCK_BYTES: usize = 12;
const XZ_STREAM_AND_BLOCK_HEADER_BYTES: usize = 24;
const XZ_STORED_CHUNK: usize = 65_536;
const XZ_TWO_GIB_DICTIONARY: u8 = 38;
const XZ_ARM64_FILTER: u8 = 0x0a;
const XZ_BRANCH_MOTIF: &str =
    "e810000000000000100000eb480000014000000100f000f800000000000000004d454d424552424f44590a0a";
const XZ_MOTIF_LENGTH: usize = 64;
const XZ_MOTIF_REPEATS: usize = 16;
const MAX_FILE_SIZE: &str = "Heuristics.Limits.Exceeded.MaxFileSize";
const FAR_REFERENCE_MARK: &[u8] = b"XZ-FAR-REFERENCE";
const FAR_REFERENCE_END: &[u8] = b"-END";
const REFERRED_TO_BYTES: usize = 1024 * 1024;
const BETWEEN_THE_REFERENCE_AND_WHAT_IT_REFERS_TO: usize = 64 * 1024 * 1024 + 4096;
const REFERENCE_LENGTH: usize = 200;
const LONGEST_MATCH: usize = 273;
const XZ_128_MIB_DICTIONARY: u8 = 30;
const PLANTED_BRANCHES_BYTES: usize = 16;
const PLANTED_BRANCHES_BEFORE_THE_MARK: usize = 64;

struct PreFilter {
    id: u8,
    decoding: fn(u32) -> FilterConfig,
    argument: u32,
    properties: Vec<u8>,
    planted: [u8; PLANTED_BRANCHES_BYTES],
}

const fn four_words(word: [u8; 4]) -> [u8; PLANTED_BRANCHES_BYTES] {
    let [a, b, c, d] = word;
    [a, b, c, d, a, b, c, d, a, b, c, d, a, b, c, d]
}

fn ia64_bundle_branching_in_its_last_slot() -> [u8; PLANTED_BRANCHES_BYTES] {
    let last_slot_at = 5 + 2 * 41;
    let bundle: u128 =
        0x10 | (0x05u128 << (last_slot_at + 37)) | (0x1_2345u128 << (last_slot_at + 13));
    bundle.to_le_bytes()
}

const ARM_START_OFFSET: u32 = 0x1000;
const DELTA_DISTANCE: u32 = 4;
const X86_START_OFFSET: u32 = 0x400;

fn pre_filters() -> Vec<PreFilter> {
    let branch = |id, decoding, planted| PreFilter {
        id,
        decoding,
        argument: 0,
        properties: Vec::new(),
        planted,
    };
    vec![
        PreFilter {
            id: 0x04,
            decoding: FilterConfig::new_bcj_x86,
            argument: X86_START_OFFSET,
            properties: X86_START_OFFSET.to_le_bytes().to_vec(),
            planted: [
                0xE8, 0x12, 0x34, 0x56, 0x00, 0x90, 0xE9, 0x78, 0x9A, 0x0B, 0xFF, 0x90, 0x90, 0x90,
                0x90, 0x90,
            ],
        },
        branch(
            0x08,
            FilterConfig::new_bcj_arm_thumb,
            four_words([0x12, 0xF1, 0x34, 0xFA]),
        ),
        branch(
            0x05,
            FilterConfig::new_bcj_ppc,
            four_words([0x48, 0x12, 0x34, 0x55]),
        ),
        branch(
            0x06,
            FilterConfig::new_bcj_ia64,
            ia64_bundle_branching_in_its_last_slot(),
        ),
        PreFilter {
            id: 0x07,
            decoding: FilterConfig::new_bcj_arm,
            argument: ARM_START_OFFSET,
            properties: ARM_START_OFFSET.to_le_bytes().to_vec(),
            planted: four_words([0x12, 0x34, 0x56, 0xEB]),
        },
        branch(
            0x09,
            FilterConfig::new_bcj_sparc,
            four_words([0x40, 0x12, 0x34, 0x56]),
        ),
        PreFilter {
            id: 0x03,
            decoding: FilterConfig::new_delta,
            argument: DELTA_DISTANCE,
            properties: vec![u8::try_from(DELTA_DISTANCE - 1).unwrap()],
            planted: four_words([0x11, 0x22, 0x33, 0x44]),
        },
    ]
}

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

fn gzip(contents: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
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

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn the_child(found: &[Value]) -> &Value {
    let children: Vec<&Value> = found
        .iter()
        .filter(|object| object["parent"] == found[0]["id"])
        .collect();
    assert_eq!(children.len(), 1, "one child in {found:?}");
    children[0]
}

fn branches() -> Vec<u8> {
    let mut motif = hex(XZ_BRANCH_MOTIF);
    motif.resize(XZ_MOTIF_LENGTH, 0);
    motif.repeat(XZ_MOTIF_REPEATS)
}

fn xz_text() -> Vec<u8> {
    text_holding(b"MEMBERBODY", "an xz file", 40)
}

fn two_blocks() -> Vec<u8> {
    let mut contents = b"AB".repeat(60_000);
    contents.extend_from_slice(BZIP2_TEXT);
    contents
}

#[test]
fn a_gzip_files_content_is_scanned_as_one_object() {
    const REQUIREMENT: &str = "A Gzip File's Content Is Scanned As One Object";
    let (directory, compiled) = databases("gzip-content");
    let first = text_holding(b"nothing", "the first member", 50);
    let second = text_holding(b"MEMBERBODY", "the second member", 50);
    let file = [gzip(&first), gzip(&second)].concat();

    let found = objects(&directory, &compiled.image, &file, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_GZ", "{REQUIREMENT}");
    let content = the_child(&found);
    assert_eq!(
        content["sha256"],
        sha256(&[first, second].concat()),
        "{REQUIREMENT}"
    );
    assert_eq!(content["depth"], 1, "{REQUIREMENT}");
    assert_eq!(content["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(
        detections(content),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
}

#[test]
fn a_damaged_gzip_file_is_scanned_as_what_it_decodes_to_before_the_damage() {
    const REQUIREMENT: &str =
        "A Damaged Gzip File Is Scanned As What It Decodes To Before The Damage";
    let (directory, compiled) = databases("gzip-damaged");
    let first = text_holding(b"MEMBERBODY", "a member whose check value is wrong", 50);
    let mut wrong_check = gzip(&first);
    let check_at = wrong_check.len() - 8;
    wrong_check[check_at] ^= 0xff;
    let after = gzip(&text_holding(
        b"INNERBODYTEXT",
        "a member never reached",
        50,
    ));
    let long = text_holding(b"MEMBERBODY", "a long member", 20_000);
    let whole = gzip(&long);
    let cut_short = &whole[..whole.len() / 2];
    let mut reserved_flag = gzip(&first);
    reserved_flag[3] = 0x20;

    let checked = objects(
        &directory,
        &compiled.image,
        &[wrong_check, after].concat(),
        &[],
    );
    let cut = objects(&directory, &compiled.image, cut_short, &[]);
    let unreadable = objects(&directory, &compiled.image, &reserved_flag, &[]);

    assert_eq!(
        the_child(&checked)["sha256"],
        sha256(&first),
        "{REQUIREMENT}"
    );
    let partial = the_child(&cut);
    let length = usize::try_from(partial["size"].as_u64().unwrap()).unwrap();
    assert!(length > 0 && length < long.len(), "{REQUIREMENT}: {length}");
    assert_eq!(partial["sha256"], sha256(&long[..length]), "{REQUIREMENT}");
    assert_eq!(unreadable.len(), 1, "{REQUIREMENT}: {unreadable:?}");
}

#[test]
fn a_bzip2_files_content_is_scanned_as_one_object() {
    const REQUIREMENT: &str = "A Bzip2 File's Content Is Scanned As One Object";
    let (directory, compiled) = databases("bzip2-content");
    let file = [hex(BZIP2_STREAM), hex(SECOND_BZIP2_STREAM)].concat();

    let found = objects(&directory, &compiled.image, &file, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_BZ", "{REQUIREMENT}");
    let content = the_child(&found);
    assert_eq!(content["sha256"], sha256(BZIP2_TEXT), "{REQUIREMENT}");
    assert_eq!(content["depth"], 1, "{REQUIREMENT}");
    assert_eq!(
        detections(content),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let whole = objects(&directory, &compiled.image, &hex(TWO_BLOCK_STREAM), &[]);
    assert_eq!(
        the_child(&whole)["sha256"],
        sha256(&two_blocks()),
        "{REQUIREMENT}"
    );

    let randomised = hex(RANDOMISED_AND_ORDINARY_BLOCKS);
    let found = objects(&directory, &compiled.image, &randomised, &[]);
    let content = the_child(&found);
    assert_eq!(
        content["size"], BYTES_OF_RANDOMISED_AND_ORDINARY_BLOCKS,
        "{REQUIREMENT}: randomised"
    );
    assert_eq!(
        content["sha256"], SHA256_OF_RANDOMISED_AND_ORDINARY_BLOCKS,
        "{REQUIREMENT}: randomised"
    );
    let mut names = detections(content);
    names.dedup();
    assert_eq!(
        names,
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}: randomised"
    );
    let record = scanned_natively(&directory, &compiled.image, &randomised);
    assert!(!names_damage(&record), "{REQUIREMENT}: {record}");
}

#[test]
fn a_damaged_bzip2_file_is_scanned_as_the_whole_8192_byte_pieces_decoded_before_the_damage() {
    const REQUIREMENT: &str =
        "A Damaged Bzip2 File Is Scanned As The Whole 8,192-Byte Pieces Decoded Before The Damage";
    let (directory, compiled) = databases("bzip2-damaged");
    let stream = hex(TWO_BLOCK_STREAM);
    let mut wrong_check = stream.clone();
    wrong_check[FIRST_BLOCK_CHECK_AT] ^= 0xff;
    let cut_short = &stream[..stream.len() - 12];
    let contents = two_blocks();
    let first_pieces = 12 * PIECE;

    let checked = objects(&directory, &compiled.image, &wrong_check, &[]);
    let cut = objects(&directory, &compiled.image, cut_short, &[]);

    for (found, case) in [(&checked, "a wrong check value"), (&cut, "cut short")] {
        let content = the_child(found);
        assert_eq!(content["size"], first_pieces, "{REQUIREMENT}: {case}");
        assert_eq!(
            content["sha256"],
            sha256(&contents[..first_pieces]),
            "{REQUIREMENT}: {case}"
        );
    }
}

#[test]
fn a_compressed_file_whose_content_is_over_a_size_limit_has_its_content_skipped() {
    const REQUIREMENT: &str =
        "A Compressed File Whose Content Is Over A Size Limit Has Its Content Skipped";
    let (directory, compiled) = databases("compressed-over-limit");
    let large = gzip(&text_holding(b"MEMBERBODY", "a large member", 2_000));
    let small = gzip(&text_holding(b"MEMBERBODY", "a small member", 20));
    let limited = ["--max-file-size", "20000", "--alert-exceeds-max"];

    let over = objects(&directory, &compiled.image, &large, &limited);
    let within = objects(&directory, &compiled.image, &small, &limited);
    let bzip2_over = objects(
        &directory,
        &compiled.image,
        &hex(TWO_BLOCK_STREAM),
        &["--max-scan-size", "50000"],
    );

    assert_eq!(over.len(), 1, "{REQUIREMENT}: {over:?}");
    assert_eq!(detections(&over[0]), [MAX_FILE_SIZE], "{REQUIREMENT}");
    assert_eq!(
        detections(the_child(&within)),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let xz_over = objects(
        &directory,
        &compiled.image,
        &xz_file(
            &text_holding(b"MEMBERBODY", "a large xz", 2_000),
            Check::Crc32,
        ),
        &limited,
    );
    assert_eq!(bzip2_over.len(), 1, "{REQUIREMENT}: {bzip2_over:?}");
    assert_eq!(xz_over.len(), 1, "{REQUIREMENT}: {xz_over:?}");
    assert_eq!(detections(&xz_over[0]), [MAX_FILE_SIZE], "{REQUIREMENT}");
}

#[test]
fn an_xz_files_content_is_scanned_as_one_object() {
    const REQUIREMENT: &str = "An Xz File's Content Is Scanned As One Object";
    let (directory, compiled) = databases("xz-content");
    let second = text_holding(b"nothing", "the second stream", 30);
    let third = text_holding(b"nothing", "the third stream", 30);
    let file = [
        hex(XZ_LZMA2_CRC64),
        XZ_STREAM_PADDING.to_vec(),
        xz_file(&second, Check::Sha256),
        xz_stream(
            &[
                stored_block(&third, Check::Crc32),
                stored_block(&second, Check::Crc32),
            ],
            Check::Crc32,
        ),
    ]
    .concat();
    let mut at_a_piece = xz_file(&second, Check::Crc32);
    at_a_piece.resize(XZ_INPUT_PIECE, 0);
    at_a_piece.extend_from_slice(&hex(XZ_LZMA2_CRC64));

    let found = objects(&directory, &compiled.image, &file, &[]);
    let not_reached = objects(&directory, &compiled.image, &at_a_piece, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_XZ", "{REQUIREMENT}");
    let content = the_child(&found);
    assert_eq!(
        content["sha256"],
        sha256(&[xz_text(), second.clone(), third, second.clone()].concat()),
        "{REQUIREMENT}"
    );
    assert_eq!(content["depth"], 1, "{REQUIREMENT}");
    assert_eq!(content["type"], "CL_TYPE_TEXT_ASCII", "{REQUIREMENT}");
    assert_eq!(
        detections(content),
        ["Test.Member.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    for (filters, file) in XZ_FILTERED_BRANCHES {
        let filtered = objects(&directory, &compiled.image, &hex(file), &[]);
        let content = the_child(&filtered);
        assert_eq!(
            content["sha256"],
            sha256(&branches()),
            "{REQUIREMENT}: {filters}"
        );
        assert_eq!(
            detections(content),
            ["Test.Member.UNOFFICIAL", "Test.Member.UNOFFICIAL"],
            "{REQUIREMENT}: {filters}"
        );
    }
    let first_only = the_child(&not_reached);
    assert_eq!(
        first_only["sha256"],
        sha256(&second),
        "{REQUIREMENT}: the first stream, at offset 0, is decoded; a later one at a piece boundary is not part of the same object"
    );
    assert!(detections(first_only).is_empty(), "{REQUIREMENT}");
}

fn scanned_natively(directory: &Path, image: &Path, contents: &[u8]) -> Value {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let output = Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .args(["scan", "--image"])
        .arg(image)
        .arg(&input)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(text.lines().next().unwrap()).unwrap()
}

fn names_damage(record: &Value) -> bool {
    record["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["limit"] == "damaged-structure")
}

#[test]
fn every_later_stream_of_a_bzip2_or_xz_file_is_scanned_as_extra_content() {
    const REQUIREMENT: &str =
        "Every Later Stream Of A Bzip2 Or Xz File Is Scanned As Extra Content";
    let (directory, compiled) = databases("later-streams");
    let harmless = text_holding(b"nothing", "the first stream", 30);
    let bzip2_first = hex(HARMLESS_BZIP2_STREAM);
    let bzip2_second = hex(BZIP2_STREAM);
    let mut xz_first = xz_file(&harmless, Check::Crc32);
    xz_first.resize(XZ_INPUT_PIECE, 0);
    let xz_second = hex(XZ_LZMA2_CRC64);
    let zeros = vec![0; 3 * XZ_INPUT_PIECE];

    for (case, first, between, second) in [
        ("bzip2", &bzip2_first, &[][..], &bzip2_second),
        (
            "bzip2 after a zero",
            &bzip2_first,
            &zeros[..1],
            &bzip2_second,
        ),
        (
            "bzip2 after many zeros",
            &bzip2_first,
            &zeros,
            &bzip2_second,
        ),
        ("xz at a piece", &xz_first, &[][..], &xz_second),
        ("xz after many zeros", &xz_first, &zeros, &xz_second),
    ] {
        let file = [first.as_slice(), between, second].concat();
        let record = scanned_natively(&directory, &compiled.image, &file);
        assert_eq!(
            record["verdict"], "detected",
            "{REQUIREMENT}: {case}: {record}"
        );
        assert!(!names_damage(&record), "{REQUIREMENT}: {case}: {record}");

        let reference = objects(&directory, &compiled.image, &file, &[]);
        let first_only = the_child(&reference);
        assert!(
            detections(first_only).is_empty(),
            "{REQUIREMENT}: {case}: {first_only}"
        );

        let all = objects(
            &directory,
            &compiled.image,
            &file,
            &["--unproved-extra-content"],
        );
        let children: Vec<&Value> = all
            .iter()
            .filter(|object| object["parent"] == all[0]["id"])
            .collect();
        assert_eq!(children.len(), 2, "{REQUIREMENT}: {case}: {all:?}");
        assert_eq!(
            children[0]["sha256"], first_only["sha256"],
            "{REQUIREMENT}: {case}"
        );
        assert!(
            children[1]["size"].as_u64() > first_only["size"].as_u64(),
            "{REQUIREMENT}: {case}"
        );
        assert_eq!(
            detections(children[1]),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT}: {case}"
        );

        let cut = &file[..file.len() - 12];
        let damaged = scanned_natively(&directory, &compiled.image, cut);
        assert!(
            names_damage(&damaged),
            "{REQUIREMENT}: {case}, cut: {damaged}"
        );
    }

    let damaged = [xz_first.as_slice(), &hex(XZ_DAMAGED_WITHIN_ITS_BLOCK)].concat();
    let record = scanned_natively(&directory, &compiled.image, &damaged);
    assert_eq!(record["verdict"], "detected", "{REQUIREMENT}: {record}");
    assert!(names_damage(&record), "{REQUIREMENT}: {record}");

    let empty = [bzip2_first.as_slice(), &hex(EMPTY_BZIP2_STREAM)].concat();
    let nothing_more = objects(
        &directory,
        &compiled.image,
        &empty,
        &["--unproved-extra-content"],
    );
    the_child(&nothing_more);
    let record = scanned_natively(&directory, &compiled.image, &empty);
    assert_eq!(record["verdict"], "clean", "{REQUIREMENT}: {record}");
}

#[test]
fn bytes_behind_the_last_stream_of_a_gzip_bzip2_or_xz_file_are_named() {
    const REQUIREMENT: &str = "Bytes Behind The Last Stream Of A Gzip, Bzip2 Or Xz File Are Named";
    let (directory, compiled) = databases("behind-the-last-stream");
    let harmless = text_holding(b"nothing", "a last stream", 30);
    let bzip2 = hex(HARMLESS_BZIP2_STREAM);
    let mut xz_to_a_piece = xz_file(&harmless, Check::Crc32);
    xz_to_a_piece.resize(XZ_INPUT_PIECE, 0);

    for (case, whole) in [
        ("gzip", gzip(&harmless)),
        ("bzip2", bzip2.clone()),
        ("two bzip2 streams", bzip2.repeat(2)),
        ("xz", xz_file(&harmless, Check::Crc32)),
        ("xz to a piece", xz_to_a_piece),
    ] {
        for zeros in [0, 4, 4_096, XZ_INPUT_PIECE, 3 * XZ_INPUT_PIECE] {
            let padded = [whole.as_slice(), &vec![0; zeros]].concat();
            let ordinary = scanned_natively(&directory, &compiled.image, &padded);
            assert_eq!(
                ordinary["verdict"], "clean",
                "{REQUIREMENT}: {case}, {zeros}: {ordinary}"
            );
            let behind = [padded.as_slice(), b"bytes of no stream"].concat();
            let named = scanned_natively(&directory, &compiled.image, &behind);
            assert_eq!(
                named["verdict"], "incomplete",
                "{REQUIREMENT}: {case}, {zeros}: {named}"
            );
            assert!(
                names_damage(&named),
                "{REQUIREMENT}: {case}, {zeros}: {named}"
            );
        }
    }
}

fn xz_referring_back_beyond_64_mebibytes(filter: Option<&PreFilter>) -> (Vec<u8>, Vec<u8>) {
    let mut chunks = Lzma2Chunks::new();
    let mut referred_to = lcg(REFERRED_TO_BYTES, 7);
    referred_to[..BYTES_NO_TEXT_HOLDS.len()].copy_from_slice(&BYTES_NO_TEXT_HOLDS);
    let mark_at = referred_to.len() - FAR_REFERENCE_MARK.len();
    referred_to[mark_at..].copy_from_slice(FAR_REFERENCE_MARK);
    let planted_at = (mark_at - PLANTED_BRANCHES_BEFORE_THE_MARK) / PLANTED_BRANCHES_BYTES
        * PLANTED_BRANCHES_BYTES;
    let planted = planted_at..planted_at + PLANTED_BRANCHES_BYTES;
    if let Some(filter) = filter {
        referred_to[planted.clone()].copy_from_slice(&filter.planted);
    }
    chunks.stored(&referred_to);
    chunks.symbols.literal(0);
    while chunks.symbols.decoded().len()
        < referred_to.len() + BETWEEN_THE_REFERENCE_AND_WHAT_IT_REFERS_TO
    {
        if chunks.unpacked_in_the_chunk() + LONGEST_MATCH > LARGEST_LZMA2_CHUNK {
            chunks.end_the_chunk();
        }
        chunks.symbols.copied_match(0, LONGEST_MATCH);
    }
    chunks.end_the_chunk();
    let distance = chunks.symbols.decoded().len() - (referred_to.len() - REFERENCE_LENGTH) - 1;
    assert!(distance > 64 * 1024 * 1024);
    chunks.symbols.copied_match(distance, REFERENCE_LENGTH);
    chunks.symbols.literals(FAR_REFERENCE_END);
    let (lzma2, lzma2_output) = chunks.finish();
    let (contents, pre_filters) = match filter {
        None => (lzma2_output, vec![]),
        Some(filter) => {
            let mut contents = lzma2_output.clone();
            let mut decoding = StreamFilter::new(&(filter.decoding)(filter.argument)).unwrap();
            decoding.decode(&mut contents);
            decoding.finish();
            assert_ne!(contents[planted.clone()], lzma2_output[planted]);
            (contents, vec![(filter.id, filter.properties.as_slice())])
        }
    };
    let file = xz_stream(
        &[lzma2_block_with_filter_properties(
            lzma2,
            &contents,
            Check::Crc32,
            XZ_128_MIB_DICTIONARY,
            &pre_filters,
        )],
        Check::Crc32,
    );
    (file, contents)
}

fn matched_content(image: &Path, input: &Path, settings: &[&str]) -> Vec<Value> {
    let output = run(Command::new(&release_binaries().unwrap().debar)
        .env_clear()
        .arg("matched-content")
        .arg("--image")
        .arg(image)
        .args(settings)
        .arg(input))
    .unwrap();
    String::from_utf8_lossy(&output)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn an_xz_block_referring_back_further_than_64_mib_is_decoded_whole() {
    const REQUIREMENT: &str = "An Xz Block Referring Back Further Than 64 MiB Is Decoded Whole";
    let (directory, compiled) = databases("xz-far-reference");
    let unfiltered = [
        &[][..],
        &["--memory.produced-bytes=0B"],
        &["--memory.decoder=1KiB"],
    ];
    let filtered = [&["--memory.produced-bytes=0B", "--memory.decoder=1KiB"][..]];
    let filters = pre_filters();
    let cases = std::iter::once((None, &unfiltered[..]))
        .chain(filters.iter().map(|filter| (Some(filter), &filtered[..])));
    for (filter, settings_tried) in cases {
        let (file, contents) = xz_referring_back_beyond_64_mebibytes(filter);
        let input = directory.join("far-reference.xz");
        write_file(&input, &file).unwrap();
        let filter_id = filter.map(|filter| filter.id);
        for settings in settings_tried {
            far_reference_decoded_whole(
                REQUIREMENT,
                &compiled.image,
                &input,
                &contents,
                settings,
                filter_id,
            );
        }
    }
}

fn detections_of_each_pass_over_the_content(seen: &[Value]) -> Vec<Vec<&str>> {
    let mut passes: Vec<Vec<&str>> = Vec::new();
    for line in seen.iter().filter(|line| line["depth"] == 1) {
        match line["sight"].as_str() {
            Some("matched") => passes.push(Vec::new()),
            Some("alert") => passes
                .last_mut()
                .unwrap()
                .push(line["name"].as_str().unwrap()),
            _ => {}
        }
    }
    passes
}

fn far_reference_decoded_whole(
    requirement: &str,
    image: &Path,
    input: &Path,
    contents: &[u8],
    settings: &[&str],
    filter_id: Option<u8>,
) {
    let settings_and_filter = (settings, filter_id);
    let seen = matched_content(image, input, settings);
    let matched = seen
        .iter()
        .find(|line| line["depth"] == 1 && line["sight"] == "matched");
    assert!(
        matched.is_some(),
        "{requirement}: {settings_and_filter:?} matched no content"
    );
    let matched = matched.unwrap();
    assert_eq!(
        (&matched["length"], &matched["reads"][0]["sha256"]),
        (
            &serde_json::json!(contents.len()),
            &serde_json::json!(sha256(contents))
        ),
        "{requirement}: {settings_and_filter:?}"
    );
    assert!(
        seen.len() >= 2,
        "{requirement}: {settings_and_filter:?} printed no report"
    );
    let (report, ending) = (&seen[seen.len() - 2], &seen[seen.len() - 1]);
    let reported: Vec<&str> = report["reported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let marked = [FAR_REFERENCE_MARK, FAR_REFERENCE_END].concat();
    let expected: Vec<&str> = if contents
        .windows(marked.len())
        .any(|window| window == marked)
    {
        vec!["Test.FarReference.UNOFFICIAL"]
    } else {
        Vec::new()
    };
    let passes = detections_of_each_pass_over_the_content(&seen);
    assert_eq!(
        (&passes, reported, &report["limits"]),
        (
            &vec![expected.clone(); passes.len()],
            expected.repeat(passes.len()),
            &serde_json::json!([])
        ),
        "{requirement}: {settings_and_filter:?}"
    );
    assert_eq!(
        ending["ending"], "complete",
        "{requirement}: {settings_and_filter:?}"
    );
}

#[test]
fn a_damaged_xz_file_is_scanned_only_when_the_damage_follows_a_blocks_end_in_the_same_262144_bytes()
{
    const REQUIREMENT: &str = "A Damaged Xz File Is Scanned Only When The Damage Follows A Block's End In The Same 262,144 Bytes";
    let (directory, compiled) = databases("xz-damaged");
    let whole = hex(XZ_LZMA2_CRC64);
    let text = xz_text();
    let check_at = |file: &[u8]| file.len() - XZ_FOOTER_BYTES - XZ_INDEX_OF_ONE_BLOCK_BYTES - 4;
    let mut wrong_check = xz_file(&text, Check::Crc32);
    let at = check_at(&wrong_check);
    wrong_check[at] ^= 0xff;
    let mut wrong_index = xz_file(&text, Check::Crc32);
    let at = wrong_index.len() - XZ_FOOTER_BYTES - 1;
    wrong_index[at] ^= 0xff;
    let mut wrong_footer = xz_file(&text, Check::Crc32);
    let at = wrong_footer.len() - 1;
    wrong_footer[at] = b'Q';
    let garbage_after = [whole.clone(), b"not another stream".to_vec()].concat();
    let second_block =
        stored_block_with_dictionary(b"MEMBERBODY", Check::Crc32, XZ_TWO_GIB_DICTIONARY);
    let unsupported_second_block = xz_stream(
        &[stored_block(&text, Check::Crc32), second_block],
        Check::Crc32,
    );
    let unpadded = text_holding(b"MEMBERBODY", "a block that needs padding", 40);
    let mut nonzero_padding = xz_file(&unpadded, Check::Crc32);
    let padding = stored_block(&unpadded, Check::Crc32).padding.len();
    assert!(padding > 0);
    let at = check_at(&nonzero_padding) - 1;
    nonzero_padding[at] = 0x01;
    let undecoded_filter = xz_stream(
        &[
            stored_block(&text, Check::Crc32),
            stored_block_with_filters(b"MEMBERBODY", Check::Crc32, 0, &[XZ_ARM64_FILTER]),
        ],
        Check::Crc32,
    );
    let cut_short = whole[..whole.len() / 2].to_vec();
    let mut corrupt_data = whole.clone();
    corrupt_data[60] ^= 0xff;
    let mut bad_stream_header = whole.clone();
    bad_stream_header[7] ^= 0xff;
    let ending_at_a_piece = XZ_INPUT_PIECE - XZ_STREAM_AND_BLOCK_HEADER_BYTES - 4 * 3 - 1;
    let long = text_holding(b"MEMBERBODY", "a long block", 7_000)[..ending_at_a_piece].to_vec();
    assert_eq!(long.len().div_ceil(XZ_STORED_CHUNK), 4);
    let mut check_past_the_piece = xz_file(&long, Check::Crc32);
    let at = check_at(&check_past_the_piece);
    assert_eq!(at, XZ_INPUT_PIECE);
    check_past_the_piece[at] ^= 0xff;

    for (case, file) in [
        ("a wrong check value", wrong_check),
        ("a wrong index", wrong_index),
        ("a wrong footer", wrong_footer),
        ("garbage after the stream", garbage_after),
    ] {
        let found = objects(&directory, &compiled.image, &file, &[]);
        let content = the_child(&found);
        assert_eq!(content["sha256"], sha256(&text), "{REQUIREMENT}: {case}");
        assert_eq!(
            detections(content),
            ["Test.Member.UNOFFICIAL"],
            "{REQUIREMENT}: {case}"
        );
    }
    for (case, file) in [
        (
            "a dictionary over 1 GiB in the second block",
            unsupported_second_block,
        ),
        ("a filter not decoded in the second block", undecoded_filter),
    ] {
        let first_block = objects(&directory, &compiled.image, &file, &[]);
        assert_eq!(
            the_child(&first_block)["sha256"],
            sha256(&text),
            "{REQUIREMENT}: {case}"
        );
    }
    let padded = objects(&directory, &compiled.image, &nonzero_padding, &[]);
    assert_eq!(
        the_child(&padded)["sha256"],
        sha256(&unpadded),
        "{REQUIREMENT}: nonzero block padding"
    );
    for (case, file) in [
        ("cut short", cut_short),
        ("corrupt data", corrupt_data),
        ("a damaged stream header", bad_stream_header),
        (
            "a wrong check past the piece the block ends in",
            check_past_the_piece,
        ),
    ] {
        let found = objects(&directory, &compiled.image, &file, &[]);
        assert_eq!(found.len(), 1, "{REQUIREMENT}: {case}: {found:?}");
        assert_eq!(found[0]["type"], "CL_TYPE_XZ", "{REQUIREMENT}: {case}");
    }
}
