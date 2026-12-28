#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::path::Path;

use acceptance::cabinet::{
    BLOCK_BYTES, Compression, DATA_HEADER_BYTES, FOLDER_INDEX_AT, File, Folder, cabinet,
    cabinet_listing,
};
use acceptance::lzx_compression::{LzxBlocks, LzxSettings, lzx_copying_from_a_loaded_offset};
use acceptance::native_scan::native_scan;
use acceptance::produced_bytes::{seen_by_signatures, seen_by_signatures_with};
use acceptance::quantum_compression::{
    QUANTUM_WINDOW_BITS, QuantumMatches, QuantumStep, quantum_decoded, quantum_frames,
};
use acceptance::{
    CompiledImage, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
0:0:4d53434600000000:MS CAB:CL_TYPE_ANY:CL_TYPE_MSCAB
1:*:4d53434600000000:CAB-SFX:CL_TYPE_ANY:CL_TYPE_CABSFX
0:0:255044462d:PDF document:CL_TYPE_ANY:CL_TYPE_PDF
";
const BODIES: &str = "\
Test.Member:0:*:4d454d424552424f4459
Test.Inner:0:*:494e4e4552424f445954455854
";
const MEMBER: &str = "Test.Member.UNOFFICIAL";
const INNER: &str = "Test.Inner.UNOFFICIAL";
const MAX_FILES: &str = "Heuristics.Limits.Exceeded.MaxFiles";
const LIMIT_ALERT: &str = "Heuristics.Limits.Exceeded";
const STORED_RUN: usize = 4096;
const LZX_WINDOW_22: u16 = 0x1603;
const QUANTUM_WINDOW_9: u16 = 0x0902;
const CALL_BYTE: u8 = 0xe8;
const UNTRANSLATED_FRAME_TAIL: usize = 10;
const CALL_BYTES: usize = 5;
const TRANSLATION_SIZE: i32 = 0x0010_0000;
const NEGATIVE_TRANSLATION_SIZE: u32 = 0x8000_0000;
const MINUS_ONE_TRANSLATION_SIZE: u32 = 0xffff_ffff;
const UNKNOWN_COMPRESSION: u16 = 5;
const MSZIP_MARK_BYTES: usize = 2;
const STORED_DEFLATE_HEADER_BYTES: usize = 5;
const DEFLATE_BLOCK_TYPE_BITS: u8 = 0b110;
const DEFLATE_FINAL_BIT: u8 = 0b1;
const DECODED_BEFORE_THE_FAILURE: usize = 64;
const INPUT_REQUEST_BYTES: usize = 4096;
const MSZIP_BLOCK_OF_40_AS_LISTING_UNUSED_CODES: &[u8; 21] =
    b"CK\x05\xc2\x01\x01\x02\x04\x00\x00\xa0\x6d\xf4\x7f\x14\x20\x00\x00\x00\x00\x40";
const LZX_BYTES_BEFORE_THE_RAW_BYTES: usize = 16;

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

fn objects(directory: &Path, image: &Path, contents: &[u8], options: &[&str]) -> Vec<Value> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let mut all = vec!["--every-match"];
    all.extend_from_slice(options);
    comparison_report_objects(image, &all, &input, directory).unwrap()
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

fn text_of_length(tag: &str, length: usize) -> Vec<u8> {
    let mut text = Vec::new();
    let mut line = 0usize;
    while text.len() < length {
        text.extend_from_slice(format!("{tag} line {line}, plain words\n").as_bytes());
        line += 1;
    }
    text.truncate(length);
    text
}

fn noise(seed: u32, length: usize) -> Vec<u8> {
    let mut state = seed;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_be_bytes()[1]
        })
        .collect()
}

fn stub(length: u32) -> Vec<u8> {
    (0..length)
        .map(|at| u8::try_from(at.wrapping_mul(7).wrapping_add(3) % 251).unwrap())
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn children_of<'f>(found: &'f [Value], parent: &Value) -> Vec<&'f Value> {
    found
        .iter()
        .filter(|object| object["parent"] == parent["id"])
        .collect()
}

fn members(found: &[Value]) -> Vec<&Value> {
    children_of(found, &found[0])
}

fn hashes(objects: &[&Value]) -> Vec<String> {
    objects
        .iter()
        .map(|object| object["sha256"].as_str().unwrap().to_owned())
        .collect()
}

fn member_hashes(found: &[Value]) -> Vec<String> {
    hashes(&members(found))
}

fn distinct(object: &Value) -> Vec<String> {
    let mut names = detections(object);
    names.sort();
    names.dedup();
    names
}

fn limits_of(object: &Value) -> BTreeSet<String> {
    object["limits"]
        .as_array()
        .map_or_else(BTreeSet::new, |limits| {
            limits
                .iter()
                .filter_map(|limit| limit.as_str().map(str::to_owned))
                .collect()
        })
}

fn names(listed: &[&str]) -> BTreeSet<String> {
    listed.iter().map(|name| (*name).to_owned()).collect()
}

fn limit_alerts(found: &[Value]) -> Vec<String> {
    found
        .iter()
        .flat_map(detections)
        .filter(|name| name.starts_with(LIMIT_ALERT))
        .collect()
}

fn container_detections(object: &Value) -> Vec<String> {
    distinct(object)
        .into_iter()
        .filter(|name| name != MEMBER && name != INNER)
        .collect()
}

#[test]
fn a_cabs_files_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "A CAB's Files Are Scanned As Objects Of Their Own";
    let (directory, compiled) = databases("cab-files", "");
    let first = text_holding(b"MEMBERBODY", "the first stored file", 40);
    let second = text_holding(b"INNERBODYTEXT", "the second stored file", 40);
    let large = text_holding(
        b"INNERBODYTEXT",
        "a compressed file over three blocks",
        2_500,
    );
    let last = text_holding(b"MEMBERBODY", "the last compressed file", 40);
    let alone = text_holding(b"INNERBODYTEXT", "a file in a folder of its own", 40);
    let head = text_holding(
        b"MEMBERBODY",
        "a file listed after the one it precedes",
        1_000,
    );
    let tail = text_holding(
        b"INNERBODYTEXT",
        "a file listed before the one it follows",
        1_000,
    );
    assert!(large.len() > 2 * BLOCK_BYTES);
    let folders = [
        Folder::of(
            Compression::Stored,
            vec![
                File::new("first.txt", &first),
                File::new("second.txt", &second),
            ],
        ),
        Folder::of(
            Compression::Mszip,
            vec![
                File::new("large.txt", &large),
                File::new("empty.txt", b""),
                File::new("last.txt", &last),
            ],
        ),
        Folder::of(Compression::Mszip, vec![File::new("alone.txt", &alone)]),
        Folder::of(
            Compression::Mszip,
            vec![File::new("head.txt", &head), File::new("tail.txt", &tail)],
        ),
    ];
    let built = cabinet_listing(
        &folders,
        &[
            (0, 1),
            (1, 0),
            (0, 0),
            (1, 1),
            (1, 2),
            (2, 0),
            (3, 1),
            (3, 0),
        ],
    )
    .unwrap();

    let found = objects(&directory, &compiled.image, &built.bytes, &[]);

    assert_eq!(found[0]["type"], "CL_TYPE_MSCAB", "{REQUIREMENT}");
    let files = members(&found);
    assert_eq!(
        hashes(&files),
        [
            sha256(&second),
            sha256(&large),
            sha256(&first),
            sha256(&last),
            sha256(&alone),
            sha256(&tail),
            sha256(&head)
        ],
        "{REQUIREMENT}"
    );
    for file in &files {
        assert_eq!(file["depth"], 1, "{REQUIREMENT}");
    }
    let reported: Vec<Vec<String>> = files.iter().map(|file| distinct(file)).collect();
    assert_eq!(
        reported,
        [
            vec![INNER],
            vec![INNER],
            vec![MEMBER],
            vec![MEMBER],
            vec![INNER],
            vec![INNER],
            vec![MEMBER]
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(limits_of(&found[0]), names(&[]), "{REQUIREMENT}");

    files_of_lzx_folders(&directory, &compiled, REQUIREMENT);
}

fn files_of_lzx_folders(directory: &Path, compiled: &CompiledImage, requirement: &str) {
    let long = text_holding(b"MEMBERBODY", "a file over many frames", 3_000);
    let short = text_holding(b"INNERBODYTEXT", "a short file", 30);
    let odd = text_of_length("an odd length to end on", 33_333);
    assert!(long.len() > 3 * BLOCK_BYTES);
    let folders = [
        Folder::of(
            Compression::lzx(16, LzxBlocks::Verbatim),
            vec![
                File::new("verbatim.txt", &long),
                File::new("short.txt", &short),
            ],
        ),
        Folder::of(
            Compression::lzx(21, LzxBlocks::Aligned),
            vec![File::new("aligned.txt", &long)],
        ),
        Folder::of(
            Compression::lzx(15, LzxBlocks::Uncompressed),
            vec![
                File::new("uncompressed.txt", &odd),
                File::new("after.txt", &short),
            ],
        ),
    ];
    let built = cabinet_listing(&folders, &[(0, 1), (0, 0), (1, 0), (2, 0), (2, 1)]).unwrap();

    let found = objects(directory, &compiled.image, &built.bytes, &[]);

    assert_eq!(
        member_hashes(&found),
        [
            sha256(&short),
            sha256(&long),
            sha256(&long),
            sha256(&odd),
            sha256(&short)
        ],
        "{requirement}: files compressed with LZX"
    );
    assert_eq!(limits_of(&found[0]), names(&[]), "{requirement}");
}

#[test]
fn each_cab_entry_is_tested_against_container_signatures_by_its_name_size_and_position() {
    const REQUIREMENT: &str =
        "Each CAB Entry Is Tested Against Container Signatures By Its Name, Size And Position";
    let evil = b"seventeen bytes!\n";
    let size = evil.len();
    let signatures = format!(
        "\
Test.First:CL_TYPE_MSCAB:*:^readme\\.txt$:0:*:0:0:*:
Test.Entry:CL_TYPE_MSCAB:*:^d/evil\\.exe$:0:{size}:0:1:*:
Test.Empty:CL_TYPE_MSCAB:*:^e\\.txt$:0:0:*:2:*:
Test.Kept:CL_TYPE_MSCAB:*:^dir\\\\sub/x\\.bin$:*:*:*:3:*:
Test.Normalised:CL_TYPE_MSCAB:*:^dir/sub/x\\.bin$:*:*:*:3:*:
Test.Unextracted:CL_TYPE_MSCAB:*:^z\\.bin$:0:3000:*:4:*:
Test.AsZip:CL_TYPE_ZIP:*:evil:*:*:*:*:*:
Test.WrongPosition:CL_TYPE_MSCAB:*:^d/evil\\.exe$:*:*:*:2:*:
"
    );
    let (directory, compiled) = databases("cab-container-signatures", &signatures);
    let archive = cabinet(&[
        Folder::of(
            Compression::Mszip,
            vec![
                File::new("readme.txt", b"a readme to come first\n"),
                File::new("d/evil.exe", evil),
                File::new("e.txt", b""),
                File::new("dir\\sub/x.bin", b"a name kept as stored\n"),
            ],
        ),
        Folder::of(
            Compression::Declared(UNKNOWN_COMPRESSION),
            vec![File::new("z.bin", &text_of_length("unextracted", 3000))],
        ),
    ])
    .unwrap();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        distinct(&found[0]),
        [
            "Test.Empty.UNOFFICIAL",
            "Test.Entry.UNOFFICIAL",
            "Test.First.UNOFFICIAL",
            "Test.Kept.UNOFFICIAL",
            "Test.Unextracted.UNOFFICIAL",
        ],
        "{REQUIREMENT}"
    );
}

const ONE_PAGE_DOCUMENT: &[u8] = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n";

fn a_cab_archive_declaring_too_few_bytes_is_scanned_as_those(
    directory: &Path,
    image: &Path,
    archive: &[u8],
    requirement: &str,
) {
    for (length_without_room_for_the_header, is_scanned) in
        [(1, false), (5, false), (6, true), (35, true)]
    {
        let mut too_short = archive.to_vec();
        put_u32(
            &mut too_short,
            CABINET_LENGTH_AT,
            length_without_room_for_the_header,
        );
        let declared = too_short[..length_without_room_for_the_header].to_vec();
        let host = [stub(4096), too_short.clone(), stub(3000)].concat();
        let its_case = format!(
            "{requirement}: one that declares a length of {length_without_room_for_the_header}"
        );

        let found = objects(directory, image, &host, &[]);

        let embedded = members(&found);
        let scanned = if is_scanned {
            vec![sha256(&declared)]
        } else {
            Vec::new()
        };
        assert_eq!(hashes(&embedded), scanned, "{its_case}");
        for cabinet in embedded {
            assert_eq!(cabinet["type"], "CL_TYPE_MSCAB", "{its_case}");
            assert_eq!(children_of(&found, cabinet).len(), 0, "{its_case}");
        }
        let native = native_scan(directory, image, &host, &[]).unwrap();
        assert_eq!(native.verdict, "incomplete", "{its_case}");
        assert!(
            native
                .named
                .iter()
                .any(|named| named == "damaged-structure"),
            "{its_case}: {:?}",
            native.named
        );

        let behind_a_document = [ONE_PAGE_DOCUMENT, &too_short].concat();
        let native = native_scan(directory, image, &behind_a_document, &[]).unwrap();
        assert_eq!(
            native.verdict, "detected",
            "{its_case}, behind the end of a document: {:?}",
            native.named
        );
    }
}

#[test]
fn a_cab_archive_after_other_bytes_is_scanned_from_its_header_when_every_entry_reads() {
    const REQUIREMENT: &str =
        "A CAB Archive After Other Bytes Is Scanned From Its Header When Every Entry Reads";
    let (directory, compiled) = databases(
        "cab-after-other-bytes",
        "Test.Inside:CL_TYPE_MSCAB:*:^a\\.txt$:0:*:0:0:*:\n",
    );
    let inside = text_holding(b"MEMBERBODY", "a file of a cabinet after a stub", 30);
    let archive = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![File::new("a.txt", &inside)],
    )])
    .unwrap();
    let host = [stub(4096), archive.clone(), stub(3000)].concat();

    let found = objects(&directory, &compiled.image, &host, &[]);

    let embedded = members(&found);
    assert_eq!(hashes(&embedded), [sha256(&archive)], "{REQUIREMENT}");
    assert_eq!(embedded[0]["type"], "CL_TYPE_MSCAB", "{REQUIREMENT}");
    let files = children_of(&found, embedded[0]);
    assert_eq!(hashes(&files), [sha256(&inside)], "{REQUIREMENT}");
    assert_eq!(distinct(files[0]), [MEMBER], "{REQUIREMENT}");

    a_cab_archive_declaring_too_few_bytes_is_scanned_as_those(
        &directory,
        &compiled.image,
        &archive,
        REQUIREMENT,
    );

    let mut states_no_length = archive;
    put_u32(&mut states_no_length, CABINET_LENGTH_AT, 0);
    let to_the_end = [states_no_length, stub(3000)].concat();
    let host = [stub(4096), to_the_end.clone()].concat();

    let found = objects(&directory, &compiled.image, &host, &[]);

    let embedded = members(&found);
    assert_eq!(
        hashes(&embedded),
        [sha256(&to_the_end)],
        "{REQUIREMENT}: one that declares a length of 0"
    );
    assert_eq!(embedded[0]["type"], "CL_TYPE_MSCAB", "{REQUIREMENT}");
    assert_eq!(
        distinct(embedded[0]),
        ["Test.Inside.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    let files = children_of(&found, embedded[0]);
    assert_eq!(hashes(&files), [sha256(&inside)], "{REQUIREMENT}");
    assert_eq!(distinct(files[0]), [MEMBER], "{REQUIREMENT}");

    let built = cabinet_listing(
        &[Folder::of(
            Compression::Stored,
            vec![
                File::new("lost.bin", b"an entry without a folder\n"),
                File::new("a.txt", &inside),
            ],
        )],
        &[(0, 0), (0, 1)],
    )
    .unwrap();
    let mut damaged = built.bytes;
    let index_at = built.layout.file_entries_at[0] + FOLDER_INDEX_AT;
    damaged[index_at] = 9;
    let host = [stub(4096), damaged.clone(), stub(3000)].concat();

    let found = objects(&directory, &compiled.image, &host, &[]);

    assert_eq!(
        members(&found).len(),
        0,
        "{REQUIREMENT}: an entry without its folder"
    );
    let found = objects(&directory, &compiled.image, &damaged, &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&inside)],
        "{REQUIREMENT}: the same cabinet at the start of the file"
    );
}

#[test]
fn a_cab_entry_whose_folder_does_not_exist_is_passed_over() {
    const REQUIREMENT: &str = "A CAB Entry Whose Folder Does Not Exist Is Passed Over";
    let (directory, compiled) = databases(
        "cab-entry-without-folder",
        "\
Test.Lost:CL_TYPE_MSCAB:*:^lost\\.bin$:*:*:*:*:*:
Test.B:CL_TYPE_MSCAB:*:^b\\.txt$:*:*:*:0:*:
Test.C:CL_TYPE_MSCAB:*:^c\\.txt$:*:*:*:1:*:
",
    );
    let second = text_holding(b"MEMBERBODY", "the second entry", 30);
    let third = text_holding(b"INNERBODYTEXT", "the third entry", 30);
    let built = cabinet_listing(
        &[Folder::of(
            Compression::Stored,
            vec![
                File::new("lost.bin", b"an entry without a folder\n"),
                File::new("b.txt", &second),
                File::new("c.txt", &third),
            ],
        )],
        &[(0, 0), (0, 1), (0, 2)],
    )
    .unwrap();
    let mut archive = built.bytes;
    archive[built.layout.file_entries_at[0] + FOLDER_INDEX_AT] = 7;

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        container_detections(&found[0]),
        ["Test.B.UNOFFICIAL", "Test.C.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        member_hashes(&found),
        [sha256(&second), sha256(&third)],
        "{REQUIREMENT}"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{REQUIREMENT}"
    );
    for entry_at in &built.layout.file_entries_at {
        archive[entry_at + FOLDER_INDEX_AT] = 7;
    }
    let found = objects(&directory, &compiled.image, &archive, &[]);
    assert!(
        container_detections(&found[0]).is_empty() && members(&found).is_empty(),
        "{REQUIREMENT}: a cabinet whose every entry is passed over"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{REQUIREMENT}: a cabinet whose every entry is passed over still names damaged-structure"
    );
}

#[test]
fn a_cab_file_cut_short_by_damage_keeps_what_its_folder_gave() {
    const REQUIREMENT: &str = "A CAB File Cut Short By Damage Keeps What Its Folder Gave";
    let (directory, compiled) = databases("cab-damage", "");
    a_stored_folder_cut_short(&directory, &compiled, REQUIREMENT);
    an_mszip_block_that_fails_to_decode(&directory, &compiled, REQUIREMENT);
    an_mszip_block_decoded_over_others(&directory, &compiled, REQUIREMENT);
    an_mszip_block_listing_codes_longer_than_it_can_use(&directory, &compiled, REQUIREMENT);
    an_mszip_folder_cut_short(&directory, &compiled, REQUIREMENT);
    an_lzx_folder_cut_short(&directory, &compiled, REQUIREMENT);
    an_lzx_frame_that_fails_to_decode(&directory, &compiled, REQUIREMENT);
    an_lzx_folder_whose_last_block_is_read_late(&directory, &compiled, REQUIREMENT);
    an_lzx_frame_missing_its_last_raw_bytes(&directory, &compiled, REQUIREMENT);
    an_lzx_frame_missing_its_last_coded_bytes(&directory, &compiled, REQUIREMENT);
}

fn an_lzx_frame_missing_its_last_coded_bytes(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let contents = text_holding(b"MEMBERBODY", "a coded run", 700);
    let stream = acceptance::lzx_compression::lzx_frames(
        &contents,
        LzxSettings {
            window_bits: 15,
            blocks: LzxBlocks::Verbatim,
            translation_size: None,
        },
    )
    .unwrap()
    .concat();
    let whole = cabinet(&[Folder::of(
        Compression::lzx(15, LzxBlocks::Verbatim),
        vec![File::new("coded.txt", &contents)],
    )
    .with_packed_frames(vec![stream.clone()])])
    .unwrap();
    let found = objects(directory, &compiled.image, &whole, &[]);
    assert_eq!(member_hashes(&found), [sha256(&contents)], "{requirement}");
    assert_eq!(limits_of(&found[0]), names(&[]), "{requirement}");
    for missing in [1, 2] {
        let archive = cabinet(&[Folder::of(
            Compression::lzx(15, LzxBlocks::Verbatim),
            vec![File::new("coded.txt", &contents)],
        )
        .with_packed_frames(vec![stream[..stream.len() - missing].to_vec()])])
        .unwrap();

        let found = objects(directory, &compiled.image, &archive, &[]);

        assert_eq!(
            limits_of(&found[0]),
            names(&["damaged-structure"]),
            "{requirement}: a frame missing its last {missing} coded bytes is never handed on whole"
        );
    }
}

fn an_lzx_frame_missing_its_last_raw_bytes(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let mut contents = text_holding(b"MEMBERBODY", "a raw run", 700);
    contents.truncate(20_000);
    let stream = acceptance::lzx_compression::lzx_frames(
        &contents,
        LzxSettings {
            window_bits: 15,
            blocks: LzxBlocks::Uncompressed,
            translation_size: None,
        },
    )
    .unwrap()
    .concat();
    for missing in [1, 2] {
        let archive = cabinet(&[Folder::of(
            Compression::lzx(15, LzxBlocks::Uncompressed),
            vec![File::new("raw.txt", &contents)],
        )
        .with_packed_frames(vec![stream[..stream.len() - missing].to_vec()])])
        .unwrap();
        let mut kept = contents[..contents.len() - missing].to_vec();
        kept.resize(contents.len(), 0);

        let found = objects(directory, &compiled.image, &archive, &[]);

        assert_eq!(
            member_hashes(&found),
            [sha256(&kept)],
            "{requirement}: a frame missing its last {missing} raw bytes is kept with zeros in their place"
        );
        assert_eq!(
            limits_of(&found[0]),
            names(&["damaged-structure"]),
            "{requirement}: {missing} raw bytes missing"
        );
    }
}

fn an_lzx_folder_cut_short(directory: &Path, compiled: &CompiledImage, requirement: &str) {
    let first = noise(11, 70_000);
    let second = text_holding(b"MEMBERBODY", "after the cut", 100);
    let built = cabinet_listing(
        &[Folder::of(
            Compression::lzx(16, LzxBlocks::Uncompressed),
            vec![File::new("a.bin", &first), File::new("b.txt", &second)],
        )],
        &[(0, 0), (0, 1)],
    )
    .unwrap();
    let cut_at = built.layout.blocks_at[0][2] + DATA_HEADER_BYTES + 100;
    let found = objects(directory, &compiled.image, &built.bytes[..cut_at], &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&first[..BLOCK_BYTES])],
        "{requirement}: an LZX folder cut in its third block keeps the frame whose input was read whole"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{requirement}"
    );
}

fn an_lzx_folder_whose_last_block_is_read_late(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let contents = noise(23, BLOCK_BYTES + 8_000);
    let folder = || {
        Folder::of(
            Compression::lzx(16, LzxBlocks::Uncompressed),
            vec![File::new("a.bin", &contents)],
        )
    };
    let packed_frames = [4 + 12 + BLOCK_BYTES, 4 + 12 + 8_000];
    let read_sooner = cabinet(&[folder().with_packed_blocks_of(packed_frames.to_vec())]).unwrap();
    let whole_requests_before_the_last_block = 9 * INPUT_REQUEST_BYTES;
    let read_late = cabinet(&[folder().with_packed_blocks_of(vec![
        whole_requests_before_the_last_block,
        packed_frames.iter().sum::<usize>() - whole_requests_before_the_last_block,
    ])])
    .unwrap();

    let sooner = objects(directory, &compiled.image, &read_sooner, &[]);
    let late = objects(directory, &compiled.image, &read_late, &[]);

    assert_eq!(
        member_hashes(&sooner),
        [sha256(&contents)],
        "{requirement}: an LZX folder whose last block is read before its last frame begins"
    );
    assert_eq!(limits_of(&sooner[0]), names(&[]), "{requirement}");
    assert_eq!(
        member_hashes(&late),
        [sha256(&contents[..BLOCK_BYTES])],
        "{requirement}: an LZX folder whose last block is first read after its last frame began"
    );
    assert_eq!(
        limits_of(&late[0]),
        names(&["damaged-structure"]),
        "{requirement}"
    );
    let input = directory.join("late-input");
    write_file(&input, &read_late).unwrap();
    let seen = seen_by_signatures(&compiled.image, &input, "1MiB").unwrap();
    let [.., report, _ending] = seen.as_slice() else {
        panic!("{requirement}: the scan printed no report");
    };
    assert_eq!(
        (&report["verdict"], &report["limits"]),
        (&json!("NotWhollyScanned"), &json!(["DamagedStructure"])),
        "{requirement}: native mode"
    );
}

fn an_lzx_frame_that_fails_to_decode(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let first = text_holding(b"INNERBODYTEXT", "a file over two frames", 1_500);
    let second = text_holding(b"MEMBERBODY", "a file after the failure", 40);
    assert!(first.len() > 2 * BLOCK_BYTES);
    let built = cabinet_listing(
        &[Folder::of(
            Compression::lzx(17, LzxBlocks::Verbatim),
            vec![File::new("a.txt", &first), File::new("b.txt", &second)],
        )],
        &[(0, 0), (0, 1)],
    )
    .unwrap();
    let mut bad_frame = built.bytes.clone();
    let block_type_byte = built.layout.blocks_at[0][1] + DATA_HEADER_BYTES + 1;
    bad_frame[block_type_byte] &= 0x1f;
    let found = objects(directory, &compiled.image, &bad_frame, &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&first[..BLOCK_BYTES])],
        "{requirement}: an LZX frame that fails to decode, and a file after it"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{requirement}"
    );
}

fn a_stored_folder_cut_short(directory: &Path, compiled: &CompiledImage, requirement: &str) {
    let files = [
        text_of_length("first", 20_000),
        text_of_length("second", 20_000),
        text_of_length("third", 20_000),
    ];
    let built = cabinet_listing(
        &[Folder::of(
            Compression::Stored,
            vec![
                File::new("a.txt", &files[0]),
                File::new("b.txt", &files[1]),
                File::new("c.txt", &files[2]),
            ],
        )],
        &[(0, 0), (0, 1), (0, 2)],
    )
    .unwrap();
    let cut_at = built.layout.blocks_at[0][1] + DATA_HEADER_BYTES + 1000;
    let found = objects(directory, &compiled.image, &built.bytes[..cut_at], &[]);
    let held_of_the_second = (BLOCK_BYTES - 20_000) / STORED_RUN * STORED_RUN;
    assert_eq!(
        member_hashes(&found),
        [sha256(&files[0]), sha256(&files[1][..held_of_the_second])],
        "{requirement}: a stored folder cut in its second block"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{requirement}"
    );
    let reversed = cabinet_listing(
        &[Folder::of(
            Compression::Stored,
            vec![
                File::new("a.txt", &files[0]),
                File::new("b.txt", &files[1]),
                File::new("c.txt", &files[2]),
            ],
        )],
        &[(0, 1), (0, 0)],
    )
    .unwrap();
    let cut_at = reversed.layout.blocks_at[0][1] + DATA_HEADER_BYTES + 1000;
    let found = objects(directory, &compiled.image, &reversed.bytes[..cut_at], &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&files[1][..held_of_the_second]), sha256(&files[0])],
        "{requirement}: a file listed after the cut at a lower offset holds the same bytes it holds when listed first"
    );
}

fn an_mszip_block_that_fails_to_decode(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let first = text_of_length("first compressed", 40_000);
    let second = text_of_length("second compressed", 40_000);
    let built = cabinet_listing(
        &[Folder::of(
            Compression::Mszip,
            vec![File::new("a.txt", &first), File::new("b.txt", &second)],
        )],
        &[(0, 0), (0, 1)],
    )
    .unwrap();
    let deflate_at = built.layout.blocks_at[0][1] + DATA_HEADER_BYTES + MSZIP_MARK_BYTES;
    let mut bad_block = built.bytes.clone();
    bad_block[deflate_at] |= 0x06;
    let mut decoded = [first.as_slice(), second.as_slice()].concat();
    decoded[BLOCK_BYTES..2 * BLOCK_BYTES].fill(0);
    let found = objects(directory, &compiled.image, &bad_block, &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&decoded[..40_000]), sha256(&decoded[40_000..])],
        "{requirement}: an MSZIP block that fails to decode"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{requirement}: a file decoded at or after an MSZIP block that failed to decode"
    );

    let kept = [b'Q'; DECODED_BEFORE_THE_FAILURE];
    let length = u16::try_from(kept.len()).unwrap();
    let failing_part_way = [
        &[0u8][..],
        &length.to_le_bytes(),
        &(!length).to_le_bytes(),
        &kept,
        &[DEFLATE_FINAL_BIT | DEFLATE_BLOCK_TYPE_BITS],
    ]
    .concat();
    let payload_end = built.layout.blocks_at[0][2];
    assert!(deflate_at + failing_part_way.len() <= payload_end);
    let mut bad_block = built.bytes.clone();
    bad_block[deflate_at..deflate_at + failing_part_way.len()].copy_from_slice(&failing_part_way);
    let mut decoded = [first.as_slice(), second.as_slice()].concat();
    decoded[BLOCK_BYTES..BLOCK_BYTES + kept.len()].copy_from_slice(&kept);
    decoded[BLOCK_BYTES + kept.len()..2 * BLOCK_BYTES].fill(0);
    let found = objects(directory, &compiled.image, &bad_block, &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&decoded[..40_000]), sha256(&decoded[40_000..])],
        "{requirement}: an MSZIP block that fails to decode keeps what was decoded of it, followed by zeros to 32 KiB"
    );
}

fn stored_deflate_run(last: bool, contents: &[u8]) -> Vec<u8> {
    let length = u16::try_from(contents.len()).unwrap();
    [
        &[u8::from(last)],
        length.to_le_bytes().as_slice(),
        &(!length).to_le_bytes(),
        contents,
    ]
    .concat()
}

fn whole_mszip_block(contents: &[u8]) -> Vec<u8> {
    [b"CK", stored_deflate_run(true, contents).as_slice()].concat()
}

fn mszip_file_of(
    directory: &Path,
    compiled: &CompiledImage,
    packed: &[u8],
    declared: usize,
) -> Vec<Value> {
    let archive = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![File::new("a.bin", &vec![0; declared])],
    )
    .with_packed_frames(vec![packed.to_vec()])])
    .unwrap();
    objects(directory, &compiled.image, &archive, &[])
}

fn an_mszip_block_decoded_over_others(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let mut decoded_over = whole_mszip_block(b"in the run the failed block began in");
    decoded_over.resize(INPUT_REQUEST_BYTES, b'.');
    decoded_over.extend(whole_mszip_block(b"in the run it failed in"));
    let packed = [
        b"CK".to_vec(),
        stored_deflate_run(false, &decoded_over),
        vec![DEFLATE_FINAL_BIT | DEFLATE_BLOCK_TYPE_BITS],
        whole_mszip_block(b"after it"),
    ]
    .concat();
    let mut expected = decoded_over;
    expected.resize(BLOCK_BYTES, 0);
    expected.extend(b"in the run it failed in");
    expected.extend(b"after it");

    let found = mszip_file_of(directory, compiled, &packed, expected.len());

    assert_eq!(
        member_hashes(&found),
        [sha256(&expected)],
        "{requirement}: the blocks a failed one was decoded over, where they start in the run it failed in"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{requirement}"
    );
}

fn an_mszip_block_listing_codes_longer_than_it_can_use(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let found = mszip_file_of(
        directory,
        compiled,
        MSZIP_BLOCK_OF_40_AS_LISTING_UNUSED_CODES,
        40,
    );

    assert_eq!(
        member_hashes(&found),
        [sha256(&[b'A'; 40])],
        "{requirement}: codes of 10 and of 7 bits beside short ones that leave none unused"
    );
    assert_eq!(limits_of(&found[0]), names(&[]), "{requirement}");
}

fn stored_deflate_bytes_within(payload: &[u8], read: usize, requirement: &str) -> usize {
    let mut at = MSZIP_MARK_BYTES;
    let mut decoded = 0;
    while at + STORED_DEFLATE_HEADER_BYTES <= read {
        let header = payload[at];
        assert_eq!(
            header & DEFLATE_BLOCK_TYPE_BITS,
            0,
            "{requirement}: the first block holds only stored deflate blocks, so its payload maps to its bytes one to one"
        );
        let length = usize::from(u16::from_le_bytes([payload[at + 1], payload[at + 2]]));
        at += STORED_DEFLATE_HEADER_BYTES;
        decoded += length.min(read.saturating_sub(at));
        at += length;
        if header & DEFLATE_FINAL_BIT != 0 {
            break;
        }
    }
    decoded
}

fn an_mszip_folder_cut_short(directory: &Path, compiled: &CompiledImage, requirement: &str) {
    let first = noise(7, 40_000);
    let second = text_of_length("after the cut", 10_000);
    let built = cabinet_listing(
        &[Folder::of(
            Compression::Mszip,
            vec![File::new("a.bin", &first), File::new("b.txt", &second)],
        )],
        &[(0, 0), (0, 1)],
    )
    .unwrap();
    let cut_at = built.layout.blocks_at[0][1] + DATA_HEADER_BYTES + 100;
    let input = &built.bytes[..cut_at];
    let written = directory.join("objects");
    std::fs::create_dir_all(&written).unwrap();
    let input_path = directory.join("input");
    write_file(&input_path, input).unwrap();
    let found = comparison_report_objects(
        &compiled.image,
        &["--objects", written.to_str().unwrap(), "--every-match"],
        &input_path,
        directory,
    )
    .unwrap();
    let files = members(&found);
    assert_eq!(
        files.len(),
        1,
        "{requirement}: an MSZIP folder cut in its second block"
    );
    assert_eq!(files[0]["size"], BLOCK_BYTES, "{requirement}");
    let held = std::fs::read(written.join(files[0]["sha256"].as_str().unwrap())).unwrap();
    let first_block = built.layout.blocks_at[0][0];
    let payload_length = usize::from(u16::from_le_bytes([
        built.bytes[first_block + 4],
        built.bytes[first_block + 5],
    ]));
    let payload_at = first_block + DATA_HEADER_BYTES;
    let payload = &built.bytes[payload_at..payload_at + payload_length];
    let decoded_before_the_cut = stored_deflate_bytes_within(
        payload,
        payload_length / INPUT_REQUEST_BYTES * INPUT_REQUEST_BYTES,
        requirement,
    );
    assert_eq!(
        held[..decoded_before_the_cut],
        first[..decoded_before_the_cut],
        "{requirement}: every byte read in whole requests before the cut is kept"
    );
    assert!(
        held[decoded_before_the_cut..].iter().all(|byte| *byte == 0),
        "{requirement}: the rest of the block being decoded is zeros"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{requirement}"
    );
}

fn a_file_that_spends_the_scan_size_limit_exactly(
    directory: &Path,
    compiled: &CompiledImage,
    small: &[u8],
    requirement: &str,
) {
    let fills_the_scan = noise(15, 20_000);
    let archive = cabinet(&[Folder::of(
        Compression::Stored,
        vec![
            File::new("z.bin", &fills_the_scan),
            File::new("a.txt", small),
        ],
    )])
    .unwrap();
    let scan_size = (archive.len() + fills_the_scan.len()).to_string();
    let found = objects(
        directory,
        &compiled.image,
        &archive,
        &["--max-scan-size", &scan_size],
    );
    assert_eq!(
        (member_hashes(&found), container_detections(&found[0])),
        (
            vec![sha256(&fills_the_scan)],
            vec!["Test.A.UNOFFICIAL".to_owned()]
        ),
        "{requirement}: a file that spends the scan-size limit exactly"
    );
    assert_eq!(
        limits_of(&found[0]),
        names(&["scan-size"]),
        "{requirement}: a file left unscanned because the scan-size limit is spent names scan-size among the limits reached, unless it is empty"
    );

    let archive = cabinet(&[Folder::of(
        Compression::Stored,
        vec![
            File::new("z.bin", &fills_the_scan),
            File::new("e.txt", b""),
            File::new("a.txt", small),
        ],
    )])
    .unwrap();
    let scan_size = (archive.len() + fills_the_scan.len()).to_string();
    let found = objects(
        directory,
        &compiled.image,
        &archive,
        &["--max-scan-size", &scan_size],
    );
    assert_eq!(
        (member_hashes(&found), limits_of(&found[0])),
        (vec![sha256(&fills_the_scan)], names(&["scan-size"])),
        "{requirement}: a later file left unscanned because the scan-size limit is spent names scan-size among the limits reached, though the next entry's file is empty"
    );

    let found = objects(
        directory,
        &compiled.image,
        &archive,
        &["--max-scan-size", &scan_size, "--max-files", "2"],
    );
    assert_eq!(
        (member_hashes(&found), limits_of(&found[0])),
        (
            vec![sha256(&fills_the_scan)],
            names(&["files", "scan-size"])
        ),
        "{requirement}: a file left unscanned because the scan-size limit is spent names scan-size among the limits reached, unless it is empty, when the file-count limit is spent on the same file"
    );
}

#[test]
fn a_cab_files_lzx_folder_is_decoded_whole_however_far_back_its_matches_refer() {
    const REQUIREMENT: &str =
        "A CAB File's LZX Folder Is Decoded Whole However Far Back Its Matches Refer";
    let (directory, compiled) = databases("cab-lzx-history", "");
    let repeated: Vec<u8> = (0..64 * 1024u32)
        .map(|at| u8::try_from(at.wrapping_mul(2_654_435_761) >> 24).unwrap())
        .collect();
    let between = noise(99, 100 * 1024);
    let contents = [repeated.as_slice(), &between, &repeated].concat();
    let later = text_of_length("a later file", 100);
    let far = cabinet(&[Folder::of(
        Compression::lzx(21, LzxBlocks::Verbatim),
        vec![
            File::new("far.bin", &contents),
            File::new("later.txt", &later),
        ],
    )])
    .unwrap();
    let input = directory.join("far.cab");
    write_file(&input, &far).unwrap();
    for held in ["32KiB", "128KiB"] {
        let setting = format!("--memory.decoder={held}");
        let seen = seen_by_signatures_with(&compiled.image, &input, &[&setting]).unwrap();
        let [.., report, _ending] = seen.as_slice() else {
            panic!("{REQUIREMENT}: the scan printed no report");
        };
        assert_eq!(
            (report["verdict"].clone(), report["limits"].clone()),
            (json!("NothingFound"), json!([])),
            "{REQUIREMENT}: memory.decoder at {held}"
        );
        assert_holds_its_own_bytes(&seen, &contents, REQUIREMENT);
    }
    offsets_beyond_the_window_refer_back_only_as_far_as_they_copy(
        &directory,
        &compiled,
        REQUIREMENT,
    );
}

#[test]
fn a_cab_files_lzx_folders_are_kept_together_within_limits_decoded_solid_archive_size() {
    const REQUIREMENT: &str =
        "A CAB File's LZX Folders Are Kept Together Within limits.decoded-solid-archive-size";
    let (directory, compiled) = databases("cab-solid-blocks", "");
    let inner_file = text_of_length("a file of the nested cabinet", 3000);
    let sibling = noise(41, 1000);
    let inner = cabinet(&[Folder::of(
        Compression::lzx(17, LzxBlocks::Verbatim),
        vec![File::new("inner.txt", &inner_file)],
    )])
    .unwrap();
    let outer = cabinet(&[Folder::of(
        Compression::lzx(17, LzxBlocks::Verbatim),
        vec![
            File::new("inner.cab", &inner),
            File::new("sibling.bin", &sibling),
        ],
    )])
    .unwrap();
    let outer_folder = inner.len() + sibling.len();
    let input = directory.join("nested.cab");
    write_file(&input, &outer).unwrap();
    let seen = |solid_block_size: usize| {
        let setting = format!("--limits.decoded-solid-archive-size={solid_block_size}B");
        seen_by_signatures_with(&compiled.image, &input, &[&setting]).unwrap()
    };
    let report_of = |lines: &[Value]| {
        let [.., report, _ending] = lines else {
            panic!("{REQUIREMENT}: the scan printed no report");
        };
        (report["verdict"].clone(), report["limits"].clone())
    };
    let inner_scanned = |lines: &[Value]| {
        lines
            .iter()
            .any(|line| line["sight"] == "matched" && line["length"] == json!(inner_file.len()))
    };

    let kept_beside_the_nested_folder = inner.len() + inner_file.len();
    let not_beside_the_enclosing_folder = seen(kept_beside_the_nested_folder - 1);
    assert_eq!(
        report_of(&not_beside_the_enclosing_folder),
        (json!("NotWhollyScanned"), json!(["LargestSolidBlocks"])),
        "{REQUIREMENT}: the nested folder fits alone but not beside what the enclosing one kept"
    );
    assert!(
        !inner_scanned(&not_beside_the_enclosing_folder),
        "{REQUIREMENT}: no file of the refused folder is scanned"
    );
    assert_holds_its_own_bytes(&not_beside_the_enclosing_folder, &sibling, REQUIREMENT);

    let together = seen(kept_beside_the_nested_folder);
    assert_eq!(
        report_of(&together),
        (json!("NothingFound"), json!([])),
        "{REQUIREMENT}: both folders fit together"
    );
    assert!(inner_scanned(&together), "{REQUIREMENT}");
    assert_holds_its_own_bytes(&together, &sibling, REQUIREMENT);

    let one_byte_short = seen(outer_folder - 1);
    let [.., one_byte_short_report, _ending] = one_byte_short.as_slice() else {
        panic!("{REQUIREMENT}: the scan printed no report");
    };
    assert_eq!(
        (
            &one_byte_short_report["verdict"],
            limits_of(one_byte_short_report)
        ),
        (&json!("NotWhollyScanned"), names(&["LargestSolidBlocks"])),
        "{REQUIREMENT}: a folder one byte larger than the setting"
    );
    assert!(
        scanned_of_length(&one_byte_short, inner.len())
            && !scanned_of_length(&one_byte_short, sibling.len())
            && !inner_scanned(&one_byte_short),
        "{REQUIREMENT}: the file kept whole is scanned, and neither the file past the setting \
         nor the nested folder that no longer fits beside it"
    );
    a_far_declared_file_reserves_only_what_is_decoded(&directory, &compiled, REQUIREMENT);
    a_file_kept_whole_before_the_setting_is_scanned(&directory, &compiled, REQUIREMENT);
    a_file_is_scanned_before_its_folder_is_decoded_past_it(&directory, &compiled, REQUIREMENT);
    a_folder_whose_history_is_not_held_between_its_files_is_decoded_again(
        &directory,
        &compiled,
        REQUIREMENT,
    );
    a_later_file_cut_short_for_another_reason_names_it(&directory, &compiled, REQUIREMENT);
}

fn a_later_file_cut_short_for_another_reason_names_it(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const LARGEST_FILE_END: u32 = 32_768 * 65_535;
    let first = noise(61, 3000);
    let later = noise(67, 100);
    let folders = [Folder::of(
        Compression::lzx(17, LzxBlocks::Verbatim),
        vec![File::new("a.bin", &first), File::new("later.bin", &later)],
    )];
    let built = cabinet_listing(&folders, &[(0, 0), (0, 1)]).unwrap();
    let mut archive = built.bytes;
    let offset_at = built.layout.file_entries_at[1] + 4;
    archive[offset_at..offset_at + 4].copy_from_slice(&LARGEST_FILE_END.to_le_bytes());
    let input = directory.join("later-past-the-largest-file-end.cab");
    write_file(&input, &archive).unwrap();
    for settings in [
        Vec::new(),
        vec![format!(
            "--limits.decoded-solid-archive-size={}B",
            first.len()
        )],
        vec!["--memory.decoder=0B".to_owned()],
    ] {
        let given: Vec<&str> = settings.iter().map(String::as_str).collect();
        let lines = seen_by_signatures_with(&compiled.image, &input, &given).unwrap();
        let [.., report, _ending] = lines.as_slice() else {
            panic!("{requirement}: the scan printed no report");
        };
        assert_eq!(
            (&report["verdict"], &report["limits"]),
            (&json!("NotWhollyScanned"), &json!(["DamagedStructure"])),
            "{requirement}: a later file reaching past the largest file end names \
             damaged-structure, with {settings:?}: {report}"
        );
        assert_holds_its_own_bytes(&lines, &first, requirement);
    }
}

fn a_folder_whose_history_is_not_held_between_its_files_is_decoded_again(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let first = noise(59, 40_000);
    let second = [
        &first[..2_000],
        b"MEMBERBODY".as_slice(),
        &first[20_000..22_000],
    ]
    .concat();
    let archive = cabinet(&[Folder::of(
        Compression::lzx(17, LzxBlocks::Verbatim),
        vec![File::new("a.txt", &first), File::new("b.txt", &second)],
    )])
    .unwrap();
    let input = directory.join("history-not-held.cab");
    write_file(&input, &archive).unwrap();
    let lines = seen_by_signatures_with(&compiled.image, &input, &["--memory.decoder=0B"]).unwrap();
    let [.., report, _ending] = lines.as_slice() else {
        panic!("{requirement}: the scan printed no report");
    };
    assert_eq!(
        (&report["verdict"], &report["limits"]),
        (&json!("StrongIndicator"), &json!([])),
        "{requirement}: with no history held between its files: {report}"
    );
    assert_holds_its_own_bytes(&lines, &second, requirement);
    assert_holds_its_own_bytes(&lines, &first, requirement);
}

fn a_file_is_scanned_before_its_folder_is_decoded_past_it(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const LATER_FILE_BYTES: usize = 32 * 1024 * 1024;
    let first = text_holding(b"MEMBERBODY", "the file scanned first", 3);
    let later = vec![0u8; LATER_FILE_BYTES];
    let archive = cabinet(&[Folder::of(
        Compression::lzx(21, LzxBlocks::Uncompressed),
        vec![File::new("a.txt", &first), File::new("b.bin", &later)],
    )])
    .unwrap();
    let input = directory.join("scanned-before-decoded-past.cab");
    write_file(&input, &archive).unwrap();
    let lines =
        seen_by_signatures_with(&compiled.image, &input, &["--limits.scan-work=10ms"]).unwrap();
    let [.., report, _ending] = lines.as_slice() else {
        panic!("{requirement}: the scan printed no report");
    };
    assert!(
        report["reported"]
            .as_array()
            .is_some_and(|reported| reported.contains(&json!(MEMBER)))
            && report["limits"]
                .as_array()
                .is_some_and(|limits| limits.contains(&json!("ScanTime"))),
        "{requirement}: a file is scanned, and its detection reported, before the later file \
         whose decoding spends the scan time: {report}"
    );
}

fn scanned_of_length(lines: &[Value], length: usize) -> bool {
    lines
        .iter()
        .any(|line| line["sight"] == "matched" && line["length"] == json!(length))
}

fn a_file_kept_whole_before_the_setting_is_scanned(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const DECLARED_FAR: u32 = 1 << 20;
    let first = text_holding(b"MEMBERBODY", "the file that fits", 3);
    let second = noise(53, 1000);
    let folders = [Folder::of(
        Compression::lzx(17, LzxBlocks::Verbatim),
        vec![File::new("a.txt", &first), File::new("b.bin", &second)],
    )];
    let built = cabinet_listing(&folders, &[(0, 0), (0, 1)]).unwrap();
    let mut declared_far = built.bytes.clone();
    let offset_at = built.layout.file_entries_at[1] + 4;
    declared_far[offset_at..offset_at + 4].copy_from_slice(&DECLARED_FAR.to_le_bytes());
    let setting = format!("--limits.decoded-solid-archive-size={}B", first.len());
    for (case, archive, settings, limit) in [
        (
            "listed next",
            &built.bytes,
            vec![setting.clone()],
            "LargestSolidBlocks",
        ),
        (
            "at a far declared offset",
            &declared_far,
            vec![setting.clone()],
            "LargestSolidBlocks",
        ),
        (
            "with one file left to scan",
            &built.bytes,
            vec![setting.clone(), "--limits.objects=2".to_owned()],
            "MostFiles",
        ),
    ] {
        let input = directory.join("kept-before-the-setting.cab");
        write_file(&input, archive).unwrap();
        let settings: Vec<&str> = settings.iter().map(String::as_str).collect();
        let lines = seen_by_signatures_with(&compiled.image, &input, &settings).unwrap();
        let [.., report, _ending] = lines.as_slice() else {
            panic!("{requirement}: the scan printed no report");
        };
        assert!(
            report["reported"]
                .as_array()
                .is_some_and(|reported| reported.contains(&json!(MEMBER))),
            "{requirement}: a file kept whole before the setting, the next file {case}, \
             is scanned and its detection reported: {report}"
        );
        assert!(
            report["limits"]
                .as_array()
                .is_some_and(|limits| limits.contains(&json!(limit))),
            "{requirement}: the file past what was kept, {case}, names {limit}: {report}"
        );
    }
}

fn a_far_declared_file_reserves_only_what_is_decoded(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const DECLARED_FAR: u32 = 1 << 30;
    let first = noise(43, 3000);
    let second = noise(47, 100);
    let folders = [Folder::of(
        Compression::lzx(17, LzxBlocks::Verbatim),
        vec![File::new("a.txt", &first), File::new("b.txt", &second)],
    )];
    let built = cabinet_listing(&folders, &[(0, 0), (0, 1)]).unwrap();
    let mut archive = built.bytes;
    let length_at = built.layout.file_entries_at[1];
    archive[length_at..length_at + 4].copy_from_slice(&DECLARED_FAR.to_le_bytes());
    let input = directory.join("declared-far.cab");
    write_file(&input, &archive).unwrap();
    let setting = format!(
        "--limits.decoded-solid-archive-size={}B",
        first.len() + second.len()
    );
    let lines = seen_by_signatures_with(&compiled.image, &input, &[&setting]).unwrap();
    let [.., report, _ending] = lines.as_slice() else {
        panic!("{requirement}: the scan printed no report");
    };
    assert!(
        !report["limits"]
            .as_array()
            .is_some_and(|limits| limits.contains(&json!("LargestSolidBlocks"))),
        "{requirement}: a file declared 1 GiB long reserves only what the folder decodes {}",
        report["limits"]
    );
    assert_holds_its_own_bytes(&lines, &first, requirement);
}

#[test]
fn the_mszip_histories_of_a_cabs_folders_are_held_together_within_memory_decoder() {
    const REQUIREMENT: &str =
        "The MSZIP Histories Of A CAB's Folders Are Held Together Within memory.decoder";
    let (directory, compiled) = databases("cab-history-held", "");
    let inner_file = text_of_length("a file of the nested cabinet", 3000);
    let sibling = noise(41, 40 * 1024);
    let inner = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![File::new("inner.txt", &inner_file)],
    )])
    .unwrap();
    let outer = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![
            File::new("inner.cab", &inner),
            File::new("sibling.bin", &sibling),
        ],
    )])
    .unwrap();
    let input = directory.join("nested-mszip.cab");
    write_file(&input, &outer).unwrap();
    let seen =
        |settings: &[&str]| seen_by_signatures_with(&compiled.image, &input, settings).unwrap();

    let one_history_fits = seen(&["--memory.decoder=48KiB"]);
    let both_fit = seen(&["--memory.decoder=64KiB"]);
    let both_fit_holding_nothing = seen(&["--memory.decoder=64KiB", "--memory.produced-bytes=0B"]);

    let report_of = |lines: &[Value]| {
        let [.., report, _ending] = lines else {
            panic!("{REQUIREMENT}: the scan printed no report");
        };
        (report["verdict"].clone(), report["limits"].clone())
    };
    let inner_scanned = |lines: &[Value]| {
        lines
            .iter()
            .any(|line| line["sight"] == "matched" && line["length"] == json!(inner_file.len()))
    };
    assert_eq!(
        report_of(&one_history_fits),
        (json!("NotWhollyScanned"), json!(["LargestDecoderHistory"])),
        "{REQUIREMENT}: an MSZIP folder's history does not fit beside the enclosing folder's"
    );
    assert!(
        !inner_scanned(&one_history_fits),
        "{REQUIREMENT}: no file of the refused folder is scanned"
    );
    for (lines, held) in [(&both_fit, "16MiB"), (&both_fit_holding_nothing, "0B")] {
        assert_eq!(
            report_of(lines),
            (json!("NothingFound"), json!([])),
            "{REQUIREMENT}: both histories fit, holding {held} of produced bytes"
        );
        assert!(
            inner_scanned(lines),
            "{REQUIREMENT}: the nested file is scanned, holding {held} of produced bytes"
        );
    }
    for lines in [&one_history_fits, &both_fit] {
        assert_holds_its_own_bytes(lines, &sibling, REQUIREMENT);
    }

    let lzx_inside_lzx = cabinet(&[Folder::of(
        Compression::lzx(17, LzxBlocks::Verbatim),
        vec![File::new(
            "outer.cab",
            &cabinet(&[Folder::of(
                Compression::lzx(17, LzxBlocks::Verbatim),
                vec![File::new("inner.txt", &inner_file)],
            )])
            .unwrap(),
        )],
    )])
    .unwrap();
    let input = directory.join("nested-lzx.cab");
    write_file(&input, &lzx_inside_lzx).unwrap();
    let no_history_held =
        seen_by_signatures_with(&compiled.image, &input, &["--memory.decoder=0B"]).unwrap();
    assert_eq!(
        report_of(&no_history_held),
        (json!("NothingFound"), json!([])),
        "{REQUIREMENT}: an LZX folder's history is not held within memory.decoder"
    );
    assert!(inner_scanned(&no_history_held), "{REQUIREMENT}");
}

fn assert_holds_its_own_bytes(lines: &[Value], sibling: &[u8], requirement: &str) {
    let siblings: Vec<&Value> = lines
        .iter()
        .filter(|line| line["sight"] == "matched" && line["length"] == json!(sibling.len()))
        .collect();
    assert!(
        !siblings.is_empty(),
        "{requirement}: the sibling is scanned"
    );
    for line in siblings {
        for read in line["reads"].as_array().unwrap() {
            let offset = usize::try_from(read["offset"].as_u64().unwrap()).unwrap();
            let length = usize::try_from(read["length"].as_u64().unwrap()).unwrap();
            assert_eq!(
                read["sha256"],
                json!(sha256(&sibling[offset..offset + length])),
                "{requirement}: the sibling after the nested cabinet holds its own bytes"
            );
        }
    }
}

fn loaded_offset_cabinet(window_bits: u32, raw: &[u8], offset: u32, copied: usize) -> Vec<u8> {
    let stream = lzx_copying_from_a_loaded_offset(window_bits, raw, offset, copied).unwrap();
    let whole_frames = (raw.len() + copied) / BLOCK_BYTES;
    let mut blocks = vec![BLOCK_BYTES; whole_frames];
    blocks[0] += LZX_BYTES_BEFORE_THE_RAW_BYTES;
    blocks.push(stream.len() - blocks.iter().sum::<usize>());
    cabinet(&[Folder::of(
        Compression::lzx(window_bits, LzxBlocks::Verbatim),
        vec![File::new("loaded.bin", &vec![0; raw.len() + copied])],
    )
    .with_packed_frames(vec![stream])
    .with_packed_blocks_of(blocks)])
    .unwrap()
}

fn offsets_beyond_the_window_refer_back_only_as_far_as_they_copy(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const BACK: usize = 50;
    let copied = 100;
    let raw = noise(77, 66_000);
    let expected = copied_from(&raw, BACK, copied);
    let back = u32::try_from(BACK).unwrap();
    let in_a_32k_window = loaded_offset_cabinet(15, &raw, 32_768 + back, copied);
    let found = objects(directory, &compiled.image, &in_a_32k_window, &[]);
    assert_eq!(
        member_hashes(&found),
        [sha256(&expected)],
        "{requirement}: an offset of the window plus {BACK} copies the byte {BACK} back"
    );
    assert_eq!(limits_of(&found[0]), names(&[]), "{requirement}");

    let seen = |archive: &[u8], name: &str| {
        let input = directory.join(name);
        write_file(&input, archive).unwrap();
        seen_by_signatures_with(&compiled.image, &input, &["--memory.decoder=32KiB"]).unwrap()
    };
    let past_a_wrapped_64k_window = noise(78, 100_000);
    let near = seen(
        &loaded_offset_cabinet(16, &past_a_wrapped_64k_window, 65_536 + back, copied),
        "offset-near.cab",
    );
    let far = seen(
        &loaded_offset_cabinet(16, &past_a_wrapped_64k_window, 40_000, copied),
        "offset-far.cab",
    );
    let unwrapped_in_a_128k_window = noise(79, 100_000);
    let far_without_a_wrap = seen(
        &loaded_offset_cabinet(17, &unwrapped_in_a_128k_window, 40_000, copied),
        "offset-far-unwrapped.cab",
    );
    let report_of = |lines: &[Value]| {
        let [.., report, _ending] = lines else {
            panic!("{requirement}: the scan printed no report");
        };
        (report["verdict"].clone(), report["limits"].clone())
    };
    for (lines, raw, back, what) in [
        (
            &near,
            &past_a_wrapped_64k_window,
            BACK,
            "an offset that wraps a 64 KiB window",
        ),
        (
            &far,
            &past_a_wrapped_64k_window,
            40_000,
            "a copy 40,000 bytes back",
        ),
        (
            &far_without_a_wrap,
            &unwrapped_in_a_128k_window,
            40_000,
            "a copy 40,000 bytes back that does not wrap the window",
        ),
    ] {
        assert_eq!(
            report_of(lines),
            (json!("NothingFound"), json!([])),
            "{requirement}: {what}, with memory.decoder at 32KiB"
        );
        assert_holds_its_own_bytes(lines, &copied_from(raw, back, copied), requirement);
    }
}

fn copied_from(raw: &[u8], back: usize, copied: usize) -> Vec<u8> {
    let mut expected = raw.to_vec();
    for _ in 0..copied {
        expected.push(expected[expected.len() - back]);
    }
    expected
}

#[test]
fn a_cab_file_over_a_size_limit_is_cut_to_fit() {
    const REQUIREMENT: &str = "A CAB File Over A Size Limit Is Cut To Fit";
    let (directory, compiled) = databases(
        "cab-size-limits",
        "\
Test.A:CL_TYPE_MSCAB:*:^a\\.txt$:*:*:*:1:*:
Test.C:CL_TYPE_MSCAB:*:^c\\.txt$:*:*:*:2:*:
",
    );
    let mut large = noise(14, 4096).repeat(74);
    large.truncate(300_000);
    let small = text_holding(b"MEMBERBODY", "a small file", 10);
    let archive = cabinet(&[Folder::of(
        Compression::Mszip,
        vec![File::new("z.txt", &large), File::new("a.txt", &small)],
    )])
    .unwrap();
    assert!(archive.len() < 50_000);

    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-file-size", "50000", "--alert-exceeds-max"],
    );
    assert_eq!(
        member_hashes(&found),
        [sha256(&large[..50_000]), sha256(&small)],
        "{REQUIREMENT}: the file-size limit"
    );
    assert_eq!(limit_alerts(&found), Vec::<String>::new(), "{REQUIREMENT}");

    let left_for_the_file = 69_218;
    let scan_size = (archive.len() + left_for_the_file).to_string();
    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-scan-size", &scan_size, "--alert-exceeds-max"],
    );
    assert_eq!(
        member_hashes(&found),
        [sha256(&large[..left_for_the_file])],
        "{REQUIREMENT}: the scan-size limit"
    );
    assert_eq!(
        container_detections(&found[0]),
        ["Test.A.UNOFFICIAL"],
        "{REQUIREMENT}"
    );

    a_file_that_spends_the_scan_size_limit_exactly(&directory, &compiled, &small, REQUIREMENT);

    let files = [
        text_holding(b"nothing", "the first of three", 10),
        text_holding(b"nothing", "the second of three", 10),
        text_holding(b"nothing", "the third of three", 10),
    ];
    let archive = cabinet(&[Folder::of(
        Compression::Stored,
        vec![
            File::new("a.txt", &files[0]),
            File::new("b.txt", &files[1]),
            File::new("c.txt", &files[2]),
        ],
    )])
    .unwrap();
    let found = objects(
        &directory,
        &compiled.image,
        &archive,
        &["--max-files", "2", "--alert-exceeds-max"],
    );
    assert_eq!(
        member_hashes(&found),
        [sha256(&files[0])],
        "{REQUIREMENT}: the file-count limit"
    );
    assert!(
        found
            .iter()
            .any(|object| distinct(object).contains(&MAX_FILES.to_owned())),
        "{REQUIREMENT}"
    );
    assert!(
        found
            .iter()
            .all(|object| !distinct(object).contains(&"Test.C.UNOFFICIAL".to_owned())),
        "{REQUIREMENT}: the file-count limit ends entry tests"
    );
}

#[test]
fn calls_in_a_cab_files_lzx_folder_are_translated_back_to_relative_targets() {
    const REQUIREMENT: &str =
        "Calls In A CAB File's LZX Folder Are Translated Back To Relative Targets";
    let (directory, compiled) = databases("cab-lzx-calls", "");
    let mut contents = text_of_length("calls among plain words", 40_000);
    let calls: [(usize, i32); 8] = [
        (100, 0x1000),
        (200, 0x0020_0000),
        (300, -16),
        (303, 0x2000),
        (400, -16),
        (500, -1000),
        (BLOCK_BYTES - 8, 0x1000),
        (BLOCK_BYTES + 100, 0x1000),
    ];
    for (at, target) in calls {
        contents[at] = CALL_BYTE;
        contents[at + 1..at + CALL_BYTES].copy_from_slice(&target.to_le_bytes());
    }
    let translated = Compression::Lzx(LzxSettings {
        window_bits: 16,
        blocks: LzxBlocks::Verbatim,
        translation_size: Some(u32::try_from(TRANSLATION_SIZE).unwrap()),
    });
    let negative_size = Compression::Lzx(LzxSettings {
        window_bits: 16,
        blocks: LzxBlocks::Verbatim,
        translation_size: Some(NEGATIVE_TRANSLATION_SIZE),
    });
    let archive = cabinet(&[
        Folder::of(translated, vec![File::new("calls.bin", &contents)]),
        Folder::of(
            Compression::lzx(16, LzxBlocks::Verbatim),
            vec![File::new("untranslated.bin", &contents)],
        ),
        Folder::of(
            negative_size,
            vec![File::new("negative-size.bin", &contents)],
        ),
        Folder::of(
            Compression::Lzx(LzxSettings {
                window_bits: 16,
                blocks: LzxBlocks::Verbatim,
                translation_size: Some(MINUS_ONE_TRANSLATION_SIZE),
            }),
            vec![File::new("minus-one-size.bin", &contents)],
        ),
    ])
    .unwrap();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    let expected = calls_translated(&contents, TRANSLATION_SIZE);
    assert_ne!(
        expected, contents,
        "{REQUIREMENT}: the case translates some calls"
    );
    assert_eq!(
        expected[201..205],
        contents[201..205],
        "{REQUIREMENT}: a target beyond the translation size is left as it is"
    );
    assert_eq!(
        expected[304..308],
        contents[304..308],
        "{REQUIREMENT}: the four bytes after an E8 byte are not searched for another"
    );
    assert_eq!(
        expected[101..105],
        (0x1000 - 100i32).to_le_bytes(),
        "{REQUIREMENT}: a target within the translation size becomes relative to the E8 byte"
    );
    assert_eq!(
        expected[401..405],
        (-16 + TRANSLATION_SIZE).to_le_bytes(),
        "{REQUIREMENT}: a negative target no further below 0 than the E8 byte's position gains the translation size"
    );
    assert_eq!(
        expected[501..505],
        contents[501..505],
        "{REQUIREMENT}: a negative target further below 0 than the E8 byte's position is left as it is"
    );
    let minus_one = calls_under_negative_translation_sizes(&contents, REQUIREMENT);
    assert_eq!(
        member_hashes(&found),
        [
            sha256(&expected),
            sha256(&contents),
            sha256(&contents),
            sha256(&minus_one)
        ],
        "{REQUIREMENT}"
    );
}

fn calls_under_negative_translation_sizes(contents: &[u8], requirement: &str) -> Vec<u8> {
    assert_eq!(
        calls_translated(
            contents,
            i32::from_le_bytes(NEGATIVE_TRANSLATION_SIZE.to_le_bytes())
        ),
        contents,
        "{requirement}: with a translation size of 0x80000000, no target here is below the size, so the call at 400 to -16 is left as it is"
    );
    let minus_one = calls_translated(
        contents,
        i32::from_le_bytes(MINUS_ONE_TRANSLATION_SIZE.to_le_bytes()),
    );
    assert_eq!(
        minus_one[401..405],
        (-17i32).to_le_bytes(),
        "{requirement}: with a translation size of -1, the call at 400 to -16 is below the size and gains it"
    );
    assert_eq!(
        minus_one[101..105],
        contents[101..105],
        "{requirement}: with a translation size of -1, a target from 0 is not below the size and is left as it is"
    );
    minus_one
}

fn calls_translated(contents: &[u8], size: i32) -> Vec<u8> {
    let mut translated = contents.to_vec();
    for (frame_index, frame) in translated.chunks_mut(BLOCK_BYTES).enumerate() {
        let frame_start = i32::try_from(frame_index * BLOCK_BYTES).unwrap();
        if frame.len() <= UNTRANSLATED_FRAME_TAIL {
            continue;
        }
        let searched = frame.len() - UNTRANSLATED_FRAME_TAIL;
        let mut at = 0;
        while at < searched {
            if frame[at] != CALL_BYTE {
                at += 1;
                continue;
            }
            let position = frame_start + i32::try_from(at).unwrap();
            let target = i32::from_le_bytes(frame[at + 1..at + CALL_BYTES].try_into().unwrap());
            if target >= -position && target < size {
                let relative = if target >= 0 {
                    target - position
                } else {
                    target + size
                };
                frame[at + 1..at + CALL_BYTES].copy_from_slice(&relative.to_le_bytes());
            }
            at += CALL_BYTES;
        }
    }
    translated
}

fn verdict_and_limits(
    compiled: &CompiledImage,
    input: &Path,
    settings: &[&str],
) -> (Vec<Value>, String, BTreeSet<String>) {
    let lines = seen_by_signatures_with(&compiled.image, input, settings).unwrap();
    let [.., report, _ending] = lines.as_slice() else {
        panic!("the scan printed no report");
    };
    let verdict = report["verdict"].as_str().unwrap().to_owned();
    let limits = limits_of(report);
    (lines, verdict, limits)
}

#[test]
fn a_cab_file_compressed_with_quantum_is_decoded_at_every_window_size() {
    const REQUIREMENT: &str = "A CAB File Compressed With Quantum Is Decoded At Every Window Size";
    let (directory, compiled) = databases("cab-quantum", "");
    let long = [
        text_holding(b"MEMBERBODY", "a file over several blocks", 1_000),
        noise(17, 30_000),
        text_of_length("a file over several blocks", 40_000),
    ]
    .concat();
    let short = text_holding(b"INNERBODYTEXT", "a short file", 30);
    assert!(long.len() > 3 * BLOCK_BYTES);
    let folders: Vec<Folder> = QUANTUM_WINDOW_BITS
        .map(|window_bits| {
            let matches = if 1usize << window_bits < BLOCK_BYTES {
                QuantumMatches::WithinTheWindow
            } else {
                QuantumMatches::AcrossWindowEnds
            };
            Folder::of(
                Compression::quantum(window_bits, matches),
                vec![File::new("long.bin", &long), File::new("short.txt", &short)],
            )
        })
        .collect();
    let listing: Vec<(usize, usize)> = (0..folders.len())
        .flat_map(|folder| [(folder, 1), (folder, 0)])
        .collect();
    let built = cabinet_listing(&folders, &listing).unwrap();

    let found = objects(&directory, &compiled.image, &built.bytes, &[]);

    assert_eq!(
        member_hashes(&found),
        folders
            .iter()
            .flat_map(|_| [sha256(&short), sha256(&long)])
            .collect::<Vec<_>>(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        members(&found)
            .iter()
            .map(|file| distinct(file))
            .collect::<Vec<_>>(),
        folders
            .iter()
            .flat_map(|_| [vec![INNER.to_owned()], vec![MEMBER.to_owned()]])
            .collect::<Vec<_>>(),
        "{REQUIREMENT}"
    );
    assert_eq!(limits_of(&found[0]), names(&[]), "{REQUIREMENT}");

    let repeated = noise(99, 64 * 1024);
    let first = [repeated.as_slice(), &noise(5, 100 * 1024)].concat();
    let archive = cabinet(&[Folder::of(
        Compression::quantum(21, QuantumMatches::AcrossWindowEnds),
        vec![
            File::new("first.bin", &first),
            File::new("second.bin", &repeated),
        ],
    )])
    .unwrap();
    assert!(
        archive.len() < first.len() + repeated.len() / 2,
        "{REQUIREMENT}: the second file is coded as matches far back"
    );
    let input = directory.join("two-files.cab");
    write_file(&input, &archive).unwrap();
    for held in ["0B", "1MiB", "64MiB"] {
        let setting = format!("--memory.decoder={held}");
        let (lines, verdict, limits) = verdict_and_limits(&compiled, &input, &[&setting]);
        assert_eq!(
            (verdict.as_str(), limits),
            ("NothingFound", names(&[])),
            "{REQUIREMENT}: memory.decoder at {held}"
        );
        assert_holds_its_own_bytes(&lines, &first, REQUIREMENT);
        assert_holds_its_own_bytes(&lines, &repeated, REQUIREMENT);
    }
    for (kept, second_scanned) in [
        (first.len() + repeated.len(), true),
        (first.len() + repeated.len() - 1, false),
        (first.len(), false),
    ] {
        let setting = format!("--limits.decoded-solid-archive-size={kept}B");
        let (lines, verdict, limits) = verdict_and_limits(&compiled, &input, &[&setting]);
        assert_holds_its_own_bytes(&lines, &first, REQUIREMENT);
        assert_eq!(
            scanned_of_length(&lines, repeated.len()),
            second_scanned,
            "{REQUIREMENT}: {kept} bytes kept"
        );
        let expected = if second_scanned {
            ("NothingFound", names(&[]))
        } else {
            ("NotWhollyScanned", names(&["LargestSolidBlocks"]))
        };
        assert_eq!(
            (verdict.as_str(), limits),
            expected,
            "{REQUIREMENT}: {kept} bytes kept"
        );
    }
}

#[test]
fn a_cab_file_of_a_quantum_folder_that_fails_to_decode_keeps_the_whole_windows_before_the_failure()
{
    const REQUIREMENT: &str = "A CAB File Of A Quantum Folder That Fails To Decode Keeps The Whole Windows Before The Failure";
    let (directory, compiled) = databases("cab-quantum-damage", "");
    a_quantum_folder_cut_short(&directory, &compiled, REQUIREMENT);
    a_file_ending_inside_a_match_over_a_window_boundary(&directory, &compiled, REQUIREMENT);
    a_quantum_file_of_bytes_its_folder_does_not_hold(&directory, &compiled, REQUIREMENT);
    quantum_data_passed_over_between_frames(&directory, &compiled, REQUIREMENT);
    a_quantum_block_declaring_less_than_is_decoded(&directory, &compiled, REQUIREMENT);
}

fn a_quantum_folder_cut_short(directory: &Path, compiled: &CompiledImage, requirement: &str) {
    let early = text_holding(b"INNERBODYTEXT", "a file before the cut", 20);
    let long = noise(29, 3 * BLOCK_BYTES);
    let after = text_holding(b"MEMBERBODY", "a file after the cut", 100);
    for (window_bits, whole_windows_before_the_cut) in [(15, BLOCK_BYTES), (16, 0), (21, 0)] {
        let built = cabinet_listing(
            &[Folder::of(
                Compression::quantum(window_bits, QuantumMatches::WithinTheWindow),
                vec![
                    File::new("early.txt", &early),
                    File::new("long.bin", &long),
                    File::new("after.txt", &after),
                ],
            )],
            &[(0, 1), (0, 2), (0, 0)],
        )
        .unwrap();
        let cut_at = built.layout.blocks_at[0][2] + DATA_HEADER_BYTES + 5_000;
        let found = objects(directory, &compiled.image, &built.bytes[..cut_at], &[]);
        let mut expected = Vec::new();
        if let Some(kept) = whole_windows_before_the_cut.checked_sub(early.len()) {
            expected.push(sha256(&long[..kept]));
        }
        expected.push(sha256(&early));
        assert_eq!(
            member_hashes(&found),
            expected,
            "{requirement}: a window of 2^{window_bits} bytes cut in the third block"
        );
        assert_eq!(
            limits_of(&found[0]),
            names(&["damaged-structure"]),
            "{requirement}"
        );
    }

    let small_window = cabinet_listing(
        &[Folder::of(
            Compression::quantum(10, QuantumMatches::None),
            vec![File::new("long.bin", &long)],
        )],
        &[(0, 0)],
    )
    .unwrap();
    let cut_at = small_window.layout.blocks_at[0][2] + DATA_HEADER_BYTES + 5_000;
    let input = directory.join("small-window.cab");
    write_file(&input, &small_window.bytes[..cut_at]).unwrap();
    let (lines, verdict, limits) = verdict_and_limits(compiled, &input, &[]);
    assert_eq!(
        (verdict.as_str(), limits),
        ("NotWhollyScanned", names(&["DamagedStructure"])),
        "{requirement}: native mode"
    );
    let kept: Vec<usize> = (33..=64)
        .map(|windows| windows * 1024)
        .filter(|length| scanned_of_length(&lines, *length))
        .collect();
    let [kept] = kept.as_slice() else {
        panic!("{requirement}: a file of whole windows past the first block, not {kept:?}");
    };
    assert_holds_its_own_bytes(&lines, &long[..*kept], requirement);
}

fn a_file_ending_inside_a_match_over_a_window_boundary(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const WINDOW_BITS: u32 = 10;
    const WINDOW: usize = 1 << WINDOW_BITS;
    let mut steps: Vec<QuantumStep> = noise(3, 2 * WINDOW - 24)
        .into_iter()
        .map(QuantumStep::Literal)
        .collect();
    steps.push(QuantumStep::Match {
        offset: 200,
        length: 100,
    });
    steps.extend(noise(8, 500).into_iter().map(QuantumStep::Literal));
    let contents = quantum_decoded(&steps);
    let match_end = 2 * WINDOW - 24 + 100;
    for (first_ends_at, first_keeps) in [
        (2 * WINDOW - 10, WINDOW),
        (2 * WINDOW + 10, 2 * WINDOW + 10),
        (match_end, match_end),
    ] {
        let (first, second) = contents.split_at(first_ends_at);
        let archive = cabinet(&[Folder::of(
            Compression::quantum(WINDOW_BITS, QuantumMatches::None),
            vec![
                File::new("first.bin", first),
                File::new("second.bin", second),
            ],
        )
        .with_packed_frames(quantum_frames(&steps, WINDOW_BITS).unwrap())])
        .unwrap();
        let found = objects(directory, &compiled.image, &archive, &[]);
        let whole = first_keeps == first_ends_at;
        let mut expected = vec![sha256(&contents[..first_keeps])];
        if whole {
            expected.push(sha256(second));
        }
        assert_eq!(
            member_hashes(&found),
            expected,
            "{requirement}: the first file ends at {first_ends_at}"
        );
        assert_eq!(
            limits_of(&found[0]),
            names(if whole { &[] } else { &["damaged-structure"] }),
            "{requirement}: the first file ends at {first_ends_at}"
        );
    }
}

fn quantum_data_passed_over_between_frames(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    let first = noise(41, BLOCK_BYTES);
    let second = noise(42, 9_000);
    for window_bits in QUANTUM_WINDOW_BITS {
        let steps: Vec<QuantumStep> = [first.as_slice(), &second]
            .concat()
            .into_iter()
            .map(QuantumStep::Literal)
            .collect();
        let frames = quantum_frames(&steps, window_bits).unwrap();
        let one_block_short = frames[0].len() - 3;
        for (what, first_block, names_damage) in [
            ("zero bytes", [&frames[0][..], &[0; 200]].concat(), false),
            ("a byte of data", [&frames[0][..], &[0, 1]].concat(), true),
            ("another frame", frames.concat(), true),
            (
                "the next block",
                frames[0][..one_block_short].to_vec(),
                true,
            ),
        ] {
            let archive = cabinet(&[Folder::of(
                Compression::quantum(window_bits, QuantumMatches::None),
                vec![
                    File::new("first.bin", &first),
                    File::new("second.bin", &second),
                ],
            )
            .with_packed_frames(vec![first_block, frames[1].clone()])])
            .unwrap();
            let input = directory.join("passed-over.cab");
            write_file(&input, &archive).unwrap();
            let (_, verdict, limits) = verdict_and_limits(compiled, &input, &[]);
            let expected = if names_damage {
                ("NotWhollyScanned", names(&["DamagedStructure"]))
            } else {
                ("NothingFound", names(&[]))
            };
            assert_eq!(
                (verdict.as_str(), limits),
                expected,
                "{requirement}: a window of 2^{window_bits} bytes, {what} passed over"
            );
        }
    }
}

fn a_quantum_block_declaring_less_than_is_decoded(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const DECODED_LENGTH_AT: usize = 6;
    let first = noise(43, 911);
    let second = noise(44, BLOCK_BYTES);
    let built = cabinet_listing(
        &[Folder::of(
            Compression::quantum(18, QuantumMatches::None),
            vec![
                File::new("first.bin", &first),
                File::new("second.bin", &second),
            ],
        )],
        &[(0, 0), (0, 1)],
    )
    .unwrap();
    let mut archive = built.bytes;
    let declared_at = built.layout.blocks_at[0][0] + DECODED_LENGTH_AT;
    archive[declared_at..declared_at + 2]
        .copy_from_slice(&u16::try_from(first.len()).unwrap().to_le_bytes());
    let found = objects(directory, &compiled.image, &archive, &[]);
    assert_eq!(
        (member_hashes(&found), limits_of(&found[0])),
        (
            vec![sha256(&first), sha256(&second)],
            names(&["damaged-structure"])
        ),
        "{requirement}: a file past the length its data block declares"
    );
}

fn a_quantum_file_of_bytes_its_folder_does_not_hold(
    directory: &Path,
    compiled: &CompiledImage,
    requirement: &str,
) {
    const WINDOW_BITS: u32 = 18;
    let literals = |seed| noise(seed, 300).into_iter().map(QuantumStep::Literal);
    let mut steps: Vec<QuantumStep> = literals(7).collect();
    steps.push(QuantumStep::Match {
        offset: 5_000,
        length: 40,
    });
    steps.extend(literals(9));
    let contents = quantum_decoded(&steps);
    let (before, holding) = contents.split_at(300);
    let folder_of = |frames: Vec<Vec<u8>>, files: Vec<File>| {
        cabinet(&[Folder::of(
            Compression::quantum(WINDOW_BITS, QuantumMatches::None),
            files,
        )
        .with_packed_frames(frames)])
        .unwrap()
    };
    let frames = quantum_frames(&steps, WINDOW_BITS).unwrap();
    let only_before = folder_of(
        frames.clone(),
        vec![File::new("before.bin", before), File::new("empty.bin", b"")],
    );
    let found = objects(directory, &compiled.image, &only_before, &[]);
    assert_eq!(
        (member_hashes(&found), limits_of(&found[0])),
        (vec![sha256(before)], names(&[])),
        "{requirement}: a file before the match that copies from before the folder"
    );
    let both = folder_of(
        frames,
        vec![
            File::new("before.bin", before),
            File::new("holding.bin", holding),
        ],
    );
    let found = objects(directory, &compiled.image, &both, &[]);
    assert_eq!(
        (member_hashes(&found), limits_of(&found[0])),
        (
            vec![sha256(before), sha256(holding)],
            names(&["damaged-structure"])
        ),
        "{requirement}: a file holding what was copied from before the folder"
    );

    let text = text_of_length("a file whose last bits are missing", 5_000);
    let steps: Vec<QuantumStep> = text.iter().copied().map(QuantumStep::Literal).collect();
    let mut frames = quantum_frames(&steps, WINDOW_BITS).unwrap();
    let last = frames.last_mut().unwrap();
    last.truncate(last.len() - 3);
    let missing = folder_of(frames, vec![File::new("missing.txt", &text)]);
    let input = directory.join("missing-bits.cab");
    write_file(&input, &missing).unwrap();
    let (_, verdict, limits) = verdict_and_limits(compiled, &input, &[]);
    assert_eq!(
        (verdict.as_str(), limits),
        ("NotWhollyScanned", names(&["DamagedStructure"])),
        "{requirement}: a file decoded from bits its folder lacks"
    );
}

#[test]
fn a_cab_file_of_a_folder_whose_compression_cannot_be_decoded_is_tested_and_not_scanned() {
    const REQUIREMENT: &str =
        "A CAB File Of A Folder Whose Compression Cannot Be Decoded Is Tested And Not Scanned";
    let (directory, compiled) = databases(
        "cab-undecodable",
        "\
Test.Lzx:CL_TYPE_MSCAB:*:^l\\.bin$:0:3000:*:0:*:
Test.Quantum:CL_TYPE_MSCAB:*:^q\\.bin$:0:3000:*:1:*:
Test.Unknown:CL_TYPE_MSCAB:*:^u\\.bin$:0:3000:*:3:*:
",
    );
    let body = text_of_length("plain content", 3000);
    let stored = text_holding(b"INNERBODYTEXT", "a stored file beside them", 20);
    let archive = cabinet(&[
        Folder::of(
            Compression::Declared(LZX_WINDOW_22),
            vec![File::new("l.bin", &body)],
        ),
        Folder::of(
            Compression::Declared(QUANTUM_WINDOW_9),
            vec![File::new("q.bin", &body)],
        ),
        Folder::of(Compression::Stored, vec![File::new("s.txt", &stored)]),
        Folder::of(
            Compression::Declared(UNKNOWN_COMPRESSION),
            vec![File::new("u.bin", &body)],
        ),
    ])
    .unwrap();

    let found = objects(&directory, &compiled.image, &archive, &[]);

    assert_eq!(
        container_detections(&found[0]),
        [
            "Test.Lzx.UNOFFICIAL",
            "Test.Quantum.UNOFFICIAL",
            "Test.Unknown.UNOFFICIAL"
        ],
        "{REQUIREMENT}"
    );
    assert_eq!(member_hashes(&found), [sha256(&stored)], "{REQUIREMENT}");
    assert_eq!(
        limits_of(&found[0]),
        names(&["damaged-structure"]),
        "{REQUIREMENT}"
    );
}

fn each_compression() -> [Compression; 4] {
    [
        Compression::Stored,
        Compression::Mszip,
        Compression::lzx(15, LzxBlocks::Verbatim),
        Compression::quantum(15, QuantumMatches::WithinTheWindow),
    ]
}

#[test]
fn what_follows_a_cab_is_scanned_as_extra_content() {
    const REQUIREMENT: &str = "What Follows A CAB Is Scanned As Extra Content";
    let (directory, compiled) = databases("cab-after-its-end", "");
    let of = |contents: &[u8]| {
        let files = vec![File::new("file.txt", contents)];
        cabinet(&[Folder::of(Compression::Mszip, files)]).unwrap()
    };
    let first = of(&text_of_length("a file", 900));
    let second = of(&text_holding(b"MEMBERBODY", "a file", 20));
    let text = text_holding(b"MEMBERBODY", "no cabinet", 20);
    for (what, contents, found) in [
        (
            "a cabinet",
            [first.as_slice(), &second].concat(),
            &[MEMBER][..],
        ),
        (
            "a cabinet further on",
            [first.as_slice(), &[0; 700], &second].concat(),
            &[MEMBER],
        ),
        ("text", [first.as_slice(), &text].concat(), &[MEMBER]),
        ("zeros", [first.as_slice(), &[0; 4_096]].concat(), &[]),
    ] {
        let native = native_scan(&directory, &compiled.image, &contents, &[]).unwrap();
        assert_eq!(native.signatures_found(), found, "{REQUIREMENT}: {what}");
        assert_eq!(native.named, Vec::<String>::new(), "{REQUIREMENT}: {what}");
        let reported = objects(&directory, &compiled.image, &contents, &[]);
        assert_eq!(members(&reported).len(), 1, "{REQUIREMENT}: {what}");
        assert!(limits_of(&reported[0]).is_empty(), "{REQUIREMENT}: {what}");
    }
}

const CABINET_LENGTH_AT: usize = 8;
const NOT_HANDED_ON: &str = "content-found-and-not-handed-on";
const BYTES_IN_USE: &str = "bytes-in-use";
const DAMAGED: &str = "damaged-structure";

type LeavingOut = (&'static str, Vec<u8>, Option<&'static str>);

fn put_u32(cabinet: &mut [u8], at: usize, value: usize) {
    let value = u32::try_from(value).unwrap();
    cabinet[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn two_folders_of(compression: Compression) -> [Folder; 2] {
    let file = |name: &str, length: usize| File::new(name, &text_of_length(name, length));
    [
        Folder::of(compression, vec![file("one", 900), file("two", 40_000)]),
        Folder::of(compression, vec![file("three", 700)]),
    ]
}

fn cabinets_that_hold_more_than_their_files(compression: Compression) -> Vec<LeavingOut> {
    let folders = two_folders_of(compression);
    let listed = |listing: &[(usize, usize)]| cabinet_listing(&folders, listing).unwrap();
    let whole = listed(&[(0, 0), (0, 1), (1, 0)]);
    let mut shorter = whole.bytes.clone();
    shorter[whole.layout.file_entries_at[1] + 1] -= 1;
    let mut in_no_folder = whole.bytes.clone();
    in_no_folder.extend(text_of_length("in no folder", 300));
    let length = in_no_folder.len();
    put_u32(&mut in_no_folder, CABINET_LENGTH_AT, length);
    vec![
        ("every file listed", whole.bytes, None),
        (
            "the first file of a folder not listed",
            listed(&[(0, 1), (1, 0)]).bytes,
            Some(NOT_HANDED_ON),
        ),
        (
            "the last file of a folder not listed",
            listed(&[(0, 0), (1, 0)]).bytes,
            Some(NOT_HANDED_ON),
        ),
        (
            "a folder no file lies in",
            listed(&[(0, 0), (0, 1)]).bytes,
            Some(BYTES_IN_USE),
        ),
        ("a file listed shorter", shorter, Some(NOT_HANDED_ON)),
        ("bytes in no folder", in_no_folder, Some(BYTES_IN_USE)),
    ]
}

fn cabinets_that_contradict_themselves(compression: Compression) -> Vec<LeavingOut> {
    const FILES_AT: usize = 16;
    const BLOCKS_OF_THE_LAST_FOLDER_AT: usize = 48;
    let folders = two_folders_of(compression);
    let whole = cabinet_listing(&folders, &[(0, 0), (0, 1), (1, 0)]).unwrap();
    let mut files_elsewhere = whole.bytes.clone();
    files_elsewhere[FILES_AT] += 8;
    let mut declares_more = whole.bytes.clone();
    declares_more[CABINET_LENGTH_AT + 2] += 1;
    let mut ends_early = cabinet_listing(&folders, &[(0, 0), (0, 1)]).unwrap();
    let last_folder = ends_early.layout.blocks_at[1][0];
    put_u32(&mut ends_early.bytes, CABINET_LENGTH_AT, last_folder);
    let mut cases = vec![
        (
            "its files listed elsewhere than its header says",
            files_elsewhere,
            Some(DAMAGED),
        ),
        (
            "less than its length declares",
            declares_more,
            Some(DAMAGED),
        ),
        (
            "a folder no file lies in past the length it declares",
            ends_early.bytes,
            Some(DAMAGED),
        ),
    ];
    if compression == Compression::Stored {
        let mut more_blocks = whole.bytes.clone();
        more_blocks[BLOCKS_OF_THE_LAST_FOLDER_AT] += 1;
        cases.push(("fewer blocks than it lists", more_blocks, Some(DAMAGED)));
        let mut decodes_to_nothing = whole.bytes;
        decodes_to_nothing[BLOCKS_OF_THE_LAST_FOLDER_AT] += 1;
        decodes_to_nothing.extend([0, 0, 0, 0, 9, 0, 0, 0]);
        decodes_to_nothing.extend(b"some text");
        let length = decodes_to_nothing.len();
        put_u32(&mut decodes_to_nothing, CABINET_LENGTH_AT, length);
        cases.push((
            "a block that decodes to nothing",
            decodes_to_nothing,
            Some(DAMAGED),
        ));
    }
    cases
}

#[test]
fn a_cab_holding_data_no_file_was_read_from_is_incomplete_naming_it() {
    const REQUIREMENT: &str = "A CAB Holding Data No File Was Read From Is Incomplete, Naming It";
    let (directory, compiled) = databases("cab-data-left-out", "");
    let mut cases = Vec::new();
    for compression in each_compression() {
        for (what, archive, named) in cabinets_that_hold_more_than_their_files(compression)
            .into_iter()
            .chain(cabinets_that_contradict_themselves(compression))
        {
            cases.push((compression, what, archive, named));
        }
    }
    let contents = text_of_length("one", 900);
    let packed = [
        b"passed over CK".as_slice(),
        &mszip_frame_of(&contents)[MSZIP_MARK_BYTES..],
    ]
    .concat();
    cases.push((
        Compression::Mszip,
        "bytes before a block's mark",
        cabinet(&[
            Folder::of(Compression::Mszip, vec![File::new("one", &contents)])
                .with_packed_frames(vec![packed]),
        ])
        .unwrap(),
        Some(DAMAGED),
    ));
    for (compression, what, archive, named) in cases {
        let native = native_scan(&directory, &compiled.image, &archive, &[]).unwrap();
        let named: Vec<&str> = named.into_iter().collect();
        assert_eq!(native.named, named, "{REQUIREMENT}: {compression:?} {what}");
        let expected = if named.is_empty() {
            "clean"
        } else {
            "incomplete"
        };
        assert_eq!(
            native.verdict, expected,
            "{REQUIREMENT}: {compression:?} {what}"
        );
        let reported = objects(&directory, &compiled.image, &archive, &[]);
        assert!(
            limits_of(&reported[0]).is_empty(),
            "{REQUIREMENT}: {compression:?} {what}"
        );
    }
}

fn mszip_frame_of(contents: &[u8]) -> Vec<u8> {
    let built = cabinet_listing(
        &[Folder::of(
            Compression::Mszip,
            vec![File::new("one", contents)],
        )],
        &[(0, 0)],
    )
    .unwrap();
    built.bytes[built.layout.blocks_at[0][0] + DATA_HEADER_BYTES..].to_vec()
}
