#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::Write as _;

use acceptance::apple_disk_image::{DiskImage, Holding, Partition, SECTOR, apple_disk_image};
use acceptance::hfs_plus_volume::{
    BLOCK, CHUNK, File, HEADER_AT, HfsPlusVolume, Packed, Value, Written, chunks_between_offsets,
    chunks_in_a_resource, hfs_plus_volume,
};
use acceptance::lzfse_stream::{BlockKind, bare_lzvn, lzfse_stream};
use acceptance::native_scan::{NativeScan, native_scan};
use acceptance::{
    CompiledImage, ScratchDirectory, comparison_report_objects, compile, detections, lowercase_hex,
    scratch_directory, write_file,
};
use sha2::{Digest as _, Sha256};

const FILE_TYPES: &str = "\
1:EOF-512:6b6f6c79:DMG:CL_TYPE_ANY:CL_TYPE_DMG
4:1024:482B0004:HFS+:CL_TYPE_PART_ANY:CL_TYPE_PART_HFSPLUS
1:*:526172211a0700:RAR-SFX:CL_TYPE_ANY:CL_TYPE_RARSFX
1:*:0a4d494d452d56657273696f6e3a20:MHTML:CL_TYPE_ANY:CL_TYPE_MHTML
";
const BODIES: &str = "\
Test.First:0:*:4649525354424f4459
Test.Second:0:*:5345434f4e44424f4459
";
const FIRST: &str = "FIRSTBODY";
const FIRST_IN_BASE64: &[u8] = b"RklSU1RCT0RZ";
const RAR_MARK: &[u8] = b"Rar!\x1a\x07\0";
const SECOND: &str = "SECONDBODY";
const PLAIN: &str = "nothing to find";
const FOUND_FIRST: &str = "Test.First.UNOFFICIAL";
const FOUND_LARGE: &str = "Test.Large.UNOFFICIAL";
const FOUND_SECOND: &str = "Test.Second.UNOFFICIAL";
const VOLUME: &str = "CL_TYPE_PART_HFSPLUS";
const VOLUMES_READERS_DISAGREE_ON: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/hfs_plus_volumes_readers_disagree_on"
);
const DATA_EXTENTS_IN_A_FILE_RECORD: usize = 88 + 16;

struct Bench {
    directory: ScratchDirectory,
    compiled: CompiledImage,
}

impl Bench {
    fn named(test: &str) -> Self {
        let directory = scratch_directory(test).unwrap();
        let databases = directory.join("databases");
        std::fs::create_dir(&databases).unwrap();
        let large = passed_over_in_many_chunks();
        let whole = format!("{}:{}:Test.Large:73\n", sha256(&large), large.len());
        for (name, contents) in [
            ("types.ftm", FILE_TYPES),
            ("local.ndb", BODIES),
            ("local.hsb", &whole),
        ] {
            write_file(&databases.join(name), contents.as_bytes()).unwrap();
        }
        let compiled = compile(&databases, &directory, "loose").unwrap();
        Self {
            directory,
            compiled,
        }
    }

    fn compared(&self, volume: &[u8], options: &[&str]) -> Vec<(String, Vec<String>)> {
        let input = self.directory.join("input");
        write_file(&input, &in_a_disk_image(volume)).unwrap();
        let mut all = vec!["--every-match"];
        all.extend_from_slice(options);
        let found =
            comparison_report_objects(&self.compiled.image, &all, &input, &self.directory).unwrap();
        let volume = found
            .iter()
            .find(|object| object["type"] == VOLUME)
            .map(|object| &object["id"]);
        found
            .iter()
            .filter(|object| Some(&object["parent"]) == volume)
            .map(|object| {
                (
                    object["sha256"].as_str().unwrap().to_owned(),
                    detections(object),
                )
            })
            .collect()
    }

    fn members(&self, volume: &[u8]) -> Vec<String> {
        self.compared(volume, &[])
            .into_iter()
            .map(|(sha256, _)| sha256)
            .collect()
    }

    fn scanned(&self, volume: &[u8]) -> NativeScan {
        self.scanned_with(volume, &[])
    }

    fn scanned_with(&self, volume: &[u8], settings: &[&str]) -> NativeScan {
        native_scan(
            &self.directory,
            &self.compiled.image,
            &in_a_disk_image(volume),
            settings,
        )
        .unwrap()
    }
}

fn volumes_that_hide_their_first_body(plain: &File) -> Vec<Vec<u8>> {
    let whole = written(vec![plain.clone()]);
    let spare_at = whole.bytes.len() - 1024;
    let changed = |at: usize, bytes: &[u8]| {
        let mut volume = whole.bytes.clone();
        volume[at..at + bytes.len()].copy_from_slice(bytes);
        volume
    };
    let mut without_a_header = volume(vec![File::holding("a", FIRST.as_bytes())]);
    without_a_header[HEADER_AT + 40..HEADER_AT + 44].fill(0);
    let mut startup = HfsPlusVolume::of(vec![plain.clone()]);
    startup.blocks_of_nothing = vec![FIRST.as_bytes().to_vec()];
    let mut startup = hfs_plus_volume(&startup).bytes;
    let mut spare = whole.bytes[spare_at..spare_at + 512].to_vec();
    spare[..FIRST.len()].copy_from_slice(FIRST.as_bytes());
    for header in [HEADER_AT, startup.len() - 1024] {
        for (at, byte) in [(439, 9), (447, 1), (451, 1), (455, 1)] {
            startup[header + at] = byte;
        }
    }
    vec![
        without_a_header,
        startup,
        changed(spare_at, &spare),
        changed(whole.catalog.end - 200, FIRST.as_bytes()),
        changed(whole.catalog.start + 125, FIRST.as_bytes()),
        changed(whole.allocation.end - 500, FIRST.as_bytes()),
    ]
}

fn in_a_disk_image(volume: &[u8]) -> Vec<u8> {
    let mut volume = volume.to_vec();
    volume.resize(volume.len().next_multiple_of(SECTOR), 0);
    let partition = Partition::named("volume")
        .followed_by(Holding::Zlib, volume.len() / SECTOR, zlib(&volume))
        .terminated();
    apple_disk_image(&DiskImage::of(vec![partition])).bytes
}

fn text_of(body: &str, bytes: usize) -> Vec<u8> {
    let mut text = body.as_bytes().to_vec();
    let mut line = 0u32;
    while text.len() < bytes {
        text.extend_from_slice(format!(" line {line} after the body\n").as_bytes());
        line += 1;
    }
    text.truncate(bytes);
    text
}

fn passed_over_in_many_chunks() -> Vec<u8> {
    text_of(PLAIN, CHUNK + 5_000)
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn sha256(bytes: &[u8]) -> String {
    lowercase_hex(&Sha256::digest(bytes))
}

fn written(files: Vec<File>) -> Written {
    hfs_plus_volume(&HfsPlusVolume::of(files))
}

fn volume(files: Vec<File>) -> Vec<u8> {
    written(files).bytes
}

fn chunks_of(contents: &[u8], pack: fn(&[u8]) -> Vec<u8>) -> Vec<Vec<u8>> {
    contents.chunks(CHUNK).map(pack).collect()
}

fn compressed(name: &str, method: u32, contents: &[u8], packed: Packed) -> File {
    File::compressed(name, method, contents.len(), packed)
}

fn behind_a_mark(contents: &[u8]) -> Vec<u8> {
    [&[0xff], contents].concat()
}

fn in_an_hfs_volume(ordinary: &[u8]) -> Vec<u8> {
    let mut wrapped = vec![0; 8 * BLOCK];
    wrapped[HEADER_AT..HEADER_AT + 2].copy_from_slice(b"BD");
    wrapped[HEADER_AT + 14..HEADER_AT + 16].copy_from_slice(&[0, 3]);
    let block = u32::try_from(BLOCK).unwrap().to_be_bytes();
    wrapped[HEADER_AT + 20..HEADER_AT + 24].copy_from_slice(&block);
    wrapped[HEADER_AT + 28..HEADER_AT + 30].copy_from_slice(&[0, 8]);
    wrapped[HEADER_AT + 124..HEADER_AT + 128].copy_from_slice(b"H+\0\x07");
    let blocks = u16::try_from(ordinary.len() / BLOCK).unwrap().to_be_bytes();
    wrapped[HEADER_AT + 128..HEADER_AT + 130].copy_from_slice(&blocks);
    wrapped.extend_from_slice(ordinary);
    wrapped
}

#[test]
fn the_files_of_an_hfs_volume_are_scanned_as_objects_of_their_own() {
    const REQUIREMENT: &str = "The Files Of An HFS+ Volume Are Scanned As Objects Of Their Own";
    let bench = Bench::named("hfs-plus-files");
    let first = text_of(FIRST, 9_000);
    let second = text_of(SECOND, 700);
    let inline = text_of("inline", 3_000);
    let large = text_of("large", 3 * CHUNK + 9);
    let blocks = chunks_in_a_resource(&chunks_of(&large, zlib));
    let files = vec![
        File::holding("a", &first).with_a_resource_fork(&second),
        File::holding("b", b""),
        compressed("c", 3, &inline, Packed::InTheAttribute(zlib(&inline))),
        compressed("d", 4, &large, Packed::InTheResourceFork(blocks.clone())),
        File::holding("e", &second).in_pieces(1),
    ];

    let mut volume = volume(files);
    let found = bench.compared(&volume, &[]);
    volume[HEADER_AT..HEADER_AT + 4].copy_from_slice(b"HX\0\x05");
    assert_eq!(bench.compared(&volume, &[]), found, "{REQUIREMENT}");

    let seen: Vec<&String> = found.iter().map(|(sha256, _)| sha256).collect();
    let expected = [&first, &second, &inline, &large, &blocks, &second].map(|bytes| sha256(bytes));
    assert_eq!(seen, expected.iter().collect::<Vec<_>>(), "{REQUIREMENT}");
    assert_eq!(found[0].1, [FOUND_FIRST], "{REQUIREMENT}");
    assert_eq!(found[1].1, [FOUND_SECOND], "{REQUIREMENT}");
    assert!(found[2].1.is_empty(), "{REQUIREMENT}");
}

fn with_blocks_of_the_file_moved(written: &Written, name: &str) -> Vec<u8> {
    let mut bytes = written.bytes.clone();
    let key: Vec<u8> = [0, 0, 0, 2, 0, u8::try_from(name.len()).unwrap()]
        .into_iter()
        .chain(name.bytes().flat_map(|unit| [0, unit]))
        .collect();
    let catalog = written.catalog.clone();
    let key_at = bytes[catalog.clone()]
        .windows(key.len())
        .position(|window| window == key)
        .unwrap();
    let extent_at = catalog.start + key_at + key.len() + DATA_EXTENTS_IN_A_FILE_RECORD;
    bytes[extent_at..extent_at + 4].copy_from_slice(&0x00ff_ffffu32.to_be_bytes());
    bytes
}

#[test]
fn an_hfs_volume_ends_at_the_first_file_that_cannot_be_read() {
    const REQUIREMENT: &str = "An HFS+ Volume Ends At The First File That Cannot Be Read";
    let bench = Bench::named("hfs-plus-ends");
    let before = text_of(PLAIN, 800);
    let contents = text_of("damaged", 9_000);
    let mut damaged = zlib(&contents);
    damaged[40..60].fill(0xff);
    let files = |broken: File| {
        written(vec![
            File::holding("a", &before),
            broken,
            File::holding("c", &text_of(FIRST, 900)),
        ])
    };
    let outside = with_blocks_of_the_file_moved(&files(File::holding("b", &contents)), "b");
    let undecodable = files(compressed(
        "b",
        3,
        &contents,
        Packed::InTheAttribute(damaged),
    ));
    for broken in [outside, undecodable.bytes] {
        assert_eq!(bench.members(&broken), [sha256(&before)], "{REQUIREMENT}");
        let native = bench.scanned(&broken);
        assert_eq!(native.detections, [FOUND_FIRST], "{REQUIREMENT}");
        assert!(
            native.named.contains(&"damaged-structure".to_owned()),
            "{REQUIREMENT}: {:?}",
            native.named
        );
    }

    let mut damaged_behind_its_size = zlib(&contents);
    let end = damaged_behind_its_size.len();
    damaged_behind_its_size[end - 30..].fill(0xff);
    let goes_on = files(File::compressed(
        "b",
        3,
        100,
        Packed::InTheAttribute(damaged_behind_its_size),
    ));
    assert_eq!(
        bench.members(&goes_on.bytes),
        [
            sha256(&before),
            sha256(&contents[..100]),
            sha256(&text_of(FIRST, 900))
        ],
        "{REQUIREMENT}"
    );

    let large = [text_of("large", 400_000), FIRST.as_bytes().to_vec()].concat();
    let blocks = chunks_in_a_resource(&chunks_of(&large, zlib));
    let too_large = files(compressed(
        "b",
        4,
        &large,
        Packed::InTheResourceFork(blocks),
    ));
    let limited = bench.compared(&too_large.bytes, &["--max-file-size", "200000"]);
    assert_eq!(limited.len(), 1, "{REQUIREMENT}");
    assert_eq!(limited[0].0, sha256(&before), "{REQUIREMENT}");
    let native = bench.scanned_with(&too_large.bytes, &["--limits.file-size=200000B"]);
    assert_eq!(native.detections, [FOUND_FIRST], "{REQUIREMENT}");
    assert!(
        native.named.contains(&"file-size".to_owned()),
        "{REQUIREMENT}: {:?}",
        native.named
    );
}

#[test]
fn what_the_reference_scanner_passes_over_in_an_hfs_volume_is_scanned_too() {
    const REQUIREMENT: &str =
        "What The Reference Scanner Passes Over In An HFS+ Volume Is Scanned Too";
    let bench = Bench::named("hfs-plus-passed-over");
    let first = text_of(FIRST, 3_000);
    let large = passed_over_in_many_chunks();
    let lzfse = |contents: &[u8]| lzfse_stream(contents, &[BlockKind::PackedWeights], 20_000);
    let mut across_pieces = text_of(PLAIN, 12 * BLOCK);
    across_pieces.extend_from_slice(FIRST.as_bytes());
    let plain = || File::holding("plain", &text_of(PLAIN, 50));
    let mut volumes = Vec::new();
    for (method, packed) in [
        (1, Packed::InTheAttribute(first.clone())),
        (7, Packed::InTheAttribute(bare_lzvn(&first))),
        (9, Packed::InTheAttribute(behind_a_mark(&first))),
        (11, Packed::InTheAttribute(lzfse(&first))),
    ] {
        volumes.push(volume(vec![compressed("a", method, &first, packed)]));
    }
    for (method, chunks) in [
        (8, chunks_of(&large, bare_lzvn)),
        (10, chunks_of(&large, behind_a_mark)),
        (12, large.chunks(CHUNK).map(lzfse).collect()),
    ] {
        let packed = Packed::InTheResourceFork(chunks_between_offsets(&chunks));
        volumes.push(volume(vec![compressed("a", method, &large, packed)]));
    }
    volumes.push(volume(vec![
        File::holding("a", &across_pieces).in_pieces(13),
    ]));
    for value in [
        Value::InTheRecord(first.clone()),
        Value::InAFork(first.clone()),
    ] {
        volumes.push(volume(vec![plain().with_an_attribute("user", value)]));
    }
    volumes.push(volume(vec![
        File::holding("a", FIRST.as_bytes()).of_mode(0o120_777),
    ]));
    let hidden = |at: usize| {
        let mut bytes = volume(vec![plain()]);
        bytes[at..at + FIRST.len()].copy_from_slice(FIRST.as_bytes());
        bytes
    };
    volumes.extend([hidden(300), hidden(HEADER_AT + 800), hidden(BLOCK + 90)]);
    let mut behind = HfsPlusVolume::of(vec![plain()]);
    behind.behind_the_volume.clone_from(&first);
    volumes.push(hfs_plus_volume(&behind).bytes);
    volumes.extend(volumes_that_hide_their_first_body(&plain()));
    for (case, bytes) in volumes.iter().enumerate() {
        let compared = bench.compared(bytes, &[]);
        assert!(
            compared.iter().all(|(_, detections)| detections.is_empty()),
            "{REQUIREMENT}: {case}"
        );
        let native = bench.scanned(bytes);
        assert!(
            [FOUND_FIRST, FOUND_LARGE]
                .iter()
                .any(|name| native.detections.contains(&(*name).to_owned())),
            "{REQUIREMENT}: {case}: {native:?}"
        );
    }

    let packed = Packed::InTheAttribute(zlib(&first));
    let ordinary = volume(vec![compressed("a", 3, &first, packed)]);
    let wrapped = in_an_hfs_volume(&ordinary);
    assert_eq!(
        bench.members(&wrapped),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        bench.scanned(&wrapped).detections,
        [FOUND_FIRST],
        "{REQUIREMENT}"
    );
}

fn with_bytes_at(volume: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut changed = volume.to_vec();
    changed[at..at + bytes.len()].copy_from_slice(bytes);
    changed
}

fn start_of_a_tar_file() -> Vec<u8> {
    let mut header = vec![0u8; SECTOR];
    header[..5].copy_from_slice(b"a.txt");
    header[100..107].copy_from_slice(b"0000644");
    header[124..135].copy_from_slice(b"00000000000");
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..265].copy_from_slice(b"ustar\x0000");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header
}

fn volumes_of_which_a_second_reading_is_named(plain: &[u8]) -> Vec<Vec<u8>> {
    let (before, behind) = RAR_MARK.split_at(3);
    let mut across = vec![b'-'; BLOCK - before.len()];
    across.extend_from_slice(before);
    let across_two_files = volume(vec![
        File::holding("a", &across),
        File::holding("b", behind),
    ]);
    let whole = volume(vec![File::holding("a", plain)]);
    vec![
        across_two_files,
        with_bytes_at(&whole, 0, &start_of_a_tar_file()),
    ]
}

fn volume_that_reads_as_a_mail_with_an_attachment_across_two_files() -> Vec<u8> {
    let (before, behind) = FIRST_IN_BASE64.split_at(5);
    let mut start_of_the_attachment =
        b"\r\n--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            .to_vec();
    start_of_the_attachment.extend_from_slice(before);
    let mut first = vec![b'-'; BLOCK - start_of_the_attachment.len()];
    first.extend_from_slice(&start_of_the_attachment);
    let second = [behind, b"\r\n--b--\r\n".as_slice()].concat();
    let mut volume = HfsPlusVolume::of(vec![
        File::holding("a", &first),
        File::holding("b", &second),
    ]);
    volume.boot_blocks =
        b"\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n".to_vec();
    hfs_plus_volume(&volume).bytes
}

#[test]
fn what_an_hfs_volume_holds_that_debar_cannot_read_is_named() {
    const REQUIREMENT: &str = "What An HFS+ Volume Holds That Debar Cannot Read Is Named";
    let bench = Bench::named("hfs-plus-named");
    let plain = text_of(PLAIN, 6_000);
    let packed = |method: u32, bytes: Vec<u8>| {
        volume(vec![compressed(
            "a",
            method,
            &plain,
            Packed::InTheAttribute(bytes),
        )])
    };
    let mut without_its_attribute = File::holding("a", b"");
    without_its_attribute.said_to_be_compressed = true;
    let whole = written(vec![
        File::holding("a", &plain),
        File::holding("b", &plain).in_pieces(1),
    ]);
    let mut lost_leaf = whole.bytes.clone();
    lost_leaf[whole.catalog.start + BLOCK + 8] = 7;
    let mut another_catalog = whole.bytes.clone();
    let spare_at = another_catalog.len() - 1024;
    another_catalog[spare_at + 272 + 19] ^= 1;
    let mut waits_to_be_replayed = HfsPlusVolume::of(vec![File::holding("a", &plain)]);
    let mut journal = vec![0u8; 600];
    journal[3] = 1;
    journal[42..44].copy_from_slice(&u16::try_from(BLOCK + 512).unwrap().to_be_bytes());
    journal[512..516].copy_from_slice(b"JNLx");
    journal[527] = 1;
    waits_to_be_replayed.blocks_of_nothing = vec![journal];
    let mut waits_to_be_replayed = hfs_plus_volume(&waits_to_be_replayed).bytes;
    waits_to_be_replayed[HEADER_AT + 6] = 0x20;
    waits_to_be_replayed[HEADER_AT + 15] = 1;
    let behind_its_stream = [zlib(&plain), b"behind the stream".to_vec()].concat();
    let mut claimed_by_nobody = HfsPlusVolume::of(vec![File::holding("a", &plain)]);
    claimed_by_nobody.blocks_of_nothing = vec![text_of(PLAIN, 90)];
    let mut nothing_in_its_blocks = HfsPlusVolume::of(vec![File::holding("a", &plain)]);
    nothing_in_its_blocks.blocks_of_nothing = vec![vec![0; BLOCK]];
    let mut starts_as_something_else = HfsPlusVolume::of(vec![File::holding("a", &plain)]);
    starts_as_something_else.boot_blocks = text_of(PLAIN, 90);
    let cases = [
        (
            hfs_plus_volume(&starts_as_something_else).bytes,
            "not-built",
        ),
        (packed(13, vec![1, 2, 3]), "undecoded-compression"),
        (packed(11, vec![b'b'; 40]), "damaged-structure"),
        (volume(vec![without_its_attribute]), "damaged-structure"),
        (lost_leaf, "damaged-structure"),
        (another_catalog, "damaged-structure"),
        (packed(3, behind_its_stream), "damaged-structure"),
        (waits_to_be_replayed, "not-built"),
        (
            hfs_plus_volume(&claimed_by_nobody).bytes,
            "damaged-structure",
        ),
        (
            hfs_plus_volume(&nothing_in_its_blocks).bytes,
            "damaged-structure",
        ),
        (in_an_hfs_volume(&whole.bytes), "hfs-volume"),
    ];
    for (case, (bytes, name)) in cases.into_iter().enumerate() {
        let seen = bench.scanned(&bytes);
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {case}");
        assert!(
            seen.named.contains(&name.to_owned()),
            "{REQUIREMENT}: {case}: {seen:?}"
        );
    }
    let behind_the_end_of_a_file =
        with_bytes_at(&whole.bytes, 2 * BLOCK + plain.len() % BLOCK, &[1]);
    let of_another_format = volumes_of_which_a_second_reading_is_named(&plain);
    for bytes in of_another_format.iter().chain([&behind_the_end_of_a_file]) {
        let seen = bench.scanned(bytes);
        assert!(
            seen.named.contains(&"not-built".to_owned()),
            "{REQUIREMENT}: {seen:?}"
        );
    }
    let seen = bench.scanned(&volume_that_reads_as_a_mail_with_an_attachment_across_two_files());
    assert_eq!(seen.detections, [FOUND_FIRST], "{REQUIREMENT}: {seen:?}");
    let seen = bench.scanned(&whole.bytes);
    assert_eq!(seen.verdict, "clean", "{REQUIREMENT}: {seen:?}");
    assert_eq!(seen.named, Vec::<String>::new(), "{REQUIREMENT}");
    let volumes = std::fs::read_dir(VOLUMES_READERS_DISAGREE_ON).unwrap();
    let mut tried = 0;
    for volume in volumes {
        let path = volume.unwrap().path();
        let image = std::fs::read(&path).unwrap();
        let seen = native_scan(&bench.directory, &bench.compiled.image, &image, &[]).unwrap();
        assert_eq!(seen.verdict, "incomplete", "{REQUIREMENT}: {path:?}");
        assert_ne!(seen.named, Vec::<String>::new(), "{REQUIREMENT}: {path:?}");
        tried += 1;
    }
    assert_eq!(tried, 14, "{REQUIREMENT}");
}
