#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/hfs_plus_volume.rs"]
#[allow(dead_code)]
mod hfs_plus_volume;
#[path = "../../../acceptance/src/lzfse_stream.rs"]
#[allow(dead_code)]
mod lzfse_stream;
#[path = "modules/one_format_scans.rs"]
mod one_format_scans;

use std::io::Write as _;

use debar_formats::HFS_PLUS_VOLUMES;
use debar_scan::{NotScannedCause, Verdict};
use hfs_plus_volume::{
    BLOCK, CHUNK, File, HEADER_AT, HfsPlusVolume, NODE, Packed, Value, Written,
    chunks_between_offsets, chunks_in_a_resource, hfs_plus_volume,
};
use lzfse_stream::{BlockKind, bare_lzvn, lzfse_stream};
use one_format_scans::{MARK, OneFormat, Scanned};

const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (0, &MARK),
};
const DAMAGED: &str = "DamagedStructure";
const UNDECODED: &str = "UndecodedCompression";
const EVERY_METHOD: [u32; 9] = [1, 3, 4, 7, 8, 9, 10, 11, 12];

fn text(name: usize, bytes: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of file {name}\n").into_bytes())
        .take(bytes)
        .collect()
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn behind(mark: u8, contents: &[u8]) -> Vec<u8> {
    let mut stored = vec![mark];
    stored.extend(contents);
    stored
}

fn packed_by(method: u32, contents: &[u8]) -> Packed {
    let chunks = |pack: fn(&[u8]) -> Vec<u8>| contents.chunks(CHUNK).map(pack).collect::<Vec<_>>();
    let lzfse = |chunk: &[u8]| {
        lzfse_stream(
            chunk,
            &[BlockKind::PackedWeights, BlockKind::PlainWeights],
            20_000,
        )
    };
    match method {
        1 => Packed::InTheAttribute(contents.to_vec()),
        3 => Packed::InTheAttribute(zlib(contents)),
        4 => Packed::InTheResourceFork(chunks_in_a_resource(&chunks(zlib))),
        7 => Packed::InTheAttribute(bare_lzvn(contents)),
        8 => Packed::InTheResourceFork(chunks_between_offsets(&chunks(bare_lzvn))),
        9 => Packed::InTheAttribute(behind(0xcc, contents)),
        10 => {
            Packed::InTheResourceFork(chunks_between_offsets(&chunks(|chunk| behind(0xcc, chunk))))
        }
        11 => Packed::InTheAttribute(lzfse(contents)),
        _ => Packed::InTheResourceFork(chunks_between_offsets(&chunks(lzfse))),
    }
}

fn marked(mut volume: HfsPlusVolume) -> HfsPlusVolume {
    volume.boot_blocks = vec![MARK[0]; HEADER_AT];
    volume
}

fn written(files: Vec<File>) -> Written {
    hfs_plus_volume(&marked(HfsPlusVolume::of(files)))
}

fn scanned(files: Vec<File>) -> Scanned {
    VOLUMES.scanned(&written(files).bytes)
}

fn compressed(method: u32, bytes: usize) -> (File, Vec<u8>) {
    let contents = text(100 + usize::try_from(method).unwrap(), bytes);
    let file = File::compressed(
        &format!("compressed {method}"),
        method,
        contents.len(),
        packed_by(method, &contents),
    );
    (file, contents)
}

fn files_of_every_kind() -> Vec<File> {
    let mut files = vec![
        File::holding("whole", &text(1, 9000)),
        File::holding("scattered", &text(2, 30 * BLOCK + 77)).in_pieces(30),
        File::holding("both forks", &text(3, 100))
            .with_a_resource_fork(&text(4, 13 * BLOCK))
            .in_pieces(13),
        File::holding("a link to another", b"/etc/hosts").of_mode(0o120_777),
        File::holding("attributes", &text(5, 10))
            .with_an_attribute("small", Value::InTheRecord(text(6, 300)))
            .with_an_attribute("large", Value::InAFork(text(7, 12 * BLOCK + 5)))
            .in_pieces(12),
    ];
    for method in EVERY_METHOD {
        files.push(compressed(method, 1500).0);
    }
    files
}

#[test]
fn everything_in_a_volume_is_handed_on_once() {
    let seen = scanned(files_of_every_kind());
    for contents in [
        text(1, 9000),
        text(2, 30 * BLOCK + 77),
        text(3, 100),
        text(4, 13 * BLOCK),
        b"/etc/hosts".to_vec(),
        text(5, 10),
        text(6, 300),
        text(7, 12 * BLOCK + 5),
    ]
    .into_iter()
    .chain(EVERY_METHOD.map(|method| compressed(method, 1500).1))
    {
        assert_eq!(
            seen.times_holding(&contents),
            1,
            "{}",
            String::from_utf8_lossy(&contents[..contents.len().min(40)])
        );
    }
    assert_eq!(seen.named(), Vec::<String>::new());
    assert_eq!(seen.report.verdict, Verdict::NothingFound);
}

#[test]
fn a_part_a_module_forgets_is_named_whichever_it_is() {
    let file = written(files_of_every_kind()).bytes;
    let parts = VOLUMES.scanned(&file).objects.len();
    assert!(parts > 20, "{parts}");
    for the_part in 0..parts {
        let report = VOLUMES.scanned_forgetting(&file, the_part).report;
        assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{the_part}");
        assert!(
            report
                .not_scanned
                .iter()
                .all(|named| named.cause == NotScannedCause::NotAccountedFor),
            "{the_part}: {:?}",
            report.not_scanned
        );
    }
    assert_eq!(
        VOLUMES.scanned_forgetting(&file, parts).report.verdict,
        Verdict::NothingFound
    );
}

#[test]
fn a_file_compressed_in_many_chunks_is_read_in_every_method() {
    for method in EVERY_METHOD {
        let in_the_fork = [4, 8, 10, 12].contains(&method);
        let bytes = if in_the_fork { 3 * CHUNK + 1234 } else { 3000 };
        let (file, contents) = compressed(method, bytes);
        let seen = scanned(vec![file]);
        assert_eq!(seen.times_holding(&contents), 1, "{method}");
        assert_eq!(seen.named(), Vec::<String>::new(), "{method}");
    }
}

#[test]
fn a_chunk_stored_behind_its_mark_is_read_as_it_is() {
    let contents = text(1, CHUNK + 500);
    let chunks = |mark: u8| {
        contents
            .chunks(CHUNK)
            .map(|chunk| behind(mark, chunk))
            .collect::<Vec<_>>()
    };
    for (method, fork) in [
        (4, chunks_in_a_resource(&chunks(0xff))),
        (8, chunks_between_offsets(&chunks(0x06))),
        (12, chunks_between_offsets(&chunks(0xff))),
    ] {
        let file = File::compressed(
            "stored",
            method,
            contents.len(),
            Packed::InTheResourceFork(fork),
        );
        let seen = scanned(vec![file]);
        assert_eq!(seen.times_holding(&contents), 1, "{method}");
        assert_eq!(seen.named(), Vec::<String>::new(), "{method}");
    }
}

#[test]
fn a_method_that_is_not_read_is_named() {
    for method in [0, 2, 5, 13, 14, 0xffff_ffff] {
        let file = File::compressed("other", method, 5, Packed::InTheAttribute(vec![1, 2, 3]));
        assert_eq!(scanned(vec![file]).named(), [UNDECODED], "{method}");
    }
}

#[test]
fn content_that_is_not_all_there_is_named_and_what_there_is_is_scanned() {
    let contents = text(1, 3 * CHUNK);
    for method in [8, 10, 12, 4] {
        let mut fork = match packed_by(method, &contents) {
            Packed::InTheResourceFork(packed) | Packed::InTheAttribute(packed) => packed,
        };
        let end = if method == 4 {
            fork.len() - 74
        } else {
            fork.len()
        };
        fork[end - 200..end].fill(0);
        if method == 10 {
            fork.truncate(end - 200);
        }
        let file = File::compressed(
            "damaged",
            method,
            contents.len(),
            Packed::InTheResourceFork(fork),
        );
        let seen = scanned(vec![file]);
        assert_eq!(seen.named(), [DAMAGED], "{method}");
        assert!(
            seen.objects
                .iter()
                .any(|object| object.starts_with(&contents[..2 * CHUNK])),
            "{method}"
        );
    }
}

#[test]
fn a_file_said_to_be_compressed_that_is_not_is_named() {
    let mut file = File::holding("nothing", b"");
    file.said_to_be_compressed = true;
    assert_eq!(scanned(vec![file]).named(), [DAMAGED]);
}

#[test]
fn a_catalog_of_many_leaves_is_read_to_its_end() {
    let files = (0..12_000)
        .map(|number| File::holding(&format!("file {number}"), b""))
        .chain([File::holding("the last", &text(9, 700))])
        .collect();
    let seen = scanned(files);
    assert_eq!(seen.times_holding(&text(9, 700)), 1);
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn bytes_the_volume_does_not_give_to_a_file_are_scanned_or_named() {
    let hidden = text(8, 700);
    let mut file = written(vec![File::holding("one", &text(1, 50))]).bytes;
    let behind_the_header = HEADER_AT + 512..BLOCK;
    file[2000..2700].copy_from_slice(&hidden);
    let seen = VOLUMES.scanned(&file);
    assert_eq!(seen.times_holding(&file[behind_the_header]), 1);
    assert_eq!(seen.named(), Vec::<String>::new());

    let mut behind = marked(HfsPlusVolume::of(vec![File::holding("one", &text(1, 50))]));
    behind.behind_the_volume.clone_from(&hidden);
    let seen = VOLUMES.scanned(&hfs_plus_volume(&behind).bytes);
    assert_eq!(seen.times_holding(&hidden), 1);
    assert_eq!(seen.named(), Vec::<String>::new());

    let mut slack = written(vec![File::holding("one", &text(1, 50))]).bytes;
    slack[BLOCK + 100..BLOCK + 800].copy_from_slice(&hidden);
    let seen = VOLUMES.scanned(&slack);
    assert_eq!(seen.times_holding(&text(1, 50)), 1);
    assert_eq!(seen.times_holding(&slack[BLOCK + 50..2 * BLOCK]), 1);
    assert_eq!(seen.named(), Vec::<String>::new());

    let mut nobody = marked(HfsPlusVolume::of(vec![File::holding("one", &text(1, 50))]));
    nobody.blocks_of_nothing = vec![hidden];
    let seen = VOLUMES.scanned(&hfs_plus_volume(&nobody).bytes);
    assert_eq!(seen.report.verdict, Verdict::NotWhollyScanned);
}

#[test]
fn blocks_kept_behind_the_end_of_a_file_are_no_loss() {
    let mut file = File::holding("grows", &text(1, 5000));
    file.blocks_behind_the_end = 6;
    let seen = scanned(vec![file]);
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn a_volume_cut_short_never_passes_as_scanned() {
    let whole = written(vec![
        File::holding("one", &text(1, 9000)),
        File::holding("two", &text(2, 9000)).with_a_resource_fork(&text(3, 900)),
    ]);
    for length in (2 * HEADER_AT..whole.bytes.len()).step_by(BLOCK / 2) {
        let seen = VOLUMES.scanned(&whole.bytes[..length]);
        if whole.bytes[length..].iter().any(|byte| *byte != 0) {
            assert_eq!(seen.report.verdict, Verdict::NotWhollyScanned, "{length}");
        }
    }
}

#[test]
fn a_byte_changed_in_the_tables_never_hides_a_file_silently() {
    let contents = [text(1, 4000), text(2, 4096), text(3, 900), text(4, 1500)];
    let whole = written(vec![
        File::holding("one", &contents[0]),
        File::holding("two", &contents[1]).with_a_resource_fork(&contents[2]),
        File::compressed("three", 7, 1500, packed_by(7, &contents[3])),
    ]);
    let own = [
        HEADER_AT..HEADER_AT + 512,
        whole.extents.start..whole.extents.start + 200,
        whole.catalog.start..whole.catalog.end,
        whole.attributes.start..whole.attributes.end,
        whole.allocation.start..whole.allocation.start + 16,
    ];
    let mut silent = Vec::new();
    for at in own.into_iter().flatten() {
        if whole.bytes[at] == 0 && (at % 7 != 0 || at % NODE > 700 && at % NODE < NODE - 64) {
            continue;
        }
        for flip in [0x01, 0x80, 0xff] {
            let mut file = whole.bytes.clone();
            file[at] ^= flip;
            let seen = VOLUMES.scanned(&file);
            let is_seen = |contents: &Vec<u8>| {
                seen.objects.iter().any(|object| {
                    let rest = contents.strip_prefix(object.as_slice());
                    object.len() == contents.len()
                        || object.starts_with(contents)
                        || rest.is_some_and(|rest| {
                            seen.objects.iter().any(|object| object.starts_with(rest))
                        })
                })
            };
            let all_seen = contents.iter().all(is_seen);
            if !all_seen && seen.report.verdict == Verdict::NothingFound {
                silent.push((at, flip));
            }
        }
    }
    assert_eq!(silent, []);
}
