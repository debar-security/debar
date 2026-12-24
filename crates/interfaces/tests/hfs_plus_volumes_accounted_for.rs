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
            .with_an_attribute("empty", Value::InTheRecord(Vec::new()))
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

fn put_word(bytes: &mut [u8], at: usize, word: u32) {
    bytes[at..at + 4].copy_from_slice(&word.to_be_bytes());
}

fn data_fork_of(volume: &Written, contents: &[u8]) -> usize {
    let length = u64::try_from(contents.len()).unwrap().to_be_bytes();
    let catalog = &volume.bytes[volume.catalog.clone()];
    volume.catalog.start
        + catalog
            .windows(length.len())
            .position(|window| window == length)
            .unwrap()
}

#[test]
fn a_fork_that_is_not_all_there_is_named_and_what_there_is_is_scanned() {
    let contents = text(1, 9_001);
    let whole = written(vec![
        File::holding("one", &contents),
        File::holding("more", &text(2, 30 * BLOCK)).in_pieces(30),
    ]);
    let fork = data_fork_of(&whole, &contents);
    let blocks = u32::try_from(whole.bytes.len() / BLOCK).unwrap();
    let holds = |changed: &[u8], length: usize| {
        let seen = VOLUMES.scanned(changed);
        assert_eq!(seen.named(), [DAMAGED], "{length}");
        assert!(
            seen.objects
                .iter()
                .any(|object| length > 0 && *object == contents[..length]),
            "{length}"
        );
    };

    let mut longer_than_its_extents = whole.bytes.clone();
    put_word(&mut longer_than_its_extents, fork + 4, 9_001 + 3 * 4_096);
    let seen = VOLUMES.scanned(&longer_than_its_extents);
    assert_eq!(seen.named(), [DAMAGED]);
    assert!(
        seen.objects
            .iter()
            .any(|object| object.len() == 3 * BLOCK && object.starts_with(&contents))
    );

    let first = u32::from_be_bytes(whole.bytes[fork + 16..fork + 20].try_into().unwrap());
    let mut ends_outside = whole.bytes.clone();
    put_word(&mut ends_outside, fork + 20, 1);
    put_word(&mut ends_outside, fork + 24, blocks + 7);
    put_word(&mut ends_outside, fork + 28, 2);
    assert!(first > 0);
    let seen = VOLUMES.scanned(&ends_outside);
    assert!(seen.named().contains(&DAMAGED.to_owned()));
    assert_eq!(seen.times_holding(&contents[..BLOCK]), 1);

    let further = whole.extents.start + NODE;
    let mut without_its_further_extents = whole.bytes.clone();
    without_its_further_extents[further + 8] = 0;
    assert!(
        VOLUMES
            .scanned(&without_its_further_extents)
            .named()
            .contains(&DAMAGED.to_owned())
    );
    let mut cut = whole.bytes.clone();
    put_word(&mut cut, fork + 4, 5_000);
    put_word(&mut cut, fork + 20, 1);
    holds(&cut, BLOCK);
}

#[test]
fn a_tree_that_is_damaged_is_named_though_no_file_needs_it() {
    let whole = written(vec![
        File::holding("one", &text(1, 50))
            .with_an_attribute("kind", Value::InTheRecord(text(2, 30))),
    ]);
    for tree in [&whole.extents, &whole.catalog, &whole.attributes] {
        for (at, byte) in [(8, 9), (32, 3), (36, 0x7f)] {
            let mut file = whole.bytes.clone();
            file[tree.start + at] = byte;
            let named = VOLUMES.scanned(&file).named();
            assert!(named.contains(&DAMAGED.to_owned()), "{at}: {named:?}");
        }
    }
    for tree in [&whole.catalog, &whole.attributes] {
        for (at, byte) in [(3, 7), (8, 0), (9, 2), (23, 0), (NODE - 1, 0x7f)] {
            let mut file = whole.bytes.clone();
            file[tree.start + NODE + at] = byte;
            let in_the_header = at == 23;
            if in_the_header {
                file = whole.bytes.clone();
                file[tree.start + at] = byte;
            }
            let named = VOLUMES.scanned(&file).named();
            assert!(named.contains(&DAMAGED.to_owned()), "{at}: {named:?}");
        }
    }
}

#[test]
fn bytes_on_every_side_of_both_headers_are_scanned() {
    let hidden = text(8, 200);
    let whole = written(vec![File::holding("one", &text(1, 50))]).bytes;
    let end = whole.len();
    for (at, starts_at, ends_at) in [
        (300, 0, HEADER_AT),
        (HEADER_AT + 512, HEADER_AT + 512, BLOCK),
        (end - BLOCK + 5, end - BLOCK, end - 1024),
        (end - 512, end - 512, end),
    ] {
        let mut file = whole.clone();
        file[at..at + hidden.len()].copy_from_slice(&hidden);
        let seen = VOLUMES.scanned(&file);
        assert_eq!(seen.times_holding(&file[starts_at..ends_at]), 1, "{at}");
        let is_typed_as_a_volume_again = file[starts_at..].starts_with(&MARK);
        if !is_typed_as_a_volume_again {
            assert_eq!(seen.named(), Vec::<String>::new(), "{at}");
        }
    }
}

#[test]
fn a_list_of_chunks_that_does_not_fit_its_file_is_named() {
    let contents = text(1, 2 * CHUNK + 900);
    let packed = |method: u32, change: &dyn Fn(&mut Vec<u8>)| {
        let mut fork = match packed_by(method, &contents) {
            Packed::InTheResourceFork(packed) | Packed::InTheAttribute(packed) => packed,
        };
        change(&mut fork);
        let file = File::compressed(
            "packed",
            method,
            contents.len(),
            Packed::InTheResourceFork(fork),
        );
        scanned(vec![file]).named()
    };
    for method in [4, 8, 10, 12] {
        assert_eq!(packed(method, &|_| {}), Vec::<String>::new(), "{method}");
    }
    let table = |fork: &[u8]| {
        usize::try_from(u32::from_be_bytes(fork[..4].try_into().unwrap())).unwrap() + 4
    };
    for (entry, bytes) in [
        (0, 2u32),
        (0, 4),
        (4, 0x00ff_ffff),
        (8, 0x00ff_ffff),
        (8, 0),
    ] {
        let changed = |fork: &mut Vec<u8>| {
            let at = table(fork) + entry;
            fork[at..at + 4].copy_from_slice(&bytes.to_le_bytes());
        };
        assert_eq!(packed(4, &changed), [DAMAGED], "{entry} {bytes}");
    }
    for method in [8, 10, 12] {
        for (entry, bytes) in [(0, 8u32), (4, 0x00ff_ffff), (4, 1), (12, 0x00ff_ffff)] {
            let changed = |fork: &mut Vec<u8>| {
                fork[entry..entry + 4].copy_from_slice(&bytes.to_le_bytes());
            };
            assert_eq!(
                packed(method, &changed),
                [DAMAGED],
                "{method} {entry} {bytes}"
            );
        }
    }
}

#[test]
fn zeros_before_and_inside_what_an_own_file_keeps_for_nobody_cost_nothing_of_it() {
    let whole = written(vec![File::holding("one", &text(1, 50))]);
    let leaf = whole.catalog.start + NODE;
    let mut file = whole.bytes;
    let records = usize::from(u16::from_be_bytes(
        file[leaf + 10..leaf + 12].try_into().unwrap(),
    ));
    let offsets = leaf + NODE - 2 * (records + 1);
    let free = usize::from(u16::from_be_bytes(
        file[offsets..offsets + 2].try_into().unwrap(),
    ));
    let hidden = text(8, 100);
    let at = leaf + free + 600;
    file[at..at + hidden.len()].copy_from_slice(&hidden);
    file[offsets - 9] = 7;
    let seen = VOLUMES.scanned(&file);
    for starts_at in [leaf + free, at] {
        assert_eq!(
            seen.times_holding(&file[starts_at..offsets]),
            1,
            "{starts_at}"
        );
    }
}
