#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/hfs_plus_volume.rs"]
#[allow(dead_code)]
mod hfs_plus_volume;
#[path = "modules/one_format_scans.rs"]
#[allow(dead_code)]
mod one_format_scans;

use std::io::Write as _;

use debar_formats::HFS_PLUS_VOLUMES;
use hfs_plus_volume::{
    BLOCK, File, HEADER_AT, HfsPlusVolume, NODE, Packed, Value, Written, hfs_plus_volume,
};
use one_format_scans::{OneFormat, Scanned};

const MARK: [u8; 1] = *b"H";
const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (1024, &MARK),
};
const VOLUMES_WITHOUT_THE_FIRST_HEADER: OneFormat = OneFormat {
    typed_by: (1024, &[0; 2]),
    ..VOLUMES
};
const HIDDEN: &[u8] = b"content that is there to be found";
const HEADER_BYTES: usize = 512;
const FREE_BLOCKS_AT: usize = 48;
const CATALOG_FORK_AT: usize = 272;
const STARTUP_FORK_AT: usize = 432;
const FIRST_BLOCK_IN_A_FORK_AT: usize = 16;
const LEAVES_COUNTED_AT: usize = 20;
const FILES: usize = 60;

struct Disk {
    written: Written,
    bytes: Vec<u8>,
}

type Change = fn(&mut Disk);

impl Disk {
    fn new() -> Self {
        let mut other_catalog =
            hfs_plus_volume(&HfsPlusVolume::of(vec![File::holding("other", b"")]));
        let mut files: Vec<File> = (0..FILES)
            .map(|number| {
                File::holding(
                    &format!("file {number:03}"),
                    format!("contents of {number}").as_bytes(),
                )
                .with_an_attribute("kind", Value::InTheRecord(vec![1, 2, 3]))
            })
            .collect();
        files.push(File::compressed(
            "packed",
            3,
            5,
            Packed::InTheAttribute(zlib(b"plain")),
        ));
        let mut volume = HfsPlusVolume::of(files);
        volume.boot_blocks = vec![0; HEADER_AT];
        let catalog = other_catalog.catalog.clone();
        volume.blocks_of_nothing = vec![other_catalog.bytes.drain(catalog).collect()];
        let written = hfs_plus_volume(&volume);
        Self {
            bytes: written.bytes.clone(),
            written,
        }
    }

    fn without_the_blocks_of_nothing() -> Self {
        let mut disk = Self::new();
        disk.bytes[BLOCK..3 * BLOCK].fill(0);
        let map = disk.written.allocation.start;
        disk.bytes[map] &= !0b0110_0000;
        for header in [HEADER_AT, disk.spare_header_at()] {
            let free = disk.word(header + FREE_BLOCKS_AT);
            disk.put_word(header + FREE_BLOCKS_AT, free + 2);
        }
        disk
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn word(&self, at: usize) -> usize {
        usize::try_from(u32::from_be_bytes(
            self.bytes[at..at + 4].try_into().unwrap(),
        ))
        .unwrap()
    }

    fn put_word(&mut self, at: usize, word: usize) {
        self.put(at, &u32::try_from(word).unwrap().to_be_bytes());
    }

    fn half(&self, at: usize) -> usize {
        usize::from(u16::from_be_bytes([self.bytes[at], self.bytes[at + 1]]))
    }

    fn spare_header_at(&self) -> usize {
        self.bytes.len() - 1024
    }

    fn free_space_of(&self, node_at: usize) -> usize {
        let records = self.half(node_at + 10);
        node_at + self.half(node_at + NODE - 2 * (records + 1))
    }

    fn scanned(&self) -> Scanned {
        let marked = if self.bytes[HEADER_AT] == MARK[0] {
            VOLUMES
        } else {
            VOLUMES_WITHOUT_THE_FIRST_HEADER
        };
        marked.scanned(&self.bytes)
    }
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

const CHANGES: &[(&str, Change)] = &[
    ("the version of the other mark", |disk| {
        disk.put(HEADER_AT + 2, &[0, 5]);
        let spare = disk.spare_header_at();
        disk.put(spare + 2, &[0, 5]);
    }),
    ("the mark of the other version", |disk| {
        disk.put(HEADER_AT, b"HX");
    }),
    ("a header whose blocks are of no size", |disk| {
        disk.put_word(HEADER_AT + 40, 0);
    }),
    ("no header but the spare one", |disk| {
        disk.put(HEADER_AT, &[0; HEADER_BYTES]);
    }),
    ("a spare header that names another catalog", |disk| {
        let at = disk.spare_header_at() + CATALOG_FORK_AT + FIRST_BLOCK_IN_A_FORK_AT;
        disk.put_word(at, 1);
    }),
    ("something else in place of the spare header", |disk| {
        let at = disk.spare_header_at();
        disk.put(at, &[0; HEADER_BYTES]);
        disk.put(at, HIDDEN);
    }),
    ("a startup file", |disk| {
        let at = 2 * BLOCK;
        disk.put(at, HIDDEN);
        for header in [HEADER_AT, disk.spare_header_at()] {
            disk.put_word(header + STARTUP_FORK_AT + 4, HIDDEN.len());
            disk.put_word(header + STARTUP_FORK_AT + 12, 1);
            disk.put_word(header + STARTUP_FORK_AT + FIRST_BLOCK_IN_A_FORK_AT, 2);
            disk.put_word(header + STARTUP_FORK_AT + FIRST_BLOCK_IN_A_FORK_AT + 4, 1);
        }
    }),
    ("a leaf only the index reaches", |disk| {
        let catalog = disk.written.catalog.start;
        let first = catalog + NODE * disk.word(catalog + 24);
        let records = disk.half(first + 10);
        disk.put_word(first, 0);
        disk.put_word(catalog + LEAVES_COUNTED_AT, records);
    }),
    ("a node nothing reaches", |disk| {
        let catalog = disk.written.catalog.start;
        let first = catalog + NODE * disk.word(catalog + 24);
        let second = catalog + NODE * disk.word(first);
        let records = disk.half(second + 10);
        let counted = disk.word(catalog + LEAVES_COUNTED_AT);
        let after = disk.word(second);
        disk.put_word(first, after);
        disk.put_word(catalog + LEAVES_COUNTED_AT, counted - records);
        disk.put(second, &[0; NODE]);
        disk.put(second, HIDDEN);
    }),
    ("free space in a leaf of the catalog", |disk| {
        let leaf = disk.written.catalog.start + NODE;
        let at = disk.free_space_of(leaf);
        disk.put(at, HIDDEN);
    }),
    ("free space in a leaf behind zeros", |disk| {
        let node = disk.written.catalog.start + 2 * NODE;
        let at = disk.free_space_of(node);
        disk.put(at + 40, HIDDEN);
    }),
    ("the last of the nodes nothing reaches", |disk| {
        let attributes = disk.written.attributes.start;
        let nodes = (disk.written.attributes.end - attributes) / NODE;
        let last = attributes + (nodes - 1) * NODE;
        disk.put(attributes + 16, &[0; 12]);
        disk.put(attributes + NODE, &vec![0; (nodes - 1) * NODE]);
        disk.put(last, HIDDEN);
    }),
    ("free space in a leaf of the attributes", |disk| {
        let leaf = disk.written.attributes.start + NODE;
        let at = disk.free_space_of(leaf);
        disk.put(at, HIDDEN);
    }),
    ("the record of a header kept for nobody", |disk| {
        let at = disk.written.catalog.start + 120;
        disk.put(at, HIDDEN);
    }),
    ("the map of the nodes behind its last", |disk| {
        let at = disk.written.catalog.start
            + 248
            + disk.word(disk.written.catalog.start + 36).div_ceil(8);
        disk.put(at, HIDDEN);
    }),
    ("the bitmap behind its last bit", |disk| {
        let at = disk.written.allocation.start + disk.word(HEADER_AT + 44).div_ceil(8);
        disk.put(at, HIDDEN);
    }),
    ("bytes behind a stream in an attribute", |disk| {
        let packed = zlib(b"plain");
        let at = disk
            .bytes
            .windows(packed.len())
            .position(|window| window == packed);
        if let Some(at) = at {
            disk.put(at + 2, b"\x03\x00\0\0\0\x01");
        }
    }),
    ("a journal that waits to be replayed", |disk| {
        let block = 1;
        disk.put(HEADER_AT + 4, &[0, 0, 0x20, 0]);
        disk.put_word(HEADER_AT + 12, block);
        disk.put(block * BLOCK, &[0; 52]);
        disk.put_word(block * BLOCK, 1);
        disk.put_word(block * BLOCK + 40, block * BLOCK + 512);
        disk.put(block * BLOCK + 512, b"xLNJ");
        disk.put(block * BLOCK + 520, &[0, 2, 0, 0, 0, 0, 0, 0]);
        disk.put(block * BLOCK + 528, &[0, 4, 0, 0, 0, 0, 0, 0]);
    }),
];

fn is_all_seen(seen: &Scanned) -> bool {
    let holds = |wanted: &[u8]| seen.objects.iter().any(|object| object.starts_with(wanted));
    (0..FILES).all(|number| holds(format!("contents of {number}").as_bytes()))
}

#[test]
fn a_volume_that_agrees_with_itself_is_scanned_whole() {
    let volume = Disk::new();
    let seen = volume.scanned();
    assert!(!seen.is_silent());
    let catalog = volume.bytes[BLOCK..].iter().position(|byte| *byte != 0);
    assert!(catalog.is_some());
    let volume = Disk::without_the_blocks_of_nothing();
    let seen = volume.scanned();
    assert!(is_all_seen(&seen));
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn a_volume_that_contradicts_itself_is_read_both_ways_or_named() {
    let mut silent = Vec::new();
    for (one, (name, change)) in CHANGES.iter().enumerate() {
        for (another, also) in [("alone", None)].into_iter().chain(
            CHANGES[one + 1..]
                .iter()
                .map(|(name, also)| (*name, Some(also))),
        ) {
            let mut volume = Disk::without_the_blocks_of_nothing();
            change(&mut volume);
            if let Some(also) = also {
                also(&mut volume);
            }
            let hides = volume
                .bytes
                .windows(HIDDEN.len())
                .any(|window| window == HIDDEN);
            let seen = volume.scanned();
            let shows_the_hidden =
                !hides || seen.objects.iter().any(|object| object.starts_with(HIDDEN));
            let needs_a_name = [name, another].iter().any(|name| {
                name.starts_with("a journal")
                    || name.starts_with("bytes behind")
                    || name.starts_with("a spare header that")
                        && !another.starts_with("something else")
            });
            let is_clean = seen.is_silent();
            if is_clean && (needs_a_name || !shows_the_hidden || !is_all_seen(&seen)) {
                silent.push(format!("{name}, {another}: {:?}", seen.named()));
            }
        }
    }
    assert_eq!(silent, Vec::<String>::new());
}

#[test]
fn each_contradiction_alone_is_named_for_what_it_is() {
    const READ_WHOLE: [&str; 4] = [
        "free space in a leaf behind zeros",
        "free space in a leaf of the attributes",
        "free space in a leaf of the catalog",
        "the record of a header kept for nobody",
    ];
    for (name, change) in CHANGES {
        let mut volume = Disk::without_the_blocks_of_nothing();
        change(&mut volume);
        let expected: &[&str] = match *name {
            "a journal that waits to be replayed" => &["NotBuilt"],
            name if READ_WHOLE.contains(&name) => &[],
            _ => &["DamagedStructure"],
        };
        assert_eq!(volume.scanned().named(), expected, "{name}");
    }
}
