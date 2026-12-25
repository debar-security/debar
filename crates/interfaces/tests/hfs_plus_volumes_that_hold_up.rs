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

use std::ops::Range;

use debar_formats::HFS_PLUS_VOLUMES;
use hfs_plus_volume::{
    BLOCK, Chained, File, Folder, HEADER_AT, HfsPlusVolume, Link, NODE, Value, Written,
    hfs_plus_volume,
};
use one_format_scans::{MARK, OneFormat};

const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (0, &MARK),
};
const DAMAGED: &str = "DamagedStructure";
const LINKED_FILES: &str = "\0\0\0\0HFS+ Private Data";
const SPARE_FROM_THE_END: usize = 1024;
const HEADER_BYTES: usize = 512;
const FILES_COUNTED_AT: usize = 32;
const FOLDERS_COUNTED_AT: usize = 36;
const FREE_BLOCKS_AT: usize = 48;
const NEXT_NUMBER_AT: usize = 64;
const TREE_HEADER_AT: usize = 14;

fn named(volume: &[u8]) -> Vec<String> {
    let mut typed = volume.to_vec();
    typed[..MARK.len()].copy_from_slice(&MARK);
    VOLUMES.scanned(&typed).named()
}

fn sound(volume: HfsPlusVolume) -> Written {
    let mut volume = volume;
    volume.boot_blocks = vec![MARK[0]; HEADER_AT];
    hfs_plus_volume(&volume)
}

fn folder(name: &str, within: Option<usize>, files: Vec<File>) -> Folder {
    Folder {
        name: name.to_owned(),
        within,
        files,
    }
}

fn leading_to(name: &str, number: u32, chained: Option<Chained>) -> File {
    File::holding(name, b"").linked(Link {
        leads_to_another_file: true,
        number,
        chained,
    })
}

fn linked_file(name: &str, links: u32, chained: Option<Chained>) -> File {
    File::holding(name, b"held once").linked(Link {
        leads_to_another_file: false,
        number: links,
        chained,
    })
}

const fn chained(first: u32, before: u32, after: u32) -> Chained {
    Chained {
        first,
        before,
        after,
    }
}

fn with_links(links: Vec<File>, linked: Vec<File>) -> HfsPlusVolume {
    HfsPlusVolume::of(links).with_a_folder(folder(LINKED_FILES, None, linked))
}

fn many_files() -> HfsPlusVolume {
    let files = (0..90)
        .map(|number| {
            File::holding(&format!("file {number:03}"), b"contents")
                .with_an_attribute("kind", Value::InTheRecord(vec![1, 2, 3]))
        })
        .collect();
    HfsPlusVolume::of(files)
}

fn in_many_pieces() -> HfsPlusVolume {
    HfsPlusVolume::of(vec![
        File::holding("data", &vec![7; 20 * BLOCK]).in_pieces(20),
        File::holding("resource", b"")
            .with_a_resource_fork(&vec![8; 12 * BLOCK])
            .in_pieces(12),
        File::holding("attribute", b"")
            .with_an_attribute("large", Value::InAFork(vec![9; 18 * BLOCK]))
            .in_pieces(18),
    ])
}

fn with_folders() -> HfsPlusVolume {
    HfsPlusVolume::of(vec![
        File::holding("Zeta", b"1"),
        File::holding("alpha", b"2"),
        File::holding("\u{416}", b"3"),
        File::holding("\u{434}", b"4"),
        File::holding("\u{c9}t\u{e9}", b"5"),
    ])
    .with_a_folder(folder("outer", None, vec![File::holding("one", b"6")]))
    .with_a_folder(folder("inner", Some(0), vec![File::holding("two", b"7")]))
    .with_a_folder(folder("empty", Some(1), Vec::new()))
}

#[test]
fn a_whole_volume_is_named_for_nothing() {
    let two_links = |chain: [Option<Chained>; 3]| {
        with_links(
            vec![leading_to("a", 18, chain[0]), leading_to("b", 18, chain[1])],
            vec![linked_file("iNode18", 2, chain[2])],
        )
    };
    for (case, volume) in [
        ("empty", HfsPlusVolume::of(Vec::new())),
        ("many files", many_files()),
        ("many pieces", in_many_pieces()),
        ("folders", with_folders()),
        ("links", two_links([None; 3])),
        (
            "links in a chain",
            two_links([
                Some(chained(0, 0, 17)),
                Some(chained(0, 16, 0)),
                Some(chained(16, 0, 0)),
            ]),
        ),
        ("a file nobody links to", with_links(Vec::new(), Vec::new())),
    ] {
        assert_eq!(named(&sound(volume).bytes), Vec::<String>::new(), "{case}");
    }
}

#[test]
fn a_tree_of_attributes_as_macos_heads_it_holds_up_and_no_other_tree_does() {
    const TYPE_AT: usize = 50;
    const WHAT_ITS_KEYS_ARE_AT: usize = 52;
    const ONLY_LONG_KEYS: u32 = 2;
    let mut volume = Changed::of(many_files());
    let attributes = volume.written.attributes.start;
    volume.put(attributes + TYPE_AT, &[0xff]);
    volume.put_word(attributes + WHAT_ITS_KEYS_ARE_AT, ONLY_LONG_KEYS);
    assert_eq!(named(&volume.written.bytes), Vec::<String>::new());
    let catalog = volume.written.catalog.start;
    volume.put(catalog + TYPE_AT, &[0xff]);
    assert_eq!(named(&volume.written.bytes), [DAMAGED]);
}

#[test]
fn links_that_do_not_agree_with_the_file_they_lead_to_are_named() {
    let one = |links| vec![linked_file("iNode17", links, None)];
    let link = |number| vec![leading_to("a", number, None)];
    let chain = |links: [Option<Chained>; 2], linked| {
        with_links(
            vec![leading_to("a", 18, links[0]), leading_to("b", 18, links[1])],
            vec![linked_file("iNode18", 2, linked)],
        )
    };
    for (case, volume) in [
        ("one link more counted", with_links(link(17), one(2))),
        ("a link to nothing", with_links(link(18), one(1))),
        (
            "a file without a link",
            with_links(vec![File::holding("a", b"")], one(0)),
        ),
        (
            "a link without the folder",
            HfsPlusVolume::of(vec![leading_to("a", 17, None)]),
        ),
        (
            "a chain from elsewhere",
            chain(
                [Some(chained(0, 0, 17)), Some(chained(0, 16, 0))],
                Some(chained(17, 0, 0)),
            ),
        ),
        (
            "a chain that goes on",
            chain(
                [Some(chained(0, 0, 17)), Some(chained(0, 16, 16))],
                Some(chained(16, 0, 0)),
            ),
        ),
        (
            "a chain that goes back elsewhere",
            chain(
                [Some(chained(0, 0, 17)), Some(chained(0, 0, 0))],
                Some(chained(16, 0, 0)),
            ),
        ),
        (
            "a chain nothing starts",
            chain([None; 2], Some(chained(16, 0, 0))),
        ),
        (
            "a chain of one link",
            chain([Some(chained(0, 0, 17)), None], Some(chained(16, 0, 0))),
        ),
    ] {
        assert_eq!(named(&sound(volume).bytes), [DAMAGED], "{case}");
    }
}

struct Changed {
    written: Written,
}

impl Changed {
    fn of(volume: HfsPlusVolume) -> Self {
        Self {
            written: sound(volume),
        }
    }

    fn word(&self, at: usize) -> u32 {
        u32::from_be_bytes(self.written.bytes[at..at + 4].try_into().unwrap())
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        self.written.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn put_word(&mut self, at: usize, word: u32) {
        self.put(at, &word.to_be_bytes());
    }

    fn put_in_both_headers(&mut self, at: usize, word: u32) {
        let spare = self.written.bytes.len() - SPARE_FROM_THE_END;
        self.put_word(HEADER_AT + at, word);
        self.put_word(spare + at, word);
    }

    fn at(&self, bytes: &[u8], within: Range<usize>) -> usize {
        let start = within.start;
        let found = self.written.bytes[within]
            .windows(bytes.len())
            .position(|window| window == bytes);
        start + found.unwrap()
    }

    fn key_in_the_catalog(&self, parent: u32, name: &str) -> usize {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut key = u16::try_from(6 + 2 * units.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        key.extend(parent.to_be_bytes());
        key.extend(u16::try_from(units.len()).unwrap().to_be_bytes());
        key.extend(units.iter().flat_map(|unit| unit.to_be_bytes()));
        self.at(&key, self.written.catalog.clone())
    }

    fn body_in_the_catalog(&self, parent: u32, name: &str) -> usize {
        self.key_in_the_catalog(parent, name) + 8 + 2 * name.encode_utf16().count()
    }
}

type Change = fn(&mut Changed);

const CHANGES_OF_FOLDERS: &[(&str, Change)] = &[
    ("two folders each in the other", |volume| {
        let outer = volume.key_in_the_catalog(2, "outer");
        let inner = volume.key_in_the_catalog(23, "inner");
        let threads = [23, 24].map(|number| volume.body_in_the_catalog(number, ""));
        volume.put_word(outer + 2, 24);
        volume.put_word(threads[0] + 4, 24);
        assert!(outer < inner);
    }),
    ("a folder that counts one child more", |volume| {
        let folder = volume.body_in_the_catalog(2, "outer");
        volume.put_word(folder + 4, 3);
    }),
    ("a thread of another name", |volume| {
        let thread = volume.body_in_the_catalog(16, "");
        volume.put(thread + 11, b"B");
    }),
    ("a thread of another parent", |volume| {
        let thread = volume.body_in_the_catalog(16, "");
        volume.put_word(thread + 4, 23);
    }),
    ("a file with the thread of a folder", |volume| {
        let thread = volume.body_in_the_catalog(16, "");
        volume.put(thread, &[0, 3]);
    }),
    ("names in the wrong order", |volume| {
        let small = volume.key_in_the_catalog(2, "\u{434}");
        volume.put(small + 8, &[4, 0x10]);
    }),
    ("one file more in the header", |volume| {
        let files = volume.word(HEADER_AT + FILES_COUNTED_AT);
        volume.put_in_both_headers(FILES_COUNTED_AT, files + 1);
    }),
    ("one folder more in the header", |volume| {
        let folders = volume.word(HEADER_AT + FOLDERS_COUNTED_AT);
        volume.put_in_both_headers(FOLDERS_COUNTED_AT, folders + 1);
    }),
    ("one free block more in the header", |volume| {
        let free = volume.word(HEADER_AT + FREE_BLOCKS_AT);
        volume.put_in_both_headers(FREE_BLOCKS_AT, free + 1);
    }),
    ("a number that comes next and is used", |volume| {
        let next = volume.word(HEADER_AT + NEXT_NUMBER_AT);
        volume.put_in_both_headers(NEXT_NUMBER_AT, next - 1);
    }),
    ("a file said to have attributes", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha");
        volume.put(file + 3, &[6]);
    }),
    ("a file of the mode of a folder", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha");
        volume.put(file + 42, &[0x41]);
    }),
    ("two files in one block", |volume| {
        let one = volume.body_in_the_catalog(2, "alpha") + 88 + 16;
        let other = volume.body_in_the_catalog(2, "Zeta") + 88 + 16;
        let block = volume.word(one);
        volume.put_word(other, block);
    }),
    ("a file longer than its blocks", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha") + 88;
        volume.put_word(file + 4, u32::try_from(BLOCK).unwrap() + 1);
    }),
    ("a file that counts one block more", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha") + 88;
        volume.put_word(file + 12, 2);
    }),
    ("a file whose next piece has a place alone", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha") + 88;
        volume.put_word(file + 24, 5);
    }),
    ("a file whose pieces follow an empty one", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha") + 88;
        let block = volume.word(file + 16);
        volume.put(file + 16, &[0; 8]);
        volume.put_word(file + 24, block);
        volume.put_word(file + 28, 1);
    }),
    ("a block in use that the map says is free", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha") + 88;
        let block = usize::try_from(volume.word(file + 16)).unwrap();
        let map = volume.written.allocation.start + block / 8;
        let byte = volume.written.bytes[map] & !(0x80 >> (block % 8));
        volume.put(map, &[byte]);
        let free = volume.word(HEADER_AT + FREE_BLOCKS_AT);
        volume.put_in_both_headers(FREE_BLOCKS_AT, free + 1);
    }),
    ("a free block that the map says is in use", |volume| {
        let file = volume.body_in_the_catalog(2, "alpha") + 88;
        let block = usize::try_from(volume.word(file + 16)).unwrap();
        volume.put_word(file + 12, 0);
        volume.put(file, &[0; 8]);
        volume.put(file + 16, &[0; 8]);
        volume.put(block * BLOCK, &[0; BLOCK]);
    }),
];

#[test]
fn a_volume_whose_records_contradict_one_another_is_named() {
    for (case, change) in CHANGES_OF_FOLDERS {
        let mut volume = Changed::of(with_folders());
        change(&mut volume);
        assert_eq!(named(&volume.written.bytes), [DAMAGED], "{case}");
    }
}

#[test]
fn further_pieces_that_no_fork_leads_to_are_named() {
    let mut volume = Changed::of(in_many_pieces());
    let data = volume.body_in_the_catalog(2, "data") + 88;
    volume.put(data, &[0; 80]);
    assert!(named(&volume.written.bytes).contains(&DAMAGED.to_owned()));
    let mut volume = Changed::of(in_many_pieces());
    let key = volume.at(
        &[0, 10, 0xff, 0, 0, 0, 0, 17],
        volume.written.extents.clone(),
    );
    volume.put(key + 2, &[0]);
    assert_eq!(named(&volume.written.bytes), [DAMAGED]);
}

fn bytes_in_use_of_a_tree(volume: &Written, tree: Range<usize>) -> Vec<usize> {
    let half =
        |at: usize| usize::from(u16::from_be_bytes([volume.bytes[at], volume.bytes[at + 1]]));
    tree.step_by(NODE)
        .flat_map(|node| {
            let records = half(node + 10);
            let offsets_at = node + NODE - 2 * (records + 1);
            let records_end_at = node + half(offsets_at);
            (node..records_end_at).chain(offsets_at..node + NODE)
        })
        .collect()
}

type Free = &'static [Range<usize>];

const FREE_IN_A_VOLUME_HEADER: Free = &[4..16, 20..32, 55..63, 64..79, 80..112, 440..444];
const FREE_IN_THE_HEADER_OF_A_TREE: Free = &[12..14, 44..50, 52..248];
const FREE_IN_A_NODE: Free = std::slice::from_ref(&(12..14));
const FREE_IN_A_FOLDER: Free = &[2..3, 12..83, 84..88];
const FREE_IN_A_FILE: Free = &[2..8, 12..44, 47..83, 84..88, 94..100, 176..180];
const FREE_IN_A_THREAD: Free = std::slice::from_ref(&(2..4));
const FREE_IN_A_KEY_OF_FURTHER_PIECES: Free = std::slice::from_ref(&(3..4));
const FREE_IN_AN_ATTRIBUTE_OF_FOUR_UNITS_AND_TWO_BYTES: Free = &[2..4, 14..22, 26..34, 38..40];
const HOW_NAMES_ARE_COMPARED: Free = std::slice::from_ref(&(51..52));

fn holds(free: Free, from: usize, at: usize) -> bool {
    at.checked_sub(from)
        .is_some_and(|within| free.iter().any(|range| range.contains(&within)))
}

#[test]
fn a_change_of_any_byte_of_the_structure_is_named() {
    let changed = Changed::of(
        HfsPlusVolume::of(vec![
            File::holding("pieces", &vec![7; 9 * BLOCK]).in_pieces(9),
            File::holding("b", b"").with_an_attribute("kind", Value::InTheRecord(vec![1, 2])),
        ])
        .with_a_folder(folder("outer", None, vec![File::holding("one", b"6")])),
    );
    let volume = &changed.written;
    assert_eq!(named(&volume.bytes), Vec::<String>::new());
    let first_record = NODE + TREE_HEADER_AT;
    let mut free = vec![
        (FREE_IN_A_VOLUME_HEADER, HEADER_AT),
        (HOW_NAMES_ARE_COMPARED, volume.extents.start),
        (HOW_NAMES_ARE_COMPARED, volume.attributes.start),
        (
            FREE_IN_A_KEY_OF_FURTHER_PIECES,
            volume.extents.start + first_record,
        ),
        (
            FREE_IN_AN_ATTRIBUTE_OF_FOUR_UNITS_AND_TWO_BYTES,
            volume.attributes.start + first_record,
        ),
    ];
    let trees = [&volume.catalog, &volume.extents, &volume.attributes];
    for tree in trees {
        free.push((FREE_IN_THE_HEADER_OF_A_TREE, tree.start));
        free.push((FREE_IN_A_NODE, tree.start + NODE));
    }
    for (parent, name, of_its_kind) in [
        (1, "volume", FREE_IN_A_FOLDER),
        (2, "outer", FREE_IN_A_FOLDER),
        (2, "pieces", FREE_IN_A_FILE),
        (2, "b", FREE_IN_A_FILE),
        (19, "one", FREE_IN_A_FILE),
        (2, "", FREE_IN_A_THREAD),
        (16, "", FREE_IN_A_THREAD),
        (17, "", FREE_IN_A_THREAD),
        (18, "", FREE_IN_A_THREAD),
        (19, "", FREE_IN_A_THREAD),
    ] {
        free.push((of_its_kind, changed.body_in_the_catalog(parent, name)));
    }
    let of_the_map = volume.allocation.start;
    let silent: Vec<usize> = (HEADER_AT..HEADER_AT + HEADER_BYTES)
        .chain(
            trees
                .into_iter()
                .flat_map(|tree| bytes_in_use_of_a_tree(volume, tree.clone())),
        )
        .chain(of_the_map..of_the_map + 8)
        .chain(volume.allocation.clone().step_by(97))
        .filter(|at| !free.iter().any(|(ranges, from)| holds(ranges, *from, *at)))
        .filter(|at| {
            let mut bytes = volume.bytes.clone();
            bytes[*at] ^= 1;
            named(&bytes).is_empty()
        })
        .collect();
    assert_eq!(silent, Vec::<usize>::new());
}
