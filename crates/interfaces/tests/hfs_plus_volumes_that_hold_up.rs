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
use one_format_scans::OneFormat;

const MARK: [u8; 1] = *b"H";
const VOLUMES: OneFormat = OneFormat {
    modules: &[&HFS_PLUS_VOLUMES],
    for_any_kind: &[],
    typed_by: (1024, &MARK),
};
const DAMAGED: &str = "DamagedStructure";
const NOT_BUILT: &str = "NotBuilt";
const LINKED_FILES: &str = "\0\0\0\0HFS+ Private Data";
const SPARE_FROM_THE_END: usize = 1024;
const HEADER_BYTES: usize = 512;
const FILES_COUNTED_AT: usize = 32;
const FOLDERS_COUNTED_AT: usize = 36;
const FREE_BLOCKS_AT: usize = 48;
const NEXT_NUMBER_AT: usize = 64;
const TREE_HEADER_AT: usize = 14;
const COMPARED_AS_AT: usize = 51;
const FILE_RECORD_BYTES: usize = 248;

fn named(volume: &[u8]) -> Vec<String> {
    VOLUMES.scanned(volume).named()
}

fn sound(mut volume: HfsPlusVolume) -> Written {
    volume.boot_blocks = vec![0; HEADER_AT];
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

type Expected = &'static [&'static str];

const HEADED_IN_OTHER_WAYS: &[(&str, Expected, Change)] = &[
    (
        "a volume that may regard case and does not",
        &[],
        |volume| {
            volume.put_in_both(0, b"HX\0\x05");
            volume.put(volume.written.catalog.start + COMPARED_AS_AT, &[0xcf]);
        },
    ),
    (
        "one that regards case, in the other order",
        &[DAMAGED],
        |volume| {
            volume.put_in_both(0, b"HX\0\x05");
            volume.put(volume.written.catalog.start + COMPARED_AS_AT, &[0xbc]);
        },
    ),
    (
        "one that may not regard case and does",
        &[DAMAGED],
        |volume| {
            volume.put(volume.written.catalog.start + COMPARED_AS_AT, &[0xbc]);
        },
    ),
    ("numbers that are used again", &[], |volume| {
        volume.put_in_both(NEXT_NUMBER_AT, &[0, 0, 0, 17]);
        volume.put_in_both(6, &[0x10]);
    }),
    ("a root whose name is locked", &[DAMAGED], |volume| {
        let root = volume.body_in_the_catalog(1, "volume");
        volume.put(root + 56, &[0x10]);
    }),
    ("a file that says it has no thread", &[DAMAGED], |volume| {
        let file = volume.body_in_the_catalog(2, "alpha");
        volume.put(file + 3, &[0]);
    }),
    ("a plain file in a chain of links", &[DAMAGED], |volume| {
        let file = volume.body_in_the_catalog(2, "alpha");
        volume.put(file + 3, &[0x22]);
    }),
    ("a plain file of two links", &[DAMAGED], |volume| {
        let file = volume.body_in_the_catalog(2, "alpha");
        volume.put_word(file + 44, 2);
    }),
    ("an alias", &[], |volume| {
        let file = volume.body_in_the_catalog(2, "alpha");
        volume.put(file + 48, b"fdrpMACS");
    }),
    ("a link to a folder", &[NOT_BUILT], |volume| {
        let file = volume.body_in_the_catalog(2, "alpha");
        volume.put(file + 48, b"fdrpMACS");
        volume.put(file + 3, &[0x22]);
    }),
    ("a folder links lead to", &[NOT_BUILT], |volume| {
        let folder = volume.body_in_the_catalog(2, "outer");
        volume.put(folder + 3, &[0x20]);
    }),
    ("a folder that counts its folders", &[], |volume| {
        let folder = volume.body_in_the_catalog(2, "outer");
        volume.put(folder + 3, &[0x10]);
        volume.put_word(folder + 84, 1);
    }),
    (
        "a folder that counts its folders wrong",
        &[DAMAGED],
        |volume| {
            let folder = volume.body_in_the_catalog(2, "outer");
            volume.put(folder + 3, &[0x10]);
            volume.put_word(folder + 84, 2);
        },
    ),
    (
        "two whole records in each other's place",
        &[DAMAGED],
        |volume| {
            let one = volume.key_in_the_catalog(2, "\u{434}");
            let other = volume.key_in_the_catalog(2, "\u{416}");
            let both = one.min(other)..one.max(other);
            let length = 2 + 8 + FILE_RECORD_BYTES;
            assert_eq!(both.len(), length);
            volume.written.bytes[both.start..both.end + length].rotate_left(length);
        },
    ),
];

#[test]
fn a_volume_is_judged_by_what_its_format_lets_it_say() {
    for (case, expected, change) in HEADED_IN_OTHER_WAYS {
        let mut volume = Changed::of(with_folders());
        change(&mut volume);
        assert_eq!(named(&volume.written.bytes), *expected, "{case}");
    }
}

#[test]
fn a_volume_with_bytes_ahead_of_its_header_may_be_the_start_of_another_format() {
    let whole = sound(with_folders()).bytes;
    for filled in [
        0..HEADER_AT,
        0..1,
        511..512,
        512..513,
        HEADER_AT - 1..HEADER_AT,
    ] {
        let mut volume = whole.clone();
        volume[filled.clone()].fill(1);
        assert_eq!(named(&volume), [NOT_BUILT], "{filled:?}");
    }
}

#[test]
fn a_byte_that_nothing_of_a_volume_holds_is_named_unless_it_is_zero() {
    let volume = sound(HfsPlusVolume::of(vec![
        File::holding("data", b"four").with_a_resource_fork(b"three"),
        File::holding("attribute", b"")
            .with_an_attribute("large", Value::InAFork(vec![9; BLOCK + 1])),
    ]));
    let mut whole = volume.bytes.clone();
    let ends_at = whole.len();
    let old_spare = ends_at - SPARE_FROM_THE_END;
    whole.resize(ends_at + 3 * 512, 0);
    let spare = whole.len() - SPARE_FROM_THE_END;
    whole.copy_within(old_spare..old_spare + HEADER_BYTES, spare);
    whole[old_spare..old_spare + HEADER_BYTES].fill(0);
    assert_eq!(named(&whole), Vec::<String>::new());
    let behind = |held: &[u8]| {
        whole
            .windows(held.len() + 8)
            .position(|window| window.starts_with(held) && window[held.len()..] == [0; 8])
            .unwrap()
            + held.len()
    };
    let behind_the_header = HEADER_AT + HEADER_BYTES;
    for (case, from, to) in [
        (
            "the header, first",
            behind_the_header,
            behind_the_header + 1,
        ),
        ("the header, last", BLOCK - 1, BLOCK),
        ("the header, all", behind_the_header, BLOCK),
        ("where the spare header stood", old_spare, old_spare + 1),
        ("the volume", ends_at, ends_at + 1),
        ("the spare header", whole.len() - 1, whole.len()),
        ("the spare header, all", whole.len() - 512, whole.len()),
        ("a data fork", behind(b"four"), behind(b"four") + 1),
        ("a resource fork", behind(b"three"), behind(b"three") + 1),
        ("an attribute", behind(&[9; 99]), behind(&[9; 99]) + 1),
    ] {
        let mut holding = whole.clone();
        holding[from..to].fill(1);
        assert_eq!(named(&holding), [NOT_BUILT], "{case}");
    }
}

#[test]
fn what_free_blocks_and_the_free_space_of_a_tree_hold_is_scanned_and_not_named() {
    let hidden: Vec<u8> = (1..=200).collect();
    let mut with_a_free_block = with_folders();
    let mut of_nothing = hidden.clone();
    of_nothing.resize(BLOCK, 0);
    with_a_free_block.blocks_of_nothing = vec![of_nothing];
    let mut volume = Changed::of(with_a_free_block);
    let block = volume.at(&hidden, 0..volume.written.bytes.len()) / BLOCK;
    let map = volume.written.allocation.start + block / 8;
    let byte = volume.written.bytes[map] & !(0x80 >> (block % 8));
    volume.put(map, &[byte]);
    let free = volume.word(HEADER_AT + FREE_BLOCKS_AT);
    volume.put_in_both_headers(FREE_BLOCKS_AT, free + 1);
    assert_eq!(named(&volume.written.bytes), Vec::<String>::new());
    let mut volume = Changed::of(with_folders());
    let free_in_a_node = volume.written.catalog.start + 2 * NODE - 1000;
    volume.put(free_in_a_node, &hidden);
    let seen = VOLUMES.scanned(&volume.written.bytes);
    assert_eq!(seen.named(), Vec::<String>::new());
    assert!(
        seen.objects
            .iter()
            .any(|object| object.windows(hidden.len()).any(|window| window == hidden))
    );
}

#[test]
fn a_volume_that_also_bears_the_mark_of_a_disc_is_typed_again() {
    const FIRST_DESCRIPTOR_AT: usize = 0x8000;
    let mut large = Changed::of(HfsPlusVolume::of(vec![File::holding(
        "data",
        &vec![0; 20 * BLOCK],
    )]));
    let whole = large.written.bytes.clone();
    assert_eq!(VOLUMES.scanned(&whole).times_holding(&whole), 0);
    for mark in [b"\x01CD001", b"\0BEA01", b"\0NSR02", b"\0NSR03"] {
        large.put(FIRST_DESCRIPTOR_AT, mark);
        let marked = &large.written.bytes;
        assert_eq!(VOLUMES.scanned(marked).times_holding(marked), 1, "{mark:?}");
    }
}

#[test]
fn content_across_the_place_of_a_header_that_is_gone_is_scanned_whole() {
    let whole = sound(with_folders()).bytes;
    let hidden: Vec<u8> = (1..=200).collect();
    for behind in (0..=7).map(|sectors| sectors * 512) {
        for starts_ahead_by in [0, 1, 100, 199] {
            let mut volume = whole.clone();
            volume.resize(whole.len() + behind, 0);
            let old_place = whole.len() - SPARE_FROM_THE_END;
            volume[old_place..old_place + HEADER_BYTES].fill(0);
            let hidden_at = volume.len() - SPARE_FROM_THE_END - starts_ahead_by;
            if (hidden_at + 1..hidden_at + hidden.len()).contains(&whole.len()) {
                continue;
            }
            volume[hidden_at..hidden_at + hidden.len()].copy_from_slice(&hidden);
            let seen = VOLUMES.scanned(&volume);
            assert!(
                seen.objects
                    .iter()
                    .any(|object| object.starts_with(&hidden)),
                "{behind}, {starts_ahead_by}"
            );
        }
    }
}

#[test]
fn content_behind_a_header_left_where_the_volume_ends_is_scanned_by_itself() {
    let whole = sound(with_folders()).bytes;
    let left_at = whole.len() - SPARE_FROM_THE_END;
    let header = whole[left_at..left_at + HEADER_BYTES].to_vec();
    let hidden: Vec<u8> = (1..=200).collect();
    for behind in (0..=7).map(|sectors| sectors * 512) {
        for (case, in_both_places) in [("both", true), ("only the old place", false)] {
            let mut volume = whole.clone();
            volume.resize(whole.len() + behind, 0);
            let spare_at = volume.len() - SPARE_FROM_THE_END;
            if in_both_places {
                volume[spare_at..spare_at + HEADER_BYTES].copy_from_slice(&header);
            }
            let hidden_at = left_at + HEADER_BYTES;
            if in_both_places && hidden_at == spare_at {
                continue;
            }
            volume[hidden_at..hidden_at + hidden.len()].copy_from_slice(&hidden);
            let seen = VOLUMES.scanned(&volume);
            assert!(
                seen.objects
                    .iter()
                    .any(|object| object.starts_with(&hidden)),
                "{case}, {behind}"
            );
        }
    }
}

#[test]
fn folders_that_lead_to_one_another_and_not_to_the_root_are_named() {
    let volume = HfsPlusVolume::of(Vec::new())
        .with_a_folder(folder("one", Some(1), Vec::new()))
        .with_a_folder(folder("other", Some(0), Vec::new()));
    assert_eq!(named(&sound(volume).bytes), [DAMAGED]);
}

#[test]
fn a_spare_header_lies_at_the_end_of_the_partition() {
    const CREATED_AT: usize = 16;
    let mut created = Changed::of(with_folders());
    created.put_in_both(CREATED_AT, &[1, 2, 3, 4]);
    for behind in (1..=7).map(|sectors| sectors * 512) {
        let mut volume = created.written.bytes.clone();
        let spare_at = volume.len() - SPARE_FROM_THE_END;
        let spare = volume[spare_at..spare_at + HEADER_BYTES].to_vec();
        volume.resize(volume.len() + behind, 0);
        assert_eq!(named(&volume), [DAMAGED], "{behind}");
        volume[spare_at..spare_at + HEADER_BYTES].fill(0);
        let end = volume.len() - SPARE_FROM_THE_END;
        volume[end..end + HEADER_BYTES].copy_from_slice(&spare);
        assert_eq!(named(&volume), Vec::<String>::new(), "{behind}");
        for hidden_at in (spare_at..volume.len()).step_by(512) {
            if (end..end + HEADER_BYTES).contains(&hidden_at) {
                continue;
            }
            let hidden: Vec<u8> = (1..=200).collect();
            let mut hiding = volume.clone();
            hiding[hidden_at..hidden_at + hidden.len()].copy_from_slice(&hidden);
            let seen = VOLUMES.scanned(&hiding);
            assert!(
                seen.objects
                    .iter()
                    .any(|object| object.windows(hidden.len()).any(|window| window == hidden)),
                "{behind}, {hidden_at}"
            );
        }
    }
}

#[test]
fn blocks_set_aside_as_bad_are_held_where_the_header_says_there_are_some() {
    const HAS_BAD_BLOCKS: [u8; 1] = [2];
    let mut with_bad_blocks = with_folders();
    with_bad_blocks.bad_blocks = 20;
    let mut volume = Changed::of(with_bad_blocks);
    assert_eq!(named(&volume.written.bytes), [DAMAGED]);
    volume.put_in_both(6, &HAS_BAD_BLOCKS);
    assert_eq!(named(&volume.written.bytes), Vec::<String>::new());
}

#[test]
fn a_key_of_an_index_may_differ_from_its_leaf_in_case() {
    let mut volume = Changed::of(many_files());
    let root = volume.word(volume.written.catalog.start + 16);
    let in_the_root = volume.written.catalog.start + usize::try_from(root).unwrap() * NODE;
    let name = volume.at(b"\0f\0i\0l\0e", in_the_root..in_the_root + NODE);
    volume.put(name, b"\0F");
    assert_eq!(named(&volume.written.bytes), Vec::<String>::new());
    let last = volume.written.bytes[in_the_root..in_the_root + NODE]
        .windows(8)
        .rposition(|window| window == b"\0f\0i\0l\0e")
        .unwrap();
    volume.put(in_the_root + last, b"\0g");
    assert_eq!(named(&volume.written.bytes), [DAMAGED]);
}

#[test]
fn the_names_of_a_volume_that_regards_case_are_in_the_order_of_their_units() {
    for (names, expected) in [(["a", "b"], &[][..]), (["a", "B"], &[DAMAGED])] {
        let files = names.map(|name| File::holding(name, b"x")).to_vec();
        let mut volume = Changed::of(HfsPlusVolume::of(files));
        volume.put_in_both(0, b"HX\0\x05");
        volume.put(volume.written.catalog.start + COMPARED_AS_AT, &[0xbc]);
        assert_eq!(named(&volume.written.bytes), expected, "{names:?}");
    }
}

#[test]
fn a_file_links_lead_to_says_that_they_are_in_a_chain() {
    let mut volume = Changed::of(with_links(
        vec![
            leading_to("a", 18, Some(chained(0, 0, 17))),
            leading_to("b", 18, Some(chained(0, 16, 0))),
        ],
        vec![linked_file("iNode18", 2, Some(chained(16, 0, 0)))],
    ));
    assert_eq!(named(&volume.written.bytes), Vec::<String>::new());
    let folder = volume.body_in_the_catalog(2, LINKED_FILES);
    let its_number = volume.word(folder + 8);
    let body = volume.body_in_the_catalog(its_number, "iNode18");
    volume.put(body + 2, &[0, 2]);
    assert_eq!(named(&volume.written.bytes), [DAMAGED]);
}

#[test]
fn a_list_of_access_is_told_from_other_attributes() {
    let with_a_list = File::holding("a", b"")
        .with_an_attribute("com.apple.system.Security", Value::InTheRecord(vec![1, 2]));
    let mut volume = Changed::of(HfsPlusVolume::of(vec![with_a_list]));
    assert_eq!(named(&volume.written.bytes), [DAMAGED]);
    let file = volume.body_in_the_catalog(2, "a");
    volume.put(file + 3, &[0x0e]);
    assert_eq!(named(&volume.written.bytes), Vec::<String>::new());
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
            "a link with bytes of its own",
            with_links(
                vec![File::holding("a", b"x").linked(Link {
                    leads_to_another_file: true,
                    number: 17,
                    chained: None,
                })],
                one(1),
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

    fn put_in_both(&mut self, at: usize, bytes: &[u8]) {
        let spare = self.written.bytes.len() - SPARE_FROM_THE_END;
        self.put(HEADER_AT + at, bytes);
        self.put(spare + at, bytes);
    }

    fn put_in_both_headers(&mut self, at: usize, word: u32) {
        self.put_in_both(at, &word.to_be_bytes());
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
