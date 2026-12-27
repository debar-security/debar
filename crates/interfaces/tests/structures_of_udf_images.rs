#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "modules/optical_image_scans.rs"]
#[allow(dead_code)]
mod optical_image_scans;
#[path = "../../../acceptance/tests/builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;

use std::io::Write as _;

use debar_formats::{ISO_9660_IMAGES, UDF_IMAGES};
use debar_image::FoundBy;
use debar_scan::Limits;
use iso_9660_image::{Contents, DIRECTORY, Fields, Node, iso_9660_image};
use optical_image_scans::{Scanned, scanned_by, scanned_within};
use udf_image::{
    DELETED, Extent, FIRST_FILE_SECTOR, Form, PartitionKind, UdfFile, UdfNode, Volume,
    sealed_again, tagged, udf_image, udf_volume_put_on,
};

const SECTOR: usize = 2048;
const MARK_AT: usize = 32_768;
const MARK: &[u8] = b"\0BEA01\x01";
const PARTITION: usize = 257;
const ANCHOR: usize = 256;
const SEQUENCE: usize = 128;
const WRITERS_USE: usize = 129;
const LOGICAL_VOLUME: usize = 130;
const PARTITION_DESCRIPTOR: usize = 131;
const UNALLOCATED_SPACE: usize = 132;
const INTEGRITY: usize = 160;
const FREE_SECTOR: usize = 200;
const FILE_SET: usize = 0;
const AFTER_THE_FILE_SET: usize = 1;
const ROOT: usize = 2;
const ENTRY_OF_ONE: usize = 4;
const ENTRY_OF_TWO: usize = 5;
const FREE_BLOCK: usize = 100;
const LOCATION_AT: usize = 12;
const LEAST_UNITS_FOR_AN_ENTRY: u64 = 2_500;
const LEAST_UNITS_FOR_AN_EXTENT: u64 = 28;
const NAMED: &str = "DamagedStructure";
const NOT_ACCOUNTED_FOR: &str = "Content(\"bytes-in-use\") NotAccountedFor";

struct Disc(Vec<u8>);

impl Disc {
    fn of(nodes: &[UdfNode]) -> Self {
        Self::in_a_partition(PartitionKind::Physical, nodes)
    }

    fn in_a_partition(partition: PartitionKind, nodes: &[UdfNode]) -> Self {
        let mut disc = Self(udf_image(
            Volume {
                partition,
                reserve_sequence: false,
                ..Volume::default()
            },
            nodes,
        ));
        disc.leave_nothing_for_the_reference_to_read();
        disc
    }

    fn leave_nothing_for_the_reference_to_read(&mut self) {
        self.put(INTEGRITY, &[]);
        self.put(INTEGRITY + 1, &[]);
    }

    fn one_and_two() -> Self {
        Self::of(&[file("one"), file("two")])
    }

    fn with_two_only_in_a_directory_no_name_leads_to() -> Self {
        let mut disc = Self::of(&[file("one"), UdfNode::directory("inner", vec![file("two")])]);
        let name = disc.name_of(ENTRY_OF_TWO);
        disc.0[name + 18] = 0;
        disc.name_leads(ENTRY_OF_TWO, ENTRY_OF_ONE, SECTOR);
        disc
    }

    fn sector(&mut self, sector: usize) -> &mut [u8] {
        &mut self.0[sector * SECTOR..(sector + 1) * SECTOR]
    }

    fn block(&mut self, block: usize) -> &mut [u8] {
        self.sector(PARTITION + block)
    }

    fn put(&mut self, sector: usize, bytes: &[u8]) {
        let sector = self.sector(sector);
        sector.fill(0);
        sector[..bytes.len()].copy_from_slice(bytes);
    }

    fn change(&mut self, sector: usize, change: impl FnOnce(&mut [u8])) {
        let sector = self.sector(sector);
        change(sector);
        sealed_again(sector);
    }

    fn copy(&mut self, from: usize, to: usize, location: usize) {
        let copied = self.sector(from).to_vec();
        self.put(to, &copied);
        self.change(to, |descriptor| {
            descriptor[LOCATION_AT..LOCATION_AT + 4].copy_from_slice(&low_32(location));
        });
    }

    fn name_of(&self, entry: usize) -> usize {
        (PARTITION * SECTOR..self.0.len() - 38)
            .step_by(4)
            .find(|at| {
                self.0[*at..at + 2] == [1, 1]
                    && self.0[at + 24..at + 28] == low_32(entry)
                    && self.0[at + 18] & 8 == 0
            })
            .unwrap()
    }

    fn names_of_parents(&self) -> Vec<usize> {
        (PARTITION * SECTOR..self.0.len() - 38)
            .step_by(4)
            .filter(|at| self.0[*at..at + 2] == [1, 1] && self.0[at + 18] & 8 != 0)
            .collect()
    }

    fn name_leads(&mut self, entry: usize, to: usize, length: usize) {
        self.name_at_leads(self.name_of(entry), to, length);
    }

    fn name_at_leads(&mut self, at: usize, to: usize, length: usize) {
        self.0[at + 20..at + 24].copy_from_slice(&low_32(length));
        self.0[at + 24..at + 28].copy_from_slice(&low_32(to));
        sealed_again(&mut self.0[at..]);
    }

    fn put_a_second_file_set(&mut self, block: usize, root: usize) {
        self.copy(PARTITION + FILE_SET, PARTITION + block, block);
        self.change(PARTITION + block, |set| {
            set[404..408].copy_from_slice(&low_32(root));
        });
    }

    fn sequence_goes_on(&mut self, from: usize, sectors: usize, to: usize) {
        let body = [
            low_32(9).to_vec(),
            low_32(sectors * SECTOR).to_vec(),
            low_32(to).to_vec(),
            vec![0; 484],
        ]
        .concat();
        self.put(from, &tagged(3, &body, from));
    }

    fn scanned(&self) -> Scanned {
        scanned_by(&UDF_IMAGES, &self.0)
    }
}

fn low_32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn long(length: usize, block: usize) -> Vec<u8> {
    [&low_32(length)[..], &low_32(block), &[0; 8]].concat()
}

fn text(name: &str) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(300)
        .collect()
}

fn file(name: &str) -> UdfNode {
    UdfNode::file(name, &text(name))
}

fn is_a_virtual_table(contents: &[u8]) -> bool {
    let name = b"*UDF Virtual Alloc Tbl";
    contents.starts_with(&[152, 0]) || contents.windows(name.len()).any(|part| part == name)
}

#[track_caller]
fn holds_once(found: &Scanned, names: &[&str]) {
    let mut handed_on: Vec<_> = found
        .handed_on
        .iter()
        .map(|part| part.contents.clone())
        .filter(|contents| !is_a_virtual_table(contents))
        .collect();
    let mut expected: Vec<_> = names.iter().map(|name| text(name)).collect();
    handed_on.sort();
    expected.sort();
    assert!(
        handed_on == expected,
        "expected {names:?}, found {:?}",
        handed_on
            .iter()
            .map(|part| String::from_utf8_lossy(&part[..part.len().min(20)]).into_owned())
            .collect::<Vec<_>>()
    );
}

#[track_caller]
fn is_named_for_what_nothing_leads_to(disc: &Disc, names: &[&str]) {
    let found = disc.scanned();
    holds_once(&found, names);
    assert_eq!(found.left(), [NOT_ACCOUNTED_FOR]);
}

#[track_caller]
fn is_wholly_scanned(disc: &Disc, names: &[&str]) {
    let found = disc.scanned();
    holds_once(&found, names);
    assert_eq!(found.left(), Vec::<String>::new());
}

#[track_caller]
fn is_named_as_damaged(disc: &Disc, names: &[&str]) {
    let found = disc.scanned();
    holds_once(&found, names);
    assert!(found.left().iter().any(|left| left == NAMED), "{names:?}");
}

const DAMAGE_TO_AN_ENTRY: [fn(&mut [u8]); 3] = [
    |entry| entry.fill(0),
    |entry| entry[..6].fill(0xee),
    |entry| entry.fill(0x41),
];

#[test]
fn a_damaged_entry_is_named_whichever_of_its_names_is_read_first() {
    for names in [[ENTRY_OF_ONE, ENTRY_OF_TWO], [ENTRY_OF_TWO, ENTRY_OF_ONE]] {
        for damage in DAMAGE_TO_AN_ENTRY {
            let deleted = |name: &str| {
                UdfNode::File(UdfFile {
                    characteristics: if names[0] == ENTRY_OF_ONE { 0 } else { DELETED },
                    ..UdfFile::new(name, &text(name))
                })
            };
            let live = |name: &str| {
                UdfNode::File(UdfFile {
                    characteristics: if names[0] == ENTRY_OF_ONE { DELETED } else { 0 },
                    ..UdfFile::new(name, &text(name))
                })
            };
            let mut disc = Disc::of(&[deleted("one"), live("two"), file("three")]);
            disc.name_leads(ENTRY_OF_ONE, ENTRY_OF_TWO, SECTOR);
            is_named_for_what_nothing_leads_to(&disc, &["two", "three"]);

            damage(disc.block(ENTRY_OF_TWO));

            is_named_as_damaged(&disc, &["three"]);
        }
    }
}

#[test]
fn a_damaged_entry_in_the_second_block_of_another_names_extent_is_named() {
    for damage in DAMAGE_TO_AN_ENTRY {
        for wide in [ENTRY_OF_ONE, ENTRY_OF_TWO] {
            let mut disc = Disc::one_and_two();
            disc.name_leads(wide, wide, 2 * SECTOR);
            is_wholly_scanned(&disc, &["one", "two"]);

            damage(disc.block(ENTRY_OF_TWO));

            is_named_as_damaged(&disc, &["one"]);
        }
    }
}

#[test]
fn an_entry_only_a_later_block_of_a_names_extent_holds_is_read() {
    let mut neither_wide = Disc::one_and_two();
    neither_wide.name_leads(ENTRY_OF_TWO, ENTRY_OF_ONE, SECTOR);
    is_named_for_what_nothing_leads_to(&neither_wide, &["one"]);

    for damage in [DAMAGE_TO_AN_ENTRY[1], DAMAGE_TO_AN_ENTRY[2]] {
        let mut disc = Disc::one_and_two();
        for entry in [ENTRY_OF_TWO, ENTRY_OF_ONE] {
            disc.name_leads(entry, ENTRY_OF_ONE, 2 * SECTOR);
        }
        damage(disc.block(ENTRY_OF_TWO));
        is_named_as_damaged(&disc, &["one"]);
    }

    for blocks in [[1, 2], [2, 1]] {
        let mut disc = Disc::one_and_two();
        for (entry, blocks) in [ENTRY_OF_ONE, ENTRY_OF_TWO].into_iter().zip(blocks) {
            disc.name_leads(entry, ENTRY_OF_ONE, blocks * SECTOR);
        }

        is_wholly_scanned(&disc, &["one", "two"]);
    }
}

#[test]
fn another_files_entry_in_the_place_of_a_files_own_is_named() {
    for (partition, first_block) in [
        (PartitionKind::Physical, PARTITION),
        (PartitionKind::Spared, PARTITION + 96),
        (PartitionKind::Metadata, PARTITION + 40),
    ] {
        let mut disc = Disc::in_a_partition(partition, &[file("one"), file("two")]);
        is_wholly_scanned(&disc, &["one", "two"]);

        let entry = disc.sector(first_block + ENTRY_OF_ONE).to_vec();
        disc.put(first_block + ENTRY_OF_TWO, &entry);

        is_named_as_damaged(&disc, &["one"]);
    }
}

#[test]
fn an_indirect_entry_leads_to_the_entry_it_names() {
    let mut disc = Disc::one_and_two();
    disc.name_leads(ENTRY_OF_TWO, FREE_BLOCK, SECTOR);
    let body = [vec![0; 20], long(SECTOR, ENTRY_OF_TWO)].concat();
    disc.put(PARTITION + FREE_BLOCK, &tagged(259, &body, FREE_BLOCK));

    is_wholly_scanned(&disc, &["one", "two"]);

    disc.block(ENTRY_OF_TWO).fill(0);
    is_named_as_damaged(&disc, &["one"]);
}

#[test]
fn a_file_only_another_files_attributes_or_the_systems_streams_name_is_read() {
    let mut attributes = Disc::one_and_two();
    attributes.name_leads(ENTRY_OF_TWO, ENTRY_OF_ONE, SECTOR);
    attributes.change(PARTITION + ENTRY_OF_ONE, |entry| {
        entry[112..128].copy_from_slice(&long(SECTOR, ENTRY_OF_TWO));
    });
    is_wholly_scanned(&attributes, &["one", "two"]);

    let mut streams = Disc::with_two_only_in_a_directory_no_name_leads_to();
    is_named_for_what_nothing_leads_to(&streams, &["one"]);
    streams.change(PARTITION + FILE_SET, |set| {
        set[464..480].copy_from_slice(&long(SECTOR, ENTRY_OF_TWO));
    });
    is_wholly_scanned(&streams, &["one", "two"]);
}

#[test]
fn a_further_file_set_is_read_or_named() {
    let mut disc = Disc::with_two_only_in_a_directory_no_name_leads_to();
    disc.put_a_second_file_set(AFTER_THE_FILE_SET, ENTRY_OF_TWO);
    is_wholly_scanned(&disc, &["one", "two"]);

    let mut disc = Disc::with_two_only_in_a_directory_no_name_leads_to();
    disc.put_a_second_file_set(FREE_BLOCK, ENTRY_OF_TWO);
    disc.change(PARTITION + FILE_SET, |set| {
        set[448..464].copy_from_slice(&long(SECTOR, FREE_BLOCK));
    });
    is_wholly_scanned(&disc, &["one", "two"]);
    for damage in DAMAGE_TO_AN_ENTRY {
        let mut damaged = Disc(disc.0.clone());
        damage(damaged.block(FREE_BLOCK));
        is_named_as_damaged(&damaged, &["one"]);
    }
    let beyond_the_image = disc.0.len() / SECTOR;
    disc.change(PARTITION + FILE_SET, |set| {
        set[448..464].copy_from_slice(&long(SECTOR, beyond_the_image));
    });
    is_named_as_damaged(&disc, &["one"]);
}

#[test]
fn names_after_a_damaged_one_are_still_read() {
    let mut disc = Disc::of(&[file("one"), file("two"), file("three")]);
    let at = disc.name_of(ENTRY_OF_TWO);
    disc.0[at..at + 38].fill(0xff);

    is_named_as_damaged(&disc, &["one", "three"]);
}

#[test]
fn a_chain_of_extent_lists_that_leads_back_to_itself_is_named() {
    let contents: Vec<u8> = (0..4_096usize)
        .map(|at| b'a' + u8::try_from(at % 23).unwrap())
        .collect();
    let chained = UdfNode::File(UdfFile {
        extents: vec![
            Extent::Recorded(SECTOR),
            Extent::GoesOnInAnotherBlock,
            Extent::Recorded(SECTOR),
        ],
        form: Form::Short,
        ..UdfFile::new("chained", &contents)
    });
    let mut disc = Disc::of(&[chained]);
    assert_eq!(disc.scanned().left(), Vec::<String>::new());

    disc.change(PARTITION + ENTRY_OF_TWO, |list| {
        list[24..28].copy_from_slice(&low_32(SECTOR | 0xc000_0000));
        list[28..32].copy_from_slice(&low_32(ENTRY_OF_TWO));
    });

    let found = disc.scanned();
    assert_eq!(found.handed_on[0].contents, contents[..SECTOR]);
    assert_eq!(found.left(), [NAMED]);
}

#[test]
fn a_sequence_is_read_on_where_a_pointer_in_it_leads() {
    let mut within_its_own_extent = Disc::one_and_two();
    within_its_own_extent.sequence_goes_on(WRITERS_USE, 4, LOGICAL_VOLUME);
    is_wholly_scanned(&within_its_own_extent, &["one", "two"]);

    let mut elsewhere = Disc::one_and_two();
    for nth in 0..4 {
        elsewhere.copy(LOGICAL_VOLUME + nth, FREE_SECTOR + nth, FREE_SECTOR + nth);
        elsewhere.put(LOGICAL_VOLUME + nth, &[]);
    }
    elsewhere.sequence_goes_on(WRITERS_USE, 4, FREE_SECTOR);
    is_wholly_scanned(&elsewhere, &["one", "two"]);

    let mut back_to_itself = Disc::one_and_two();
    back_to_itself.sequence_goes_on(SEQUENCE, 6, SEQUENCE);
    is_wholly_scanned(&back_to_itself, &["one", "two"]);

    for (leads_to, sectors) in [(FREE_SECTOR, 1), (0, 0)] {
        let mut more_behind_it = Disc::one_and_two();
        more_behind_it.copy(PARTITION_DESCRIPTOR, UNALLOCATED_SPACE, UNALLOCATED_SPACE);
        more_behind_it.sequence_goes_on(PARTITION_DESCRIPTOR, sectors, leads_to);
        is_wholly_scanned(&more_behind_it, &["one", "two"]);
    }
}

fn with_a_second_tree(disc: &mut Disc, name: &str) -> usize {
    let embedded = UdfNode::File(UdfFile {
        form: Form::Embedded,
        ..UdfFile::new(name, &text(name))
    });
    let second = Disc::of(&[embedded]).0[PARTITION * SECTOR..].to_vec();
    let first_sector = disc.0.len() / SECTOR;
    disc.0.extend(second);
    first_sector
}

#[test]
fn every_place_a_sequence_gives_one_partition_is_read() {
    for starts_in_reverse in [false, true] {
        let mut disc = Disc::one_and_two();
        let mut elsewhere = with_a_second_tree(&mut disc, "three");
        if starts_in_reverse {
            disc.change(PARTITION_DESCRIPTOR, |partition| {
                partition[188..192].copy_from_slice(&low_32(elsewhere));
            });
            elsewhere = PARTITION;
        }
        disc.copy(PARTITION_DESCRIPTOR, UNALLOCATED_SPACE, UNALLOCATED_SPACE);
        disc.change(UNALLOCATED_SPACE, |partition| {
            partition[188..192].copy_from_slice(&low_32(elsewhere));
        });

        is_wholly_scanned(&disc, &["one", "two", "three"]);
    }
}

#[test]
fn two_partitions_each_given_two_places_are_named() {
    let mut disc = Disc::one_and_two();
    disc.change(LOGICAL_VOLUME, |volume| {
        volume[264..272].copy_from_slice(&[&low_32(12)[..], &low_32(2)].concat());
        volume[440..452].copy_from_slice(&[1, 6, 1, 0, 0, 0, 1, 6, 1, 0, 1, 0]);
    });
    let places = [UNALLOCATED_SPACE, WRITERS_USE, SEQUENCE];
    for (nth, (sector, number)) in places.into_iter().zip([0, 1, 1]).enumerate() {
        disc.copy(PARTITION_DESCRIPTOR, sector, sector);
        disc.change(sector, |partition| {
            partition[22] = number;
            partition[188..192].copy_from_slice(&low_32(PARTITION + 1 + nth));
        });
    }

    let found = disc.scanned();

    assert!(
        found
            .handed_on
            .iter()
            .any(|part| part.contents == text("one"))
    );
    assert_eq!(found.left(), [NAMED]);
}

#[test]
fn a_descriptor_that_does_not_belong_where_it_stands_is_named() {
    const VERSION: usize = 2;
    for descriptor in [LOGICAL_VOLUME, PARTITION_DESCRIPTOR, WRITERS_USE] {
        for (at, byte) in [(VERSION, 9), (LOCATION_AT, 3)] {
            let mut disc = Disc::one_and_two();
            disc.change(descriptor, |stored| stored[at] = byte);
            is_named_as_damaged(&disc, &["one", "two"]);
        }
    }
}

#[test]
fn the_reserve_sequence_is_read_where_the_main_one_is_lost() {
    let mut disc = Disc(udf_image(Volume::default(), &[file("one"), file("two")]));
    disc.leave_nothing_for_the_reference_to_read();
    for sector in SEQUENCE..SEQUENCE + 6 {
        disc.put(sector, &[]);
    }

    is_named_as_damaged(&disc, &["one", "two"]);
}

#[test]
fn a_volume_that_states_no_reserve_sequence_is_not_named_as_damaged() {
    let mut disc = Disc::one_and_two();
    disc.change(ANCHOR, |anchor| anchor[24..32].fill(0));
    is_wholly_scanned(&disc, &["one", "two"]);

    disc.change(ANCHOR, |anchor| anchor[16..24].fill(0));
    is_named_as_damaged(&disc, &[]);
}

#[test]
fn a_descriptor_beside_another_of_its_name_or_number_is_followed_too() {
    for (descriptor, spoilt) in [(PARTITION_DESCRIPTOR, 188..192), (LOGICAL_VOLUME, 252..256)] {
        for numbers in [[8, 9], [9, 8], [9, 9]] {
            let mut disc = Disc::one_and_two();
            disc.copy(descriptor, UNALLOCATED_SPACE, UNALLOCATED_SPACE);
            for (sector, number) in [descriptor, UNALLOCATED_SPACE].into_iter().zip(numbers) {
                disc.change(sector, |stored| {
                    stored[16..20].copy_from_slice(&low_32(number));
                });
            }
            is_wholly_scanned(&disc, &["one", "two"]);

            for sector in [descriptor, UNALLOCATED_SPACE] {
                let mut leads_nowhere = Disc(disc.0.clone());
                leads_nowhere.change(sector, |stored| {
                    stored[spoilt.clone()].copy_from_slice(&low_32(ROOT));
                });
                is_named_as_damaged(&leads_nowhere, &["one", "two"]);
            }
        }
    }
}

#[test]
fn every_volume_a_sequence_describes_is_read() {
    let mut disc = Disc::with_two_only_in_a_directory_no_name_leads_to();
    disc.put_a_second_file_set(FREE_BLOCK, ENTRY_OF_TWO);
    disc.copy(LOGICAL_VOLUME, UNALLOCATED_SPACE, UNALLOCATED_SPACE);
    disc.change(UNALLOCATED_SPACE, |volume| {
        volume[84..92].copy_from_slice(b"\x08ANOTHER");
        volume[252..256].copy_from_slice(&low_32(FREE_BLOCK));
    });

    is_wholly_scanned(&disc, &["one", "two"]);
}

#[test]
fn an_anchor_at_the_end_of_an_image_is_enough() {
    for from_the_end in [0, 1, 2, 150, 152, 256, 257, 258] {
        let mut disc = Disc::one_and_two();
        disc.0.resize((FREE_SECTOR + 256 + 1) * SECTOR, 0);
        let last = disc.0.len() / SECTOR - 1;
        let place = last - from_the_end;
        disc.copy(ANCHOR, place, place);
        disc.put(ANCHOR, &[]);

        is_wholly_scanned(&disc, &["one", "two"]);
    }
}

#[test]
fn the_anchor_of_a_disc_that_was_not_closed_is_enough() {
    let mut disc = Disc::one_and_two();
    disc.0.resize(1_000 * SECTOR, 0);
    disc.copy(ANCHOR, 512, 512);
    disc.put(ANCHOR, &[]);

    is_wholly_scanned(&disc, &["one", "two"]);
}

#[test]
fn an_image_without_an_anchor_is_named_however_many_structures_precede_its_mark() {
    for structures in [0, 7, 20, 100] {
        let mut disc = Disc::one_and_two();
        disc.put(ANCHOR, &[]);
        for nth in 0..structures {
            disc.put(17 + nth, b"\0BOOT2\x01");
        }
        disc.put(17 + structures, b"\0NSR02\x01");
        is_named_as_damaged(&disc, &[]);
    }

    let mut behind_other_bytes = Disc::one_and_two();
    behind_other_bytes.put(ANCHOR, &[]);
    for nth in 0..20 {
        behind_other_bytes.put(17 + nth, b"\0OTHER\x01");
    }
    behind_other_bytes.put(37, b"\0NSR02\x01");
    is_wholly_scanned(&behind_other_bytes, &[]);
}

#[test]
fn a_damaged_anchor_is_followed_and_named() {
    let mut disc = Disc::one_and_two();
    disc.sector(ANCHOR)[100] ^= 1;

    is_named_as_damaged(&disc, &["one", "two"]);
}

#[test]
fn an_anchor_that_states_another_place_is_not_one() {
    let mut disc = Disc::one_and_two();
    disc.change(ANCHOR, |anchor| anchor[LOCATION_AT] ^= 1);

    is_named_as_damaged(&disc, &["one", "two"]);
}

#[test]
fn the_second_copy_of_a_partitions_table_is_read_where_the_first_is_lost() {
    let nodes = [file("one"), file("two")];
    let mut mirrored = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    mirrored.put(PARTITION, &[]);
    is_named_as_damaged(&mirrored, &["one", "two"]);
    mirrored.put(PARTITION + 1, &[]);
    is_named_as_damaged(&mirrored, &[]);

    let table = PARTITION + 128;
    let mut spared = Disc::in_a_partition(PartitionKind::Spared, &nodes);
    spared.copy(table, FREE_SECTOR, FREE_SECTOR);
    spared.put(table, &[]);
    spared.change(LOGICAL_VOLUME, |stored| {
        stored[440 + 42] = 2;
        stored[440 + 52..440 + 56].copy_from_slice(&low_32(FREE_SECTOR));
    });
    is_named_as_damaged(&spared, &["one", "two"]);
}

struct Rewritten {
    disc: Disc,
    entry_of_the_earlier_table: usize,
}

fn rewritten_once(partition: PartitionKind) -> Rewritten {
    let embedded = |name: &str| {
        UdfNode::File(UdfFile {
            form: Form::Embedded,
            ..UdfFile::new(name, &text(name))
        })
    };
    let mut disc = Disc::in_a_partition(partition, &[embedded("one"), embedded("two")]);
    let first_new = disc.0.len() / SECTOR;
    let earlier = first_new - 1;
    let (new_entry, new_table, table_entry) = (first_new, first_new + 1, first_new + 2);
    disc.0.resize((table_entry + 1) * SECTOR, 0);

    let entry = disc.sector(PARTITION + 59 - ENTRY_OF_ONE).to_vec();
    disc.put(new_entry, &entry);
    disc.change(new_entry, |entry| {
        let at = 176;
        entry[at..at + 300].copy_from_slice(&text("three"));
    });
    let mut table = disc.sector(earlier - 1).to_vec();
    let length = usize::try_from(u32::from_le_bytes(
        disc.sector(earlier)[176..180].try_into().unwrap(),
    ))
    .unwrap();
    let (entries_at, before_at) = if partition == PartitionKind::Virtual {
        (152, 132)
    } else {
        (0, length - 4)
    };
    let place = entries_at + 4 * ENTRY_OF_ONE;
    table[place..place + 4].copy_from_slice(&low_32(new_entry - PARTITION));
    table[before_at..before_at + 4].copy_from_slice(&low_32(earlier - PARTITION));
    disc.put(new_table, &table);
    disc.copy(earlier, table_entry, table_entry - PARTITION);
    disc.change(table_entry, |entry| {
        entry[180..184].copy_from_slice(&low_32(new_table - PARTITION));
    });
    Rewritten {
        disc,
        entry_of_the_earlier_table: earlier,
    }
}

#[test]
fn what_an_earlier_virtual_table_leads_to_is_read_or_named() {
    for partition in [
        PartitionKind::Virtual,
        PartitionKind::VirtualByTheFirstRevision,
    ] {
        let Rewritten {
            mut disc,
            entry_of_the_earlier_table,
        } = rewritten_once(partition);
        is_wholly_scanned(&disc, &["one", "two", "three"]);

        for blank_sectors_after in [1, 2, 150, 151, 152] {
            let mut longer = Disc(disc.0.clone());
            longer
                .0
                .resize(disc.0.len() + blank_sectors_after * SECTOR, 0);
            is_wholly_scanned(&longer, &["one", "two", "three"]);
        }

        for damage in DAMAGE_TO_AN_ENTRY {
            damage(disc.sector(entry_of_the_earlier_table));
            is_named_as_damaged(&disc, &["two", "three"]);
        }
    }
}

#[test]
fn an_image_that_holds_several_marks_is_read_for_the_first_place_of_one_alone() {
    let whole = Disc::one_and_two();
    for marks in [
        &[100][..],
        &[0],
        &[20_000],
        &[30_720],
        &[100, 20_000, 30_720],
    ] {
        let mut disc = Disc(whole.0.clone());
        for at in marks {
            disc.0[*at..at + MARK.len()].copy_from_slice(MARK);
        }

        let mut found = disc.scanned();

        let stood_before = found
            .handed_on
            .extract_if(.., |part| {
                part.contents.windows(MARK.len()).any(|at| at == MARK)
            })
            .count();
        assert_eq!(stood_before, 1, "{marks:?}");
        holds_once(&found, &["one", "two"]);
        assert_eq!(found.left(), Vec::<String>::new(), "{marks:?}");
    }
}

#[test]
fn an_image_cut_anywhere_before_its_files_is_named() {
    for sector_bytes in [512, 2048, 4096, 8192, 16_384, 32_768] {
        let volume = Volume {
            sector_bytes,
            reserve_sequence: false,
            ..Volume::default()
        };
        let disc = udf_image(volume, &[file("one"), file("two")]);
        let sequence_ends_at = (SEQUENCE + 6) * sector_bytes;
        for kept in [
            MARK_AT + 7,
            MARK_AT + 100,
            MARK_AT + 2_048,
            MARK_AT + 2_052,
            MARK_AT + 3_000,
            MARK_AT + 4_200,
            MARK_AT + sector_bytes + 3,
            MARK_AT + 2 * sector_bytes + 3,
            sequence_ends_at,
            ANCHOR * sector_bytes,
        ]
        .into_iter()
        .filter(|kept| (MARK_AT + 7..=ANCHOR * sector_bytes).contains(kept))
        {
            let found = scanned_by(&UDF_IMAGES, &disc[..kept]);
            assert_eq!(found.handed_on.len(), 0);
            assert!(
                found.left().iter().any(|left| left == NAMED),
                "{sector_bytes} {kept}"
            );
        }
    }
}

fn placed(name: &str, sector: usize, length: usize) -> Node {
    let fields = Fields {
        placed: Some((
            u32::try_from(sector).unwrap(),
            u32::try_from(length).unwrap(),
        )),
        ..Fields::default()
    };
    Node::file_with(name, &[], fields)
}

fn iso_9660_and_udf() -> Disc {
    iso_9660_and_udf_listing_both(&text("one"))
}

fn iso_9660_and_udf_listing_both(one: &[u8]) -> Disc {
    let iso = iso_9660_image(&Contents {
        primary: vec![placed("ONE", FIRST_FILE_SECTOR, one.len())],
        sectors_after_the_descriptors: 4,
        ..Contents::default()
    });
    Disc(udf_volume_put_on(
        &iso,
        Volume::default(),
        18 * SECTOR,
        &[UdfNode::file("one", one), file("two")],
    ))
}

fn packed_by_zisofs(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    let block = encoder.finish().unwrap();
    let begins_at = 24;
    [
        &[0x37, 0xe4, 0x53, 0x96, 0xc9, 0xdb, 0xd6, 0x07][..],
        &low_32(contents.len()),
        &[4, 15, 0, 0],
        &low_32(begins_at),
        &low_32(begins_at + block.len()),
        &block,
    ]
    .concat()
}

#[test]
fn a_file_the_udf_volume_lists_as_it_is_packed_is_unpacked_for_the_iso_9660_one() {
    let packed = packed_by_zisofs(&text("one"));
    let disc = with_the_udf_mark_first(iso_9660_and_udf_listing_both(&packed));

    let found = scanned_for_both_marks(&disc);

    let mut handed_on: Vec<_> = found
        .handed_on
        .into_iter()
        .map(|part| part.contents)
        .collect();
    handed_on.sort();
    let mut expected = [packed, text("one"), text("two")];
    expected.sort();
    assert!(handed_on == expected, "{} files", handed_on.len());
}

#[test]
fn a_udf_volume_is_read_whatever_became_of_the_iso_9660_one_beside_it() {
    let scanned = |disc: &Disc| scanned_by(&ISO_9660_IMAGES, &disc.0);
    let whole = iso_9660_and_udf();
    let found = scanned(&whole);
    holds_once(&found, &["one", "two"]);
    assert_eq!(found.found_by(FoundBy::TheReference), [text("one")]);
    assert_eq!(found.left(), Vec::<String>::new());

    let mut with_no_root = Disc(whole.0.clone());
    with_no_root.sector(16)[156..190].fill(0);
    let mut emptied = Disc(whole.0.clone());
    emptied.sector(16)[7..].fill(0);
    let mut without_its_version = Disc(emptied.0.clone());
    without_its_version.sector(16)[6] = 0;
    for disc in [with_no_root, emptied, without_its_version] {
        let found = scanned(&disc);
        holds_once(&found, &["one", "two"]);
        assert!(found.left().iter().any(|left| left == NAMED));
    }

    let mut with_a_lost_entry = Disc(whole.0.clone());
    with_a_lost_entry.block(ENTRY_OF_TWO).fill(0);
    let found = scanned(&with_a_lost_entry);
    holds_once(&found, &["one"]);
    assert_eq!(found.left(), [NAMED]);

    let mut without_an_anchor = Disc(whole.0.clone());
    without_an_anchor.sector(16)[6..].fill(0);
    let last = without_an_anchor.0.len() / SECTOR - 1;
    for anchor in [ANCHOR, last] {
        without_an_anchor.put(anchor, &[]);
    }
    let found = scanned(&without_an_anchor);
    holds_once(&found, &[]);
    assert_eq!(found.left(), [NAMED]);

    let mut a_sector_further = Disc(whole.0.clone());
    for sector in [20, 19, 18] {
        let mark = a_sector_further.sector(sector).to_vec();
        a_sector_further.put(sector + 1, &mark);
    }
    a_sector_further.put(18, &[]);
    let found = scanned(&a_sector_further);
    holds_once(&found, &["one", "two"]);
    assert_eq!(found.left(), Vec::<String>::new());
}

fn scanned_for_both_marks(disc: &Disc) -> Scanned {
    scanned_within(
        &Limits::default(),
        &[&UDF_IMAGES, &ISO_9660_IMAGES],
        &disc.0,
    )
}

fn with_the_udf_mark_first(mut whole: Disc) -> Disc {
    let marks = whole.0[16 * SECTOR..21 * SECTOR].to_vec();
    for (from, to) in [(2, 16), (3, 17), (4, 18), (0, 19), (1, 20)] {
        whole.put(to, &marks[from * SECTOR..(from + 1) * SECTOR]);
    }
    whole
}

#[test]
fn a_file_the_reference_reads_for_the_udf_mark_is_not_scanned_for_the_iso_9660_one_too() {
    let volume = Volume {
        reserve_sequence: false,
        ..Volume::default()
    };
    let mut disc = Disc(udf_image(volume, &[file("one"), file("two")]));
    disc.change(ANCHOR, |anchor| anchor[16..32].fill(0));
    let after_the_udf_volume = disc.0.len() / SECTOR;
    let root = after_the_udf_volume + 24;
    disc.0.resize((root + 1) * SECTOR, 0);
    let record = |name: &[u8], sector: usize, length: u32, flags| {
        let fields = Fields {
            flags,
            ..Fields::default()
        };
        iso_9660_image::record(name, u32::try_from(sector).unwrap(), length, fields)
    };
    let itself = record(&[0], root, 2_048, DIRECTORY);
    let nowhere = record(b"LOST;1", 9_000_000, 300, 0);
    let one = record(b"ONE;1", FIRST_FILE_SECTOR, 300, 0);
    let parent = record(&[1], root, 2_048, DIRECTORY);
    disc.put(root, &[&itself[..], &parent, &nowhere, &one].concat());
    let descriptors = after_the_udf_volume + 16;
    disc.put(descriptors, &iso_9660_image::descriptor(1, b"", &itself));
    disc.put(descriptors + 1, &iso_9660_image::descriptor(0xff, b"", b""));
    assert_eq!(
        disc.scanned().found_by(FoundBy::TheReference),
        [text("one"), text("two")]
    );

    holds_once(&scanned_for_both_marks(&disc), &["one", "two"]);
    holds_once(&scanned_by(&ISO_9660_IMAGES, &disc.0), &["one"]);
}

#[test]
fn a_file_both_volumes_list_is_scanned_once_for_whichever_mark_it_is_read_for() {
    let mut udf_first = with_the_udf_mark_first(iso_9660_and_udf());

    holds_once(&udf_first.scanned(), &["one", "two"]);
    for version in [1, 2] {
        udf_first.sector(16)[6] = version;
        let with_udf_images_switched_off = scanned_by(&ISO_9660_IMAGES, &udf_first.0);
        for found in [
            scanned_for_both_marks(&udf_first),
            with_udf_images_switched_off,
        ] {
            holds_once(&found, &["one", "two"]);
            assert_eq!(found.left(), Vec::<String>::new());
        }
    }
}

#[test]
fn a_file_in_pieces_the_udf_volume_lists_is_not_scanned_for_the_iso_9660_mark_too() {
    let iso = iso_9660_image(&Contents {
        primary: vec![Node::file("ONLY HERE", &text("three"))],
        sectors_after_the_descriptors: 4,
        ..Contents::default()
    });
    let in_pieces = |name: &str, between: Extent, length: usize| {
        UdfNode::File(UdfFile {
            extents: vec![Extent::Recorded(SECTOR), between, Extent::Recorded(100)],
            ..UdfFile::new(name, &text(name).repeat(20)[..length])
        })
    };
    let nodes = [
        in_pieces("one", Extent::GoesOnInAnotherBlock, SECTOR + 100),
        in_pieces("two", Extent::Hole(SECTOR), 2 * SECTOR + 100),
    ];
    let whole = Disc(udf_volume_put_on(
        &iso,
        Volume::default(),
        18 * SECTOR,
        &nodes,
    ));

    let found = scanned_for_both_marks(&with_the_udf_mark_first(whole));

    assert_eq!(found.handed_on.len(), 3);
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn a_udf_volume_beside_an_earlier_session_that_lost_its_mark_is_read() {
    let mut disc = iso_9660_and_udf();
    disc.sector(16)[4] = b'X';
    let session = disc.0.len() / SECTOR;
    let (root, only_here) = (session + 20, session + 21);
    let record = |name: &[u8], sector: usize, length: u32, flags| {
        iso_9660_image::record(
            name,
            u32::try_from(sector).unwrap(),
            length,
            Fields {
                flags,
                ..Fields::default()
            },
        )
    };
    let itself = record(&[0], root, 2_048, DIRECTORY);
    disc.0.resize((session + 22) * SECTOR, 0);
    disc.put(session + 16, &iso_9660_image::descriptor(1, b"", &itself));
    disc.put(session + 17, &iso_9660_image::descriptor(0xff, b"", b""));
    let three = text("three");
    let length = u32::try_from(three.len()).unwrap();
    disc.put(
        root,
        &[
            itself,
            record(&[1], root, 2_048, DIRECTORY),
            record(b"THREE.TXT;1", only_here, length, 0),
        ]
        .concat(),
    );
    disc.put(only_here, &three);

    let found = scanned_by(&ISO_9660_IMAGES, &disc.0);

    holds_once(&found, &["one", "two", "three"]);
}

#[test]
fn a_volume_that_follows_another_is_read_in_the_order_of_the_reference() {
    let volume = |name| {
        Disc(udf_image(
            Volume {
                reserve_sequence: false,
                ..Volume::default()
            },
            &[file(name)],
        ))
    };
    let mut both = volume("one");
    let second_starts_at = both.0.len() / SECTOR;
    both.0
        .extend_from_slice(&volume("two").0[SEQUENCE * SECTOR..]);
    let moved = |sector: usize| second_starts_at + sector - SEQUENCE;
    both.change(moved(PARTITION_DESCRIPTOR), |stored| {
        stored[188..192].copy_from_slice(&low_32(moved(PARTITION)));
    });

    let found = both.scanned();

    assert_eq!(
        found.found_by(FoundBy::TheReference),
        [text("one"), text("two")]
    );
}

fn work_spent_on(nodes: &[UdfNode]) -> u64 {
    Disc::of(nodes).scanned().report.work_spent
}

#[test]
fn every_block_and_every_extent_is_charged_for() {
    let empty_files = |files: usize| {
        let nodes: Vec<_> = (0..files)
            .map(|nth| UdfNode::file(&format!("file {nth}"), &[]))
            .collect();
        work_spent_on(&nodes)
    };
    let for_an_entry = (empty_files(40) - empty_files(10)) / 30;
    assert!(for_an_entry >= LEAST_UNITS_FOR_AN_ENTRY, "{for_an_entry}");

    let extents_beyond_the_image = |extents: usize| {
        let mut disc = Disc::of(&[UdfNode::File(UdfFile {
            extents: vec![Extent::Recorded(4); extents],
            ..UdfFile::new("scattered", &vec![b'a'; 4 * extents])
        })]);
        disc.change(PARTITION + ENTRY_OF_ONE, |entry| {
            for nth in 0..extents {
                let at = 180 + 8 * nth;
                entry[at..at + 4].copy_from_slice(&low_32(1 << 24));
            }
        });
        disc.0.truncate((PARTITION + 136) * SECTOR);
        disc.scanned().report.work_spent
    };
    let for_an_extent = (extents_beyond_the_image(100) - extents_beyond_the_image(20)) / 80;
    assert!(
        for_an_extent >= LEAST_UNITS_FOR_AN_EXTENT,
        "{for_an_extent}"
    );
}

#[test]
fn two_files_over_the_same_blocks_with_their_holes_elsewhere_are_two_files() {
    let [first, second] = ["first", "second"].map(|name| {
        let mut block = text(name);
        block.resize(SECTOR, b'-');
        block
    });
    let hole = vec![0; SECTOR];
    let (stored, unstored) = (Extent::Recorded(SECTOR), Extent::Hole(SECTOR));
    let ways = [
        ([stored, unstored, stored], [&first, &hole, &second]),
        ([stored, stored, unstored], [&first, &second, &hole]),
        ([unstored, stored, stored], [&hole, &first, &second]),
    ];
    let nodes: Vec<_> = ways
        .iter()
        .enumerate()
        .map(|(nth, (extents, contents))| {
            UdfNode::File(UdfFile {
                extents: extents.to_vec(),
                ..UdfFile::new(&format!("way {nth}"), &contents.map(Vec::as_slice).concat())
            })
        })
        .collect();
    let mut disc = Disc::of(&nodes);
    for (nth, (extents, _)) in ways.iter().enumerate() {
        disc.change(PARTITION + ENTRY_OF_ONE + nth, |entry| {
            let mut block = FIRST_FILE_SECTOR - PARTITION;
            for (nth, extent) in extents.iter().enumerate() {
                if *extent == stored {
                    let at = 180 + 8 * nth;
                    entry[at..at + 4].copy_from_slice(&low_32(block));
                    block += 1;
                }
            }
        });
    }

    let found = disc.scanned();

    let handed_on = found.found_by(FoundBy::DebarAlone);
    assert_eq!(handed_on.len(), ways.len());
    for (extents, contents) in &ways {
        let whole = contents.map(Vec::as_slice).concat();
        assert!(handed_on.contains(&whole.as_slice()), "{extents:?}");
    }
}

#[test]
fn a_file_that_goes_on_in_the_block_its_last_extent_ends_in_is_read_to_both_ends() {
    let longer = 400;
    let mut disc = Disc::of(&[file("one")]);
    disc.sector(FIRST_FILE_SECTOR)[300..longer].fill(b'!');
    disc.change(PARTITION + ENTRY_OF_ONE, |entry| {
        entry[56..60].copy_from_slice(&low_32(longer));
    });

    let found = disc.scanned();

    let mut handed_on: Vec<_> = found
        .handed_on
        .iter()
        .map(|part| part.contents.len())
        .collect();
    handed_on.sort_unstable();
    let behind_the_first_end = SECTOR - 300;
    assert_eq!(handed_on, [300, longer, behind_the_first_end]);
    assert_eq!(found.left(), Vec::<String>::new());
}

const PACKET: usize = 32;

fn sparable_map(table: usize) -> Vec<u8> {
    let mut map = vec![2, 64, 0, 0, 0];
    map.extend(b"*UDF Sparable Partition");
    map.resize(36, 0);
    map.extend([1, 0, 0, 0]);
    map.extend([&[32, 0, 1, 0][..], &low_32(SECTOR), &low_32(table)].concat());
    map.resize(64, 0);
    map
}

fn sparing_table(packets: &[(usize, usize)], sector: usize) -> Vec<u8> {
    let mut body = vec![0];
    body.extend(b"*UDF Sparing Table");
    body.resize(32, 0);
    body.extend(low_32(packets.len()));
    body.extend(low_32(1));
    for (first_block, lies_at) in packets {
        body.extend([low_32(*first_block), low_32(*lies_at)].concat());
    }
    tagged(0, &body, sector)
}

#[test]
fn a_metadata_file_is_read_through_the_spared_packets_beneath_it() {
    let nodes = [file("one"), file("two")];
    let mut disc = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    let spares = disc.0.len() / SECTOR;
    disc.0.resize((spares + 3 * PACKET) * SECTOR, 0);
    let packets = [0, 1, 2].map(|nth| (nth * PACKET, spares + nth * PACKET));
    for (first_block, lies_at) in packets {
        for nth in 0..PACKET {
            let block = disc.block(first_block + nth).to_vec();
            disc.put(lies_at + nth, &block);
            disc.block(first_block + nth).fill(0);
        }
    }
    disc.put(FREE_SECTOR, &sparing_table(&packets, FREE_SECTOR));
    let metadata = disc.sector(LOGICAL_VOLUME)[446..510].to_vec();
    let sparable = sparable_map(FREE_SECTOR);
    let with_the_maps = |maps: &[&[u8]]| {
        let mut disc = Disc(disc.0.clone());
        with_maps(&mut disc, &maps.concat(), maps.len());
        disc
    };

    let alone = with_the_maps(&[&sparable, &metadata]);
    is_wholly_scanned(&alone, &["one", "two"]);
}

#[test]
fn a_metadata_file_written_again_is_named_and_one_without_a_mirror_is_not() {
    let nodes = [file("one"), file("two")];
    let mut without_a_mirror = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    without_a_mirror.change(LOGICAL_VOLUME, |volume| volume[490..494].fill(0xff));
    without_a_mirror.block(1).fill(0);
    is_wholly_scanned(&without_a_mirror, &["one", "two"]);

    let mut written_again = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    written_again.change(PARTITION, |entry| {
        entry[20..22].copy_from_slice(&4096u16.to_le_bytes());
    });
    is_named_as_damaged(&written_again, &["one", "two"]);
}

#[test]
fn a_volume_of_blocks_shorter_than_its_sectors_is_read_and_named() {
    let blocks_of_a_sector = 2;
    let embedded = |name: &str| {
        UdfNode::File(UdfFile {
            form: Form::Embedded,
            ..UdfFile::new(name, &text(name))
        })
    };
    let volume = Volume {
        embedded_directories: true,
        ..Volume::default()
    };
    let mut disc = Disc(udf_image(volume, &[embedded("one"), embedded("two")]));
    let block_bytes = SECTOR / blocks_of_a_sector;
    for block in 0..=ENTRY_OF_TWO {
        let stored = disc.block(block)[..block_bytes].to_vec();
        disc.block(block).fill(0);
        let at = PARTITION * SECTOR + block * block_bytes;
        disc.0[at..at + block_bytes].copy_from_slice(&stored);
    }
    disc.change(LOGICAL_VOLUME, |volume| {
        volume[212..216].copy_from_slice(&low_32(block_bytes));
    });

    is_named_as_damaged(&disc, &["one", "two"]);
}

#[test]
fn two_maps_of_one_partition_beneath_a_metadata_file_are_named() {
    let nodes = [file("one"), file("two")];
    let mut disc = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    let metadata = disc.sector(LOGICAL_VOLUME)[446..510].to_vec();
    disc.put(FREE_SECTOR, &sparing_table(&[], FREE_SECTOR));
    let with_the_maps = |maps: &[&[u8]]| {
        let mut disc = Disc(disc.0.clone());
        with_maps(&mut disc, &maps.concat(), maps.len());
        disc
    };
    let (sparable, another) = (sparable_map(FREE_SECTOR), sparable_map(FREE_SECTOR + 1));
    let in_order = [1, 6, 1, 0, 0, 0];

    let twice = with_the_maps(&[&sparable, &metadata, &sparable]);
    is_wholly_scanned(&twice, &["one", "two"]);

    let second = FREE_SECTOR + 1;
    disc.put(second, &sparing_table(&[], second));
    let with_the_maps = |maps: &[&[u8]]| {
        let mut disc = Disc(disc.0.clone());
        with_maps(&mut disc, &maps.concat(), maps.len());
        disc
    };
    for other in [&another[..], &in_order] {
        let differently = with_the_maps(&[&sparable, &metadata, other]);
        is_named_as_damaged(&differently, &["one", "two"]);
    }

    let mut of_another_partition = another;
    of_another_partition[38] = 1;
    let mut of_two_partitions = with_the_maps(&[&sparable, &metadata, &of_another_partition]);
    of_two_partitions.copy(PARTITION_DESCRIPTOR, UNALLOCATED_SPACE, UNALLOCATED_SPACE);
    of_two_partitions.change(UNALLOCATED_SPACE, |partition| partition[22] = 1);
    is_wholly_scanned(&of_two_partitions, &["one", "two"]);
}

#[test]
fn a_spared_packet_that_begins_in_the_middle_of_one_is_named_and_not_followed() {
    let mut disc = Disc::of(&[file("one"), file("two")]);
    let table = sparing_table(&[(3, FREE_SECTOR + 10)], FREE_SECTOR);
    disc.put(FREE_SECTOR, &table);
    let described = disc.sector(LOGICAL_VOLUME).to_vec();
    let maps = sparable_map(FREE_SECTOR);
    let mut body = [&described[16..440], &maps].concat();
    body[264 - 16..268 - 16].copy_from_slice(&low_32(maps.len()));
    disc.put(LOGICAL_VOLUME, &tagged(6, &body, LOGICAL_VOLUME));

    is_named_as_damaged(&disc, &["one", "two"]);
}

#[test]
fn what_no_system_reads_as_it_stands_is_named() {
    let mut a_map_of_another_length = Disc::one_and_two();
    a_map_of_another_length.change(LOGICAL_VOLUME, |volume| volume[441] = 7);
    is_named_as_damaged(&a_map_of_another_length, &["one", "two"]);

    let nodes = [file("one"), file("two")];
    let mut of_long_descriptors = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    of_long_descriptors.change(PARTITION, |entry| entry[34] = 1);
    is_named_as_damaged(&of_long_descriptors, &["one", "two"]);

    let part_of_a_block = Disc::of(&[UdfNode::File(UdfFile {
        extents: vec![Extent::Recorded(100), Extent::Recorded(200)],
        ..UdfFile::new("one", &text("one"))
    })]);
    is_named_as_damaged(&part_of_a_block, &["one"]);
}

#[test]
fn an_entry_written_again_is_read_though_its_extent_holds_the_first_alone() {
    const WRITTEN_AGAIN: [u8; 2] = 4096u16.to_le_bytes();
    let mut disc = Disc::one_and_two();
    disc.name_leads(ENTRY_OF_TWO, ENTRY_OF_ONE, SECTOR);
    disc.copy(PARTITION + ENTRY_OF_TWO, PARTITION + FREE_BLOCK, FREE_BLOCK);
    let body = [vec![0; 20], long(SECTOR, FREE_BLOCK)].concat();
    disc.put(PARTITION + ENTRY_OF_TWO, &tagged(259, &body, ENTRY_OF_TWO));
    is_named_for_what_nothing_leads_to(&disc, &["one"]);

    disc.change(PARTITION + ENTRY_OF_ONE, |entry| {
        entry[20..22].copy_from_slice(&WRITTEN_AGAIN);
    });

    is_wholly_scanned(&disc, &["one", "two"]);
}

#[test]
fn an_extent_of_entries_written_again_is_read_to_its_end() {
    let nodes = [file("one"), file("two"), file("three")];
    let mut disc = Disc::of(&nodes);
    let entry_of_three = ENTRY_OF_TWO + 1;
    disc.change(PARTITION + ENTRY_OF_ONE, |entry| {
        entry[20..22].copy_from_slice(&4096u16.to_le_bytes());
    });
    for entry in [entry_of_three, ENTRY_OF_TWO, ENTRY_OF_ONE] {
        let length = if entry == ENTRY_OF_ONE { 3 } else { 1 } * SECTOR;
        disc.name_leads(entry, ENTRY_OF_ONE, length);
    }

    is_wholly_scanned(&disc, &["one", "two", "three"]);
}

fn with_maps(disc: &mut Disc, maps: &[u8], count: usize) {
    let described = disc.sector(LOGICAL_VOLUME).to_vec();
    let mut body = [&described[16..440], maps].concat();
    body[264 - 16..268 - 16].copy_from_slice(&low_32(maps.len()));
    body[268 - 16..272 - 16].copy_from_slice(&low_32(count));
    disc.put(LOGICAL_VOLUME, &tagged(6, &body, LOGICAL_VOLUME));
}

fn with_its_first_packet_at(table: usize) -> Disc {
    let mut disc = Disc::one_and_two();
    let spare = disc.0.len() / SECTOR;
    disc.0.resize((spare + PACKET) * SECTOR, 0);
    for nth in 0..PACKET {
        let block = disc.block(nth).to_vec();
        disc.put(spare + nth, &block);
        disc.block(nth).fill(0);
    }
    with_maps(&mut disc, &sparable_map(table), 1);
    disc.put(FREE_SECTOR, &sparing_table(&[(0, spare)], FREE_SECTOR));
    disc
}

#[test]
fn a_sparing_table_systems_read_apart_is_named() {
    let disc = with_its_first_packet_at(FREE_SECTOR);
    is_wholly_scanned(&disc, &["one", "two"]);
    let spare = disc.0.len() / SECTOR - PACKET;

    let unused = (0xffff_ffff, 0);
    for (packets, expected) in [
        (vec![(PACKET, 1), (0, spare)], &["one", "two"][..]),
        (vec![unused, (0, spare)], &["one", "two"]),
        (vec![(0, spare), (0, 1)], &["one", "two"]),
    ] {
        let mut disc = Disc(disc.0.clone());
        disc.put(FREE_SECTOR, &sparing_table(&packets, FREE_SECTOR));
        assert_eq!(disc.scanned().left(), [NAMED], "{packets:?}");
        holds_once(&disc.scanned(), expected);
    }

    let mut unused_last = Disc(disc.0.clone());
    let packets = [(0, spare), unused, unused];
    unused_last.put(FREE_SECTOR, &sparing_table(&packets, FREE_SECTOR));
    is_wholly_scanned(&unused_last, &["one", "two"]);

    let mut of_no_blocks = Disc(disc.0.clone());
    of_no_blocks.change(LOGICAL_VOLUME, |volume| volume[480..482].fill(0));
    is_named_as_damaged(&of_no_blocks, &[]);

    let packets = [&[(0, spare)][..], &[unused; 300]].concat();
    let mut longer_than_a_block = Disc(disc.0.clone());
    let table = sparing_table(&packets, FREE_SECTOR);
    let at = FREE_SECTOR * SECTOR;
    longer_than_a_block.0[at..at + table.len()].copy_from_slice(&table);
    is_named_as_damaged(&longer_than_a_block, &["one", "two"]);
}

#[test]
fn a_sparing_table_that_belongs_where_it_stands_is_preferred_and_two_that_differ_are_named() {
    const TABLES_FROM_THE_MAPS: usize = 440 + 42;
    let whole = with_its_first_packet_at(FREE_SECTOR);
    let spare = whole.0.len() / SECTOR - PACKET;
    let second = FREE_SECTOR + 1;
    let with_two = |first_table: Vec<u8>, second_table: Vec<u8>| {
        let mut disc = Disc(whole.0.clone());
        disc.put(FREE_SECTOR, &first_table);
        disc.put(second, &second_table);
        disc.change(LOGICAL_VOLUME, |volume| {
            volume[TABLES_FROM_THE_MAPS] = 2;
            volume[TABLES_FROM_THE_MAPS + 10..TABLES_FROM_THE_MAPS + 14]
                .copy_from_slice(&low_32(second));
        });
        disc
    };
    let sound = [(0, spare)];

    let alike = with_two(
        sparing_table(&sound, FREE_SECTOR),
        sparing_table(&sound, second),
    );
    is_wholly_scanned(&alike, &["one", "two"]);

    let the_first_belongs_elsewhere =
        with_two(sparing_table(&[], second), sparing_table(&sound, second));
    is_named_as_damaged(&the_first_belongs_elsewhere, &["one", "two"]);

    let the_second_differs = with_two(
        sparing_table(&sound, FREE_SECTOR),
        sparing_table(&[], second),
    );
    is_named_as_damaged(&the_second_differs, &["one", "two"]);
}

#[test]
fn a_metadata_file_that_belongs_where_it_stands_is_preferred() {
    let nodes = [file("one"), file("two")];
    let whole = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    let changes: [fn(&mut [u8]); 4] = [
        |entry| entry[LOCATION_AT] = 9,
        |entry| entry[2] = 9,
        |entry| entry[20..22].copy_from_slice(&4096u16.to_le_bytes()),
        |entry| entry[34] = 1,
    ];
    for change in changes {
        let mut the_first = Disc(whole.0.clone());
        the_first.change(PARTITION, |entry| {
            change(entry);
            entry[180..184].copy_from_slice(&low_32(FREE_BLOCK));
        });
        is_named_as_damaged(&the_first, &["one", "two"]);
    }

    let mut neither = Disc(whole.0.clone());
    neither.change(PARTITION, |entry| entry[2] = 9);
    neither.change(PARTITION + 1, |entry| {
        entry[2] = 9;
        entry[180..184].copy_from_slice(&low_32(FREE_BLOCK));
    });
    is_named_as_damaged(&neither, &["one", "two"]);
}

#[test]
fn maps_that_say_they_are_longer_are_passed_whole_and_named() {
    let mut disc = Disc::one_and_two();
    let decoy = [&[1, 12, 1, 0, 0, 0][..], &[0; 6]].concat();
    with_maps(&mut disc, &[&decoy[..], &[1, 6, 1, 0, 0, 0]].concat(), 2);
    for entry in [ENTRY_OF_ONE, ENTRY_OF_TWO] {
        let at = disc.name_of(entry);
        disc.0[at + 28] = 1;
        sealed_again(&mut disc.0[at..]);
    }

    is_named_as_damaged(&disc, &["one", "two"]);
}

#[test]
fn the_maps_of_a_volume_of_large_sectors_are_all_read() {
    let large = Volume {
        sector_bytes: 16_384,
        reserve_sequence: false,
        ..Volume::default()
    };
    let mut disc = udf_image(large, &[file("one"), file("two")]);
    let at = LOGICAL_VOLUME * large.sector_bytes;
    let maps = [1, 6, 1, 0, 0, 0].repeat(1_000);
    let mut body = [&disc[at + 16..at + 440], &maps].concat();
    body[264 - 16..268 - 16].copy_from_slice(&low_32(maps.len()));
    body[268 - 16..272 - 16].copy_from_slice(&low_32(1_000));
    let volume = tagged(6, &body, LOGICAL_VOLUME);
    disc[at..at + volume.len()].copy_from_slice(&volume);

    is_wholly_scanned(&Disc(disc), &["one", "two"]);
}

#[test]
fn a_virtual_table_that_is_not_as_its_map_says_is_named() {
    let changes: [fn(&mut [u8]); 3] = [
        |entry| entry[LOCATION_AT] = 9,
        |entry| entry[2] = 9,
        |entry| entry[27] = 5,
    ];
    for partition in [
        PartitionKind::Virtual,
        PartitionKind::VirtualByTheFirstRevision,
    ] {
        let whole = Disc::in_a_partition(partition, &[file("one"), file("two")]);
        is_wholly_scanned(&whole, &["one", "two"]);
        let last = whole.0.len() / SECTOR - 1;
        for change in changes {
            let mut disc = Disc(whole.0.clone());
            if partition == PartitionKind::VirtualByTheFirstRevision {
                disc.change(last, |entry| {
                    change(entry);
                    if entry[27] == 5 {
                        entry[27] = 248;
                    }
                });
            } else {
                disc.change(last, change);
            }
            is_named_as_damaged(&disc, &["one", "two"]);
        }

        let mut three_blocks_before_the_end = Disc(whole.0.clone());
        let longer = whole.0.len() + 3 * SECTOR;
        three_blocks_before_the_end.0.resize(longer, 0);
        is_wholly_scanned(&three_blocks_before_the_end, &["one", "two"]);
    }
}

#[test]
fn a_deleted_files_entry_a_virtual_table_leads_to_is_named_where_it_is_lost() {
    let mut disc = Disc::in_a_partition(
        PartitionKind::Virtual,
        &[
            UdfNode::File(UdfFile {
                characteristics: DELETED,
                ..UdfFile::new("one", &text("one"))
            }),
            file("two"),
        ],
    );
    is_wholly_scanned(&disc, &["one", "two"]);

    disc.block(59 - ENTRY_OF_ONE).fill(0);

    is_named_as_damaged(&disc, &["two"]);
}

#[test]
fn a_parent_that_leads_to_no_entry_hides_no_file() {
    let mut disc = Disc::of(&[file("one"), UdfNode::directory("inner", vec![file("two")])]);
    for names_the_parent in disc.names_of_parents() {
        disc.name_at_leads(names_the_parent, FREE_BLOCK, SECTOR);
    }
    is_wholly_scanned(&disc, &["one", "two"]);

    disc.block(FREE_BLOCK).fill(b'x');

    is_wholly_scanned(&disc, &["one", "two"]);

    disc.copy(PARTITION + ENTRY_OF_ONE, PARTITION + FREE_BLOCK, FREE_BLOCK);
    disc.block(FREE_BLOCK)[..6].fill(0xee);

    is_named_as_damaged(&disc, &["one", "two"]);
}

#[test]
fn a_file_of_another_length_than_what_holds_it_is_named() {
    const LENGTH_AT: usize = 56;
    let of_length = |disc: &Disc, length: usize| {
        let mut disc = Disc(disc.0.clone());
        disc.change(PARTITION + ENTRY_OF_ONE, |entry| {
            entry[LENGTH_AT..LENGTH_AT + 4].copy_from_slice(&low_32(length));
        });
        let found = disc.scanned();
        let contents: Vec<_> = found
            .handed_on
            .iter()
            .map(|part| part.contents.clone())
            .collect();
        assert!(found.left().iter().any(|left| left == NAMED));
        contents
    };
    let in_its_entry = Disc::of(&[
        UdfNode::File(UdfFile {
            form: Form::Embedded,
            ..UdfFile::new("one", &text("one"))
        }),
        file("two"),
    ]);
    assert!(of_length(&in_its_entry, 100).contains(&text("one")[..100].to_vec()));

    let in_one_extent = Disc::one_and_two();
    assert!(of_length(&in_one_extent, 3 * SECTOR).contains(&text("one")));

    let content = text("one").repeat(20);
    let mut with_an_end_between = Disc::of(&[
        UdfNode::File(UdfFile {
            extents: vec![
                Extent::Recorded(SECTOR),
                Extent::Recorded(SECTOR),
                Extent::Recorded(content.len() - 2 * SECTOR),
            ],
            ..UdfFile::new("one", &content)
        }),
        file("two"),
    ]);
    let is_wholly_there = with_an_end_between.scanned().left();
    assert_eq!(is_wholly_there, Vec::<String>::new());
    with_an_end_between.change(PARTITION + ENTRY_OF_ONE, |entry| entry[184..192].fill(0));
    assert!(of_length(&with_an_end_between, SECTOR).contains(&content[..SECTOR].to_vec()));
}

#[test]
fn a_directory_a_name_calls_a_file_is_read_and_named() {
    let nodes = [
        file("one"),
        UdfNode::directory("inner", vec![file("two")]),
        file("three"),
    ];
    let disc = Disc::of(&nodes);
    let (inner, entry_of_three) = (ENTRY_OF_ONE + 1, ENTRY_OF_ONE + 2);
    let is_a_directory = |entry: usize| disc.0[(PARTITION + entry) * SECTOR + 27] == 4;
    let inner = [inner, entry_of_three, entry_of_three + 1]
        .into_iter()
        .find(|entry| is_a_directory(*entry))
        .unwrap();

    let mut called_a_file = Disc(disc.0.clone());
    let name = called_a_file.name_of(inner);
    called_a_file.0[name + 18] = 0;
    called_a_file.name_leads(inner, inner, SECTOR);
    is_named_as_damaged(&called_a_file, &["one", "two", "three"]);

    let mut called_both = Disc(disc.0.clone());
    called_both.name_leads(ENTRY_OF_ONE, inner, SECTOR);
    is_named_as_damaged(&called_both, &["two", "three"]);
}

#[test]
fn two_sequences_that_place_the_partition_apart_are_both_read() {
    let mut disc = Disc::one_and_two();
    let elsewhere = disc.0.len() / SECTOR;
    let other = Disc::of(&[file("three")]);
    disc.0.extend_from_slice(&other.0[PARTITION * SECTOR..]);
    for nth in 0..6 {
        disc.copy(SEQUENCE + nth, FREE_SECTOR + nth, FREE_SECTOR + nth);
    }
    disc.change(FREE_SECTOR + PARTITION_DESCRIPTOR - SEQUENCE, |partition| {
        partition[188..192].copy_from_slice(&low_32(elsewhere));
    });
    disc.change(ANCHOR, |anchor| {
        anchor[28..32].copy_from_slice(&low_32(FREE_SECTOR));
    });

    is_wholly_scanned(&disc, &["one", "two", "three"]);
}

#[test]
fn two_volumes_that_name_two_metadata_files_are_both_read() {
    let (metadata, second_file) = (40, 2);
    let embedded = UdfNode::File(UdfFile {
        form: Form::Embedded,
        ..UdfFile::new("three", &text("three"))
    });
    let mut other = Disc::in_a_partition(PartitionKind::Metadata, &[embedded]);
    let nodes = [file("one"), file("two")];
    let mut disc = Disc::in_a_partition(PartitionKind::Metadata, &nodes);
    let elsewhere = disc.0.len() / SECTOR - PARTITION;
    let lies_at = (PARTITION + metadata) * SECTOR;
    disc.0.extend_from_slice(&other.0[lies_at..]);
    let entry = other.sector(PARTITION).to_vec();
    disc.put(PARTITION + second_file, &entry);
    disc.change(PARTITION + second_file, |entry| {
        entry[LOCATION_AT..LOCATION_AT + 4].copy_from_slice(&low_32(second_file));
        for at in [180, 188] {
            let block = u32::from_le_bytes(entry[at..at + 4].try_into().unwrap());
            let block = usize::try_from(block).unwrap() - metadata + elsewhere;
            entry[at..at + 4].copy_from_slice(&low_32(block));
        }
    });
    disc.copy(LOGICAL_VOLUME, UNALLOCATED_SPACE, UNALLOCATED_SPACE);
    disc.change(UNALLOCATED_SPACE, |volume| {
        volume[84..92].copy_from_slice(b"\x08ANOTHER");
        for at in [486, 490] {
            volume[at..at + 4].copy_from_slice(&low_32(second_file));
        }
    });

    is_wholly_scanned(&disc, &["one", "two", "three"]);
}

#[test]
fn a_udf_volume_whose_anchor_stands_in_a_later_session_is_read() {
    let mut disc = iso_9660_and_udf();
    let last = disc.0.len() / SECTOR - 1;
    disc.put(last, &[]);
    let session = disc.0.len() / SECTOR;
    disc.0.resize((session + 1_000) * SECTOR, 0);
    for sector in 16..=20 {
        let mark = disc.sector(sector).to_vec();
        disc.put(session + sector, &mark);
    }
    disc.copy(ANCHOR, session + ANCHOR, session + ANCHOR);
    disc.put(ANCHOR, &[]);

    let found = scanned_by(&ISO_9660_IMAGES, &disc.0);

    assert!(
        found
            .handed_on
            .iter()
            .any(|part| part.contents == text("two"))
    );
}
