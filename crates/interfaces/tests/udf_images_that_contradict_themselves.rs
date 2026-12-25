#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/optical_image_scans.rs"]
#[allow(dead_code)]
mod optical_image_scans;
#[path = "../../../acceptance/tests/builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;

use debar_formats::UDF_IMAGES;
use optical_image_scans::{Scanned, scanned_by};
use udf_image::{Form, PartitionKind, UdfFile, UdfNode, Volume, sealed_again, udf_image};

const SECTOR: usize = 2048;
const SEQUENCE: usize = 128;
const SECTORS_OF_A_SEQUENCE: usize = 6;
const LOGICAL_VOLUME: usize = 2;
const PARTITION_DESCRIPTOR: usize = 3;
const OTHER_SEQUENCE: usize = 170;
const OTHER_PARTITION: usize = 200;
const BLOCKS_OF_THE_OTHER_PARTITION: usize = 55;
const ANCHOR: usize = 256;
const PARTITION: usize = 257;
const METADATA_LIES_AT: usize = 40;
const ROOT: usize = 2;
const OTHER_TREE: usize = 101;
const TREE_OF_THE_PARENT: usize = 106;
const OTHER_METADATA_FILE: usize = 111;
const OTHER_METADATA: usize = 112;
const LOCATION_AT: usize = 12;
const NAMED: &str = "DamagedStructure";
const NOT_ACCOUNTED_FOR: &str = "Content(\"bytes-in-use\") NotAccountedFor";
const EVERY_FILE: [&str; 3] = ["one", "two", "three"];

struct Disc {
    bytes: Vec<u8>,
    metadata_lies_at: usize,
}

struct Change {
    descriptor_at: usize,
    at: usize,
    bytes: Vec<u8>,
}

struct Twin {
    of: String,
    states: &'static str,
    changes: Vec<Change>,
    leads_to: Option<&'static str>,
}

fn low_32(value: usize) -> Vec<u8> {
    u32::try_from(value).unwrap().to_le_bytes().to_vec()
}

fn text(name: &str) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(300)
        .collect()
}

fn embedded(name: &str) -> UdfNode {
    UdfNode::File(UdfFile {
        form: Form::Embedded,
        ..UdfFile::new(name, &text(name))
    })
}

fn moved(value: &mut [u8], by: usize) {
    let before = u32::from_le_bytes(value.try_into().unwrap());
    value.copy_from_slice(&low_32(usize::try_from(before).unwrap() + by));
}

impl Disc {
    fn of(partition: PartitionKind, extended_entries: bool) -> Self {
        let volume = Volume {
            partition,
            extended_entries,
            ..Volume::default()
        };
        let nodes = [
            UdfNode::file("one", &text("one")),
            UdfNode::file("two", &text("two")),
            UdfNode::directory("inner", vec![UdfNode::file("three", &text("three"))]),
        ];
        let mut disc = Self {
            bytes: udf_image(volume, &nodes),
            metadata_lies_at: if partition == PartitionKind::Metadata {
                METADATA_LIES_AT
            } else {
                0
            },
        };
        let of_the_other = Self {
            bytes: udf_image(volume, &[embedded("the other partition")]),
            ..disc
        };
        let its_blocks = of_the_other.reserve_sequence() - PARTITION;
        for block in 0..its_blocks.min(BLOCKS_OF_THE_OTHER_PARTITION) {
            disc.copy(&of_the_other, PARTITION + block, OTHER_PARTITION + block);
        }
        disc.put_a_tree("the other tree", OTHER_TREE);
        disc.put_a_tree("the parent", TREE_OF_THE_PARENT);
        disc.put_another_metadata_file(volume);
        disc.put_another_sequence();
        disc
    }

    fn sector(&mut self, sector: usize) -> &mut [u8] {
        &mut self.bytes[sector * SECTOR..(sector + 1) * SECTOR]
    }

    fn copy(&mut self, from: &Self, sector: usize, to: usize) {
        let stored = from.bytes[sector * SECTOR..(sector + 1) * SECTOR].to_vec();
        self.sector(to).copy_from_slice(&stored);
    }

    fn put_a_tree(&mut self, name: &str, lies_at: usize) {
        let mut tree = Self {
            bytes: udf_image(
                Volume {
                    embedded_directories: true,
                    ..Volume::default()
                },
                &[embedded(name)],
            ),
            metadata_lies_at: 0,
        };
        let root = PARTITION + ROOT;
        moved(
            &mut tree.sector(PARTITION)[LOCATION_AT..LOCATION_AT + 4],
            lies_at,
        );
        moved(&mut tree.sector(PARTITION)[404..408], lies_at);
        for of_a_name in [176, 216] {
            let stored = tree.sector(root);
            moved(
                &mut stored[of_a_name + LOCATION_AT..of_a_name + LOCATION_AT + 4],
                lies_at,
            );
            moved(&mut stored[of_a_name + 24..of_a_name + 28], lies_at);
            sealed_again(&mut stored[of_a_name..]);
        }
        for block in [ROOT, ROOT + 1] {
            moved(
                &mut tree.sector(PARTITION + block)[LOCATION_AT..LOCATION_AT + 4],
                lies_at,
            );
        }
        for block in [0, ROOT, ROOT + 1] {
            sealed_again(tree.sector(PARTITION + block));
            self.copy(&tree, PARTITION + block, PARTITION + lies_at + block);
        }
    }

    fn put_another_metadata_file(&mut self, volume: Volume) {
        if self.metadata_lies_at == 0 {
            return;
        }
        let other = Self {
            bytes: udf_image(volume, &[embedded("the other metadata")]),
            ..*self
        };
        for block in 0..8 {
            self.copy(
                &other,
                PARTITION + METADATA_LIES_AT + block,
                PARTITION + OTHER_METADATA + block,
            );
        }
        let entry = PARTITION + OTHER_METADATA_FILE;
        self.copy(&other, PARTITION, entry);
        let extents = self.descriptors_of(entry * SECTOR) - entry * SECTOR;
        let stored = self.sector(entry);
        moved(
            &mut stored[LOCATION_AT..LOCATION_AT + 4],
            OTHER_METADATA_FILE,
        );
        for block in [extents + 4, extents + 12] {
            moved(
                &mut stored[block..block + 4],
                OTHER_METADATA - METADATA_LIES_AT,
            );
        }
        sealed_again(stored);
    }

    fn put_another_sequence(&mut self) {
        for nth in 0..SECTORS_OF_A_SEQUENCE {
            let stored = self.sector(SEQUENCE + nth).to_vec();
            let to = self.sector(OTHER_SEQUENCE + nth);
            to.copy_from_slice(&stored);
            to[LOCATION_AT..LOCATION_AT + 4].copy_from_slice(&low_32(OTHER_SEQUENCE + nth));
            sealed_again(to);
        }
        let volume = self.sector(OTHER_SEQUENCE + LOGICAL_VOLUME);
        volume[252..256].copy_from_slice(&low_32(OTHER_TREE));
        volume[256..258].fill(0);
        sealed_again(volume);
    }

    fn last_anchor(&self) -> usize {
        self.bytes.len() / SECTOR - 1
    }

    fn reserve_sequence(&self) -> usize {
        self.last_anchor() - SECTORS_OF_A_SEQUENCE
    }

    fn descriptors_of(&self, entry: usize) -> usize {
        entry + if self.is_extended(entry) { 216 } else { 176 }
    }

    fn is_extended(&self, entry: usize) -> bool {
        self.bytes[entry..entry + 2] == 266u16.to_le_bytes()
    }

    fn metadata_block(&self, block: usize) -> usize {
        (PARTITION + self.metadata_lies_at + block) * SECTOR
    }

    fn name_that_leads_to(&self, entry: usize) -> usize {
        self.names_that_lead_to(entry, 0)
    }

    fn names_that_lead_to(&self, entry: usize, parent: u8) -> usize {
        let from = self.metadata_block(0);
        (from..from + 40 * SECTOR)
            .step_by(4)
            .find(|at| {
                self.bytes[*at..at + 2] == [1, 1]
                    && self.bytes[at + 24..at + 28] == low_32(entry)
                    && self.bytes[at + 18] & 8 == parent
            })
            .unwrap()
    }

    fn scanned(&self) -> Scanned {
        scanned_by(&UDF_IMAGES, &self.bytes)
    }

    fn entry_named(&self, length: usize) -> usize {
        (0..40)
            .find(|block| {
                let at = self.metadata_block(*block);
                matches!(self.bytes[at], 5 | 10)
                    && self.bytes[at + 1] == 1
                    && self.bytes[at + 27] == 5
                    && self.bytes[self.descriptors_of(at) + 4..self.descriptors_of(at) + 8]
                        == low_32(136 + length)
            })
            .unwrap()
    }
}

fn change(descriptor_at: usize, field: usize, bytes: Vec<u8>) -> Change {
    Change {
        descriptor_at,
        at: descriptor_at + field,
        bytes,
    }
}

fn twins_in(disc: &Disc) -> Vec<Twin> {
    let mut twins = twins_of_the_anchors(disc);
    twins.extend(twins_of_the_sequences(disc));
    if disc.metadata_lies_at > 0 {
        twins.extend(twins_of_the_metadata_files(disc));
    }
    twins.extend(twins_of_the_entries(disc));
    twins.extend(twins_of_the_names(disc));
    twins
}

fn twins_of_the_anchors(disc: &Disc) -> Vec<Twin> {
    let mut twins = Vec::new();
    let mut add = |of: String, states, changes, leads_to| {
        twins.push(Twin {
            of,
            states,
            changes,
            leads_to,
        });
    };
    for (which, sector) in [("first", ANCHOR), ("last", disc.last_anchor())] {
        let at = sector * SECTOR;
        for (sequence, field) in [("main", 16), ("reserve", 24)] {
            add(
                format!("{which} anchor's {sequence} sequence"),
                "",
                vec![change(at, field + 4, low_32(OTHER_SEQUENCE))],
                Some("the other tree"),
            );
            add(
                format!("{which} anchor's length of the {sequence} sequence"),
                "",
                vec![change(at, field, low_32(SECTOR))],
                None,
            );
        }
        add(
            format!("{which} anchor's place"),
            "",
            vec![change(at, LOCATION_AT, low_32(sector + 1))],
            None,
        );
    }
    twins
}

fn twins_of_the_sequences(disc: &Disc) -> Vec<Twin> {
    let mut twins = Vec::new();
    let mut add = |of: String, states, changes, leads_to| {
        twins.push(Twin {
            of,
            states,
            changes,
            leads_to,
        });
    };
    for (which, sequence) in [("main", SEQUENCE), ("reserve", disc.reserve_sequence())] {
        let partition = (sequence + PARTITION_DESCRIPTOR) * SECTOR;
        let volume = (sequence + LOGICAL_VOLUME) * SECTOR;
        add(
            format!("{which} partition's start"),
            "the partition",
            vec![change(partition, 188, low_32(OTHER_PARTITION))],
            Some("the other partition"),
        );
        add(
            format!("{which} partition's number"),
            "the partition",
            vec![change(partition, 22, vec![1, 0])],
            None,
        );
        add(
            format!("{which} volume's file sets"),
            "the file sets",
            vec![
                change(volume, 252, low_32(OTHER_TREE)),
                change(volume, 256, vec![0, 0]),
            ],
            Some("the other tree"),
        );
        add(
            format!("{which} volume's block size"),
            "",
            vec![change(volume, 212, low_32(1024))],
            None,
        );
        add(
            format!("{which} volume's length of maps"),
            "",
            vec![change(volume, 264, low_32(0))],
            None,
        );
        add(
            format!("{which} volume's count of maps"),
            "",
            vec![change(volume, 268, low_32(9))],
            None,
        );
        for nth in 0..SECTORS_OF_A_SEQUENCE {
            let sector = sequence + nth;
            add(
                format!("{which} sequence's place of descriptor {nth}"),
                "",
                vec![change(sector * SECTOR, LOCATION_AT, low_32(sector + 1))],
                None,
            );
        }
        if disc.metadata_lies_at > 0 {
            for (nth, field) in [486, 490].into_iter().enumerate() {
                add(
                    format!("{which} volume's metadata file {nth}"),
                    "",
                    vec![change(volume, field, low_32(OTHER_METADATA_FILE))],
                    Some("the other metadata"),
                );
            }
        }
    }
    twins
}

fn twins_of_the_metadata_files(disc: &Disc) -> Vec<Twin> {
    let mut twins = Vec::new();
    let mut add = |of: String, states, changes, leads_to| {
        twins.push(Twin {
            of,
            states,
            changes,
            leads_to,
        });
    };
    for nth in 0..2 {
        let entry = (PARTITION + nth) * SECTOR;
        let other = (PARTITION + OTHER_METADATA_FILE) * SECTOR;
        let from = disc.descriptors_of(other);
        let stored = disc.bytes[from..from + 16].to_vec();
        add(
            format!("extents of metadata file {nth}"),
            "the metadata",
            vec![
                change(entry, disc.descriptors_of(entry) - entry, stored),
                change(entry, 56, disc.bytes[other + 56..other + 64].to_vec()),
                change(entry, 64, disc.bytes[other + 64..other + 72].to_vec()),
            ],
            Some("the other metadata"),
        );
        add(
            format!("place of metadata file {nth}"),
            "the metadata",
            vec![change(entry, LOCATION_AT, low_32(9))],
            None,
        );
    }
    twins
}

fn twins_of_the_entries(disc: &Disc) -> Vec<Twin> {
    let mut twins = Vec::new();
    let mut add = |of: String, states, changes, leads_to| {
        twins.push(Twin {
            of,
            states,
            changes,
            leads_to,
        });
    };
    let directory = disc.metadata_block(ROOT);
    let one = disc.metadata_block(disc.entry_named(0));
    for (which, entry, shorter, other_kind) in [("file", one, 200, 4), ("root", directory, 40, 5)] {
        let descriptors = disc.descriptors_of(entry) - entry;
        for (length, value) in [
            ("shorter", shorter),
            ("slightly longer", 400),
            ("longer", 5_000),
        ] {
            add(
                format!("{which}'s {length} length"),
                "",
                vec![change(entry, 56, low_32(value))],
                None,
            );
            add(
                format!("{which}'s {length} extent"),
                "",
                vec![change(entry, descriptors, low_32(value + 4))],
                None,
            );
        }
        add(
            format!("{which}'s length of extents"),
            "",
            vec![change(entry, descriptors - 4, low_32(0))],
            None,
        );
        add(
            format!("{which}'s kind"),
            "",
            vec![change(entry, 27, vec![other_kind])],
            None,
        );
        add(
            format!("{which}'s place"),
            "",
            vec![change(entry, LOCATION_AT, low_32(99))],
            None,
        );
    }
    twins
}

fn twins_of_the_names(disc: &Disc) -> Vec<Twin> {
    let mut twins = Vec::new();
    let mut add = |of: String, states, changes, leads_to| {
        twins.push(Twin {
            of,
            states,
            changes,
            leads_to,
        });
    };
    let inner = disc.name_that_leads_to(6);
    let named_one = disc.name_that_leads_to(4);
    add(
        "name of a file said to be a directory".to_owned(),
        "",
        vec![change(named_one, 18, vec![2])],
        None,
    );
    add(
        "name of a directory said to be a file".to_owned(),
        "",
        vec![change(inner, 18, vec![0])],
        None,
    );
    let parent = disc.names_that_lead_to(ROOT, 8);
    add(
        "parent of a directory".to_owned(),
        "",
        vec![
            change(parent, 24, low_32(TREE_OF_THE_PARENT + ROOT)),
            change(parent, 28, vec![0, 0]),
        ],
        Some("the parent"),
    );
    twins
}

fn holds(found: &Scanned, name: &str) -> bool {
    found
        .handed_on
        .iter()
        .any(|part| part.contents.starts_with(&text(name)))
}

fn lost_in_silence(disc: &Disc, twins: &[&Twin]) -> Option<String> {
    let mut disc = Disc {
        bytes: disc.bytes.clone(),
        ..*disc
    };
    let changes = || twins.iter().flat_map(|twin| &twin.changes);
    for change in changes() {
        disc.bytes[change.at..change.at + change.bytes.len()].copy_from_slice(&change.bytes);
    }
    for change in changes() {
        sealed_again(&mut disc.bytes[change.descriptor_at..]);
    }
    let found = disc.scanned();
    if found.left().iter().any(|left| left == NAMED) {
        return None;
    }
    let stated_beside = twins.iter().filter_map(|twin| twin.leads_to);
    let lost: Vec<_> = EVERY_FILE
        .into_iter()
        .chain(stated_beside)
        .filter(|name| !holds(&found, name))
        .collect();
    (!lost.is_empty()).then(|| {
        let of: Vec<_> = twins.iter().map(|twin| twin.of.as_str()).collect();
        format!("{of:?}: {lost:?}")
    })
}

fn every_disc() -> impl Iterator<Item = Disc> {
    [PartitionKind::Physical, PartitionKind::Metadata]
        .into_iter()
        .flat_map(|partition| [false, true].map(|extended| Disc::of(partition, extended)))
}

#[test]
fn an_image_that_states_each_thing_alike_is_named_only_for_what_it_leads_to_nowhere() {
    for disc in every_disc() {
        let found = disc.scanned();
        for name in EVERY_FILE {
            assert!(holds(&found, name), "{name}");
        }
        assert_eq!(found.left(), [NOT_ACCOUNTED_FOR]);
    }
}

#[test]
fn whatever_an_image_states_in_two_ways_is_read_in_both_or_named() {
    for disc in every_disc() {
        let lost: Vec<_> = twins_in(&disc)
            .iter()
            .filter_map(|twin| lost_in_silence(&disc, &[twin]))
            .collect();
        assert!(lost.is_empty(), "{lost:#?}");
    }
}

#[track_caller]
fn loses_nothing_in_silence_in_pairs(disc: &Disc) {
    let twins = twins_in(disc);
    let mut lost = Vec::new();
    for (nth, one) in twins.iter().enumerate() {
        for other in &twins[nth + 1..] {
            if one.states.is_empty() || one.states != other.states {
                lost.extend(lost_in_silence(disc, &[one, other]));
            }
        }
    }
    assert!(lost.is_empty(), "{lost:#?}");
}

#[test]
fn whatever_an_image_states_in_two_ways_beside_another_contradiction_is_read_or_named() {
    loses_nothing_in_silence_in_pairs(&Disc::of(PartitionKind::Physical, false));
}

#[test]
fn whatever_an_image_of_extended_entries_states_in_two_ways_twice_is_read_or_named() {
    loses_nothing_in_silence_in_pairs(&Disc::of(PartitionKind::Physical, true));
}

#[test]
fn whatever_an_image_with_metadata_files_states_in_two_ways_twice_is_read_or_named() {
    loses_nothing_in_silence_in_pairs(&Disc::of(PartitionKind::Metadata, false));
}

#[test]
fn whatever_an_image_of_extended_entries_in_metadata_files_states_twice_is_read_or_named() {
    loses_nothing_in_silence_in_pairs(&Disc::of(PartitionKind::Metadata, true));
}
