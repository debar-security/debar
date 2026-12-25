#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/optical_image_scans.rs"]
#[allow(dead_code)]
mod optical_image_scans;
#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "../../../acceptance/tests/builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;

use debar_formats::{ISO_9660_IMAGES, UDF_IMAGES};
use optical_image_scans::{Scanned, scanned_by};
use iso_9660_image::{Contents, Fields, Node, iso_9660_image};
use udf_image::{
    Extent, Form, PartitionKind, UdfFile, UdfNode, Volume, sealed_again, tagged, udf_image,
    udf_volume_put_on,
};

const SECTOR: usize = 2048;
const NOT_ACCOUNTED_FOR: &str = "Content(\"bytes-in-use\") NotAccountedFor";
const SEQUENCE: usize = 128;
const LOGICAL_VOLUME: usize = 130;
const PARTITION_DESCRIPTOR: usize = 131;
const AFTER_THE_SEQUENCE: usize = 140;
const INTEGRITY: usize = 160;
const ANCHOR: usize = 256;
const PARTITION: usize = 257;
const FREE_BLOCK: usize = 120;
const BITMAP_BLOCK: usize = 100;
const BITMAP: u16 = 264;
const UNALLOCATED_SPACE_ENTRY: u16 = 263;
const BLOCKS_IN_THE_BITMAP: usize = 128;
const HIDDEN: &str = "hidden";

fn text(name: &str) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(300)
        .collect()
}

fn low_32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn files() -> [UdfNode; 2] {
    ["one", "two"].map(|name| UdfNode::file(name, &text(name)))
}

fn disc_in(partition: PartitionKind) -> Vec<u8> {
    udf_image(
        Volume {
            partition,
            ..Volume::default()
        },
        &files(),
    )
}

fn disc() -> Vec<u8> {
    disc_in(PartitionKind::Physical)
}

fn put(disc: &mut [u8], at: usize, bytes: &[u8]) {
    disc[at..at + bytes.len()].copy_from_slice(bytes);
}

fn change(disc: &mut [u8], sector: usize, change: impl FnOnce(&mut [u8])) {
    let sector = &mut disc[sector * SECTOR..(sector + 1) * SECTOR];
    change(sector);
    sealed_again(sector);
}

fn scanned(disc: &[u8]) -> Scanned {
    scanned_by(&UDF_IMAGES, disc)
}

fn holds(found: &Scanned, name: &str) -> bool {
    let wanted = text(name);
    found.handed_on.iter().any(|part| {
        part.contents
            .windows(wanted.len())
            .any(|bytes| bytes == wanted)
    })
}

#[track_caller]
fn is_named(disc: &[u8], case: &str) {
    let found = scanned(disc);
    assert!(holds(&found, "one") && holds(&found, "two"), "{case}");
    assert!(!holds(&found, HIDDEN), "{case}");
    assert_eq!(found.left(), [NOT_ACCOUNTED_FOR], "{case}");
}

#[track_caller]
fn is_handed_on(disc: &[u8], case: &str) {
    let found = scanned(disc);
    for name in ["one", "two", HIDDEN] {
        assert!(holds(&found, name), "{case}: {name}");
    }
    assert_eq!(found.left(), Vec::<String>::new(), "{case}");
}

fn space_table_at(disc: &mut [u8], field: usize, block: usize, length: usize) {
    let stated = disc[ANCHOR * SECTOR + 28..][..4].try_into().unwrap();
    let reserve = usize::try_from(u32::from_le_bytes(stated)).unwrap();
    for sequence in [SEQUENCE, reserve] {
        let partition = sequence + PARTITION_DESCRIPTOR - SEQUENCE;
        change(disc, partition, |descriptor| {
            assert_eq!(descriptor[..2], [5, 0]);
            put(descriptor, field, &low_32(length));
            put(descriptor, field + 4, &low_32(block));
        });
    }
}

fn a_bitmap(free: &[usize]) -> Vec<u8> {
    let mut bits = vec![0u8; BLOCKS_IN_THE_BITMAP / 8];
    for block in free {
        bits[block / 8] |= 1 << (block % 8);
    }
    let body = [
        &low_32(BLOCKS_IN_THE_BITMAP)[..],
        &low_32(bits.len()),
        &bits,
    ]
    .concat();
    tagged(BITMAP, &body, BITMAP_BLOCK)
}

fn with_a_bitmap(free: &[usize]) -> Vec<u8> {
    let mut disc = disc();
    put(
        &mut disc,
        (PARTITION + BITMAP_BLOCK) * SECTOR,
        &a_bitmap(free),
    );
    space_table_at(&mut disc, 64, BITMAP_BLOCK, SECTOR);
    disc
}

#[test]
fn an_image_of_each_partition_kind_is_wholly_accounted_for() {
    for partition in [
        PartitionKind::Physical,
        PartitionKind::Spared,
        PartitionKind::Virtual,
        PartitionKind::VirtualByTheFirstRevision,
        PartitionKind::Metadata,
    ] {
        let found = scanned(&disc_in(partition));
        assert!(holds(&found, "one") && holds(&found, "two"));
        assert_eq!(found.left(), Vec::<String>::new(), "{partition:?}");
    }
}

#[test]
fn content_in_a_block_nothing_leads_to_is_named_in_each_partition_kind() {
    for partition in [
        PartitionKind::Physical,
        PartitionKind::Spared,
        PartitionKind::Virtual,
        PartitionKind::VirtualByTheFirstRevision,
        PartitionKind::Metadata,
    ] {
        let mut disc = disc_in(partition);
        let at = (PARTITION + FREE_BLOCK) * SECTOR;
        assert!(disc[at..at + SECTOR].iter().all(|byte| *byte == 0));
        put(&mut disc, at, &text(HIDDEN));
        is_named(&disc, &format!("{partition:?}"));
    }
}

#[test]
fn content_beside_the_descriptors_of_a_volume_is_named() {
    let last = disc().len() / SECTOR;
    for (at, case) in [
        (AFTER_THE_SEQUENCE * SECTOR, "after the main sequence"),
        ((INTEGRITY + 5) * SECTOR, "after the integrity sequence"),
        ((ANCHOR - 1) * SECTOR, "before the anchor"),
        (ANCHOR * SECTOR + 1024, "behind the anchor"),
        ((last - 1) * SECTOR + 1024, "behind the last anchor"),
        (SEQUENCE * SECTOR + 1024, "behind the primary descriptor"),
        (LOGICAL_VOLUME * SECTOR + 1024, "behind the logical volume"),
        (30 * SECTOR, "after the recognition structures"),
        (17 * SECTOR + 1024, "behind a recognition structure"),
        (PARTITION * SECTOR + 1024, "behind the file set"),
        ((PARTITION + 2) * SECTOR + 1024, "behind the root's entry"),
        ((PARTITION + 3) * SECTOR + 1024, "behind the root's names"),
        ((PARTITION + 4) * SECTOR + 1024, "behind a file's entry"),
    ] {
        let mut disc = disc();
        put(&mut disc, at, &text(HIDDEN));
        is_named(&disc, case);
    }
    let mut at_the_end = disc();
    at_the_end.resize((last + 4) * SECTOR, 0);
    put(&mut at_the_end, (last + 2) * SECTOR, &text(HIDDEN));
    is_named(&at_the_end, "after the last anchor");
}

#[test]
fn a_descriptor_no_reader_knows_and_an_entry_no_name_leads_to_are_named() {
    let mut unknown = disc();
    let body = [vec![0; 100], text(HIDDEN)].concat();
    put(
        &mut unknown,
        (SEQUENCE + 7) * SECTOR,
        &tagged(77, &body, SEQUENCE + 7),
    );
    let found = scanned(&unknown);
    assert!(!holds(&found, HIDDEN));
    assert_ne!(found.left(), Vec::<String>::new());

    let mut disc = disc();
    let entry = disc[(PARTITION + 4) * SECTOR..][..SECTOR].to_vec();
    put(&mut disc, (PARTITION + FREE_BLOCK) * SECTOR, &entry);
    change(&mut disc, PARTITION + FREE_BLOCK, |entry| {
        put(entry, 12, &low_32(FREE_BLOCK));
    });
    is_named(&disc, "an entry");
}

#[test]
fn what_stands_before_the_volume_is_handed_on() {
    let mut disc = disc();
    put(&mut disc, 3 * SECTOR, &text(HIDDEN));
    is_handed_on(&disc, "the system area");
}

#[test]
fn a_block_padded_with_one_byte_is_blank() {
    let mut disc = disc();
    let at = (PARTITION + FREE_BLOCK) * SECTOR;
    disc[at..at + SECTOR].fill(0xff);
    assert_eq!(scanned(&disc).left(), Vec::<String>::new());
}

#[test]
fn a_sector_of_512_bytes_is_blank_whatever_the_next_one_repeats() {
    let small = Volume {
        sector_bytes: 512,
        ..Volume::default()
    };
    let mut disc = udf_image(small, &files());
    let at = (PARTITION + FREE_BLOCK) * 512;
    disc[at..at + 512].fill(0xee);
    assert_eq!(scanned(&disc).left(), Vec::<String>::new());

    let long = (PARTITION + FREE_BLOCK / 2) * 512;
    disc[long..long + 5 * 512].fill(0xff);
    disc[long + 5 * 512..long + 9 * 512].fill(0xee);
    assert_eq!(scanned(&disc).left(), Vec::<String>::new());

    disc[at + 511] = 1;
    assert_eq!(scanned(&disc).left(), [NOT_ACCOUNTED_FOR]);
}

#[test]
fn what_is_left_in_the_free_blocks_of_a_bitmap_is_handed_on() {
    let at = (PARTITION + FREE_BLOCK) * SECTOR;
    for free in [
        vec![FREE_BLOCK],
        (101..BLOCKS_IN_THE_BITMAP).collect(),
        vec![110, 112, FREE_BLOCK, 126, 127],
    ] {
        let mut disc = with_a_bitmap(&free);
        assert_eq!(scanned(&disc).left(), Vec::<String>::new());
        put(&mut disc, at, &text(HIDDEN));
        is_handed_on(&disc, &format!("{free:?}"));
    }
    let mut in_use = with_a_bitmap(&[FREE_BLOCK - 1, FREE_BLOCK + 1]);
    put(&mut in_use, at, &text(HIDDEN));
    is_named(&in_use, "a block the bitmap says is in use");
}

#[test]
fn what_a_bitmap_itself_holds_is_handed_on() {
    let mut disc = disc();
    let body = [&low_32(300 * 8)[..], &low_32(300), &text(HIDDEN)].concat();
    put(
        &mut disc,
        (PARTITION + BITMAP_BLOCK) * SECTOR,
        &tagged(BITMAP, &body, BITMAP_BLOCK),
    );
    space_table_at(&mut disc, 64, BITMAP_BLOCK, SECTOR);
    assert!(holds(&scanned(&disc), HIDDEN));
}

#[test]
fn what_is_left_in_the_free_stretches_of_a_table_is_handed_on() {
    let mut disc = disc();
    let mut body = vec![0u8; 20];
    body.extend(low_32(16));
    for (blocks, first) in [(1, 110), (3, FREE_BLOCK - 1)] {
        body.extend([low_32(blocks * SECTOR), low_32(first)].concat());
    }
    put(
        &mut disc,
        (PARTITION + BITMAP_BLOCK) * SECTOR,
        &tagged(UNALLOCATED_SPACE_ENTRY, &body, BITMAP_BLOCK),
    );
    space_table_at(&mut disc, 56, BITMAP_BLOCK, SECTOR);
    put(&mut disc, (PARTITION + FREE_BLOCK) * SECTOR, &text(HIDDEN));
    is_handed_on(&disc, "a table");
}

#[test]
fn what_is_left_in_a_packet_stored_elsewhere_is_handed_on() {
    let mut disc = disc_in(PartitionKind::Spared);
    put(&mut disc, (PARTITION + 3) * SECTOR, &text(HIDDEN));
    is_handed_on(&disc, "a replaced packet");
}

#[test]
fn an_attribute_long_enough_to_hold_content_is_handed_on() {
    let embedded = UdfNode::File(UdfFile {
        form: Form::Embedded,
        ..UdfFile::new("two", &text("two"))
    });
    let [one, _] = files();
    let mut disc = udf_image(Volume::default(), &[one, embedded]);
    let entry = PARTITION + 5;
    let body = [&low_32(24)[..], &low_32(24)].concat();
    let mut attributes = tagged(262, &body, 5);
    let mut attribute = low_32(65_536).to_vec();
    attribute.extend([1, 0, 0, 0]);
    attribute.extend(low_32(348));
    attribute.extend([0; 36]);
    attribute.extend(text(HIDDEN));
    attributes.extend(attribute);
    change(&mut disc, entry, |entry| {
        assert_eq!(entry[..2], [5, 1]);
        entry.copy_within(176..476, 176 + 372);
        put(entry, 176, &attributes);
        put(entry, 168, &low_32(372));
    });
    is_handed_on(&disc, "an attribute");
}

fn with_attributes_in_the_entry_of_two(each: &[u8]) -> Vec<u8> {
    let embedded = UdfNode::File(UdfFile {
        form: Form::Embedded,
        ..UdfFile::new("two", &text("two"))
    });
    let [one, _] = files();
    let mut disc = udf_image(Volume::default(), &[one, embedded]);
    let body = [&low_32(24)[..], &low_32(24)].concat();
    let attributes = [&tagged(262, &body, 5)[..], each].concat();
    change(&mut disc, PARTITION + 5, |entry| {
        entry.copy_within(176..476, 176 + attributes.len());
        put(entry, 176, &attributes);
        put(entry, 168, &low_32(attributes.len()));
    });
    disc
}

fn an_attribute(kind: usize, body: &[u8]) -> Vec<u8> {
    [
        &low_32(kind)[..],
        &[1, 0, 0, 0],
        &low_32(12 + body.len()),
        body,
    ]
    .concat()
}

#[test]
fn short_attributes_side_by_side_are_scanned_as_one_stretch() {
    let kept = text(HIDDEN);
    let each: Vec<u8> = kept[..240]
        .chunks(48)
        .flat_map(|some| an_attribute(65_536, some))
        .collect();

    let found = scanned(&with_attributes_in_the_entry_of_two(&each));

    assert!(found.handed_on.iter().any(|part| part.contents == each));
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn a_short_attribute_is_no_content() {
    let without = scanned(&with_attributes_in_the_entry_of_two(&[]));
    let attribute = an_attribute(65_536, &text(HIDDEN)[..60]);

    let found = scanned(&with_attributes_in_the_entry_of_two(&attribute));

    assert_eq!(found.handed_on.len(), without.handed_on.len());
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn a_list_of_extents_past_the_end_of_its_file_is_handed_on() {
    let mut disc = disc();
    change(&mut disc, PARTITION + 4, |entry| {
        assert_eq!(entry[..2], [5, 1]);
        let kept = text(HIDDEN);
        put(entry, 172, &low_32(8 + kept.len()));
        put(entry, 184, &kept);
    });
    is_handed_on(&disc, "in the entry itself");

    let in_another_block = UdfNode::File(UdfFile {
        extents: vec![Extent::GoesOnInAnotherBlock, Extent::Recorded(300)],
        ..UdfFile::new("two", &text("two"))
    });
    let [one, _] = files();
    let mut disc = udf_image(Volume::default(), &[one, in_another_block]);
    let list = (PARTITION..disc.len() / SECTOR)
        .find(|sector| disc[sector * SECTOR..][..2] == [2, 1])
        .unwrap();
    change(&mut disc, list, |list| {
        let kept = text(HIDDEN);
        put(list, 20, &low_32(8 + kept.len()));
        put(list, 32, &kept);
    });
    is_handed_on(&disc, "in a block the list goes on in");
}

#[test]
fn what_lies_behind_a_files_end_in_its_block_is_handed_on() {
    let mut disc = disc();
    let one = text("one");
    let at = (PARTITION * SECTOR..disc.len())
        .step_by(SECTOR)
        .find(|at| disc[*at..].starts_with(&one))
        .unwrap();
    put(&mut disc, at + one.len(), &text(HIDDEN));
    is_handed_on(&disc, "behind the end of a file");
}

#[test]
fn what_a_volume_descriptor_keeps_for_its_writer_is_handed_on() {
    let first_of_the_kind = |disc: &[u8], kind: u8| {
        (SEQUENCE..AFTER_THE_SEQUENCE)
            .find(|sector| disc[sector * SECTOR..][..2] == [kind, 0])
            .unwrap()
    };
    for (kind, at, length) in [(5, 228, 128), (6, 304, 128), (4, 52, 300)] {
        let mut disc = disc();
        let sector = first_of_the_kind(&disc, kind);
        let kept = text(HIDDEN)[..length].to_vec();
        change(&mut disc, sector, |descriptor| {
            put(descriptor, at, &kept);
            descriptor[at + length..512].fill(0);
        });
        let found = scanned(&disc);
        assert!(
            found
                .handed_on
                .iter()
                .any(|part| part.contents.starts_with(&kept)),
            "{kind}"
        );
    }
}

#[test]
fn every_anchor_in_a_row_is_read() {
    let mut disc = disc();
    let last = disc.len() / SECTOR - 1;
    let anchor = disc[last * SECTOR..].to_vec();
    for sector in last + 1..last + 150 {
        disc.extend(&anchor);
        change(&mut disc, sector, |anchor| {
            put(anchor, 12, &low_32(sector));
        });
    }
    assert_eq!(scanned(&disc).left(), Vec::<String>::new());

    change(&mut disc, last + 60, |anchor| anchor[20] = 1);
    assert_ne!(scanned(&disc).left(), Vec::<String>::new());
}

#[test]
fn every_extent_of_the_integrity_sequence_is_read() {
    let mut disc = disc();
    let further = INTEGRITY + 20;
    let copy = disc[INTEGRITY * SECTOR..][..SECTOR].to_vec();
    put(&mut disc, further * SECTOR, &copy);
    change(&mut disc, further, |descriptor| {
        put(descriptor, 12, &low_32(further));
    });
    is_named(&disc, "nothing leads to it");
    change(&mut disc, INTEGRITY, |descriptor| {
        put(descriptor, 28, &low_32(SECTOR));
        put(descriptor, 32, &low_32(further));
    });
    assert_eq!(scanned(&disc).left(), Vec::<String>::new());
}

#[test]
fn what_an_integrity_descriptor_keeps_for_its_writer_is_handed_on() {
    let mut disc = disc();
    change(&mut disc, INTEGRITY, |descriptor| {
        put(descriptor, 72, &low_32(1));
        put(descriptor, 76, &low_32(46 + 300));
        put(descriptor, 88 + 46, &text(HIDDEN));
    });
    is_handed_on(&disc, "an integrity descriptor");

    change(&mut disc, INTEGRITY, |descriptor| {
        put(descriptor, 72, &low_32(38));
        put(descriptor, 80, &text(HIDDEN));
        put(descriptor, 80 + 38 * 8, &[0; 100]);
    });
    is_handed_on(&disc, "the partitions of an integrity descriptor");

    let kept = &text(HIDDEN)[..128];
    change(&mut disc, INTEGRITY, |descriptor| {
        descriptor[72..512].fill(0);
        put(descriptor, 72, &low_32(8));
        put(descriptor, 76, &low_32(64));
        put(descriptor, 80, kept);
    });
    let found = scanned(&disc);
    assert!(found.handed_on.iter().any(|part| part.contents == kept));
}

#[test]
fn what_stands_where_free_stretches_are_counted_is_handed_on() {
    let mut in_the_sequence = disc();
    let unallocated_space = (SEQUENCE..AFTER_THE_SEQUENCE)
        .find(|sector| in_the_sequence[sector * SECTOR..][..2] == [7, 0])
        .unwrap();
    change(&mut in_the_sequence, unallocated_space, |descriptor| {
        put(descriptor, 20, &low_32(38));
        put(descriptor, 24, &text(HIDDEN));
    });
    is_handed_on(&in_the_sequence, "a descriptor of free space");

    let mut in_the_partition = disc();
    let body = [&[0; 20][..], &low_32(300), &text(HIDDEN)].concat();
    put(
        &mut in_the_partition,
        (PARTITION + BITMAP_BLOCK) * SECTOR,
        &tagged(UNALLOCATED_SPACE_ENTRY, &body, BITMAP_BLOCK),
    );
    space_table_at(&mut in_the_partition, 56, BITMAP_BLOCK, SECTOR);
    is_handed_on(&in_the_partition, "an entry of free space");
}

#[test]
fn a_volume_beside_an_iso_9660_one_is_accounted_for_with_it() {
    let iso = iso_9660_image(&Contents {
        primary: vec![Node::File {
            name: "ONE.TXT;1".to_owned(),
            contents: text("one"),
            fields: Fields::default(),
        }],
        sectors_after_the_descriptors: 5,
        ..Contents::default()
    });
    let mut disc = udf_volume_put_on(&iso, Volume::default(), 18 * SECTOR, &files());
    let read = |disc: &[u8]| scanned_by(&ISO_9660_IMAGES, disc);
    let whole = read(&disc);
    assert!(holds(&whole, "one") && holds(&whole, "two"));
    assert_eq!(whole.left(), Vec::<String>::new());

    let blank = (300..disc.len() / SECTOR)
        .rev()
        .find(|sector| {
            disc[sector * SECTOR..][..SECTOR]
                .iter()
                .all(|byte| *byte == 0)
        })
        .unwrap();
    put(&mut disc, blank * SECTOR, &text(HIDDEN));
    let found = read(&disc);
    assert!(!holds(&found, HIDDEN));
    assert_eq!(found.left(), [NOT_ACCOUNTED_FOR]);
}

#[test]
fn the_last_anchor_is_found_before_any_number_of_blank_sectors() {
    for (sector_bytes, blank) in [(SECTOR, 5), (SECTOR, 1_000), (512, 77), (4_096, 201)] {
        let mut disc = udf_image(
            Volume {
                sector_bytes,
                ..Volume::default()
            },
            &files(),
        );
        disc.resize(disc.len() + blank * sector_bytes, 0);
        let found = scanned(&disc);
        assert!(holds(&found, "one") && holds(&found, "two"));
        assert_eq!(found.left(), Vec::<String>::new(), "{sector_bytes} {blank}");
    }
}
