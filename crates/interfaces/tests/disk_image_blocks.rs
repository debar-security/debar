#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/apple_disk_image.rs"]
#[allow(dead_code)]
mod apple_disk_image;
#[path = "modules/disk_image_scans.rs"]
#[allow(dead_code)]
mod disk_image_scans;
#[path = "../../../acceptance/src/lzfse_stream.rs"]
#[allow(dead_code)]
mod lzfse_stream;
#[path = "modules/written_disk_images.rs"]
#[allow(dead_code)]
mod written_disk_images;
#[path = "../../../acceptance/src/xz_files.rs"]
#[allow(dead_code)]
mod xz_files;

use apple_disk_image::{DiskImage, Holding, Partition, SECTOR, adc_run};
use debar_scan::Verdict;
use disk_image_scans::{MARK, Scanned, scanned};
use written_disk_images::{holding, sum_of, text, whole, with_its_list, written, zlib};

const DAMAGED: &str = "DamagedStructure";
const UNDECODED: &str = "UndecodedCompression";
const DATA_FORK_LENGTH_FROM_THE_END: usize = 512 - 32;
const LIST_LENGTH_FROM_THE_END: usize = 512 - 224;

fn one(partition: Partition) -> Scanned {
    whole(&DiskImage::of(vec![partition.terminated()]))
}

fn names_damage(seen: &Scanned) -> bool {
    seen.named().contains(&DAMAGED.to_owned())
}

fn is_clean(seen: &Scanned) -> bool {
    seen.report.verdict == Verdict::NothingFound
}

#[test]
fn a_block_that_starts_before_the_one_before_it_ends_is_named() {
    for how in [Holding::Stored, Holding::Lzfse] {
        let mut image = DiskImage::of(vec![holding(1, how, 5), holding(2, Holding::Stored, 2)]);
        let mut over = holding(3, Holding::Stored, 4).runs[0].clone();
        over.first_sector = 4;
        image.partitions[0].runs.insert(1, over);
        let seen = whole(&image);
        assert!(names_damage(&seen), "{how:?}: {:?}", seen.named());
        let every_byte = [text(1, 5), text(3, 4)].concat();
        assert_ne!(seen.times_holding(&every_byte), 0, "{how:?}");
        assert_eq!(seen.times_holding(&text(2, 2)), 1, "{how:?}");
    }
}

#[test]
fn a_block_that_decodes_to_more_than_its_sectors_is_named_and_scanned_whole() {
    for how in [Holding::Stored, Holding::Lzfse, Holding::Lzma] {
        let mut partition = holding(1, how, 9);
        partition.runs[0].sectors = 5;
        partition.runs[1].first_sector = 5;
        let seen = whole(&DiskImage::of(vec![partition]));
        assert!(names_damage(&seen), "{how:?}: {:?}", seen.named());
        assert_ne!(seen.times_holding(&text(1, 9)), 0, "{how:?}");
    }
}

#[test]
fn a_block_that_decodes_to_less_than_its_sectors_is_filled_up_with_zeros() {
    let partition = holding(1, Holding::Lzfse, 2).runs[0].clone();
    let mut short = Partition::named("short").followed_by(Holding::Lzfse, 6, partition.packed);
    short = short.followed_by(Holding::Zlib, 3, zlib(&text(2, 3)));
    let expected = [text(1, 2), vec![0; 4 * SECTOR], text(2, 3)].concat();
    assert_eq!(one(short).times_holding(&expected), 1);
    let mut last = holding(1, Holding::Lzfse, 2);
    last.runs[0].sectors = 6;
    last.runs.truncate(1);
    let expected = [text(1, 2), vec![0; 4 * SECTOR]].concat();
    assert_eq!(one(last).times_holding(&expected), 1);
}

#[test]
fn a_zlib_block_that_ends_before_it_gives_a_byte_leaves_the_others_in_the_partition() {
    let packed = zlib(&text(1, 2));
    for kept in 1..4 {
        let partition = Partition::named("starved")
            .followed_by(Holding::Zlib, 2, packed[..kept].to_vec())
            .followed_by(Holding::Stored, 3, text(2, 3));
        let seen = one(partition);
        assert!(names_damage(&seen), "{kept}");
        assert_eq!(seen.times_holding(&text(2, 3)), 1, "{kept}");
    }
    let empty = Partition::named("empty")
        .followed_by(Holding::Zlib, 2, zlib(&[]))
        .followed_by(Holding::Stored, 3, text(2, 3));
    assert_eq!(one(empty).times_holding(&text(2, 3)), 0);
}

#[test]
fn a_block_cut_off_or_past_the_end_of_the_file_is_named() {
    for how in [Holding::Zlib, Holding::Lzfse, Holding::Lzma] {
        let mut cut = holding(1, how, 9);
        let left = cut.runs[0].packed.len() * 2 / 3;
        cut.runs[0].packed.truncate(left);
        assert!(names_damage(&whole(&DiskImage::of(vec![cut]))), "{how:?}");
    }
    let cut_phrase = Partition::named("cut").followed_by(Holding::Adc, 1, vec![0x81, b'a']);
    assert!(names_damage(&one(cut_phrase)));
    let mut without_its_sum = holding(1, Holding::Zlib, 9);
    let left = without_its_sum.runs[0].packed.len() - 4;
    without_its_sum.runs[0].packed.truncate(left);
    assert!(names_damage(&whole(&DiskImage::of(vec![without_its_sum]))));
    let mut starting_past_the_end = DiskImage::of(vec![holding(1, Holding::Stored, 9)]);
    starting_past_the_end.data_in_every_table = 300;
    assert!(names_damage(&whole(&starting_past_the_end)));
}

#[test]
fn an_unknown_method_is_named_even_where_nothing_else_is_wrong() {
    let partition =
        holding(1, Holding::Stored, 3).followed_by(Holding::Other(0x8000_0009), 1, Vec::new());
    assert_eq!(one(partition).named(), [UNDECODED]);
}

fn summed(partition: Partition, contents: &[u8]) -> Partition {
    partition.summing_to(sum_of(contents))
}

#[test]
fn bytes_behind_the_end_of_a_blocks_data_are_scanned() {
    let behind = text(9, 1);
    for how in [Holding::Zlib, Holding::Lzfse] {
        let mut partition = holding(1, how, 6);
        partition.runs[0].packed.extend_from_slice(&behind);
        let image = DiskImage::of(vec![summed(partition.clone(), &text(1, 6))]);
        let seen = whole(&image);
        assert!(is_clean(&seen), "{how:?}: {:?}", seen.named());
        assert_eq!(seen.times_holding(&behind), 1, "{how:?}");
        assert!(
            !is_clean(&whole(&DiskImage::of(vec![partition]))),
            "{how:?}"
        );
    }
}

#[test]
fn bytes_beside_the_property_list_are_scanned_whether_checksums_hold_or_not() {
    let (before, after) = (text(8, 1), text(9, 2));
    for checksum in [Some(sum_of(&text(1, 6))), None] {
        let mut image = DiskImage::of(vec![holding(1, Holding::Zlib, 6)]);
        image.partitions[0].checksum = checksum;
        image.before_the_list.clone_from(&before);
        image.after_the_list.clone_from(&after);
        let seen = whole(&image);
        assert_eq!(seen.times_holding(&before), 1);
        assert_eq!(seen.times_holding(&after), 1);
        assert!(is_clean(&seen), "{:?}", seen.named());
    }
}

#[test]
fn every_resource_of_a_resource_fork_is_scanned_once() {
    let (licence, note) = (text(8, 1), text(9, 2));
    let mut image = DiskImage::of(vec![holding(1, Holding::Zlib, 6)]);
    image.in_a_resource_fork_too = true;
    image.other_resources = vec![("TEXT".to_owned(), licence.clone())];
    image.resources_of_the_fork = vec![
        ("TEXT".to_owned(), licence.clone()),
        ("TEXT".to_owned(), note.clone()),
        ("STR#".to_owned(), note.clone()),
    ];
    let seen = whole(&image);
    assert_eq!(seen.times_holding(&licence), 1);
    assert_eq!(seen.times_holding(&note), 1);
    assert_eq!(seen.times_holding(&text(1, 6)), 1);
}

#[test]
fn a_damaged_resource_fork_is_named() {
    let mut image = DiskImage::of(vec![holding(1, Holding::Zlib, 6)]);
    image.in_a_resource_fork_too = true;
    let mut file = written(&image);
    let map = file.windows(4).rposition(|kind| kind == b"blkx").unwrap();
    file[map + 4..map + 6].copy_from_slice(&900u16.to_be_bytes());
    assert!(names_damage(&scanned(&file)));
}

#[test]
fn a_damaged_block_table_is_named_whatever_the_trailer_says_of_the_data() {
    let image = DiskImage::of(vec![
        holding(1, Holding::Zlib, 6),
        holding(2, Holding::Zlib, 6),
    ]);
    let damaged = with_its_list(&image, |list| {
        let the_second = list.rfind("bWlza").unwrap();
        let mut list = list.to_owned();
        list.replace_range(the_second..the_second + 4, "AAAA");
        list.into_bytes()
    });
    for keeps_the_length in [true, false] {
        let mut file = damaged.clone();
        if !keeps_the_length {
            let at = file.len() - DATA_FORK_LENGTH_FROM_THE_END;
            file[at..at + 8].fill(0);
        }
        let seen = scanned(&file);
        assert!(names_damage(&seen));
        assert_eq!(seen.times_holding(&text(1, 6)), 1);
    }
}

#[test]
fn a_block_table_of_a_checksum_that_does_not_hold_leaves_no_byte_unnamed() {
    let mut image = DiskImage::of(vec![
        summed(holding(1, Holding::Zlib, 6), &text(1, 6)),
        summed(holding(2, Holding::Lzfse, 6), &text(1, 6)),
    ]);
    image.before_the_first_run = Vec::new();
    let hidden = Partition::named("hidden").followed_by(Holding::Comment, 0, text(9, 1));
    image.partitions[0].runs.insert(1, hidden.runs[0].clone());
    assert!(!is_clean(&whole(&image)));
}

#[test]
fn a_table_without_its_own_checksum_leaves_the_bytes_beside_the_blocks_unproved() {
    let contents = text(1, 6);
    let mut image = DiskImage::of(vec![
        summed(holding(1, Holding::Zlib, 6), &contents),
        holding(2, Holding::Zlib, 6),
    ]);
    let hidden = Partition::named("hidden").followed_by(Holding::Comment, 0, text(9, 1));
    image.partitions[0].runs.insert(1, hidden.runs[0].clone());
    let mut file = written(&image);
    let at = file.len() - 512 + 352;
    let sum_of_the_first = sum_of(&sum_of(&contents).to_be_bytes());
    for (field, value) in [2, 32, sum_of_the_first].into_iter().enumerate() {
        file[at + 4 * field..at + 4 * field + 4].copy_from_slice(&value.to_be_bytes());
    }
    assert!(!is_clean(&scanned(&file)));
}

#[test]
fn a_property_list_the_trailer_does_not_place_is_named() {
    let mut image = DiskImage::of(vec![holding(1, Holding::Zlib, 6)]);
    image.without_a_property_list = true;
    assert!(names_damage(&whole(&image)));
    image.in_a_resource_fork_too = true;
    let mut file = written(&image);
    let at = file.len() - LIST_LENGTH_FROM_THE_END;
    file[at..at + 8].copy_from_slice(&(1u64 << 33).to_be_bytes());
    let seen = scanned(&file);
    assert!(names_damage(&seen));
    assert_eq!(seen.times_holding(&text(1, 6)), 1);
}

type Unit = fn(u8) -> Vec<u8>;

fn wide(bytes: &str, unit: Unit) -> Vec<u8> {
    bytes.bytes().flat_map(unit).collect()
}

const EBCDIC_LETTERS: [(u8, u8, u8); 6] = [
    (b'a', b'i', 0x81),
    (b'j', b'r', 0x91),
    (b's', b'z', 0xa2),
    (b'A', b'I', 0xc1),
    (b'J', b'R', 0xd1),
    (b'S', b'Z', 0xe2),
];
const EBCDIC_SIGNS: &[u8; 32] = b" .<(+&!$*);-/,%_>?`:#@'=\"~^[]{}\\";
const THEIR_EBCDIC: [u8; 32] = [
    0x40, 0x4b, 0x4c, 0x4d, 0x4e, 0x50, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x60, 0x61, 0x6b, 0x6c, 0x6d,
    0x6e, 0x6f, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f, 0xa1, 0xb0, 0xba, 0xbb, 0xc0, 0xd0, 0xe0,
];

fn ebcdic(byte: u8) -> u8 {
    if let Some((first, _, from)) = EBCDIC_LETTERS
        .iter()
        .find(|(first, last, _)| (*first..=*last).contains(&byte))
    {
        return byte - first + from;
    }
    match byte {
        b'0'..=b'9' => byte - b'0' + 0xf0,
        b'\t' => 0x05,
        b'\n' => 0x25,
        _ => THEIR_EBCDIC[EBCDIC_SIGNS.iter().position(|sign| *sign == byte).unwrap()],
    }
}

#[test]
fn a_property_list_is_read_in_each_encoding_of_wide_characters_and_in_ebcdic() {
    let image = DiskImage::of(vec![holding(1, Holding::Zlib, 6)]);
    let encodings: [(&str, Unit); 5] = [
        ("UTF-8", |byte| vec![byte]),
        ("UTF-16", |byte| vec![byte, 0]),
        ("UTF-16BE", |byte| vec![0, byte]),
        ("UCS-4", |byte| vec![0, 0, 0, byte]),
        ("IBM037", |byte| vec![ebcdic(byte)]),
    ];
    for (name, unit) in encodings {
        for declared in [name, "UTF-8"] {
            let file = with_its_list(&image, |list| {
                wide(&list.replacen("UTF-8", declared, 1), unit)
            });
            let seen = scanned(&file);
            assert_eq!(seen.times_holding(&text(1, 6)), 1, "{name} as {declared}");
            assert_eq!(seen.named(), Vec::<String>::new(), "{name} as {declared}");
        }
    }
}

#[test]
fn a_phrase_that_goes_back_past_the_start_is_damage() {
    let mut packed = vec![0x81, b'a', b'b', 0x00, 0x05];
    packed.extend(adc_run(&text(1, 1)[5..]));
    let partition = Partition::named("back").followed_by(Holding::Adc, 1, packed);
    assert!(names_damage(&one(partition)));
}

#[test]
fn an_image_that_lists_no_block_table_is_named() {
    assert!(names_damage(&whole(&DiskImage::of(Vec::new()))));
}

#[test]
fn blocks_are_read_from_where_the_trailer_says_the_data_starts() {
    for how in [Holding::Stored, Holding::Zlib, Holding::Lzfse] {
        let mut image = DiskImage::of(vec![
            summed(holding(3, Holding::Stored, 1), &text(3, 1)),
            summed(holding(1, how, 6), &text(1, 6)),
        ]);
        let hidden = Partition::named("hidden").followed_by(Holding::Comment, 0, text(9, 1));
        image.partitions[1].runs.insert(1, hidden.runs[0].clone());
        let is_unmoved = whole(&image);
        assert_eq!(is_unmoved.times_holding(&text(9, 1)), 1, "{how:?}");
        image.data_fork_starts_at = 16;
        assert_eq!(whole(&image).times_holding(&text(1, 6)), 1, "{how:?}");
        image.data_fork_starts_at = 0;
        image.data_in_every_table = 16;
        let seen = whole(&image);
        assert_eq!(seen.times_holding(&text(1, 6)), 1, "{how:?}");
        assert_eq!(seen.times_holding(&text(9, 1)), 1, "{how:?}");
    }
}

#[test]
fn blocks_stored_in_another_order_or_inside_one_another_leave_nothing_over_twice() {
    let in_the_order_stored = [text(1, 2), text(2, 3)].concat();
    let mut partition = Partition::named("two")
        .followed_by(Holding::Stored, 2, text(1, 2))
        .followed_by(Holding::Comment, 0, text(9, 1))
        .followed_by(Holding::Stored, 3, text(2, 3))
        .terminated()
        .summing_to(sum_of(&[text(2, 3), text(1, 2)].concat()));
    partition.runs[0].first_sector = 3;
    partition.runs[2].first_sector = 0;
    let seen = whole(&DiskImage::of(vec![partition]));
    assert!(is_clean(&seen), "{:?}", seen.named());
    assert_eq!(seen.times_holding(&text(9, 1)), 1);
    assert_eq!(seen.times_holding(&in_the_order_stored), 0);
    let of_the_list_and_the_mark = 2;
    let of_the_partition_and_what_was_left = 2;
    assert_eq!(
        seen.objects.len(),
        of_the_list_and_the_mark + of_the_partition_and_what_was_left
    );
}

#[test]
fn a_block_without_data_leaves_its_sectors_as_zeros() {
    let partition = Partition::named("empty")
        .followed_by(Holding::Zlib, 2, Vec::new())
        .followed_by(Holding::Stored, 3, text(2, 3));
    let expected = [vec![0; 2 * SECTOR], text(2, 3)].concat();
    let seen = one(partition);
    assert_eq!(seen.times_holding(&expected), 1);
    assert!(names_damage(&seen));
    let last = Partition::named("last")
        .followed_by(Holding::Stored, 3, text(2, 3))
        .followed_by(Holding::Zlib, 2, Vec::new());
    assert!(names_damage(&one(last)));
}

fn hfs_plus_volume(sectors: usize) -> Vec<u8> {
    let mut volume = vec![0u8; sectors * SECTOR];
    volume[1024..1028].copy_from_slice(b"H+\0\x04");
    volume[1064..1068].copy_from_slice(&4096u32.to_be_bytes());
    volume
}

fn cut_into_tables(disk: &[u8], sectors: &[usize]) -> DiskImage {
    let mut rest = disk;
    let mut partitions = Vec::new();
    for (name, count) in sectors.iter().enumerate() {
        let (now, following) = rest.split_at(count * SECTOR);
        rest = following;
        partitions.push(
            Partition::named(&format!("table {name}"))
                .followed_by(Holding::Zlib, *count, zlib(now))
                .terminated(),
        );
    }
    DiskImage::of(partitions)
}

fn names_a_volume(seen: &Scanned) -> bool {
    !is_clean(seen) && !seen.named().is_empty()
}

#[test]
fn a_volume_that_lies_across_the_tables_of_an_image_is_named_as_in_one_table() {
    let disk = hfs_plus_volume(16);
    for cut in [&[16][..], &[2, 14], &[1, 15], &[3, 13], &[1, 1, 14]] {
        let seen = whole(&cut_into_tables(&disk, cut));
        assert!(names_a_volume(&seen), "{cut:?}: {:?}", seen.named());
        assert_eq!(seen.named().len(), 1, "{cut:?}: {:?}", seen.named());
    }
}

fn master_boot_record(kind: u8, first: u32, sectors: u32) -> Vec<u8> {
    let mut sector = vec![0u8; SECTOR];
    sector[450] = kind;
    sector[454..458].copy_from_slice(&first.to_le_bytes());
    sector[458..462].copy_from_slice(&sectors.to_le_bytes());
    sector[510..].copy_from_slice(&[0x55, 0xaa]);
    sector
}

fn apple_partition_map(first: u32, sectors: u32) -> Vec<u8> {
    let mut disk = vec![0u8; 3 * SECTOR];
    disk[..4].copy_from_slice(b"ER\x02\0");
    for (at, first, sectors) in [(1, 1u32, 2u32), (2, first, sectors)] {
        let entry = &mut disk[at * SECTOR..];
        entry[..2].copy_from_slice(b"PM");
        entry[4..8].copy_from_slice(&2u32.to_be_bytes());
        entry[8..12].copy_from_slice(&first.to_be_bytes());
        entry[12..16].copy_from_slice(&sectors.to_be_bytes());
    }
    disk
}

fn guid_partition_table(first: u64, sectors: u64) -> Vec<u8> {
    let mut disk = master_boot_record(0xee, 1, 100);
    disk.resize(3 * SECTOR, 0);
    let header = &mut disk[SECTOR..];
    header[..8].copy_from_slice(b"EFI PART");
    header[72..80].copy_from_slice(&2u64.to_le_bytes());
    header[80..84].copy_from_slice(&4u32.to_le_bytes());
    header[84..88].copy_from_slice(&128u32.to_le_bytes());
    let entry = &mut disk[2 * SECTOR..];
    entry[..16].fill(7);
    entry[32..40].copy_from_slice(&first.to_le_bytes());
    entry[40..48].copy_from_slice(&(first + sectors - 1).to_le_bytes());
    disk
}

#[test]
fn a_partition_that_starts_inside_a_table_brings_the_whole_disk() {
    for (what, map) in [
        ("boot record", master_boot_record(0xaf, 5, 8)),
        ("extended partition", master_boot_record(0x05, 4, 9)),
        ("apple", apple_partition_map(5, 8)),
        ("guid", guid_partition_table(5, 8)),
        ("guid without a boot record", {
            let mut disk = guid_partition_table(5, 8);
            disk[..SECTOR].fill(0);
            disk
        }),
        ("guid of empty entries", {
            let mut disk = guid_partition_table(4, 9);
            disk[SECTOR + 80..SECTOR + 84].fill(0xff);
            disk[SECTOR + 84..SECTOR + 88].fill(0);
            disk
        }),
        ("guid without its table", master_boot_record(0xee, 1, 12)),
    ] {
        let mut disk = map;
        disk.resize(4 * SECTOR, 0);
        disk.extend_from_slice(&text(1, 9));
        let seen = whole(&cut_into_tables(&disk, &[4, 9]));
        assert_eq!(seen.times_holding(&disk), 1, "{what}: {:?}", seen.named());
    }
}

#[test]
fn a_disk_whose_partitions_are_its_tables_is_not_handed_on_again() {
    for (what, map) in [
        ("boot record", master_boot_record(0xaf, 4, 9)),
        ("apple", apple_partition_map(4, 9)),
        ("guid", guid_partition_table(4, 9)),
    ] {
        let mut disk = map;
        let map_ends_at = disk.len() / SECTOR;
        disk.resize(4 * SECTOR, 0);
        disk.extend_from_slice(&text(1, 9));
        let cut: &[usize] = if what == "apple" {
            &[1, 2, 1, 9]
        } else {
            &[map_ends_at, 4 - map_ends_at, 9]
        };
        let seen = whole(&cut_into_tables(&disk, cut));
        assert_eq!(seen.times_holding(&text(1, 9)), 1, "{what}");
        assert!(is_clean(&seen), "{what}: {:?}", seen.named());
    }
}

#[test]
fn tables_that_lie_over_one_another_on_the_disk_are_named() {
    let mut image = DiskImage::of(vec![
        holding(1, Holding::Zlib, 4),
        holding(2, Holding::Stored, 4),
    ]);
    image.partitions[1].first_sector = Some(3);
    let seen = whole(&image);
    assert!(names_damage(&seen), "{:?}", seen.named());
    image.partitions[1].first_sector = Some(u64::MAX / 512);
    let seen = whole(&image);
    assert!(names_damage(&seen), "{:?}", seen.named());
    image.partitions[1].first_sector = Some(9);
    let seen = whole(&image);
    assert!(is_clean(&seen), "{:?}", seen.named());
}

#[test]
fn bytes_behind_the_blocks_of_a_table_are_scanned_with_it() {
    let image = DiskImage::of(vec![holding(1, Holding::Zlib, 4)]);
    let behind = b"bytes that no block of the table is";
    let table = apple_disk_image::block_table(
        &image.partitions[0],
        0,
        &[
            MARK.len()..MARK.len() + image.partitions[0].runs[0].packed.len(),
            0..0,
        ],
        0,
        0,
    );
    let longer = [&table[..], behind].concat();
    let file = with_its_list(&image, |_| {
        apple_disk_image::property_list(&[("one", &longer)], &[]).into_bytes()
    });
    let seen = scanned(&file);
    assert_eq!(seen.times_holding(behind), 1, "{:?}", seen.named());
    assert_ne!(seen.times_holding(&text(1, 4)), 0);
}
