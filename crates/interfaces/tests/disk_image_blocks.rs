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
use written_disk_images::{
    KIND_OF_AN_HFS_PLUS_PARTITION, holding, sum_of, text, whole, with_its_list, written, zlib,
};

const NONE_RECOGNISES: &str = "Content(\"partition\")";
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
        let starts_at = (disk.len() - rest.len()) / SECTOR;
        let (now, following) = rest.split_at(count * SECTOR);
        rest = following;
        let mut partition = Partition::named(&format!("table {name}"))
            .followed_by(Holding::Zlib, *count, zlib(now))
            .terminated();
        partition.first_sector = Some(u64::try_from(starts_at).unwrap());
        partitions.push(partition);
    }
    DiskImage::of(partitions)
}

fn names_a_volume(seen: &Scanned) -> bool {
    !is_clean(seen) && !seen.named().is_empty()
}

#[test]
fn a_volume_no_table_shows_whole_is_named_as_in_one_table() {
    let disk = hfs_plus_volume(16);
    for cut in [&[16][..], &[2, 14], &[1, 15], &[3, 13], &[1, 1, 14]] {
        let seen = whole(&cut_into_tables(&disk, cut));
        assert!(names_a_volume(&seen), "{cut:?}: {:?}", seen.named());
        let names = seen.named();
        let volumes = names.iter().filter(|name| *name != NONE_RECOGNISES);
        assert_eq!(volumes.count(), 1, "{cut:?}: {names:?}");
    }
    for left_out in [1, 2] {
        let seen = whole(&one_table_from(&disk, left_out));
        assert!(names_a_volume(&seen), "{left_out}: {:?}", seen.named());
        assert_eq!(seen.times_holding(&disk), 1, "{left_out}");
    }
}

fn one_table_from(disk: &[u8], sector: usize) -> DiskImage {
    let mut image = cut_into_tables(&disk[sector * SECTOR..], &[disk.len() / SECTOR - sector]);
    image.partitions[0].first_sector = Some(u64::try_from(sector).unwrap());
    image
}

fn master_boot_record(kind: u8, first: u32, sectors: u32) -> Vec<u8> {
    let mut sector = vec![0u8; SECTOR];
    sector[450] = kind;
    sector[454..458].copy_from_slice(&first.to_le_bytes());
    sector[458..462].copy_from_slice(&sectors.to_le_bytes());
    sector[510..].copy_from_slice(&[0x55, 0xaa]);
    sector
}

fn written_over(mut disk: Vec<u8>, parts: &[(usize, &[u8])]) -> Vec<u8> {
    for (at, bytes) in parts {
        disk.resize(disk.len().max(at + bytes.len()), 0);
        disk[*at..at + bytes.len()].copy_from_slice(bytes);
    }
    disk
}

fn apple_partition_entry(entries: u32, first: u32, blocks: u32) -> Vec<u8> {
    let mut entry = b"PM\0\0".to_vec();
    for field in [entries, first, blocks] {
        entry.extend_from_slice(&field.to_be_bytes());
    }
    entry
}

fn apple_partition_map(block: usize, first: u32, blocks: u32) -> Vec<u8> {
    let said = u16::try_from(block).unwrap().to_be_bytes();
    let of_a_table = |sectors| u32::try_from(sectors * SECTOR / block).unwrap();
    let harmless = apple_partition_entry(2, of_a_table(MAP_SECTORS), of_a_table(MAPPED_SECTORS));
    written_over(
        Vec::new(),
        &[
            (0, b"ER"),
            (2, &said),
            (block, &harmless),
            (2 * block, &apple_partition_entry(2, first, blocks)),
        ],
    )
}

fn guid_header(entries_at: u64, entries: u32, entry_bytes: u32, other: u64) -> Vec<u8> {
    written_over(
        b"EFI PART".to_vec(),
        &[
            (32, &other.to_le_bytes()),
            (72, &entries_at.to_le_bytes()),
            (80, &entries.to_le_bytes()),
            (84, &entry_bytes.to_le_bytes()),
        ],
    )
}

fn guid_entry(first: u64, sectors: u64) -> Vec<u8> {
    written_over(
        KIND_OF_AN_HFS_PLUS_PARTITION.to_vec(),
        &[
            (32, &first.to_le_bytes()),
            (40, &(first + sectors - 1).to_le_bytes()),
        ],
    )
}

fn guid_partition_table(sector: usize, first: u64, sectors: u64) -> Vec<u8> {
    written_over(
        master_boot_record(0xee, 1, 100),
        &[
            (sector, &guid_header(2, 4, 128, 0)),
            (2 * sector, &guid_entry(first, sectors)),
        ],
    )
}

fn without_a_boot_record(mut disk: Vec<u8>) -> Vec<u8> {
    disk[..SECTOR].fill(0);
    disk
}

const MAP_SECTORS: usize = 32;
const MAPPED_SECTORS: usize = 16;

fn mapped(map: Vec<u8>) -> Vec<u8> {
    let mut disk = map;
    let map_ends_at = disk
        .len()
        .next_multiple_of(SECTOR)
        .max(MAP_SECTORS * SECTOR);
    disk.resize(map_ends_at, 0);
    [disk, text(1, MAPPED_SECTORS)].concat()
}

fn guid_tables_of_a_partition_no_table_starts_with() -> Vec<(&'static str, Vec<u8>)> {
    let guid_alone = |sector: usize| {
        let sectors = u64::try_from(sector / SECTOR).unwrap();
        without_a_boot_record(guid_partition_table(sector, 40 / sectors, 8 / sectors))
    };
    vec![
        ("guid", guid_partition_table(512, 33, 8)),
        ("guid alone", guid_alone(512)),
        ("guid of 1024", guid_alone(1024)),
        ("guid of 2048", guid_alone(2048)),
        ("guid of 4096", guid_alone(4096)),
        (
            "guid with entries further on",
            written_over(
                guid_partition_table(512, 32, 16),
                &[
                    (SECTOR, &guid_header(9, 3, 256, 0)),
                    (9 * SECTOR + 512, &guid_entry(33, 8)),
                ],
            ),
        ),
        (
            "guid whose last sector matters",
            guid_partition_table(512, 2, 31),
        ),
        (
            "guid that lists no kind",
            written_over(guid_partition_table(512, 33, 8), &[(2 * SECTOR, &[0; 16])]),
        ),
        (
            "guid whose other header lists more",
            written_over(
                guid_partition_table(512, 32, 16),
                &[
                    (SECTOR, &guid_header(2, 4, 128, 9)),
                    (9 * SECTOR, &guid_header(10, 1, 128, 1)),
                    (10 * SECTOR, &guid_entry(33, 8)),
                ],
            ),
        ),
        (
            "guid of a partition outside the disk",
            guid_partition_table(512, 99, 16),
        ),
        (
            "guid of a table outside the disk",
            written_over(
                guid_partition_table(512, 32, 16),
                &[(SECTOR, &guid_header(99, u32::MAX, 128, 0))],
            ),
        ),
        (
            "guid of empty entries",
            written_over(
                guid_partition_table(512, 32, 16),
                &[(SECTOR, &guid_header(2, u32::MAX, 0, 0))],
            ),
        ),
        (
            "guid that ends before it starts",
            written_over(
                guid_partition_table(512, 32, 16),
                &[(2 * SECTOR + 40, &31u64.to_le_bytes())],
            ),
        ),
    ]
}

fn disks_with_a_partition_no_table_starts_with() -> Vec<(&'static str, Vec<u8>)> {
    let behind_a_harmless_map = |block: usize| {
        let sectors = u32::try_from(block / SECTOR).unwrap();
        written_over(
            apple_partition_map(block, 40 / sectors, 8 / sectors),
            &[(SECTOR, &apple_partition_entry(1, 32, 16))],
        )
    };
    vec![
        ("boot record", master_boot_record(0xaf, 33, 8)),
        (
            "boot record of a longer partition",
            master_boot_record(0xaf, 0, 40),
        ),
        ("extended partition", master_boot_record(0x05, 32, 16)),
        ("no map", Vec::new()),
        (
            "boot record that lists nothing",
            master_boot_record(0, 33, 8),
        ),
        ("guid without its table", master_boot_record(0xee, 1, 47)),
        ("apple", apple_partition_map(512, 33, 8)),
        ("apple of 1024", apple_partition_map(1024, 17, 4)),
        ("apple of 2048", apple_partition_map(2048, 9, 1)),
        ("apple of 4096", apple_partition_map(4096, 5, 1)),
        ("apple of 2048 behind another", behind_a_harmless_map(2048)),
        ("apple of 4096 behind another", behind_a_harmless_map(4096)),
        (
            "apple of a block size nobody says",
            written_over(apple_partition_map(2048, 9, 1), &[(2, &[2, 0])]),
        ),
        (
            "apple of an odd block size",
            apple_partition_map(1536, 11, 2),
        ),
        (
            "apple of 2048 within another",
            written_over(
                apple_partition_map(2048, 1, 1),
                &[(SECTOR, &apple_partition_entry(8, 32, 16))],
            ),
        ),
        (
            "apple of the size said within another",
            written_over(
                apple_partition_map(2048, 9, 1),
                &[(SECTOR, &apple_partition_entry(8, 32, 16))],
            ),
        ),
        (
            "apple whose later entry counts more",
            written_over(
                apple_partition_map(512, 32, 16),
                &[
                    (2 * SECTOR, &apple_partition_entry(3, 32, 16)),
                    (3 * SECTOR, &apple_partition_entry(3, 33, 8)),
                ],
            ),
        ),
        ("volume over the disk", hfs_plus_volume(4)),
        (
            "data disc",
            written_over(Vec::new(), &[(64 * SECTOR + 1, b"CD001")]),
        ),
        (
            "universal disc",
            written_over(Vec::new(), &[(64 * SECTOR + 1, b"BEA01")]),
        ),
    ]
}

const NAMED_FOR_WANT_OF_A_VOLUME: [&str; 4] = [
    "guid of a table outside the disk",
    "no map",
    "boot record that lists nothing",
    "guid of a partition outside the disk",
];

fn listing_a_shown_volume_too(map: Vec<u8>) -> Vec<u8> {
    let shown = master_boot_record(0xaf, 32, 16);
    written_over(map, &[(462, &shown[446..462]), (510, &shown[510..])])
}

#[test]
fn a_partition_no_table_starts_with_brings_the_whole_disk() {
    let maps = disks_with_a_partition_no_table_starts_with()
        .into_iter()
        .chain(guid_tables_of_a_partition_no_table_starts_with());
    for (what, map) in maps {
        let beside_a_shown_volume = listing_a_shown_volume_too(map.clone());
        let is_named_by_its_map = !NAMED_FOR_WANT_OF_A_VOLUME.contains(&what);
        for map in std::iter::once(map).chain(is_named_by_its_map.then_some(beside_a_shown_volume))
        {
            let disk = mapped(map);
            let cut = [1, 1, MAP_SECTORS - 2, disk.len() / SECTOR - MAP_SECTORS];
            let mut image = cut_into_tables(&disk, &cut);
            image.partitions.reverse();
            let seen = whole(&image);
            assert_eq!(seen.times_holding(&disk), 1, "{what}: {:?}", seen.named());
        }
    }
}

#[test]
fn a_guid_table_known_by_its_last_sector_alone_brings_the_whole_disk() {
    for first_header in [Vec::new(), guid_header(2, 0, 128, 0)] {
        let map = written_over(
            Vec::new(),
            &[(SECTOR, &first_header), (2 * SECTOR, &guid_entry(33, 8))],
        );
        let mut disk = mapped(listing_a_shown_volume_too(map));
        let last = disk.len() - SECTOR;
        disk[last..].fill(0);
        let header = guid_header(2, 1, 128, 1);
        disk[last..last + header.len()].copy_from_slice(&header);
        let seen = whole(&cut_into_tables(&disk, &[1, 1, 30, 16]));
        assert_eq!(seen.times_holding(&disk), 1, "{:?}", seen.named());
    }
}

#[test]
fn zeros_that_only_the_trailer_counts_end_the_disk() {
    let zeros = 8;
    let mut disk = mapped(master_boot_record(0xaf, 32, 24));
    let listed = disk.len() / SECTOR;
    let mut image = cut_into_tables(&disk, &[32, listed - 32]);
    image.sectors_of_the_disk = u64::try_from(listed + zeros).unwrap();
    disk.resize(disk.len() + zeros * SECTOR, 0);
    let seen = whole(&image);
    assert_eq!(seen.times_holding(&disk), 1, "{:?}", seen.named());
    image.sectors_of_the_disk = u64::MAX;
    assert_ne!(whole(&image).named(), Vec::<String>::new());
    let mut image = cut_into_tables(&text(1, 8), &[8]);
    image.sectors_of_the_disk = 9;
    let seen = whole(&image);
    assert!(is_clean(&seen), "{:?}", seen.named());
    assert_eq!(
        seen.times_holding(&[text(1, 8), vec![0; SECTOR]].concat()),
        1
    );
}

#[test]
fn a_disk_whose_volumes_are_its_tables_is_not_handed_on_again() {
    for (what, map) in [
        ("boot record", master_boot_record(0xaf, 32, 16)),
        (
            "boot record of a partition past the end",
            master_boot_record(0xaf, 32, 99),
        ),
        ("guid", guid_partition_table(512, 32, 16)),
        ("guid of 4096", guid_partition_table(4096, 4, 2)),
        (
            "boot record with an unused entry",
            written_over(
                master_boot_record(0xaf, 32, 16),
                &[(462, &master_boot_record(0, 33, 0)[446..462])],
            ),
        ),
        ("apple", apple_partition_map(512, 32, 16)),
        (
            "apple of many entries",
            written_over(
                apple_partition_map(512, 32, 16),
                &[
                    (SECTOR, &apple_partition_entry(4, 32, 16)),
                    (4 * SECTOR, &apple_partition_entry(4, 4, 28)),
                ],
            ),
        ),
        ("apple of 2048", apple_partition_map(2048, 8, 4)),
    ] {
        let disk = mapped(map);
        let whole_disk = whole(&cut_into_tables(&disk, &[disk.len() / SECTOR]));
        assert_eq!(whole_disk.times_holding(&disk), 1, "{what} in one table");
        assert!(!is_clean(&whole_disk), "{what} in one table");
        let of_the_map: &[usize] = match what {
            "guid of 4096" => &[1, 7, 8, 16],
            "apple of many entries" => &[1, 3, 28],
            "apple of 2048" => &[4, 8, 20],
            _ => &[1, 2, 29],
        };
        assert_eq!(of_the_map.iter().sum::<usize>(), MAP_SECTORS);
        let cut = [of_the_map, &[MAPPED_SECTORS]].concat();
        let mut image = cut_into_tables(&disk, &cut);
        image.partitions.rotate_left(2);
        let seen = whole(&image);
        assert_eq!(seen.times_holding(&disk), 0, "{what}: {:?}", seen.named());
        assert_eq!(seen.times_holding(&text(1, MAPPED_SECTORS)), 1, "{what}");
        assert!(is_clean(&seen), "{what}: {:?}", seen.named());
    }
}

#[test]
fn a_partition_of_nothing_but_zeros_is_shown_by_its_table() {
    let disk = [
        written_over(
            master_boot_record(0xaf, 32, 8),
            &[(31 * SECTOR, &text(9, 1))],
        ),
        vec![0; 8 * SECTOR],
        text(1, 8),
    ]
    .concat();
    let mut image = cut_into_tables(&disk, &[1, 31, 8, 8]);
    image.partitions[2].runs[0].holding = Holding::Zeros;
    image.partitions[2].runs[0].packed.clear();
    let seen = whole(&image);
    assert_eq!(seen.times_holding(&disk), 0, "{:?}", seen.named());
    assert!(is_clean(&seen), "{:?}", seen.named());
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
    let mut in_a_fork = image;
    in_a_fork.in_a_resource_fork_too = true;
    in_a_fork.resources_of_the_fork = vec![("blkx".to_owned(), longer)];
    let seen = whole(&in_a_fork);
    assert_eq!(seen.times_holding(behind), 1, "{:?}", seen.named());
}

#[test]
fn a_partition_declared_past_the_largest_file_is_named_before_any_of_it_is_decoded() {
    const DECODED_SECTORS: usize = 8_000;
    const PAST_THE_LARGEST_FILE: usize = 300_000;
    const MOST_UNITS_TO_LOOK_AT_IT: u64 = 50_000;
    let decoded = zlib(&vec![b'a'; DECODED_SECTORS * SECTOR]);
    let followed_by = |how, sectors| {
        let mut partition = Partition::named("large")
            .followed_by(Holding::Zlib, DECODED_SECTORS, decoded.clone())
            .followed_by(how, sectors, Vec::new());
        partition.runs[1].first_sector = u64::try_from(DECODED_SECTORS).unwrap();
        partition
    };
    let mut starting_far_away = followed_by(Holding::Zeros, 1);
    starting_far_away.runs[1].first_sector = u64::try_from(PAST_THE_LARGEST_FILE).unwrap();
    let mut wrapping_round = followed_by(Holding::Zeros, 1);
    wrapping_round.runs[1].first_sector = u64::MAX / 512;
    let small = one(followed_by(Holding::Zeros, 1));
    let mut of_nothing = holding(1, Holding::Lzfse, 4);
    of_nothing.runs[1].sectors = u64::try_from(PAST_THE_LARGEST_FILE).unwrap();
    let of_nothing = whole(&DiskImage::of(vec![of_nothing]));
    assert_eq!(of_nothing.times_holding(&text(1, 4)), 1);
    assert!(is_clean(&of_nothing), "{:?}", of_nothing.named());
    assert!(small.report.work_spent > MOST_UNITS_TO_LOOK_AT_IT);
    for (what, partition) in [
        ("zeros", followed_by(Holding::Zeros, PAST_THE_LARGEST_FILE)),
        (
            "ignored",
            followed_by(Holding::Ignored, PAST_THE_LARGEST_FILE),
        ),
    ] {
        let seen = one(partition);
        assert!(!is_clean(&seen), "{what}");
        assert!(
            seen.report.work_spent < MOST_UNITS_TO_LOOK_AT_IT,
            "{what}: {} units",
            seen.report.work_spent
        );
    }
    for (what, partition) in [
        ("far away", starting_far_away),
        ("wrapping", wrapping_round),
        ("lzfse", followed_by(Holding::Lzfse, PAST_THE_LARGEST_FILE)),
    ] {
        let seen = one(partition);
        assert!(!is_clean(&seen), "{what}");
        assert!(
            seen.report.work_spent < small.report.work_spent + MOST_UNITS_TO_LOOK_AT_IT,
            "{what}: {} units against {}",
            seen.report.work_spent,
            small.report.work_spent
        );
    }
}
