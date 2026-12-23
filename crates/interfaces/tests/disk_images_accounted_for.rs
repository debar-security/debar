#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/src/apple_disk_image.rs"]
#[allow(dead_code)]
mod apple_disk_image;
#[path = "../../../acceptance/src/lzfse_stream.rs"]
#[allow(dead_code)]
mod lzfse_stream;
#[path = "modules/one_format_scans.rs"]
mod one_format_scans;
#[path = "../../../acceptance/src/xz_files.rs"]
#[allow(dead_code)]
mod xz_files;

use std::io::Write as _;

use apple_disk_image::{DiskImage, Holding, Partition, SECTOR, adc_run};
use debar_formats::APPLE_DISK_IMAGES;
use debar_scan::{NotScannedCause, Verdict};
use lzfse_stream::{BlockKind, lzfse_stream};
use one_format_scans::{MARK, OneFormat, Scanned};
use xz_files::{Check, compressed_xz_file};

const DISK_IMAGES: OneFormat = OneFormat {
    module: &APPLE_DISK_IMAGES,
};
const DAMAGED: &str = "DamagedStructure";
const UNDECODED: &str = "UndecodedCompression";
const MISSING_SEGMENT: &str = "MissingVolume";

fn text(name: usize, sectors: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of partition {name}\n").into_bytes())
        .take(sectors * SECTOR)
        .collect()
}

fn zlib(contents: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(contents).unwrap();
    encoder.finish().unwrap()
}

fn holding(name: usize, how: Holding, sectors: usize) -> Partition {
    let contents = text(name, sectors);
    let packed = match how {
        Holding::Zlib => zlib(&contents),
        Holding::Adc => adc_run(&contents),
        Holding::Lzfse => lzfse_stream(
            &contents,
            &[
                BlockKind::PackedWeights,
                BlockKind::Lzvn,
                BlockKind::PlainWeights,
                BlockKind::Stored,
            ],
            700,
        ),
        Holding::Lzma => compressed_xz_file(&contents, Check::Crc32).unwrap(),
        _ => contents,
    };
    Partition::named(&format!("partition {name}"))
        .followed_by(how, sectors, packed)
        .terminated()
}

fn whole(image: &DiskImage) -> Scanned {
    DISK_IMAGES.scanned(&written(image))
}

fn written(image: &DiskImage) -> Vec<u8> {
    let mut image = image.clone();
    image.before_the_first_run = MARK.to_vec();
    apple_disk_image::apple_disk_image(&image).bytes
}

const EVERY_WAY: [Holding; 5] = [
    Holding::Stored,
    Holding::Zlib,
    Holding::Adc,
    Holding::Lzfse,
    Holding::Lzma,
];

#[test]
fn a_part_a_module_forgets_is_named_whichever_it_is() {
    let partitions: Vec<Partition> = EVERY_WAY
        .into_iter()
        .chain(EVERY_WAY)
        .enumerate()
        .map(|(name, how)| holding(name, how, 1 + name * 3))
        .collect();
    let parts = partitions.len() + 1;
    let file = written(&DiskImage::of(partitions));

    let nothing_forgotten = DISK_IMAGES.scanned(&file);
    assert_eq!(nothing_forgotten.report.verdict, Verdict::NothingFound);
    assert_eq!(nothing_forgotten.report.not_scanned, []);
    for the_part in 0..parts {
        let report = DISK_IMAGES.scanned_forgetting(&file, the_part).report;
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
        DISK_IMAGES.scanned_forgetting(&file, parts).report.verdict,
        Verdict::NothingFound
    );
}

#[test]
fn a_partition_the_reference_reads_whole_is_handed_on_once() {
    for how in [Holding::Stored, Holding::Zlib, Holding::Adc] {
        let seen = whole(&DiskImage::of(vec![holding(1, how, 9)]));
        assert_eq!(seen.times_holding(&text(1, 9)), 1, "{how:?}");
        assert_eq!(seen.named(), Vec::<String>::new());
    }
}

#[test]
fn runs_the_reference_passes_over_are_decoded_in_their_place() {
    let mut expected = text(1, 2);
    expected.extend(vec![0u8; 3 * SECTOR]);
    expected.extend(text(2, 4));
    let partition = Partition::named("mixed")
        .followed_by(Holding::Stored, 2, text(1, 2))
        .followed_by(Holding::Ignored, 3, Vec::new())
        .followed_by(
            Holding::Lzma,
            4,
            compressed_xz_file(&text(2, 4), Check::Crc32).unwrap(),
        )
        .terminated();
    let seen = whole(&DiskImage::of(vec![partition]));
    assert_eq!(seen.times_holding(&expected), 1);
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn a_run_shorter_than_it_says_keeps_the_next_one_in_its_place_and_is_named() {
    let partition = Partition::named("short")
        .followed_by(Holding::Stored, 4, text(1, 1))
        .followed_by(Holding::Stored, 2, text(2, 2))
        .terminated();
    let mut expected = text(1, 1);
    expected.extend(vec![0u8; 3 * SECTOR]);
    expected.extend(text(2, 2));
    let seen = whole(&DiskImage::of(vec![partition]));
    assert_eq!(seen.times_holding(&expected), 1);
    assert_eq!(seen.times_holding(&[text(1, 1), text(2, 2)].concat()), 1);
}

#[test]
fn a_run_of_an_unknown_kind_is_named_and_the_others_are_scanned() {
    let partition = Partition::named("unknown")
        .followed_by(Holding::Other(0x8000_0009), 1, text(1, 1))
        .followed_by(Holding::Stored, 2, text(2, 2))
        .terminated();
    let seen = whole(&DiskImage::of(vec![partition]));
    assert!(seen.named().contains(&UNDECODED.to_owned()));
    assert_eq!(seen.times_holding(&text(2, 2)), 1);
}

#[test]
fn a_table_whose_data_starts_further_on_is_read_from_there_too() {
    let mut image = DiskImage::of(vec![
        holding(1, Holding::Stored, 3),
        holding(2, Holding::Zlib, 5),
    ]);
    image.data_in_every_table = 700;
    let seen = whole(&image);
    assert_eq!(seen.times_holding(&text(2, 5)), 1, "{:?}", seen.named());
}

#[test]
fn the_tables_after_one_the_reference_stops_at_are_still_read() {
    let mut broken = zlib(&text(1, 8));
    let middle = broken.len() / 2;
    broken[middle..].fill(0xff);
    let partition = Partition::named("broken")
        .followed_by(Holding::Zlib, 8, broken)
        .terminated();
    let seen = whole(&DiskImage::of(vec![
        partition,
        holding(2, Holding::Zlib, 5),
    ]));
    assert_eq!(seen.times_holding(&text(2, 5)), 1);
    assert!(seen.named().contains(&DAMAGED.to_owned()));
}

#[test]
fn an_image_with_only_a_resource_fork_is_read_from_it() {
    let mut image = DiskImage::of(vec![
        holding(1, Holding::Zlib, 5),
        holding(2, Holding::Stored, 2),
    ]);
    image.in_a_resource_fork_too = true;
    image.without_a_property_list = true;
    let seen = whole(&image);
    assert_eq!(seen.times_holding(&text(1, 5)), 1);
    assert_eq!(seen.times_holding(&text(2, 2)), 1);
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn tables_a_resource_fork_repeats_are_not_scanned_again() {
    let mut image = DiskImage::of(vec![holding(1, Holding::Zlib, 5)]);
    image.in_a_resource_fork_too = true;
    let seen = whole(&image);
    assert_eq!(seen.times_holding(&text(1, 5)), 1);
}

#[test]
fn another_resource_of_the_property_list_is_scanned() {
    let licence = b"a licence shown before the image is opened".to_vec();
    let mut image = DiskImage::of(vec![holding(1, Holding::Zlib, 5)]);
    image.other_resources = vec![("TEXT".to_owned(), licence.clone())];
    let seen = whole(&image);
    assert_eq!(seen.times_holding(&licence), 1);
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn one_segment_of_several_names_the_missing_ones() {
    let mut image = DiskImage::of(vec![holding(1, Holding::Zlib, 5)]);
    image.segments = 2;
    assert_eq!(whole(&image).named(), [MISSING_SEGMENT]);
}

#[test]
fn a_property_list_no_table_is_read_from_is_named() {
    let whole = written(&DiskImage::of(vec![holding(1, Holding::Zlib, 5)]));
    let list_offset_at = whole.len() - 512 + 216;
    let mut elsewhere = whole;
    elsewhere[list_offset_at..list_offset_at + 8].copy_from_slice(&20u64.to_be_bytes());
    assert!(
        DISK_IMAGES
            .scanned(&elsewhere)
            .named()
            .contains(&DAMAGED.to_owned())
    );
}

#[test]
fn an_ill_formed_property_list_is_named_and_its_tables_are_read() {
    let mut image = written(&DiskImage::of(vec![
        holding(1, Holding::Zlib, 5),
        holding(2, Holding::Zlib, 5),
    ]));
    let at = image
        .windows(5)
        .position(|bytes| bytes == b"<dict")
        .unwrap();
    image[at] = b' ';
    let seen = DISK_IMAGES.scanned(&image);
    assert!(seen.named().contains(&DAMAGED.to_owned()));
    assert_eq!(seen.times_holding(&text(1, 5)), 1);
    assert_eq!(seen.times_holding(&text(2, 5)), 1);
}

fn with_its_list(image: &DiskImage, changed: impl Fn(&str) -> String) -> Vec<u8> {
    let mut image = image.clone();
    image.before_the_first_run = MARK.to_vec();
    let written = apple_disk_image::apple_disk_image(&image);
    let list = changed(std::str::from_utf8(&written.bytes[written.property_list.clone()]).unwrap());
    let mut trailer = written.bytes[written.property_list.end..].to_vec();
    trailer[224..232].copy_from_slice(&u64::try_from(list.len()).unwrap().to_be_bytes());
    [
        &written.bytes[..written.property_list.start],
        list.as_bytes(),
        &trailer,
    ]
    .concat()
}

#[test]
fn a_letter_written_as_a_reference_led_by_zeros_is_that_letter() {
    let image = DiskImage::of(vec![holding(1, Holding::Zlib, 5)]);
    for reference in ["&#0000000000000000000098;", "&#x000000000000000000062;"] {
        let seen = DISK_IMAGES.scanned(&with_its_list(&image, |list| {
            list.replacen("bWlza", &format!("{reference}Wlza"), 1)
        }));
        assert_eq!(seen.times_holding(&text(1, 5)), 1, "{reference}");
        assert_eq!(seen.named(), Vec::<String>::new(), "{reference}");
    }
}

#[test]
fn a_table_whose_element_has_the_last_of_many_prefixes_is_read() {
    let image = DiskImage::of(vec![holding(1, Holding::Zlib, 5)]);
    let declared = (0..40)
        .map(|n| format!(" xmlns:p{n}=\"u\""))
        .collect::<Vec<String>>()
        .concat();
    let seen = DISK_IMAGES.scanned(&with_its_list(&image, |list| {
        list.replacen("<plist", &format!("<plist{declared}"), 1)
            .replacen("<data>", "<p39:data>", 1)
            .replacen("</data>", "</p39:data>", 1)
    }));
    assert_eq!(seen.times_holding(&text(1, 5)), 1);
    assert_eq!(seen.named(), Vec::<String>::new());
}

#[test]
fn a_property_list_of_nothing_but_references_is_read_to_its_end() {
    let image = DiskImage::of(vec![holding(1, Holding::Zlib, 5)]);
    let seen = DISK_IMAGES.scanned(&with_its_list(&image, |list| {
        let references = "&#98;".repeat(400_000);
        list.replacen("<dict>", &format!("<dict><string>{references}</string>"), 1)
    }));
    assert_eq!(seen.times_holding(&text(1, 5)), 1);
    assert_eq!(seen.named(), Vec::<String>::new());
}

const NOT_ACCOUNTED_FOR: NotScannedCause = NotScannedCause::NotAccountedFor;
const CHECKSUM_OF_TABLES_FROM_THE_END: usize = 512 - 360;

fn sum_of(contents: &[u8]) -> u32 {
    let mut sum = flate2::Crc::new();
    sum.update(contents);
    sum.sum()
}

fn leaving_bytes_in_no_run() -> (DiskImage, Vec<u8>) {
    let left_over = text(77, 3);
    let zeros = vec![0u8; 70 * SECTOR];
    let first = Partition::named("first")
        .followed_by(Holding::Zlib, 5, zlib(&text(1, 5)))
        .followed_by(Holding::Comment, 0, Vec::new())
        .followed_by(Holding::Zeros, 70, Vec::new())
        .followed_by(Holding::Ignored, 9, Vec::new())
        .followed_by(Holding::Stored, 2, text(2, 2))
        .terminated()
        .summing_to(sum_of(&[text(1, 5), zeros, text(2, 2)].concat()));
    let free = Partition::named("free")
        .followed_by(Holding::Ignored, 9, Vec::new())
        .terminated()
        .summing_to(0);
    let second = holding(3, Holding::Lzfse, 8).summing_to(sum_of(&text(3, 8)));
    let mut image = DiskImage::of(vec![first, free, second]);
    image.partitions[0].runs[1].packed.clone_from(&left_over);
    (image, left_over)
}

fn names_bytes_not_accounted_for(seen: &Scanned) -> bool {
    seen.report
        .not_scanned
        .iter()
        .any(|left| left.cause == NOT_ACCOUNTED_FOR)
}

#[test]
fn bytes_in_no_run_are_left_over_when_every_checksum_of_the_image_holds() {
    let (image, left_over) = leaving_bytes_in_no_run();
    let seen = whole(&image);
    assert_eq!(
        seen.report.verdict,
        Verdict::NothingFound,
        "{:?}",
        seen.named()
    );
    assert_eq!(seen.times_holding(&left_over), 1);
}

#[test]
fn bytes_in_no_run_are_named_when_a_checksum_of_the_image_does_not_hold() {
    let (image, _) = leaving_bytes_in_no_run();
    for the_partition in 0..image.partitions.len() {
        let mut image = image.clone();
        let sum = image.partitions[the_partition].checksum.unwrap();
        image.partitions[the_partition].checksum = Some(sum ^ 1);
        let seen = whole(&image);
        assert!(names_bytes_not_accounted_for(&seen), "{the_partition}");
        image.partitions[the_partition].checksum = None;
        let seen = whole(&image);
        assert!(names_bytes_not_accounted_for(&seen), "{the_partition}");
    }
    let mut file = written(&image);
    let of_the_tables = file.len() - CHECKSUM_OF_TABLES_FROM_THE_END;
    file[of_the_tables] ^= 1;
    assert!(names_bytes_not_accounted_for(&DISK_IMAGES.scanned(&file)));
}

#[test]
fn bytes_only_a_table_the_list_lost_names_are_named() {
    let (image, _) = leaving_bytes_in_no_run();
    let whole_file = written(&image);
    let last_table = whole_file
        .windows(6)
        .rposition(|bytes| bytes == b"<data>")
        .unwrap();
    let mut without_the_last = whole_file;
    without_the_last[last_table + 1..last_table + 5].copy_from_slice(b"date");
    let end = without_the_last
        .windows(7)
        .rposition(|bytes| bytes == b"</data>")
        .unwrap();
    without_the_last[end + 2..end + 6].copy_from_slice(b"date");
    assert!(names_bytes_not_accounted_for(
        &DISK_IMAGES.scanned(&without_the_last)
    ));
}
