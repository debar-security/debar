#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/disk_image_scans.rs"]
#[allow(dead_code)]
mod disk_image_scans;
#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;

use std::io::Write;

use debar_formats::ISO_9660_IMAGES;
use debar_image::FoundBy;
use debar_scan::Limits;
use disk_image_scans::{Scanned, scanned_by, scanned_within};
use iso_9660_image::{DIRECTORY, Fields, GOES_ON, in_raw_sectors, stored_twice};

const SECTOR: usize = 2048;
const DESCRIPTORS: usize = 16;
const PRIMARY: u8 = 1;
const SUPPLEMENTARY: u8 = 2;
const TERMINATOR: u8 = 0xff;
const JOLIET: &[u8] = b"%/E";
const ROOT: usize = 24;
const CATALOG: usize = 28;
const INNER: usize = 32;
const FIRST: usize = 40;
const SECOND: usize = 44;
const BOOT: usize = 48;
const FLOPPY: u8 = 1;
const HARD_DISK: u8 = 4;
const FLOPPY_BYTES: usize = 1_228_800;
const NAMED: &str = "DamagedStructure";
const LEAST_UNITS_FOR_A_BLOCK_OF_ZISOFS: u64 = 32;
const LEAST_UNITS_FOR_A_BYTE_SEARCHED: u64 = 2;

struct Disc(Vec<u8>);

impl Disc {
    fn of(root: &[Vec<u8>]) -> Self {
        Self(vec![0; 64 * SECTOR])
            .with(ROOT, &listing(ROOT, root))
            .with(FIRST, &text("first"))
            .with(SECOND, &text("second"))
            .described_at(DESCRIPTORS, &[descriptor(PRIMARY, b"", ROOT), terminator()])
    }

    fn with(mut self, sector: usize, bytes: &[u8]) -> Self {
        let at = sector * SECTOR;
        if self.0.len() < at + bytes.len() {
            self.0
                .resize((at + bytes.len()).next_multiple_of(SECTOR), 0);
        }
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        self
    }

    fn described_at(self, sector: usize, descriptors: &[Vec<u8>]) -> Self {
        self.with(sector, &descriptors.concat())
    }

    fn booting(self, entries: &[[u8; 32]]) -> Self {
        let mut validation = [0; 32];
        validation[0] = 1;
        validation[30..].copy_from_slice(&[0x55, 0xaa]);
        let catalog = [&[validation], entries].concat().concat();
        let mut record = iso_9660_image::descriptor(0, b"", b"");
        record[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
        record[71..75].copy_from_slice(&low(CATALOG));
        self.with(CATALOG, &catalog).described_at(
            DESCRIPTORS,
            &[descriptor(PRIMARY, b"", ROOT), record, terminator()],
        )
    }

    fn changed(mut self, sector: usize, at: usize, byte: u8) -> Self {
        self.0[sector * SECTOR + at] = byte;
        self
    }

    fn cut_to(mut self, length: usize) -> Self {
        self.0.truncate(length);
        self
    }

    fn scanned(&self) -> Scanned {
        scanned_by(&ISO_9660_IMAGES, &self.0)
    }
}

fn low(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn text(name: &str) -> Vec<u8> {
    text_of(name, 60)
}

fn text_of(name: &str, length: usize) -> Vec<u8> {
    format!("the bytes of {name}, ")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(length)
        .collect()
}

fn record(name: &[u8], sector: usize, length: usize, fields: Fields) -> Vec<u8> {
    iso_9660_image::record(
        name,
        u32::try_from(sector).unwrap(),
        u32::try_from(length).unwrap(),
        fields,
    )
}

fn file(name: &str, sector: usize, length: usize) -> Vec<u8> {
    record(name.as_bytes(), sector, length, Fields::default())
}

fn first() -> Vec<u8> {
    file("FIRST.TXT;1", FIRST, 60)
}

fn second() -> Vec<u8> {
    file("SECOND.TXT;1", SECOND, 60)
}

fn a_directory() -> Fields {
    Fields {
        flags: DIRECTORY,
        ..Fields::default()
    }
}

fn only_debar_opens() -> Fields {
    Fields {
        file_unit: 1,
        ..a_directory()
    }
}

fn directory(name: &str, sector: usize, sectors: usize) -> Vec<u8> {
    record(name.as_bytes(), sector, sectors * SECTOR, a_directory())
}

fn listing(sector: usize, records: &[Vec<u8>]) -> Vec<u8> {
    let itself = [
        record(&[0], sector, SECTOR, a_directory()),
        record(&[1], ROOT, SECTOR, a_directory()),
    ];
    [itself.concat(), records.concat()].concat()
}

fn descriptor(kind: u8, escape: &[u8], root: usize) -> Vec<u8> {
    iso_9660_image::descriptor(kind, escape, &record(&[0], root, SECTOR, a_directory()))
}

fn terminator() -> Vec<u8> {
    iso_9660_image::descriptor(TERMINATOR, b"", b"")
}

fn boot_entry(emulated: u8, sectors_loaded: u16, sector: usize) -> [u8; 32] {
    let mut entry = [0; 32];
    entry[..2].copy_from_slice(&[0x88, emulated]);
    entry[6..8].copy_from_slice(&sectors_loaded.to_le_bytes());
    entry[8..12].copy_from_slice(&low(sector));
    entry
}

fn holds(found: &Scanned, name: &str) -> bool {
    found
        .handed_on
        .iter()
        .any(|part| part.contents.starts_with(&text(name)))
}

fn is_wholly_scanned(disc: &Disc, names: &[&str]) {
    let found = disc.scanned();
    for name in names {
        assert!(holds(&found, name), "{name} was left out");
    }
    assert_eq!(found.left(), Vec::<String>::new());
}

fn is_named_as_damaged(disc: &Disc, names: &[&str]) {
    let found = disc.scanned();
    for name in names {
        assert!(holds(&found, name), "{name} was left out");
    }
    assert_eq!(found.left(), [NAMED]);
}

#[test]
fn a_boot_image_said_to_go_on_past_the_end_is_handed_on_up_to_it() {
    let disc = Disc::of(&[first(), second()])
        .with(BOOT, &text("the boot image"))
        .booting(&[boot_entry(0, u16::MAX, BOOT)]);

    is_named_as_damaged(&disc, &["first", "second", "the boot image"]);
    let found = disc.scanned();
    assert_eq!(
        found.found_by(FoundBy::DebarAlone),
        [&disc.0[BOOT * SECTOR..]]
    );
}

#[test]
fn a_boot_image_is_handed_on_whole_whatever_file_starts_in_it() {
    let floppy = text_of("the floppy", FLOPPY_BYTES);
    let loaded = 2 * SECTOR;
    for (listed_at, listed_length, emulated, whole) in [
        (BOOT, 1, FLOPPY, FLOPPY_BYTES),
        (BOOT, SECTOR, FLOPPY, FLOPPY_BYTES),
        (BOOT + 1, 1, FLOPPY, FLOPPY_BYTES),
        (BOOT, SECTOR, 0, loaded),
        (BOOT + 1, 1, 0, loaded),
    ] {
        let disc = Disc::of(&[first(), file("PART.OF;1", listed_at, listed_length)])
            .with(BOOT, &floppy)
            .booting(&[boot_entry(emulated, 8, BOOT)]);
        let found = disc.scanned();
        assert_eq!(
            found.found_by(FoundBy::DebarAlone),
            [&floppy[..whole]],
            "{listed_at} {listed_length} {emulated}"
        );
        assert_eq!(found.left(), Vec::<String>::new());
    }
}

#[test]
fn a_boot_image_a_file_holds_whole_is_not_scanned_twice() {
    let boot = text_of("the boot image", 5_000);
    let disc = Disc::of(&[first(), file("BOOT.IMG;1", BOOT, 5_000)])
        .with(BOOT, &boot)
        .booting(&[boot_entry(0, 4, BOOT)]);

    let found = disc.scanned();

    assert_eq!(found.handed_on.len(), 2);
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn a_boot_hard_disk_is_as_long_as_its_partitions_say() {
    let mut partitioned = text_of("the disk", 6 * SECTOR);
    partitioned[446..512].fill(0);
    partitioned[454..458].copy_from_slice(&low(4));
    partitioned[458..462].copy_from_slice(&low(16));
    partitioned[510..512].copy_from_slice(&[0x55, 0xaa]);
    let entries = [boot_entry(HARD_DISK, 1, BOOT)];
    let inside = file("INSIDE;1", BOOT + 1, 1);
    let disc = Disc::of(&[first(), inside.clone()])
        .with(BOOT, &partitioned)
        .booting(&entries);

    let found = disc.scanned();

    assert_eq!(
        found.found_by(FoundBy::DebarAlone),
        [&partitioned[..5 * SECTOR]]
    );
    assert_eq!(found.left(), Vec::<String>::new());

    let of_no_stated_size = Disc::of(&[first(), inside])
        .with(BOOT, &text("the disk"))
        .booting(&entries);
    is_named_as_damaged(&of_no_stated_size, &["first", "the disk"]);
}

#[test]
fn each_boot_image_that_is_not_there_is_named() {
    let there = boot_entry(0, 4, BOOT);
    let nowhere = boot_entry(0, 4, 9_000);
    let partly = boot_entry(FLOPPY, 1, BOOT + 4);
    for entries in [vec![nowhere], vec![there, nowhere], vec![there, partly]] {
        let disc = Disc::of(&[first()])
            .with(BOOT, &text("the boot image"))
            .booting(&entries);
        is_named_as_damaged(&disc, &["first"]);
    }
}

#[test]
fn a_boot_catalogs_headers_are_no_images_and_its_images_all_are() {
    let mut header = [0; 32];
    header[0] = 0x91;
    header[8..12].copy_from_slice(&low(9_000));
    let mut extension = header;
    extension[0] = 0x44;
    let disc = Disc::of(&[first()])
        .with(BOOT, &text("the first boot image"))
        .with(BOOT + 4, &text("the second boot image"))
        .booting(&[
            boot_entry(0, 4, BOOT),
            header,
            boot_entry(0, 4, BOOT + 4),
            extension,
        ]);
    is_wholly_scanned(
        &disc,
        &["first", "the first boot image", "the second boot image"],
    );

    let goes_on = Disc::of(&[first()])
        .with(BOOT, &text("the boot image"))
        .booting(&[boot_entry(0, 4, BOOT); 63]);
    is_named_as_damaged(&goes_on, &["first", "the boot image"]);
}

fn two_sessions() -> Disc {
    let sessions_apart = 64;
    let root = sessions_apart + ROOT;
    Disc::of(&[first()])
        .with(root, &listing(root, &[second()]))
        .described_at(
            sessions_apart + DESCRIPTORS,
            &[descriptor(PRIMARY, b"", root), terminator()],
        )
}

#[test]
fn a_file_only_the_first_session_lists_is_read_whatever_became_of_its_mark() {
    let found = two_sessions().scanned();
    assert_eq!(found.handed_on.len(), 2);
    assert_eq!(found.left(), Vec::<String>::new());

    for (sector, at, byte) in [
        (DESCRIPTORS, 0, 2),
        (DESCRIPTORS, 4, b'X'),
        (DESCRIPTORS + 1, 4, b'X'),
    ] {
        let disc = two_sessions().changed(sector, at, byte);
        let found = disc.scanned();
        for name in ["first", "second"] {
            assert!(holds(&found, name), "{name} {sector} {at}");
        }
    }
}

#[test]
fn damage_to_the_first_session_is_named_for_its_own_mark_alone() {
    let lost = file("LOST;1", 9_000, 60);
    let disc = two_sessions().with(ROOT, &listing(ROOT, &[first(), lost]));

    is_named_as_damaged(&disc, &["first", "second"]);
}

#[test]
fn a_volume_is_read_for_its_second_descriptor_where_the_first_gives_no_mark() {
    let two = [
        descriptor(PRIMARY, b"", ROOT),
        descriptor(PRIMARY, b"", ROOT),
        terminator(),
    ];
    let whole = Disc::of(&[first(), second()]).described_at(DESCRIPTORS, &two);
    let found = whole.scanned();
    assert_eq!(found.handed_on.len(), 2);

    is_wholly_scanned(&whole.changed(DESCRIPTORS, 4, b'X'), &["first", "second"]);
}

#[test]
fn descriptors_behind_a_gap_are_read() {
    let root = 60;
    for gap in [2, 5, 6] {
        let disc = Disc::of(&[first()])
            .with(root, &listing(root, &[second()]))
            .described_at(
                DESCRIPTORS + gap,
                &[descriptor(PRIMARY, b"", root), terminator()],
            );
        is_wholly_scanned(&disc, &["first", "second"]);
    }
}

#[test]
fn a_joliet_descriptor_behind_a_sector_of_nothing_is_read() {
    let disc = Disc::of(&[first()])
        .with(INNER, &listing(INNER, &[second()]))
        .described_at(
            DESCRIPTORS,
            &[
                descriptor(PRIMARY, b"", ROOT),
                iso_9660_image::descriptor(0, b"", b""),
                vec![0; SECTOR],
                descriptor(SUPPLEMENTARY, JOLIET, INNER),
                terminator(),
            ],
        );
    is_wholly_scanned(&disc, &["first", "second"]);
}

#[test]
fn descriptors_that_are_not_there_are_named() {
    let lost = descriptor(PRIMARY, b"", 9_000);
    let disc = Disc::of(&[first()]).described_at(DESCRIPTORS, &[lost, terminator()]);
    is_named_as_damaged(&disc, &[]);

    let disc = Disc::of(&[first()]).cut_to(DESCRIPTORS * SECTOR + 3_000);
    is_named_as_damaged(&disc, &[]);
}

#[test]
fn a_volume_whose_root_does_not_name_itself_is_read() {
    let mut little_endian_alone = descriptor(PRIMARY, b"", ROOT);
    little_endian_alone[6] = 0;
    for at in [84, 122, 126, 130, 136, 156 + 6, 156 + 14, 156 + 30] {
        little_endian_alone[at..at + 2].fill(0);
        if ![122, 126, 130, 186].contains(&at) {
            little_endian_alone[at + 2..at + 4].fill(0);
        }
    }
    let hidden = record(b"INNER", INNER, SECTOR, only_debar_opens());
    let disc = Disc::of(&[])
        .with(ROOT, &[first(), hidden, vec![0; 200]].concat())
        .with(INNER, &listing(INNER, &[second()]))
        .described_at(DESCRIPTORS, &[little_endian_alone, terminator()]);

    let found = disc.scanned();

    assert!(holds(&found, "first"));
    assert!(holds(&found, "second"));
}

#[test]
fn a_directory_whose_two_ends_were_read_before_is_read_between_them() {
    let disc = Disc::of(&[
        record(b"D", 34, SECTOR, only_debar_opens()),
        directory("B", INNER, 1),
        directory("C", INNER + 2, 1),
    ])
    .with(34, &listing(34, &[directory("A", INNER, 3)]))
    .with(INNER, &listing(INNER, &[first()]))
    .with(INNER + 1, &second())
    .with(INNER + 2, &record(&[0], INNER + 2, SECTOR, a_directory()));
    let whole = disc
        .with(36, &listing(36, &[directory("A", INNER, 3)]))
        .with(
            ROOT,
            &listing(
                ROOT,
                &[
                    record(b"D", 36, SECTOR, only_debar_opens()),
                    directory("B", INNER, 1),
                    directory("C", INNER + 2, 1),
                ],
            ),
        );

    assert!(holds(&whole.scanned(), "second"));
}

#[test]
fn a_record_whose_name_is_said_to_be_longer_hides_no_record_after_it() {
    let disc = Disc::of(&[first(), record(b"INNER", INNER, SECTOR, only_debar_opens())])
        .with(INNER, &listing(INNER, &[file("A;1", FIRST, 60), second()]));
    is_wholly_scanned(&disc, &["first", "second"]);

    for longer in [4, 8, 16, 32, 64] {
        let damaged = Disc(disc.0.clone()).changed(INNER, 2 * 34 + 32, 3 | longer);
        is_named_as_damaged(&damaged, &["first", "second"]);
    }
}

#[test]
fn a_record_of_a_broken_length_is_named_and_the_next_are_read() {
    let disc = Disc::of(&[first(), second()]).changed(ROOT, 2 * 34, 20);
    is_named_as_damaged(&disc, &["first", "second"]);
}

#[test]
fn a_deleted_record_behind_the_last_one_is_read() {
    let disc = Disc::of(&[first(), [vec![0; 6], second()].concat()]);
    is_wholly_scanned(&disc, &["first", "second"]);
}

#[test]
fn a_directory_only_a_path_table_names_is_read() {
    let table = [&[5, 0][..], &low(INNER), &[1, 0], b"INNER\0"].concat();
    let mut naming_it = descriptor(PRIMARY, b"", ROOT);
    naming_it[132..140].copy_from_slice(&stored_twice(u32::try_from(table.len()).unwrap()));
    naming_it[140..144].copy_from_slice(&low(INNER + 1));
    let disc = Disc::of(&[first()])
        .with(INNER, &listing(INNER, &[second()]))
        .with(INNER + 1, &table)
        .described_at(DESCRIPTORS, &[naming_it, terminator()]);
    is_wholly_scanned(&disc, &["first", "second"]);
}

#[test]
fn a_file_said_to_be_a_directory_is_scanned_and_named() {
    let disc = Disc::of(&[first(), directory("SECOND", SECOND, 1)]);
    is_named_as_damaged(&disc, &["first", "second"]);

    let of_zeros = Disc::of(&[first(), directory("EMPTY", INNER, 1)]);
    is_named_as_damaged(&of_zeros, &["first"]);
}

#[test]
fn an_extent_said_to_go_on_after_the_last_record_ends_its_file_there() {
    let goes_on = Fields {
        flags: GOES_ON,
        ..Fields::default()
    };
    let disc = Disc::of(&[
        record(b"LARGE;1", FIRST, 60, goes_on),
        record(b"LARGE;1", SECOND, 60, goes_on),
    ]);

    let found = disc.scanned();

    assert_eq!(
        found.found_by(FoundBy::DebarAlone),
        [[text("first"), text("second")].concat()]
    );
}

fn interleaved(length: usize, unit: u8, gap: u8) -> Vec<u8> {
    record(
        b"APART;1",
        BOOT,
        length,
        Fields {
            file_unit: unit,
            gap,
            ..Fields::default()
        },
    )
}

#[test]
fn each_way_a_file_lies_interleaved_is_told_apart() {
    let sectors = ["one", "two", "three", "four", "five", "six"].map(|name| text_of(name, SECTOR));
    let disc = Disc::of(&[interleaved(4 * SECTOR, 1, 1), interleaved(4 * SECTOR, 2, 3)])
        .with(BOOT, &sectors.concat())
        .cut_to((BOOT + 7) * SECTOR);
    let whole = disc.with(BOOT + 6, &text_of("seven", SECTOR));

    let found = whole.scanned();

    let handed_on = found.found_by(FoundBy::DebarAlone);
    let seven = text_of("seven", SECTOR);
    let [one, two, three, _, five, six] = &sectors;
    for apart in [
        [one, three, five, &seven].map(Vec::as_slice).concat(),
        [one, two, six, &seven].map(Vec::as_slice).concat(),
    ] {
        assert!(handed_on.contains(&apart.as_slice()), "a file was left out");
    }
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn an_interleaved_file_that_is_cut_or_lies_in_raw_sectors_is_named() {
    let cut =
        Disc::of(&[first(), interleaved(2 * SECTOR, 1, 100)]).with(BOOT, &text_of("apart", SECTOR));
    is_named_as_damaged(&cut, &["first", "apart"]);

    let disc = Disc::of(&[first(), interleaved(2 * SECTOR, 1, 1)]);
    let raw = Disc(in_raw_sectors(&disc.0, 2_352, 16));
    assert_eq!(raw.scanned().left(), ["NotBuilt"]);
}

const ZISOFS: [u8; 8] = [0x37, 0xe4, 0x53, 0x96, 0xc9, 0xdb, 0xd6, 0x07];

fn deflated(block: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(block).unwrap();
    encoder.finish().unwrap()
}

fn packed_by_zisofs(contents: &[u8], block_size_log: u8) -> Vec<u8> {
    let blocks: Vec<Vec<u8>> = contents
        .chunks(1usize << block_size_log)
        .map(deflated)
        .collect();
    let mut packed = [
        &ZISOFS[..],
        &low(contents.len()),
        &[4, block_size_log, 0, 0],
    ]
    .concat();
    let mut at = packed.len() + 4 * (blocks.len() + 1);
    packed.extend(low(at));
    for block in &blocks {
        at += block.len();
        packed.extend(low(at));
    }
    [packed, blocks.concat()].concat()
}

fn with_its_packing_stated(mut record: Vec<u8>, unpacked: usize, block_size_log: u8) -> Vec<u8> {
    record.extend(b"RR\x05\x01\x89");
    record.extend(b"ZF\x10\x01pz\x04");
    record.push(block_size_log);
    record.extend(stored_twice(u32::try_from(unpacked).unwrap()));
    record.push(0);
    record[0] = u8::try_from(record.len()).unwrap();
    record
}

#[test]
fn a_file_packed_by_zisofs_is_unpacked_whatever_its_blocks_size() {
    let contents = text_of("packed", 40_000);
    for block_size_log in [12, 14, 15, 17, 18] {
        let packed = packed_by_zisofs(&contents, block_size_log);
        let disc = Disc::of(&[file("PACKED;1", BOOT, packed.len())]).with(BOOT, &packed);
        let found = disc.scanned();
        assert_eq!(
            found.found_by(FoundBy::DebarAlone),
            [contents.as_slice()],
            "{block_size_log}"
        );
        assert_eq!(found.left(), Vec::<String>::new());
    }
    let mut unheard_of = packed_by_zisofs(&contents, 15);
    unheard_of[13] = 63;
    let disc = Disc::of(&[file("PACKED;1", BOOT, unheard_of.len())]).with(BOOT, &unheard_of);
    assert_eq!(disc.scanned().left(), ["UndecodedCompression"]);
}

#[test]
fn a_file_whose_record_says_it_is_packed_is_unpacked_though_its_first_bytes_are_lost() {
    let contents = text_of("packed", 40_000);
    let packed = packed_by_zisofs(&contents, 15);
    let stated = with_its_packing_stated(file("PACKED;1", BOOT, packed.len()), 40_000, 15);
    let disc = Disc::of(&[stated]).with(BOOT, &packed);
    let whole = disc.scanned();
    assert_eq!(whole.found_by(FoundBy::DebarAlone), [contents.as_slice()]);

    let damaged = disc.with(BOOT, &[0; 12]).scanned();

    assert_eq!(damaged.found_by(FoundBy::DebarAlone), [contents.as_slice()]);
    assert_eq!(damaged.left(), Vec::<String>::new());
}

#[test]
fn a_packed_file_of_two_extents_is_unpacked_as_one() {
    let contents: Vec<u8> = (0u32..4_000)
        .flat_map(|nth| nth.wrapping_mul(0x9e37_79b9).to_be_bytes())
        .collect();
    let packed = packed_by_zisofs(&contents, 15);
    let goes_on = Fields {
        flags: GOES_ON,
        ..Fields::default()
    };
    let disc = Disc::of(&[
        record(b"PACKED;1", FIRST, 8, goes_on),
        file("PACKED;1", BOOT, packed.len() - 8),
    ])
    .with(FIRST, &packed[..8])
    .with(BOOT, &packed[8..]);

    let found = disc.scanned();

    assert!(
        found
            .found_by(FoundBy::DebarAlone)
            .contains(&contents.as_slice())
    );
}

#[test]
fn what_is_left_of_a_packed_file_is_named_and_one_only_debar_lists_is_unpacked() {
    let contents = text_of("packed", 40_000);
    let packed = packed_by_zisofs(&contents, 15);
    let in_an_inner_directory = |bytes: &[u8]| {
        Disc::of(&[record(b"INNER", INNER, SECTOR, only_debar_opens())])
            .with(
                INNER,
                &listing(INNER, &[file("PACKED;1", BOOT, bytes.len())]),
            )
            .with(BOOT, bytes)
    };
    let found = in_an_inner_directory(&packed).scanned();
    assert!(
        found
            .found_by(FoundBy::DebarAlone)
            .contains(&contents.as_slice())
    );
    assert_eq!(found.left(), Vec::<String>::new());

    let mut damaged = packed.clone();
    let last_block = packed.len() - 20;
    damaged[last_block..].fill(0xff);
    assert_eq!(in_an_inner_directory(&damaged).scanned().left(), [NAMED]);

    let mut second_version = packed.clone();
    second_version[..8].copy_from_slice(&[0xef, 0x22, 0x55, 0xa1, 0xbc, 0x1b, 0x95, 0xa0]);
    assert_eq!(
        in_an_inner_directory(&second_version).scanned().left(),
        ["UndecodedCompression"]
    );

    let limits = Limits {
        largest_file: Some(30_000),
        ..Limits::default()
    };
    let disc = in_an_inner_directory(&packed).cut_to((BOOT + 1) * SECTOR);
    let found = scanned_within(&limits, &ISO_9660_IMAGES, &disc.0);
    assert!(found.left().contains(&"LargestFile".to_owned()));
}

#[test]
fn a_joliet_descriptor_the_reference_passes_over_is_read_beyond_it() {
    let mut interleaved_root = descriptor(SUPPLEMENTARY, JOLIET, INNER);
    interleaved_root[156 + 26] = 1;
    for descriptors in [
        [
            descriptor(PRIMARY, b"", ROOT),
            terminator(),
            descriptor(SUPPLEMENTARY, JOLIET, INNER),
        ],
        [
            descriptor(PRIMARY, b"", ROOT),
            interleaved_root,
            terminator(),
        ],
    ] {
        let disc = Disc::of(&[first()])
            .with(INNER, &listing(INNER, &[second()]))
            .described_at(DESCRIPTORS, &descriptors);
        let found = disc.scanned();
        assert_eq!(found.found_by(FoundBy::TheReference), [text("first")]);
        assert_eq!(found.found_by(FoundBy::DebarAlone), [text("second")]);
    }
}

#[test]
fn directories_past_the_blocks_the_reference_reads_are_read_beyond_it() {
    const BLOCKS_THE_REFERENCE_READS: usize = 1_025;
    let root = 64;
    let mut describing = descriptor(PRIMARY, b"", root);
    let length = u32::try_from((BLOCKS_THE_REFERENCE_READS + 1) * SECTOR).unwrap();
    describing[166..174].copy_from_slice(&stored_twice(length));
    let disc = Disc::of(&[])
        .with(root, &listing(root, &[]))
        .with(root + BLOCKS_THE_REFERENCE_READS - 1, &first())
        .with(root + BLOCKS_THE_REFERENCE_READS, &second())
        .with(root + BLOCKS_THE_REFERENCE_READS + 1, &[0])
        .described_at(DESCRIPTORS, &[describing, terminator()]);

    let found = disc.scanned();

    assert_eq!(found.found_by(FoundBy::TheReference), [text("first")]);
    assert_eq!(found.found_by(FoundBy::DebarAlone), [text("second")]);
}

#[test]
fn every_byte_searched_and_every_block_unpacked_is_charged_for() {
    let searched = |sectors: usize| {
        Disc::of(&[record(
            b"INNER",
            INNER,
            sectors * SECTOR,
            only_debar_opens(),
        )])
        .with(INNER, &vec![0x21; 6 * SECTOR])
        .with(INNER, &listing(INNER, &[]))
        .changed(INNER, 2 * 34, 0x21)
        .scanned()
        .report
        .work_spent
    };
    let for_a_byte = (searched(5) - searched(1)) / u64::try_from(4 * SECTOR).unwrap();
    assert!(
        for_a_byte >= LEAST_UNITS_FOR_A_BYTE_SEARCHED,
        "{for_a_byte}"
    );

    let unpacked = |blocks: usize| {
        let mut packed = [&ZISOFS[..], &low(blocks * 512), &[4, 9, 0, 0]].concat();
        packed.extend(low(16).repeat(1_000));
        Disc::of(&[file("PACKED;1", BOOT, packed.len())])
            .with(BOOT, &packed)
            .scanned()
            .report
            .work_spent
    };
    let for_a_block = (unpacked(900) - unpacked(100)) / 800;
    assert!(
        for_a_block >= LEAST_UNITS_FOR_A_BLOCK_OF_ZISOFS,
        "{for_a_block}"
    );
}
