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
const HOLDS_A_DRIVER: u8 = 0x40;
const FLOPPY_BYTES: usize = 1_228_800;
const NAMED: &str = "DamagedStructure";
const LEAST_UNITS_FOR_A_BLOCK_OF_ZISOFS: u64 = 32;
const LEAST_UNITS_FOR_AN_AREA_OF_FIELDS: u64 = 300;
const LEAST_UNITS_FOR_A_BYTE_SEARCHED: u64 = 2;
const LEAST_UNITS_TO_BEGIN_A_PACKED_FILE: u64 = 4_000;
const LEAST_UNITS_FOR_ZEROS_UP_TO_THE_LIMIT: u64 = 60_000;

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
        (BOOT, 1, FLOPPY | HOLDS_A_DRIVER, FLOPPY_BYTES),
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
    for listed in [5_000, 1_900] {
        let disc = Disc::of(&[first(), file("BOOT.IMG;1", BOOT, listed)])
            .with(BOOT, &text_of("the boot image", listed))
            .booting(&[boot_entry(0, 4, BOOT)]);

        let found = disc.scanned();

        assert_eq!(found.handed_on.len(), 2);
        assert_eq!(found.left(), Vec::<String>::new());
    }
}

#[test]
fn a_boot_hard_disk_is_as_long_as_its_partitions_say() {
    let mut partitioned = text_of("the disk", 6 * SECTOR);
    partitioned[446..512].fill(0);
    partitioned[454..458].copy_from_slice(&low(4));
    partitioned[458..462].copy_from_slice(&low(8));
    partitioned[470..474].copy_from_slice(&low(12));
    partitioned[474..478].copy_from_slice(&low(8));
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
    header[8..12].copy_from_slice(&low(BOOT + 8));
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
    assert_eq!(disc.scanned().handed_on.len(), 3);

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
fn a_first_session_behind_a_udf_volumes_marks_is_read_for_its_own_mark_alone() {
    let mut disc = two_sessions().described_at(
        DESCRIPTORS + 3,
        &[descriptor(PRIMARY, b"", ROOT), terminator()],
    );
    for (nth, name) in [b"BEA01", b"NSR02", b"TEA01"].into_iter().enumerate() {
        disc = disc.with(DESCRIPTORS + nth, &[&[0][..], name, &[1]].concat());
    }

    let found = disc.scanned();

    assert_eq!(found.handed_on.len(), 2);
    for name in ["first", "second"] {
        assert!(holds(&found, name), "{name}");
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

    let larger_than_the_limit = text_of("packed", 400_000);
    let packed = packed_by_zisofs(&larger_than_the_limit, 15);
    let limits = Limits {
        largest_file: Some(200_000),
        ..Limits::default()
    };
    let disc = in_an_inner_directory(&packed).cut_to((BOOT + 1) * SECTOR);
    let found = scanned_within(&limits, &[&ISO_9660_IMAGES], &disc.0);
    assert!(
        found
            .found_by(FoundBy::DebarAlone)
            .contains(&&larger_than_the_limit[..200_000])
    );
    assert_eq!(found.left(), ["LargestFile"]);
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

    let unpacked_in_blocks_of = |block_size_log: u8| {
        let blocks = 800;
        let mut packed = [&ZISOFS[..], &low(blocks * 512), &[4, block_size_log, 0, 0]].concat();
        packed.extend(low(16).repeat(1_000));
        units_spent_on_the_packed(&packed)
    };
    let for_a_block = (unpacked_in_blocks_of(9) - unpacked_in_blocks_of(20)) / 800;
    assert!(
        for_a_block >= LEAST_UNITS_FOR_A_BLOCK_OF_ZISOFS,
        "{for_a_block}"
    );
}

fn units_spent_on_the_packed(packed: &[u8]) -> u64 {
    Disc::of(&[file("PACKED;1", BOOT, packed.len())])
        .with(BOOT, packed)
        .scanned()
        .report
        .work_spent
}

#[test]
fn beginning_a_packed_file_and_writing_zeros_nobody_keeps_are_charged_for() {
    let stating = |unpacked: usize| {
        [
            &ZISOFS[..],
            &low(unpacked),
            &[4, 30, 0, 0],
            &low(24),
            &low(24),
        ]
        .concat()
    };
    let begun = units_spent_on_the_packed(&stating(1));
    let mut not_packed = stating(1);
    not_packed[0] = 0;
    let for_a_beginning = begun - units_spent_on_the_packed(&not_packed);
    assert!(
        for_a_beginning >= LEAST_UNITS_TO_BEGIN_A_PACKED_FILE,
        "{for_a_beginning}"
    );

    let for_zeros = units_spent_on_the_packed(&stating(1 << 30)) - begun;
    assert!(
        for_zeros >= LEAST_UNITS_FOR_ZEROS_UP_TO_THE_LIMIT,
        "{for_zeros}"
    );
}

fn with_system_use(mut record: Vec<u8>, fields: &[u8]) -> Vec<u8> {
    record.extend(fields);
    if !record.len().is_multiple_of(2) {
        record.push(0);
    }
    record[0] = u8::try_from(record.len()).unwrap();
    record
}

fn packing(unpacked: usize) -> Vec<u8> {
    let size = stored_twice(u32::try_from(unpacked).unwrap());
    [&b"ZF\x10\x01pz\x04\x0f"[..], &size].concat()
}

fn going_on_at(sector: usize, length: usize) -> Vec<u8> {
    let numbers = [sector, 0, length]
        .map(|number| stored_twice(u32::try_from(number).unwrap()))
        .concat();
    [&b"CE\x1c\x01"[..], &numbers].concat()
}

fn moved_to(sector: usize) -> Vec<u8> {
    let sector = stored_twice(u32::try_from(sector).unwrap());
    [&b"CL\x0c\x01"[..], &sector].concat()
}

#[test]
fn a_records_packing_is_read_wherever_rock_ridge_may_state_it() {
    let contents = text_of("packed", 40_000);
    let packed = packed_by_zisofs(&contents, 15);
    let skipped = 14;
    let shared = [&b"SP\x07\x01\xbe\xef"[..], &[skipped]].concat();
    let root_skipping = |records: &[Vec<u8>]| {
        [
            with_system_use(record(&[0], ROOT, SECTOR, a_directory()), &shared),
            record(&[1], ROOT, SECTOR, a_directory()),
            records.concat(),
        ]
        .concat()
    };
    let stated = |fields: &[u8]| with_system_use(file("PACKED;1", BOOT, packed.len()), fields);
    let elsewhere = going_on_at(INNER, packing(40_000).len());
    let on_and_on = going_on_at(INNER, elsewhere.len());
    for (root, damaged) in [
        (listing(ROOT, &[stated(&elsewhere)]), false),
        (
            listing(ROOT, &[stated(&[packing(10), packing(40_000)].concat())]),
            true,
        ),
        (
            root_skipping(&[stated(&[&[0; 14][..], &packing(40_000)].concat())]),
            false,
        ),
        (
            listing(
                ROOT,
                &[stated(&[packing(40_000), going_on_at(9_000, 16)].concat())],
            ),
            true,
        ),
    ] {
        let disc = Disc::of(&[])
            .with(ROOT, &root)
            .with(INNER, &packing(40_000))
            .with(BOOT, &packed)
            .with(BOOT, &[0; 12]);
        let found = disc.scanned();
        assert_eq!(found.found_by(FoundBy::DebarAlone), [contents.as_slice()]);
        assert_eq!(found.left().is_empty(), !damaged);
    }

    let without_an_end = Disc::of(&[with_system_use(first(), &on_and_on)]).with(INNER, &on_and_on);
    is_named_as_damaged(&without_an_end, &["first"]);
}

#[test]
fn every_area_of_a_records_fields_that_go_on_elsewhere_is_charged_for() {
    let elsewhere = going_on_at(INNER, packing(1).len());
    let on_and_on = going_on_at(INNER, elsewhere.len());
    let spent = |record: &[u8], area: &[u8]| {
        Disc::of(&[with_system_use(first(), record)])
            .with(INNER, area)
            .scanned()
            .report
            .work_spent
    };

    let for_an_area = (spent(&on_and_on, &on_and_on) - spent(&elsewhere, &[0; 16])) / 31;

    assert!(
        for_an_area >= LEAST_UNITS_FOR_AN_AREA_OF_FIELDS,
        "{for_an_area}"
    );
}

#[test]
fn a_files_header_and_its_record_that_state_two_packings_are_both_followed() {
    let contents = text_of("packed", 40_000);
    let mut packed = packed_by_zisofs(&contents, 15);
    packed[8..12].copy_from_slice(&low(10));
    let stated = with_system_use(file("PACKED;1", BOOT, packed.len()), &packing(40_000));

    let found = Disc::of(&[stated]).with(BOOT, &packed).scanned();

    let unpacked = found.found_by(FoundBy::DebarAlone);
    assert_eq!(unpacked.len(), 2);
    assert!(unpacked.contains(&contents.as_slice()));
}

#[test]
fn a_directory_rock_ridge_moved_or_alone_calls_one_is_read() {
    for length in [0, 60] {
        let moved = with_system_use(file("MOVED", FIRST, length), &moved_to(INNER));
        let disc = Disc::of(&[first(), moved]).with(INNER, &listing(INNER, &[second()]));
        is_wholly_scanned(&disc, &["first", "second"]);
    }
    let nowhere = with_system_use(file("MOVED", FIRST, 60), &moved_to(9_000));
    is_named_as_damaged(&Disc::of(&[nowhere]), &["first"]);

    let mode = stored_twice(0o040_755);
    let attributes = [&b"PX\x24\x01"[..], &mode, &[0; 24]].concat();
    let called_one = with_system_use(file("D", INNER, SECTOR), &attributes);
    let disc = Disc::of(&[first(), called_one]).with(INNER, &second());
    assert!(holds(&disc.scanned(), "second"));
}

#[test]
fn a_directory_is_read_as_long_and_where_its_own_record_says() {
    let itself = |leads_to: usize, length: usize| {
        let mut itself = record(&[0], INNER, length, a_directory());
        itself[2..6].copy_from_slice(&low(leads_to));
        itself
    };
    let longer = Disc::of(&[first(), directory("D", INNER, 1)])
        .with(INNER, &itself(INNER, 2 * SECTOR))
        .with(INNER + 1, &second());
    is_wholly_scanned(&longer, &["first", "second"]);

    let elsewhere = Disc::of(&[first(), directory("D", INNER, 1)])
        .with(INNER, &itself(INNER + 2, SECTOR))
        .with(INNER + 2, &listing(INNER + 2, &[second()]));
    is_wholly_scanned(&elsewhere, &["first", "second"]);

    let root = [record(&[0], ROOT, 2 * SECTOR, a_directory()), first()].concat();
    let longer_root = Disc::of(&[]).with(ROOT, &root).with(ROOT + 1, &second());
    is_wholly_scanned(&longer_root, &["first", "second"]);
}

#[test]
fn a_directory_is_read_to_the_end_of_its_last_sector_but_no_further_than_it_says() {
    let short = 40;
    let itself = record(&[0], INNER, short, a_directory());
    let disc = Disc::of(&[first(), record(b"D", INNER, short, a_directory())])
        .with(INNER, &[itself, second()].concat());
    is_wholly_scanned(&disc, &["first", "second"]);

    let mut too_long = record(b"D", INNER, SECTOR, only_debar_opens());
    too_long[10..14].copy_from_slice(&low(2 * SECTOR));
    let disc = Disc::of(&[first(), too_long])
        .with(INNER, &listing(INNER, &[second()]))
        .with(INNER + 1, &[0x21; 200]);
    is_wholly_scanned(&disc, &["first", "second"]);
}

#[test]
fn a_volume_is_read_from_both_places_its_mark_may_stand_for() {
    let (mark, root, decoy) = (20, 40, 44);
    let disc = Disc(vec![0; 64 * SECTOR])
        .with(root, &listing(root, &[file("SECOND.TXT;1", 50, 60)]))
        .with(50, &text("second"))
        .with(
            decoy,
            &[
                record(&[0], root, SECTOR, a_directory()),
                file("FIRST.TXT;1", 48, 60),
            ]
            .concat(),
        )
        .with(52, &text("first"))
        .described_at(mark, &[descriptor(PRIMARY, b"", root), terminator()]);

    let found = disc.scanned();

    assert!(holds(&found, "first"));
    assert!(holds(&found, "second"));
}

#[test]
fn a_volume_behind_other_bytes_is_read_from_its_third_descriptor() {
    let boot_record = iso_9660_image::descriptor(0, b"", b"");
    let disc = Disc::of(&[first(), second()]).described_at(
        DESCRIPTORS,
        &[
            boot_record.clone(),
            boot_record,
            descriptor(PRIMARY, b"", ROOT),
            terminator(),
        ],
    );
    let behind_others = Disc([vec![0; 3_000], disc.0].concat());
    is_wholly_scanned(&behind_others, &["first", "second"]);
}

#[test]
fn a_descriptor_far_behind_the_others_is_read() {
    let disc = Disc::of(&[first()])
        .with(DESCRIPTORS + 1, &[0; SECTOR])
        .with(INNER, &listing(INNER, &[second()]))
        .with(99, &descriptor(SUPPLEMENTARY, JOLIET, INNER));
    is_wholly_scanned(&disc, &["first", "second"]);
}

#[test]
fn a_descriptor_that_is_there_in_part_is_named() {
    let root = 4;
    let disc = Disc::of(&[])
        .with(root, &listing(root, &[file("FIRST.TXT;1", root + 1, 60)]))
        .with(root + 1, &text("first"))
        .described_at(DESCRIPTORS, &[descriptor(PRIMARY, b"", root)])
        .cut_to(DESCRIPTORS * SECTOR + 1_000);
    assert_eq!(disc.scanned().left(), [NAMED]);
}

#[test]
fn a_volume_is_read_through_whichever_copy_of_a_number_is_sound() {
    let mut without_a_low_root = descriptor(PRIMARY, b"", ROOT);
    without_a_low_root[158..162].copy_from_slice(&low(9_000));
    let mut without_a_block_size = descriptor(PRIMARY, b"", ROOT);
    without_a_block_size[128..132].fill(0);
    for describing in [without_a_low_root, without_a_block_size] {
        let disc =
            Disc::of(&[first(), second()]).described_at(DESCRIPTORS, &[describing, terminator()]);
        let found = disc.scanned();
        assert!(holds(&found, "first") && holds(&found, "second"));
    }

    let mut low_byte_first_alone = record(b"FIRST;1", FIRST, 60, only_a_file_apart());
    low_byte_first_alone[6..10].fill(0);
    let found = Disc::of(&[low_byte_first_alone]).scanned();
    assert_eq!(found.handed_on.len(), 1);
    assert_eq!(found.left(), Vec::<String>::new());
}

fn only_a_file_apart() -> Fields {
    Fields {
        file_unit: 1,
        ..Fields::default()
    }
}

#[test]
fn two_marks_in_a_row_are_named_where_both_state_a_version() {
    let marks = |sector_starts_at: usize, version: u8| {
        let mut bytes = vec![0; 40 * SECTOR];
        for sector in [20, 21] {
            let at = sector * SECTOR + sector_starts_at;
            bytes[at..at + 7].copy_from_slice(&[1, b'C', b'D', b'0', b'0', b'1', version]);
        }
        Disc(bytes).scanned().left()
    };
    assert_eq!(marks(100, 1), [NAMED]);
    assert_eq!(marks(100, b'x'), Vec::<String>::new());
    assert_eq!(marks(0, b'x'), [NAMED]);
}

#[test]
fn a_boot_catalog_with_one_of_its_two_marks_is_read() {
    let whole = || {
        Disc::of(&[first()])
            .with(BOOT, &text("the boot image"))
            .booting(&[boot_entry(0, 4, BOOT)])
    };
    for at in [0, 30] {
        is_wholly_scanned(
            &whole().changed(CATALOG, at, 9),
            &["first", "the boot image"],
        );
    }
}

#[test]
fn a_record_behind_anothers_name_does_not_hide_the_next_one() {
    let next = second();
    let mut hidden = first();
    let outer = with_system_use(file("A;1", BOOT, 60), &[&hidden[..], &[0; 4]].concat());
    hidden[0] = u8::try_from(hidden.len() + 4 + next.len()).unwrap();
    let hiding = with_system_use(file("A;1", BOOT, 60), &[&hidden[..], &[0; 4]].concat());
    for outer in [outer, hiding] {
        let disc = Disc::of(&[record(b"INNER", INNER, SECTOR, only_debar_opens())])
            .with(
                INNER,
                &listing(INNER, &[outer, next.clone(), file("T;1", BOOT, 60)]),
            )
            .with(BOOT, &text("third"));
        is_wholly_scanned(&disc, &["first", "second", "third"]);
    }
}

#[test]
fn extents_are_joined_up_to_the_one_that_ends_their_file() {
    let goes_on = |sector: usize| {
        record(
            b"LARGE;1",
            sector,
            60,
            Fields {
                flags: GOES_ON,
                ..Fields::default()
            },
        )
    };
    let joined = [text("first"), text("second")].concat();
    let empty_last = [
        goes_on(FIRST),
        goes_on(SECOND),
        file("LARGE;1", 0, 0),
        file("OTHER;1", BOOT, 60),
    ];
    let disc = Disc::of(&empty_last).with(BOOT, &text("other"));
    assert_eq!(disc.scanned().found_by(FoundBy::DebarAlone), [joined]);

    let mut apart = goes_on(BOOT);
    apart[10..18].copy_from_slice(&stored_twice(u32::try_from(2 * SECTOR).unwrap()));
    apart[26..28].copy_from_slice(&[1, 1]);
    let sectors = ["one", "two", "three"].map(|name| text_of(name, SECTOR));
    let disc = Disc::of(&[apart, file("LARGE;1", SECOND, 60)]).with(BOOT, &sectors.concat());
    let [one, _, three] = &sectors;
    assert!(
        disc.scanned()
            .found_by(FoundBy::DebarAlone)
            .contains(&[&one[..], three, &text("second")].concat().as_slice())
    );
}

#[test]
fn a_file_whose_directory_breaks_off_between_its_extents_is_named() {
    let goes_on = Fields {
        flags: GOES_ON,
        ..Fields::default()
    };
    let disc = Disc::of(&[
        directory("SHORT", INNER, 1),
        directory("LONG", INNER, 2),
        directory("END", INNER + 1, 1),
    ])
    .with(
        INNER,
        &[
            record(&[0], INNER, SECTOR, a_directory()),
            record(b"LARGE;1", FIRST, 60, goes_on),
        ]
        .concat(),
    )
    .with(INNER + 1, &second());
    let found = disc.scanned();
    let joined = [text("first"), text("second")].concat();
    assert!(
        found
            .found_by(FoundBy::DebarAlone)
            .contains(&joined.as_slice())
            || found.left() == [NAMED]
    );
}

#[test]
fn a_udf_volumes_marks_behind_sectors_of_nothing_are_named() {
    let blocks_of_a_large_sector = 4;
    let mark = |identifier: &[u8]| [&[0][..], identifier, &[1]].concat();
    let disc = Disc::of(&[first()])
        .with(DESCRIPTORS + blocks_of_a_large_sector, &mark(b"BEA01"))
        .with(
            DESCRIPTORS + 2 * blocks_of_a_large_sector - 1,
            &mark(b"NSR02"),
        );
    assert_eq!(disc.scanned().left(), [NAMED]);
}
