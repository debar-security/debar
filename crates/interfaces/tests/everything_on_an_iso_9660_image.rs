#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/iso_9660_discs.rs"]
#[allow(dead_code)]
mod iso_9660_discs;
#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "modules/optical_image_scans.rs"]
#[allow(dead_code)]
mod optical_image_scans;

use debar_formats::ISO_9660_IMAGES;
use debar_scan::Limits;
use iso_9660_discs::{
    BOOT, CATALOG, DESCRIPTORS, Disc, FIRST, INNER, JOLIET, NAMED, NOT_ACCOUNTED_FOR, PRIMARY,
    ROOT, SECOND, SECTOR, SUPPLEMENTARY, a_directory, boot_entry, descriptor, directory, file,
    first, header_of_boot_entries, holds, listing, listing_of_a_root, low, record, second,
    terminator, text, text_of,
};
use iso_9660_image::{
    Fields, in_raw_sectors, shared_out_between_a_plain_and_a_raw_volume, stored_twice,
};
use optical_image_scans::{Scanned, scanned_by, scanned_within};

const VOLUME_BLOCKS_AT: usize = 80;
const PARTITION_SECTOR: usize = 512;

fn scanned(disc: &[u8]) -> Scanned {
    scanned_by(&ISO_9660_IMAGES, disc)
}

fn is_named(disc: &Disc, case: &str) {
    let found = scanned(&disc.0);
    assert!(!holds(&found, "second"), "{case}");
    assert_eq!(found.left(), [NOT_ACCOUNTED_FOR], "{case}");
}

fn names_nothing(disc: &Disc) -> Scanned {
    let found = scanned(&disc.0);
    assert_eq!(found.left(), Vec::<String>::new());
    found
}

fn with_only_the_first_file() -> Disc {
    Disc::of(&[first()]).with(SECOND, &[0; SECTOR])
}

fn with_system_use(mut record: Vec<u8>, fields: &[u8]) -> Vec<u8> {
    record.extend(fields);
    record.resize(record.len().next_multiple_of(2), 0);
    record[0] = u8::try_from(record.len()).unwrap();
    record
}

fn twice(value: usize) -> Vec<u8> {
    stored_twice(u32::try_from(value).unwrap())
}

fn going_on_at(sector: usize, offset: usize, length: usize) -> Vec<u8> {
    [
        &b"CE\x1c\x01"[..],
        &twice(sector),
        &twice(offset),
        &twice(length),
    ]
    .concat()
}

fn a_boot_record_of_nothing() -> Vec<u8> {
    iso_9660_image::descriptor(0, b"", b"")
}

fn moved_to(sector: usize) -> Vec<u8> {
    [&b"CL\x0c\x01"[..], &twice(sector)].concat()
}

#[test]
fn a_file_no_directory_lists_and_no_reader_took_is_named() {
    is_named(&Disc::of(&[first()]), "no directory");
    let in_one_block = Disc::of(&[first()])
        .with(SECOND, &[0; SECTOR])
        .with(FIRST, &text_of("first", SECTOR));
    names_nothing(&in_one_block);
}

#[test]
fn a_tree_whose_descriptor_is_taken_for_a_boot_record_is_named() {
    let mut joliet = descriptor(SUPPLEMENTARY, JOLIET, INNER);
    joliet[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
    joliet[71..75].copy_from_slice(&low(CATALOG));
    let mut catalog = [0; SECTOR];
    catalog[0] = 1;
    let disc = Disc::of(&[first()])
        .with(INNER, &listing_of_a_root(INNER, &[second()]))
        .with(CATALOG, &catalog)
        .described_at(
            DESCRIPTORS,
            &[
                a_boot_record_of_nothing(),
                descriptor(PRIMARY, b"", ROOT),
                joliet.clone(),
                terminator(),
            ],
        );
    is_named(&disc, "beside a primary tree");

    joliet[0] = PRIMARY;
    let alone = with_only_the_first_file()
        .with(CATALOG, &catalog)
        .described_at(DESCRIPTORS, &[joliet, terminator()]);
    let found = scanned(&alone.0);
    assert_eq!(found.left(), [NAMED]);
}

#[test]
fn a_tree_past_the_one_a_decoy_leads_to_is_named() {
    let shifted = 1;
    let disc = Disc(vec![0; 64 * SECTOR])
        .with(ROOT, &[first(), second()].concat())
        .with(
            ROOT + shifted,
            &listing_of_a_root(ROOT, &[file("FIRST.TXT;1", FIRST - shifted, 60)]),
        )
        .with(FIRST, &text("first"))
        .with(SECOND, &text("second"))
        .described_at(
            DESCRIPTORS,
            &[
                a_boot_record_of_nothing(),
                descriptor(PRIMARY, b"", ROOT),
                terminator(),
            ],
        );
    is_named(&disc, "a decoy");
}

#[test]
fn a_directory_a_misread_field_would_have_led_to_is_named() {
    let past_the_area = [&vec![0; 100][..], &moved_to(INNER)].concat();
    let fields_past_an_area = [vec![b'A', b'B', 128, 1], vec![0; 124]].concat().repeat(16);
    let long_area = [fields_past_an_area, moved_to(INNER)].concat();
    for (case, goes_on, fields_at) in [
        (
            "offset past its block",
            going_on_at(CATALOG, SECTOR + 100, 12),
            past_the_area.as_slice(),
        ),
        (
            "longer than an area",
            going_on_at(CATALOG + 1, 0, long_area.len()),
            long_area.as_slice(),
        ),
    ] {
        let linked = with_system_use(file("LINKED", FIRST, 60), &goes_on);
        let disc = Disc::of(&[first(), linked])
            .with(CATALOG + 1, fields_at)
            .with(INNER, &listing(INNER, &[second()]));
        is_named(&disc, case);
    }
}

#[test]
fn a_file_taken_for_a_directory_because_it_begins_like_one_is_named() {
    let contents = [record(&[0], INNER, SECTOR, a_directory()), text("second")].concat();
    let disc = with_only_the_first_file()
        .with(
            ROOT,
            &listing(ROOT, &[first(), directory("FILE", INNER, 1)]),
        )
        .with(INNER, &[contents, text_of("the rest", 900)].concat());
    let found = scanned(&disc.0);
    assert_ne!(found.left(), Vec::<String>::new());
}

#[test]
fn a_file_whose_record_states_no_bytes_is_named() {
    let of_no_size = file("SECOND.TXT;1", SECOND, 0);
    is_named(&Disc::of(&[first(), of_no_size]), "no size");
}

#[test]
fn a_root_taken_for_a_file_leaves_its_files_named() {
    let without_its_flag = record(&[0], INNER, SECTOR, Fields::default());
    let nameless = [
        record(&[2], INNER, SECTOR, Fields::default()),
        record(&[3], INNER, SECTOR, Fields::default()),
        second(),
    ]
    .concat();
    let disc = Disc::of(&[first()]).with(INNER, &nameless).described_at(
        DESCRIPTORS,
        &[
            a_boot_record_of_nothing(),
            descriptor(PRIMARY, b"", ROOT),
            iso_9660_image::descriptor(SUPPLEMENTARY, JOLIET, &without_its_flag),
            terminator(),
        ],
    );
    is_named(&disc, "no flag");
}

#[test]
fn what_boots_an_image_is_scanned_beside_its_files() {
    let code = text_of("boot code", 3 * SECTOR);
    let sessions_apart = 64;
    let root = sessions_apart + ROOT;
    let disc = with_only_the_first_file()
        .with(2, &code)
        .with(sessions_apart + 1, &code[..SECTOR])
        .with(root, &listing_of_a_root(root, &[]))
        .described_at(
            sessions_apart + DESCRIPTORS,
            &[descriptor(PRIMARY, b"", root), terminator()],
        );

    let found = names_nothing(&disc);

    for code in [&code[..], &code[..SECTOR]] {
        assert!(found.handed_on.iter().any(|part| part.contents == code));
    }
}

#[test]
fn a_directory_where_only_boot_code_belongs_is_named() {
    let disc = with_only_the_first_file()
        .with(2, &text("boot code"))
        .with(3, &listing_of_a_root(3, &[]));
    assert_eq!(scanned(&disc.0).left(), [NOT_ACCOUNTED_FOR]);
}

#[test]
fn the_version_a_writer_leaves_is_scanned_beside_the_files() {
    let versions: [&[u8]; 4] = [
        b"MKI Thu Jan  1 00:00:00 1970",
        b"INFO Thu Jan  1 00:00:00 1970\nlibarchive 3.0.3",
        b"INFO Thu Dec 24 03:58:35 2026\nlibarchive 3.8.1",
        b"INFO Thu Dec 24 03:58:35 2026\nlibarchive 3.7.2 joliet=long,!pad,volume-id=\"A\"",
    ];
    for version in versions {
        let disc = with_only_the_first_file().with(DESCRIPTORS + 2, version);

        let found = names_nothing(&disc);

        assert!(
            found
                .handed_on
                .iter()
                .any(|part| part.contents.starts_with(version))
        );
    }
}

#[test]
fn a_text_that_only_begins_like_a_writers_version_is_named() {
    let texts: [&[u8]; 4] = [
        b"INFO",
        b"NOTE Thu Jan  1 00:00:00 1970\nlibarchive 3.0.3",
        b"INFO Thu Jan  1 00:00:00 1970\nanother writer 3.0.3",
        b"INFO libarchive 3.0.3",
    ];
    for text in texts {
        let disc = with_only_the_first_file().with(DESCRIPTORS + 2, text);
        assert_eq!(scanned(&disc.0).left(), [NOT_ACCOUNTED_FOR]);
    }
    let elsewhere =
        with_only_the_first_file().with(SECOND, b"INFO Thu Jan  1 00:00:00 1970\nlibarchive 3.0.3");
    assert_eq!(scanned(&elsewhere.0).left(), [NOT_ACCOUNTED_FOR]);
}

fn field(named: [u8; 2], body: &[u8]) -> Vec<u8> {
    let length = u8::try_from(4 + body.len()).unwrap();
    [&named[..], &[length, 1], body].concat()
}

fn with_fields_elsewhere(fields: &[u8]) -> Disc {
    let going_on = going_on_at(SECOND, 0, fields.len());
    Disc::of(&[with_system_use(first(), &going_on)])
        .with(SECOND, &[0; SECTOR])
        .with(SECOND, fields)
}

fn is_a_part(found: &Scanned, contents: &[u8]) -> bool {
    found.handed_on.iter().any(|part| part.contents == contents)
}

#[test]
fn what_a_long_field_of_a_record_holds_is_scanned_by_itself() {
    let content = text_of("kept", 100);
    for named in [*b"AL", *b"ER", *b"PD", *b"PX", *b"zz"] {
        let kept = field(named, &content);
        let after_another = [field(*b"TF", &[7; 22]), kept.clone(), kept.clone()].concat();
        let discs = [
            with_fields_elsewhere(&kept),
            with_fields_elsewhere(&after_another),
            Disc::of(&[with_system_use(first(), &kept)]).with(SECOND, &[0; SECTOR]),
        ];
        for disc in discs {
            let found = names_nothing(&disc);
            assert!(is_a_part(&found, &content), "{}", named.escape_ascii());
            assert!(holds(&found, "first"));
        }
    }
}

#[test]
fn what_a_record_keeps_in_no_field_is_scanned_by_itself() {
    let content = [&[0xee, 0xee, 0][..], &text_of("kept", 101)].concat();
    let disc = Disc::of(&[with_system_use(first(), &content)]).with(SECOND, &[0; SECTOR]);

    assert!(is_a_part(&names_nothing(&disc), &content));
}

const LONGEST_LEFT_IN_A_STRUCTURE: usize = 72;

fn itself_and_its_parent(itself: &[u8], parent: &[u8]) -> Disc {
    listing_beside(itself, parent, first())
}

fn listing_beside(itself: &[u8], parent: &[u8], listed: Vec<u8>) -> Disc {
    let a_directory_named = |name: &[u8], fields: &[u8]| {
        with_system_use(record(name, ROOT, SECTOR, a_directory()), fields)
    };
    let records = [
        a_directory_named(&[0], itself),
        a_directory_named(&[1], parent),
        listed,
    ];
    with_only_the_first_file()
        .with(ROOT, &[0; SECTOR])
        .with(ROOT, &records.concat())
}

fn skipping(bytes: usize) -> Vec<u8> {
    field(*b"SP", &[0xbe, 0xef, u8::try_from(bytes).unwrap()])
}

#[test]
fn what_a_directorys_own_record_and_its_parents_hold_is_scanned_by_itself() {
    let content = text_of("kept", 100);
    let kept = field(*b"zz", &content);

    for disc in [
        itself_and_its_parent(&kept, &[]),
        itself_and_its_parent(&[], &kept),
    ] {
        assert!(is_a_part(&names_nothing(&disc), &content));
    }
}

#[test]
fn what_an_image_says_to_skip_in_each_record_is_scanned_by_itself() {
    let content = text_of("kept", 100);
    for (skipped, behind) in [
        (content.len(), field(*b"RR", &[0])),
        (content.len(), Vec::new()),
        (content.len() - 1, Vec::new()),
        (content.len() + 50, Vec::new()),
    ] {
        let fields = [content.clone(), behind].concat();
        let disc = listing_beside(&skipping(skipped), &[], with_system_use(first(), &fields));

        let found = names_nothing(&disc);

        assert!(
            found
                .handed_on
                .iter()
                .any(|part| part.contents.starts_with(&content)),
            "{skipped}"
        );
        assert!(holds(&found, "first"), "{skipped}");
    }
}

#[test]
fn a_field_behind_what_is_skipped_is_scanned_from_its_own_first_byte() {
    let content = text_of("kept", 100);
    let skipped_and_kept = [&b"\0\0\0\0"[..], &field(*b"zz", &content)].concat();
    let listed = with_system_use(first(), &skipped_and_kept);

    let found = names_nothing(&listing_beside(&skipping(4), &[], listed));

    assert!(is_a_part(&found, &content));
}

#[test]
fn only_a_field_longer_than_a_structure_leaves_is_content() {
    let without = names_nothing(&with_only_the_first_file()).handed_on.len();
    for (length, is_content) in [
        (LONGEST_LEFT_IN_A_STRUCTURE - 4, false),
        (LONGEST_LEFT_IN_A_STRUCTURE + 1, true),
    ] {
        let content = text_of("kept", length);
        let fields = field(*b"zz", &content);

        let found = names_nothing(&with_fields_elsewhere(&fields));

        assert_eq!(is_a_part(&found, &content), is_content, "{length}");
        assert_eq!(found.handed_on.len() > without, is_content, "{length}");
    }
}

#[test]
fn short_fields_side_by_side_are_scanned_as_one_stretch() {
    let fields = [b"AL", b"ER", b"zz", b"PX", b"TF"]
        .map(|named| field(*named, &text_of("kept", 40)))
        .concat();

    for disc in [
        with_fields_elsewhere(&fields),
        Disc::of(&[with_system_use(first(), &fields[..176])]).with(SECOND, &[0; SECTOR]),
    ] {
        let found = names_nothing(&disc);
        assert!(
            found
                .handed_on
                .iter()
                .any(|part| part.contents.starts_with(&fields[..176]))
        );
    }
}

#[test]
fn fields_debar_reads_and_a_field_between_them_are_no_content() {
    let modes = [twice(0o100_644), twice(1), twice(0), twice(0)].concat();
    let times = [&[7][..], &[126, 12, 25, 1, 2, 3, 0].repeat(3)].concat();
    let fields = [
        field(*b"PX", &modes),
        field(*b"zz", &text_of("kept", 60)),
        field(*b"TF", &times),
        field(*b"zz", &text_of("kept", 60)),
        field(*b"PX", &modes),
    ]
    .concat();
    let without = names_nothing(&with_only_the_first_file()).handed_on.len();

    let found = names_nothing(&with_fields_elsewhere(&fields));

    assert_eq!(found.handed_on.len(), without);
}

#[test]
fn a_name_longer_than_a_file_system_takes_is_scanned() {
    let content = text_of("kept", 200);
    let fields = field(*b"NM", &[&[1][..], &content].concat()).repeat(4);

    let found = names_nothing(&with_fields_elsewhere(&fields));

    assert!(is_a_part(&found, &[&[1][..], &content].concat()));
}

#[test]
fn what_stands_before_a_long_field_is_scanned_together_with_it() {
    let fields = [
        field(*b"zz", &text_of("kept", 60)),
        field(*b"zz", &text_of("kept", 100)),
    ]
    .concat();
    let content = text_of("no field of the standard", 150);
    let of_another_version = [&b"MZ\x9a\0"[..], &content].concat();

    for area in [fields, of_another_version] {
        let found = names_nothing(&with_fields_elsewhere(&area));
        assert!(is_a_part(&found, &area));
    }
}

#[test]
fn a_field_across_two_raw_sectors_is_scanned_without_what_lies_between_them() {
    let content = text_of("kept", 200);
    let area = field(*b"zz", &content);
    let from = SECTOR - 90;
    let mut disc = Disc::of(&[with_system_use(
        first(),
        &going_on_at(SECOND, from, area.len()),
    )])
    .with(SECOND, &[0; SECTOR])
    .with(SECOND + 1, &[0; SECTOR]);
    disc.0[SECOND * SECTOR + from..][..area.len()].copy_from_slice(&area);

    let raw = Disc(in_raw_sectors(&disc.0, 2_352, 16));

    assert!(is_a_part(&names_nothing(&raw), &content));
}

#[test]
fn what_fields_hold_is_scanned_or_the_limit_is_named_whatever_memory_there_is() {
    let contents: Vec<Vec<u8>> = (0..12)
        .map(|nth| text_of(&format!("kept {nth}"), 120))
        .collect();
    let fields: Vec<u8> = contents
        .iter()
        .flat_map(|content| [field(*b"zz", content), field(*b"PX", &twice(1).repeat(4))].concat())
        .collect();
    let disc = with_fields_elsewhere(&fields);
    let mut was_all_scanned = false;
    let mut was_named = false;
    let one_fiftieth_more = |memory: &u64| Some(memory + memory.div_ceil(50));
    let up_to_all_there_is = Limits::default().most_regenerated_reading_memory.unwrap();
    for memory in std::iter::successors(Some(256), one_fiftieth_more)
        .take_while(|memory| *memory <= up_to_all_there_is)
    {
        let limits = Limits {
            most_regenerated_reading_memory: Some(memory),
            ..Limits::default()
        };
        let found = scanned_within(&limits, &[&ISO_9660_IMAGES], &disc.0);
        let all = contents.iter().all(|content| is_a_part(&found, content));
        assert!(all || !found.left().is_empty(), "{memory}");
        was_all_scanned |= all;
        was_named |= !all;
    }
    assert!(was_all_scanned, "never all");
    assert!(was_named, "never named");
}

#[test]
fn each_field_that_is_content_is_charged_though_another_record_led_to_it() {
    let work_of = |records: usize, length: usize| {
        let fields = field(*b"zz", &text_of("kept", length));
        let going_on = going_on_at(SECOND, 0, fields.len());
        let listed: Vec<Vec<u8>> = (0..records)
            .map(|nth| with_system_use(file(&format!("F{nth:02}.TXT;1"), FIRST, 60), &going_on))
            .collect();
        let disc = Disc::of(&listed)
            .with(SECOND, &[0; SECTOR])
            .with(SECOND, &fields);
        scanned(&disc.0).report.work_spent
    };
    let of_ten_more = |length| work_of(20, length) - work_of(10, length);
    let lost_in_whole_units = 1;

    assert!(of_ten_more(74) + lost_in_whole_units >= of_ten_more(66) + 10 * 16);
}

#[test]
fn what_a_boot_catalog_holds_beside_its_images_is_scanned_by_itself() {
    let content = text_of("kept", 600);
    let mut kept: Vec<[u8; 32]> = content.as_chunks::<32>().0.to_vec();
    let written = kept.len() * 32;
    kept.insert(0, boot_entry(0, 4, BOOT));
    let boot = text("boot");
    let disc = Disc::of(&[first(), second()])
        .with(BOOT, &boot)
        .booting(&kept);

    assert!(is_a_part(&names_nothing(&disc), &content[..written]));

    let image = boot_entry(0, 4, BOOT);
    let only_images = Disc::of(&[first(), second()]).with(BOOT, &boot).booting(&[
        image,
        header_of_boot_entries(2),
        image,
        image,
        header_of_boot_entries(1),
        image,
    ]);
    let one_image = Disc::of(&[first(), second()])
        .with(BOOT, &boot)
        .booting(&[boot_entry(0, 4, BOOT)]);
    assert_eq!(
        names_nothing(&only_images).handed_on.len(),
        names_nothing(&one_image).handed_on.len()
    );
}

#[test]
fn what_only_begins_like_an_entry_of_a_boot_catalog_is_scanned_by_itself() {
    let image = boot_entry(0, 4, BOOT);
    let content = text_of("kept", 1_000);
    let beginning_with = |start: &[u8]| -> Vec<[u8; 32]> {
        content.as_chunks::<32>().0[..20]
            .iter()
            .map(|some| {
                let mut entry = *some;
                entry[..start.len()].copy_from_slice(start);
                entry
            })
            .collect()
    };
    let cases = [
        ("headers", beginning_with(&[0x90])),
        (
            "headers that count one image",
            beginning_with(&[0x90, 0, 1, 0]),
        ),
        ("images with criteria", beginning_with(&image[..12])),
    ];
    for (case, kept) in cases {
        let entries = [&[image][..], &kept].concat();
        let disc = Disc::of(&[first(), second()])
            .with(BOOT, &text("boot"))
            .booting(&entries);
        let found = scanned(&disc.0);
        let kept = kept.concat();
        assert!(
            found
                .handed_on
                .iter()
                .any(|part| part.contents.windows(kept.len()).any(|bytes| bytes == kept)),
            "{case}"
        );
    }

    let first_of_all = beginning_with(&image[..12]);
    let disc = Disc::of(&[first(), second()])
        .with(BOOT, &text("boot"))
        .booting(&first_of_all);
    let kept = first_of_all.concat();
    assert!(names_nothing(&disc).handed_on.iter().any(|part| {
        part.contents
            .windows(kept.len() - 12)
            .any(|bytes| bytes == &kept[12..])
    }));

    let counted = [
        vec![image, header_of_boot_entries(20)],
        beginning_with(&image[..12]),
    ]
    .concat();
    let disc = Disc::of(&[first(), second()])
        .with(BOOT, &text("boot"))
        .booting(&counted);
    let kept = counted[2..].concat();
    assert!(
        names_nothing(&disc)
            .handed_on
            .iter()
            .any(|part| { part.contents.windows(kept.len()).any(|bytes| bytes == kept) })
    );
}

#[test]
fn what_records_share_out_among_themselves_is_scanned_as_one_stretch() {
    let records = 24;
    for of_each in [72, 60, 36] {
        let content = text_of("kept", records * of_each)
            .chunks(of_each)
            .flat_map(|some| field(*b"zz", &some[4..]))
            .collect::<Vec<u8>>();
        let listed: Vec<Vec<u8>> = (0..records)
            .map(|nth| {
                let named = file(&format!("F{nth:02}.TXT;1"), FIRST, text("first").len());
                with_system_use(named, &going_on_at(SECOND, nth * of_each, of_each))
            })
            .collect();
        let disc = Disc::of(&listed)
            .with(SECOND, &[0; SECTOR])
            .with(SECOND, &content);
        let raw = Disc(in_raw_sectors(&disc.0, 2_352, 16));

        assert!(is_a_part(&names_nothing(&disc), &content), "{of_each}");
        assert!(is_a_part(&names_nothing(&raw), &content), "raw {of_each}");
    }
}

#[test]
fn what_volumes_in_sectors_of_two_lengths_share_out_is_named() {
    for of_each in [72, 60, 36] {
        let content = text_of("kept", 20 * of_each)
            .chunks(of_each)
            .flat_map(|some| field(*b"zz", &some[4..]))
            .collect::<Vec<u8>>();
        let shared_out = |whose| {
            scanned(&shared_out_between_a_plain_and_a_raw_volume(
                &content, of_each, whose,
            ))
        };

        for of_one_volume in [shared_out(|_| 0), shared_out(|_| 1)] {
            assert!(is_a_part(&of_one_volume, &content), "{of_each}");
            assert_eq!(of_one_volume.left(), Vec::<String>::new(), "{of_each}");
        }
        assert_eq!(
            shared_out(|nth| nth % 2).left(),
            [NOT_ACCOUNTED_FOR],
            "{of_each}"
        );
    }
}

#[test]
fn times_that_cannot_be_are_scanned_and_times_that_can_are_no_content() {
    let of = |time: &[u8]| field(*b"TF", &[&[0x0e][..], &time.repeat(3)].concat()).repeat(5);
    let without = names_nothing(&with_only_the_first_file()).handed_on.len();
    let impossible = of(b"payload");

    let found = names_nothing(&with_fields_elsewhere(&impossible));
    assert!(is_a_part(&found, &impossible));

    let sound = names_nothing(&with_fields_elsewhere(&of(&[126, 12, 23, 22, 14, 57, 0])));
    assert_eq!(sound.handed_on.len(), without);
}

#[test]
fn what_a_volume_descriptor_holds_in_no_field_debar_uses_is_scanned_by_itself() {
    let content = text_of("kept", 512);
    let put_in = |mut descriptor: Vec<u8>, at: usize| {
        descriptor[at..at + content.len()].copy_from_slice(&content);
        descriptor
    };
    let primary = || descriptor(PRIMARY, b"", ROOT);
    for descriptors in [
        vec![put_in(primary(), 883), terminator()],
        vec![put_in(primary(), 190), terminator()],
        vec![put_in(primary(), 371), terminator()],
        vec![primary(), put_in(terminator(), 883)],
        vec![primary(), put_in(terminator(), 1_400)],
        vec![put_in(primary(), 1_536), terminator()],
        vec![
            primary(),
            put_in(a_boot_record_of_nothing(), 883),
            terminator(),
        ],
    ] {
        let disc = with_only_the_first_file().described_at(DESCRIPTORS, &descriptors);
        let found = names_nothing(&disc);
        assert!(found.handed_on.iter().any(|part| {
            part.contents
                .windows(content.len())
                .any(|bytes| bytes == content)
        }));
    }
}

#[test]
fn content_behind_a_descriptors_fields_changes_no_part_scanned_without_it() {
    let with_a_tail = |tail: &[u8]| {
        let mut last = terminator();
        last[883..1_395].copy_from_slice(&text_of("kept", 512));
        last[1_400..1_400 + tail.len()].copy_from_slice(tail);
        let descriptors = [descriptor(PRIMARY, b"", ROOT), last];
        names_nothing(&with_only_the_first_file().described_at(DESCRIPTORS, &descriptors)).handed_on
    };

    let without = with_a_tail(b"");
    let behind = with_a_tail(&text_of("behind", 600));

    assert!(without.iter().all(|part| behind.contains(part)));
    assert_eq!(behind.len(), without.len() + 1);
}

#[test]
fn a_few_bytes_a_writer_left_behind_a_descriptors_fields_are_no_content() {
    let mut last = terminator();
    last[1_500..1_560].copy_from_slice(&text_of("kept", 60));

    let disc = with_only_the_first_file()
        .described_at(DESCRIPTORS, &[descriptor(PRIMARY, b"", ROOT), last]);

    names_nothing(&disc);
}

#[test]
fn a_name_and_a_short_field_are_no_content() {
    let fields = [
        field(*b"NM", &[b'n'; 200]),
        field(*b"SL", &[b's'; 200]),
        field(*b"AL", &[b'a'; 60]),
        field(*b"AL", &[0; 200]),
    ]
    .concat();
    let without = names_nothing(&with_only_the_first_file()).handed_on.len();

    let found = names_nothing(&with_fields_elsewhere(&fields));

    assert_eq!(found.handed_on.len(), without);
}

#[test]
fn a_field_many_records_go_on_to_is_scanned_once() {
    let content = text_of("kept", 100);
    let kept = field(*b"AL", &content);
    let going_on = going_on_at(SECOND, 0, kept.len());
    let disc = Disc::of(&[
        with_system_use(first(), &going_on),
        with_system_use(file("OTHER.TXT;1", FIRST, 100), &going_on),
    ])
    .with(SECOND, &[0; SECTOR])
    .with(SECOND, &kept);

    let found = names_nothing(&disc);

    let parts = found.handed_on.iter();
    assert_eq!(parts.filter(|part| part.contents == content).count(), 1);
}

fn tag(kind: &str, at: usize, next: usize) -> Vec<u8> {
    format!(
        "libisofs_{kind}checksum_tag_v1 pos={at} range_start=0 range_size={at} next={next} md5=0"
    )
    .into_bytes()
}

fn with_checksums(checksums_from: usize) -> Disc {
    let (after_the_descriptors, after_the_trees, last) = (DESCRIPTORS + 2, INNER, 60);
    with_only_the_first_file()
        .with(
            after_the_descriptors,
            &tag("sb_", after_the_descriptors, after_the_trees),
        )
        .with(after_the_trees, &tag("tree_", after_the_trees, last))
        .with(
            checksums_from,
            &text_of("checksums", (last - checksums_from) * SECTOR),
        )
        .with(last, &tag("", last, 0))
}

#[test]
fn the_checksums_a_writer_leaves_are_scanned_beside_the_files() {
    let near = Disc::of(&[file("LAST.TXT;1", 58, 2 * SECTOR - 1)])
        .with(FIRST, &[0; SECTOR])
        .with(SECOND, &[0; SECTOR])
        .with(58, &text_of("last", SECTOR));
    let tags = with_checksums(59);
    let mut disc = near;
    for sector in [DESCRIPTORS + 2, INNER, 60] {
        disc = disc.with(sector, &tags.0[sector * SECTOR..][..SECTOR]);
    }
    let mut one_file_before = disc.0.clone();
    one_file_before[ROOT * SECTOR..][..SECTOR].fill(0);
    let root = listing(ROOT, &[file("LAST.TXT;1", 58, 60)]);
    let disc = Disc(one_file_before)
        .with(ROOT, &root)
        .with(59, &text_of("checksums", SECTOR));

    let found = names_nothing(&disc);
    let checksums = text_of("checksums", SECTOR);
    assert!(
        found
            .handed_on
            .iter()
            .any(|part| part.contents == checksums)
    );

    let more_than_the_files_need = with_checksums(50);
    assert_eq!(
        scanned(&more_than_the_files_need.0).left(),
        [NOT_ACCOUNTED_FOR]
    );
    let elsewhere = with_only_the_first_file().with(DESCRIPTORS + 2, &tag("sb_", 99, 0));
    assert_eq!(scanned(&elsewhere.0).left(), [NOT_ACCOUNTED_FOR]);
}

#[test]
fn the_second_copy_of_a_partition_table_is_scanned_beside_the_files() {
    let sectors = 64 * SECTOR / PARTITION_SECTOR;
    let entries_at = sectors - 33;
    let mut header = [0; PARTITION_SECTOR];
    header[..8].copy_from_slice(b"EFI PART");
    header[24..28].copy_from_slice(&low(sectors - 1));
    header[72..76].copy_from_slice(&low(entries_at));
    header[80..84].copy_from_slice(&low(128));
    header[84..88].copy_from_slice(&low(128));
    let mut disc = with_only_the_first_file();
    let end = disc.0.len();
    disc.0[end - PARTITION_SECTOR..].copy_from_slice(&header);
    let entry = text_of("a partition", 128);
    disc.0[entries_at * PARTITION_SECTOR..][..128].copy_from_slice(&entry);

    let found = names_nothing(&disc);

    assert!(
        found
            .handed_on
            .iter()
            .any(|part| part.contents.starts_with(&entry))
    );
    disc.0[end - PARTITION_SECTOR + 24] ^= 1;
    assert_eq!(scanned(&disc.0).left(), [NOT_ACCOUNTED_FOR]);
}

#[test]
fn only_what_a_volume_inside_other_bytes_holds_is_judged() {
    let blocks = 50;
    let mut primary = descriptor(PRIMARY, b"", ROOT);
    primary[VOLUME_BLOCKS_AT..VOLUME_BLOCKS_AT + 8].copy_from_slice(&twice(blocks));
    let volume = with_only_the_first_file().described_at(DESCRIPTORS, &[primary, terminator()]);
    let other_bytes: Vec<u8> = (0..=u8::MAX).cycle().take(70_000).collect();
    let inside = |volume: &Disc| Disc([&other_bytes[..], &volume.0, &other_bytes].concat());

    assert!(holds(&names_nothing(&inside(&volume)), "first"));

    let unlisted = inside(&volume.with(BOOT, &text("second")));
    is_named(&unlisted, "inside other bytes");
}

#[test]
fn what_lies_between_raw_sectors_is_no_content_and_what_lies_in_them_is() {
    let listed = with_only_the_first_file();
    let unlisted = Disc::of(&[first()]);
    for (sector_bytes, header) in [(2_352, 16), (2_352, 24), (2_336, 8), (2_448, 16)] {
        let raw = |disc: &Disc| Disc(in_raw_sectors(&disc.0, sector_bytes, header));
        names_nothing(&raw(&listed));
        is_named(&raw(&unlisted), "in raw sectors");
    }
}

#[test]
fn old_bytes_behind_a_files_end_in_its_block_are_scanned_and_in_the_next_are_named() {
    let old = text_of("old", SECTOR - 60);
    let mut disc = with_only_the_first_file();
    disc.0[FIRST * SECTOR + 60..][..SECTOR - 60].copy_from_slice(&old);
    assert!(is_a_part(&names_nothing(&disc), &old));
    is_named(&disc.with(FIRST + 1, &old), "in the next block");
}
