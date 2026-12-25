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

use debar_formats::{ISO_9660_IMAGES, UDF_IMAGES};
use debar_image::FoundBy;
use iso_9660_image::{Contents, Fields, Node, iso_9660_image};
use optical_image_scans::{Forgetting, HandedOn, Scanned, scanned_by};
use udf_image::{
    DELETED, Extent, FIRST_FILE_SECTOR, Form, HIDDEN, PartitionKind, UdfFile, UdfNode, Volume,
    udf_image, udf_volume_put_on,
};

const BYTES_CHANGED_BESIDE_WHAT_IS_STORED: usize = 40;
const SECTOR_BYTES: usize = 2048;
const SMALL_SECTOR_BYTES: usize = 512;
const EVERY_PARTITION: [PartitionKind; 5] = [
    PartitionKind::Physical,
    PartitionKind::Spared,
    PartitionKind::Virtual,
    PartitionKind::VirtualByTheFirstRevision,
    PartitionKind::Metadata,
];

fn scanned(disc: &[u8]) -> Scanned {
    scanned_by(&UDF_IMAGES, disc)
}

fn text(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(length)
        .collect()
}

fn file(name: &str, length: usize) -> UdfNode {
    UdfNode::file(name, &text(name, length))
}

fn sorted(found: Vec<&[u8]>) -> Vec<Vec<u8>> {
    let mut found: Vec<_> = found.into_iter().map(<[u8]>::to_vec).collect();
    found.sort();
    found
}

fn everything(found: &Scanned) -> Vec<Vec<u8>> {
    sorted(
        found
            .handed_on
            .iter()
            .map(|part| part.contents.as_slice())
            .collect(),
    )
}

fn texts(files: &[(&str, usize)]) -> Vec<Vec<u8>> {
    let mut texts: Vec<_> = files
        .iter()
        .map(|(name, length)| text(name, *length))
        .collect();
    texts.sort();
    texts
}

const FILES_OF_THE_TREE: [(&str, usize); 4] = [
    ("one", 100),
    ("two", 5_000),
    ("three", 2_048),
    ("four", 3_000),
];

fn tree() -> Vec<UdfNode> {
    vec![
        file("one", 100),
        UdfNode::directory(
            "inner",
            vec![
                file("two", 5_000),
                UdfNode::directory("deeper", vec![file("three", 2_048)]),
            ],
        ),
        file("four", 3_000),
    ]
}

#[test]
fn the_files_in_one_directory_are_handed_on_in_the_order_of_their_entries() {
    let disc = udf_image(
        Volume::default(),
        &[file("one", 100), file("two", 5_000), file("three", 2_048)],
    );

    let found = scanned(&disc);

    assert_eq!(
        found.found_by(FoundBy::TheReference),
        [text("one", 100), text("two", 5_000), text("three", 2_048)]
    );
    assert_eq!(found.found_by(FoundBy::DebarAlone), Vec::<&[u8]>::new());
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn every_file_of_the_tree_is_handed_on_once_from_every_kind_of_partition() {
    for partition in EVERY_PARTITION {
        for sector_bytes in [512, 1024, 2048, 4096, 8192, 32_768] {
            for (extended_entries, embedded_directories) in
                [(false, false), (true, false), (false, true)]
            {
                let volume = Volume {
                    sector_bytes,
                    partition,
                    extended_entries,
                    embedded_directories,
                    ..Volume::default()
                };
                let found = scanned(&udf_image(volume, &tree()));
                let handed_on = everything(&found);
                for file in texts(&FILES_OF_THE_TREE) {
                    let times = handed_on.iter().filter(|part| **part == file).count();
                    assert_eq!(times, 1, "{volume:?}");
                }
                assert_eq!(found.left(), Vec::<String>::new(), "{volume:?}");
            }
        }
    }
}

#[test]
fn a_file_is_handed_on_whole_however_its_content_is_stored() {
    let contents = text("stored", 9_000);
    let mut with_a_hole = contents.clone();
    with_a_hole[2_048..6_144].fill(0);
    let embedded = text("stored", 900);
    for (extents, form, contents) in [
        (vec![Extent::Recorded(9_000)], Form::Short, &contents),
        (vec![Extent::Recorded(9_000)], Form::Long, &contents),
        (vec![Extent::Recorded(9_000)], Form::Extended, &contents),
        (vec![Extent::Recorded(900)], Form::Embedded, &embedded),
        (
            vec![Extent::Recorded(4_096), Extent::Recorded(4_904)],
            Form::Long,
            &contents,
        ),
        (
            vec![
                Extent::Recorded(2_048),
                Extent::Hole(4_096),
                Extent::Recorded(2_856),
            ],
            Form::Short,
            &with_a_hole,
        ),
        (
            vec![
                Extent::Recorded(2_048),
                Extent::GoesOnInAnotherBlock,
                Extent::Recorded(2_048),
                Extent::GoesOnInAnotherBlock,
                Extent::Recorded(4_904),
            ],
            Form::Extended,
            &contents,
        ),
    ] {
        for partition in EVERY_PARTITION {
            let stored = UdfNode::File(UdfFile {
                form,
                extents: extents.clone(),
                ..UdfFile::new("stored", contents)
            });
            let volume = Volume {
                partition,
                ..Volume::default()
            };
            let found = scanned(&udf_image(volume, &[stored, file("after", 50)]));
            let whole = everything(&found);
            assert!(whole.contains(contents), "{partition:?} {form:?}");
            assert!(whole.contains(&text("after", 50)), "{partition:?} {form:?}");
            assert_eq!(found.left(), Vec::<String>::new(), "{partition:?} {form:?}");
        }
    }
}

#[test]
fn hidden_and_deleted_files_and_streams_are_handed_on() {
    let marked = |name: &str, characteristics| {
        UdfNode::File(UdfFile {
            characteristics,
            ..UdfFile::new(name, &text(name, 300))
        })
    };
    let with_streams = UdfNode::File(UdfFile {
        streams: vec![
            UdfFile::new("first stream", &text("first stream", 300)),
            UdfFile::new("second stream", &text("second stream", 300)),
        ],
        ..UdfFile::new("beside streams", &text("beside streams", 300))
    });

    let found = scanned(&udf_image(
        Volume::default(),
        &[
            marked("deleted", DELETED),
            marked("hidden", HIDDEN),
            with_streams,
        ],
    ));

    assert_eq!(
        everything(&found),
        texts(&[
            ("deleted", 300),
            ("hidden", 300),
            ("beside streams", 300),
            ("first stream", 300),
            ("second stream", 300),
        ])
    );
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn an_image_cut_short_hands_on_what_is_left_and_says_so() {
    let volume = Volume {
        reserve_sequence: false,
        ..Volume::default()
    };
    let disc = udf_image(volume, &[file("one", 100), file("two", 3_000)]);

    let found = scanned(&disc[..disc.len() - 2_048 - 1_500]);

    assert_eq!(found.found_by(FoundBy::TheReference), [text("one", 100)]);
    assert_eq!(
        found.found_by(FoundBy::DebarAlone),
        [&text("two", 3_000)[..548]]
    );
    assert_eq!(found.left(), ["DamagedStructure"]);
}

#[test]
fn an_image_that_ends_before_its_volume_is_described_is_not_wholly_scanned() {
    let disc = udf_image(Volume::default(), &tree());

    for kept in [100, 257, 260] {
        let found = scanned(&disc[..kept * SECTOR_BYTES]);
        assert_eq!(found.handed_on.len(), 0, "{kept}");
        assert_eq!(found.left()[0], "DamagedStructure", "{kept}");
    }
}

#[test]
fn bytes_that_only_hold_the_mark_are_nothing_left_out() {
    let mut other = vec![0x90; 600_000];
    for at in [0, 20_000, 32_768, 50_000] {
        other[at..at + 7].copy_from_slice(b"\0BEA01\x01");
    }

    let found = scanned(&other);

    assert_eq!(found.handed_on.len(), 0);
    assert_eq!(found.left(), Vec::<String>::new());
}

fn iso_9660_and_udf(only_in_the_first: Option<&str>) -> Vec<u8> {
    let sector = u32::try_from(FIRST_FILE_SECTOR).unwrap();
    let both = Fields {
        placed: Some((sector, 100)),
        ..Fields::default()
    };
    let mut primary = vec![Node::file_with("ONE", &[], both)];
    primary.extend(only_in_the_first.map(|name| Node::file(name, &text(name, 500))));
    let iso = iso_9660_image(&Contents {
        primary,
        sectors_after_the_descriptors: 3,
        ..Contents::default()
    });
    udf_volume_put_on(
        &iso,
        Volume::default(),
        18 * SECTOR_BYTES,
        &[file("one", 100), file("two", 5_000)],
    )
}

#[test]
fn a_file_an_iso_9660_volume_and_a_udf_one_both_list_is_handed_on_once() {
    let found = scanned_by(
        &ISO_9660_IMAGES,
        &iso_9660_and_udf(Some("ONLY IN THE FIRST")),
    );

    assert_eq!(
        found.found_by(FoundBy::TheReference),
        [text("one", 100), text("ONLY IN THE FIRST", 500)]
    );
    assert_eq!(found.found_by(FoundBy::DebarAlone), [text("two", 5_000)]);
    assert_eq!(found.left(), Vec::<String>::new());
}

fn damage_to_one_byte_loses_no_file_silently(partition: PartitionKind, change: fn(u8) -> u8) {
    let names = ["first", "second", "third", "fourth", "fifth"];
    let length_of = |name| {
        if name == "third" {
            SMALL_SECTOR_BYTES + 30
        } else {
            60
        }
    };
    let planted = names.map(|name| text(name, length_of(name)));
    let nodes = [
        file("first", 60),
        UdfNode::directory("inner", vec![file("second", 60)]),
        UdfNode::File(UdfFile {
            form: Form::Long,
            extents: vec![
                Extent::Recorded(SMALL_SECTOR_BYTES),
                Extent::GoesOnInAnotherBlock,
                Extent::Recorded(30),
            ],
            ..UdfFile::new("third", &planted[2])
        }),
        UdfNode::File(UdfFile {
            form: Form::Embedded,
            characteristics: DELETED,
            ..UdfFile::new("fourth", &planted[3])
        }),
        UdfNode::File(UdfFile {
            streams: vec![UdfFile::new("fifth", &planted[4])],
            ..UdfFile::new("one", &text("one", 60))
        }),
    ];
    let mut silent = Vec::new();
    let disc = udf_image(
        Volume {
            partition,
            sector_bytes: SMALL_SECTOR_BYTES,
            reserve_sequence: false,
            ..Volume::default()
        },
        &nodes,
    );
    let whole = scanned(&disc);
    assert_eq!(whole.left(), Vec::<String>::new());
    let holds_all = |found: &Scanned| {
        let whole = everything(found);
        planted.iter().all(|file| whole.contains(file))
    };
    assert!(holds_all(&whole), "{partition:?}");
    let is_stored = |at: usize| {
        disc[at.saturating_sub(BYTES_CHANGED_BESIDE_WHAT_IS_STORED)
            ..disc.len().min(at + BYTES_CHANGED_BESIDE_WHAT_IS_STORED)]
            .iter()
            .any(|byte| *byte != 0)
    };
    let one = text("one", 60);
    let stored_pieces: Vec<_> = planted
        .iter()
        .chain([&one])
        .flat_map(|file| file.chunks(SMALL_SECTOR_BYTES))
        .flat_map(|piece| {
            (0..=disc.len() - piece.len())
                .filter(|at| disc[*at..].starts_with(piece))
                .map(|at| at..at + piece.len())
        })
        .collect();
    let lies_in_a_file = |at: usize| stored_pieces.iter().any(|piece| piece.contains(&at));
    let mark = 32_768..32_775;
    let mut damaged = disc.clone();
    for at in 32_768..disc.len() {
        if mark.contains(&at) || !is_stored(at) || lies_in_a_file(at) {
            continue;
        }
        damaged[at] = change(disc[at]);
        if damaged[at] != disc[at] {
            let found = scanned(&damaged);
            if !holds_all(&found) && found.left().is_empty() {
                silent.push((at / SMALL_SECTOR_BYTES, at % SMALL_SECTOR_BYTES));
            }
        }
        damaged[at] = disc[at];
    }
    assert_eq!(silent, []);
}

#[test]
fn a_byte_with_its_lowest_bit_changed_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(PartitionKind::Physical, |byte| byte ^ 1);
}

#[test]
fn a_byte_with_its_highest_bit_changed_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(PartitionKind::Physical, |byte| byte ^ 0x80);
}

#[test]
fn a_byte_set_to_zero_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(PartitionKind::Physical, |_| 0);
}

#[test]
fn a_byte_with_every_bit_set_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(PartitionKind::Physical, |_| 0xff);
}

#[test]
fn a_byte_changed_beside_spared_packets_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(PartitionKind::Spared, |byte| byte ^ 1);
}

#[test]
fn a_byte_changed_beside_a_virtual_partition_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(PartitionKind::Virtual, |byte| byte ^ 1);
}

#[test]
fn a_byte_changed_beside_a_metadata_partition_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(PartitionKind::Metadata, |byte| byte ^ 1);
}

#[test]
fn a_file_a_module_forgets_is_named_whichever_it_is() {
    for partition in EVERY_PARTITION {
        let disc = udf_image(
            Volume {
                partition,
                ..Volume::default()
            },
            &tree(),
        );
        let whole = scanned(&disc);
        let is_a_file = |part: &HandedOn| texts(&FILES_OF_THE_TREE).contains(&part.contents);
        let files_in = |found: &Scanned| {
            found
                .handed_on
                .iter()
                .filter(|part| is_a_file(part))
                .count()
        };
        let every_part = whole.handed_on.len() + whole.texts_of_volume_descriptors.len();
        let mut files_forgotten = 0;
        for the_part in 0..every_part {
            let forgetting = Forgetting {
                module: &UDF_IMAGES,
                the_part,
            };
            let found = scanned_by(&forgetting, &disc);
            if files_in(&found) == files_in(&whole) {
                continue;
            }
            files_forgotten += 1;
            assert_eq!(files_in(&found), files_in(&whole) - 1);
            assert_eq!(
                found.left(),
                ["Content(\"bytes-in-use\") NotAccountedFor"],
                "{partition:?} {the_part}"
            );
        }
        assert_eq!(files_forgotten, files_in(&whole), "{partition:?}");
    }
}
