#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "modules/iso_9660_scans.rs"]
#[allow(dead_code)]
mod iso_9660_scans;

use debar_formats::{
    AccountsForItself, FormatModule, ISO_9660_IMAGES, ModuleContext, ModuleError, ModuleOutput,
    Object, PartSource, Stage,
};
use debar_image::{FoundBy, ObjectKind};
use iso_9660_image::{
    Contents, FIRST_DESCRIPTOR_AT, Fields, GOES_ON, Node, SECTOR_BYTES, in_raw_sectors,
    iso_9660_image,
};
use iso_9660_scans::{Scanned, scanned_by};

const BYTES_CHANGED_BESIDE_WHAT_IS_STORED: usize = 40;

fn scanned(disc: &[u8]) -> Scanned {
    scanned_by(&ISO_9660_IMAGES, disc)
}

fn text(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("line {line} of {name}\n").into_bytes())
        .take(length)
        .collect()
}

fn file(name: &str, length: usize) -> Node {
    Node::file(name, &text(name, length))
}

fn two_trees() -> Contents {
    Contents {
        primary: vec![
            file("ONE.TXT;1", 100),
            Node::directory(
                "INNER",
                vec![
                    file("TWO.TXT;1", 5_000),
                    Node::directory("DEEPER", vec![file("THREE.TXT;1", 2_048)]),
                ],
            ),
            file("FOUR.TXT;1", 3_000),
        ],
        joliet: vec![
            Node::file("one with a longer name.txt", &text("ONE.TXT;1", 100)),
            file("only here.txt", 700),
        ],
        boot_image: None,
    }
}

fn every_file_of_the_two_trees() -> Vec<Vec<u8>> {
    [
        ("ONE.TXT;1", 100),
        ("TWO.TXT;1", 5_000),
        ("THREE.TXT;1", 2_048),
        ("FOUR.TXT;1", 3_000),
        ("only here.txt", 700),
    ]
    .map(|(name, length)| text(name, length))
    .to_vec()
}

#[test]
fn every_file_either_tree_lists_is_handed_on_once_in_the_order_of_the_trees() {
    let found = scanned(&iso_9660_image(&two_trees()));

    assert_eq!(
        found.found_by(FoundBy::TheReference),
        every_file_of_the_two_trees()
    );
    assert_eq!(found.found_by(FoundBy::DebarAlone), Vec::<&[u8]>::new());
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn an_image_behind_other_bytes_or_in_raw_sectors_is_read_alike() {
    let disc = iso_9660_image(&two_trees());
    let behind = [vec![0; 4_321], disc.clone()].concat();

    for (named, disc) in [
        ("behind other bytes", behind),
        ("raw, mode 1", in_raw_sectors(&disc, 2_352, 16)),
        ("raw, mode 2", in_raw_sectors(&disc, 2_352, 24)),
        ("raw, with subchannels", in_raw_sectors(&disc, 2_448, 16)),
        (
            "raw, without a sync pattern",
            in_raw_sectors(&disc, 2_336, 8),
        ),
    ] {
        let found = scanned(&disc);
        assert_eq!(
            found.found_by(FoundBy::TheReference),
            every_file_of_the_two_trees(),
            "{named}"
        );
        assert_eq!(found.left(), Vec::<String>::new(), "{named}");
    }
}

#[test]
fn a_file_of_several_extents_is_handed_on_whole_beside_its_extents() {
    let (first, second) = (text("first", 4_096), text("second", 3_000));
    let goes_on = Fields {
        flags: GOES_ON,
        ..Fields::default()
    };
    let disc = iso_9660_image(&Contents {
        primary: vec![
            Node::file_with("LARGE", &first, goes_on),
            file("BETWEEN", 10),
            Node::file_with("LARGE", &second, Fields::default()),
        ],
        ..Contents::default()
    });
    let apart = scanned(&disc);
    assert_eq!(apart.found_by(FoundBy::DebarAlone).len(), 1);

    let disc = iso_9660_image(&Contents {
        primary: vec![
            Node::directory("APART", vec![file("BETWEEN", 10)]),
            Node::file_with("LARGE", &text("other", 2_048), goes_on),
            Node::file_with("LARGE", &first, goes_on),
            Node::file_with("LARGE", &second, Fields::default()),
        ],
        ..Contents::default()
    });
    let found = scanned(&disc);
    assert_eq!(
        found.found_by(FoundBy::DebarAlone),
        [[text("other", 2_048), first, second].concat()]
    );
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn files_of_several_extents_that_differ_only_in_the_middle_are_each_handed_on() {
    let named = ["first", "one middle", "other middle", "last"];
    let parts = named.map(|name| text(name, SECTOR_BYTES));
    let mut primary = vec![Node::directory(
        "PARTS",
        named
            .iter()
            .zip(&parts)
            .map(|(name, part)| Node::file(name, part))
            .collect(),
    )];
    let disc = |primary: &[Node]| {
        iso_9660_image(&Contents {
            primary: primary.to_vec(),
            ..Contents::default()
        })
    };
    let file_of = |name: &str, disc: &[u8], extents: [&Vec<u8>; 3]| {
        extents
            .iter()
            .enumerate()
            .map(|(nth, extent)| {
                let at = disc
                    .windows(SECTOR_BYTES)
                    .position(|window| window == extent.as_slice())
                    .unwrap();
                let fields = Fields {
                    flags: if nth == 2 { 0 } else { GOES_ON },
                    placed: Some((
                        u32::try_from(at / SECTOR_BYTES).unwrap(),
                        u32::try_from(SECTOR_BYTES).unwrap(),
                    )),
                    ..Fields::default()
                };
                Node::file_with(name, b"", fields)
            })
            .collect::<Vec<_>>()
    };
    let [first, one_middle, other_middle, last] = &parts;
    let laid_out = disc(&primary);
    primary.extend(file_of("ONE", &laid_out, [first, one_middle, last]));
    primary.extend(file_of("TWO", &laid_out, [first, other_middle, last]));

    let found = scanned(&disc(&primary));

    let whole = found.found_by(FoundBy::DebarAlone);
    for middle in [one_middle, other_middle] {
        let file = [first.as_slice(), middle, last].concat();
        assert!(whole.contains(&file.as_slice()), "a file was left out");
    }
}

#[test]
fn a_boot_image_no_directory_lists_is_handed_on() {
    let boot = text("the boot image", 2_048);
    let disc = iso_9660_image(&Contents {
        boot_image: Some(boot.clone()),
        ..two_trees()
    });

    let found = scanned(&disc);

    assert_eq!(found.found_by(FoundBy::DebarAlone).len(), 1);
    assert!(found.found_by(FoundBy::DebarAlone)[0].starts_with(&boot));
    assert_eq!(found.left(), Vec::<String>::new());
}

#[test]
fn an_image_cut_short_hands_on_what_is_left_and_says_so() {
    let disc = iso_9660_image(&Contents {
        primary: vec![file("ONE.TXT;1", 100), file("TWO.TXT;1", 3_000)],
        ..Contents::default()
    });
    let kept = disc.len() - SECTOR_BYTES - 1_500;

    let found = scanned(&disc[..kept]);

    assert_eq!(
        found.found_by(FoundBy::TheReference),
        [text("ONE.TXT;1", 100)]
    );
    assert_eq!(
        found.found_by(FoundBy::DebarAlone),
        [&text("TWO.TXT;1", 3_000)[..548]]
    );
    assert_eq!(found.left(), ["DamagedStructure"]);
}

#[test]
fn an_image_without_its_directories_is_not_wholly_scanned() {
    let disc = iso_9660_image(&two_trees());

    let found = scanned(&disc[..FIRST_DESCRIPTOR_AT + 3 * SECTOR_BYTES]);

    assert_eq!(found.handed_on.len(), 0);
    assert_eq!(found.left(), ["DamagedStructure"]);
}

#[test]
fn bytes_that_only_hold_the_mark_are_nothing_left_out() {
    let mut other = vec![0x90; 50_000];
    other[40_000..40_006].copy_from_slice(b"\x01CD001");
    other[42_048..42_054].copy_from_slice(b"\xffCD001");

    let found = scanned(&other);

    assert_eq!(found.handed_on.len(), 0);
    assert_eq!(found.left(), Vec::<String>::new());
}

fn damage_to_one_byte_loses_no_file_silently(change: fn(u8) -> u8) {
    let disc = iso_9660_image(&Contents {
        primary: vec![
            file("ONE.TXT;1", 60),
            Node::directory("INNER", vec![file("TWO.TXT;1", 60), file("SIX.TXT;1", 60)]),
            file("TEN.TXT;1", 60),
        ],
        joliet: vec![file("only here", 60)],
        boot_image: Some(text("boot", 60)),
    });
    let whole = scanned(&disc);
    let planted: Vec<Vec<u8>> = [
        "ONE.TXT;1",
        "TWO.TXT;1",
        "SIX.TXT;1",
        "TEN.TXT;1",
        "only here",
    ]
    .map(|name| text(name, 60))
    .to_vec();
    assert_eq!(whole.handed_on.len(), planted.len() + 1);
    assert_eq!(whole.left(), Vec::<String>::new());
    let first_file = disc
        .windows(planted[0].len())
        .position(|bytes| bytes == planted[0])
        .unwrap();
    let marks = [0, 1].map(|descriptor| {
        let at = FIRST_DESCRIPTOR_AT + descriptor * SECTOR_BYTES;
        at..at + 6
    });

    let near_something_stored = |at: usize| {
        disc[at.saturating_sub(BYTES_CHANGED_BESIDE_WHAT_IS_STORED)
            ..disc.len().min(at + BYTES_CHANGED_BESIDE_WHAT_IS_STORED)]
            .iter()
            .any(|byte| *byte != 0)
    };
    let changed_at: Vec<usize> = (FIRST_DESCRIPTOR_AT..first_file)
        .filter(|at| !marks.iter().any(|mark| mark.contains(at)) && near_something_stored(*at))
        .collect();
    let mut damaged = disc.clone();
    let mut silent = Vec::new();
    for at in &changed_at {
        damaged[*at] = change(disc[*at]);
        let found = scanned(&damaged);
        let is_missing = planted.iter().any(|file| {
            !found
                .handed_on
                .iter()
                .any(|part| part.contents.starts_with(file))
        });
        if is_missing && found.left().is_empty() {
            silent.push((at / SECTOR_BYTES, at % SECTOR_BYTES, damaged[*at]));
        }
        damaged[*at] = disc[*at];
    }
    assert_eq!(silent, []);
}

#[test]
fn a_byte_with_its_lowest_bit_changed_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(|byte| byte ^ 1);
}

#[test]
fn a_byte_with_its_highest_bit_changed_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(|byte| byte ^ 0x80);
}

#[test]
fn a_byte_set_to_zero_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(|_| 0);
}

#[test]
fn a_byte_with_every_bit_set_loses_no_file_silently() {
    damage_to_one_byte_loses_no_file_silently(|_| 0xff);
}

struct Forgetting {
    the_part: usize,
}

struct Forgotten<'o> {
    parts: Box<dyn PartSource<'o> + 'o>,
    left_until_the_part: Option<usize>,
}

impl FormatModule for Forgetting {
    fn kinds(&self) -> &[ObjectKind] {
        ISO_9660_IMAGES.kinds()
    }

    fn stage(&self) -> Stage {
        ISO_9660_IMAGES.stage()
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        ISO_9660_IMAGES.accounts_for_itself()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Forgotten {
            parts: ISO_9660_IMAGES.open(object, context)?,
            left_until_the_part: Some(self.the_part),
        }))
    }
}

impl<'o> PartSource<'o> for Forgotten<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = self.parts.next(context)?;
            match output {
                Some(ModuleOutput::Settling { owed, .. })
                    if self.left_until_the_part == Some(0) =>
                {
                    self.left_until_the_part = None;
                    owed.settled_by_the_scan();
                }
                output => {
                    if output.as_ref().is_some_and(ModuleOutput::hands_a_part_on) {
                        self.left_until_the_part = self
                            .left_until_the_part
                            .map(|parts| parts.saturating_sub(1));
                    }
                    return Ok(output);
                }
            }
        }
    }
}

#[test]
fn a_file_a_module_forgets_is_named_whichever_it_is() {
    let disc = iso_9660_image(&Contents {
        boot_image: Some(text("boot", 2_048)),
        ..two_trees()
    });
    for disc in [disc.clone(), in_raw_sectors(&disc, 2_352, 16)] {
        let whole = scanned(&disc);
        assert_eq!(whole.handed_on.len(), 6);
        assert_eq!(whole.left(), Vec::<String>::new());

        for the_part in 0..whole.handed_on.len() {
            let found = scanned_by(&Forgetting { the_part }, &disc);
            assert_eq!(found.handed_on.len(), 5, "{the_part}");
            assert_eq!(
                found.left(),
                ["Content(\"bytes-in-use\") NotAccountedFor"],
                "{the_part}"
            );
        }
    }
}
