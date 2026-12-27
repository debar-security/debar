#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::Write as _;

use debar_formats::{BoundedMemory, ExecutableIcons, executable_icons};
use debar_matching::{MeasuredIcon, MeasuredPoint, WorkMeter};
use debar_platform::input::InputError;

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

const RESOURCES_ADDRESS: u32 = 0x2000;
const RESOURCES_AT: usize = 0x400;
const SUBDIRECTORY: u32 = 0x8000_0000;
const ICON_TYPE: u32 = 3;
const ICON_GROUP_TYPE: u32 = 14;
const ENGLISH: u32 = 0x409;
const SECOND_LANGUAGE: u32 = 0x407;
const LIBRARY_FLAG: u16 = 0x2000;
const DEFAULT_ICON_GROUP_ENTRIES: u64 = 100;
const RED_SQUARE_SIGNATURE: &str = "10fe80404fe80804fe80408000000000004000000800ff0000ff0400ff0800ff0000ff0400ff08008c03098c09098c030303060608000013000b64000019";
const BLACK_RING_SIGNATURE: &str = "20066150d0610315061151503a150d03a031503a1515ff0a0abf0000af00170f04040f14040f0414670b03670b1566030d010c0c3700003a080000000000";

enum Entry {
    Directory(u32, Directory),
    Data(u32, Vec<u8>),
    Raw(u32, u32),
}

#[derive(Default)]
struct Directory {
    named: usize,
    ids: Vec<Entry>,
}

impl Directory {
    fn of(ids: Vec<Entry>) -> Self {
        Self { named: 0, ids }
    }

    fn with_named_first(named: usize, entries: Vec<Entry>) -> Self {
        Self {
            named,
            ids: entries,
        }
    }

    fn lay_out(&self, bytes: &mut Vec<u8>) -> Outcome<u32> {
        let at = bytes.len();
        bytes.resize(at.saturating_add(16), 0);
        put(
            bytes,
            at.saturating_add(12),
            &u16::try_from(self.named)?.to_le_bytes(),
        )?;
        put(
            bytes,
            at.saturating_add(14),
            &u16::try_from(self.ids.len().saturating_sub(self.named))?.to_le_bytes(),
        )?;
        let first_entry = bytes.len();
        bytes.resize(
            first_entry.saturating_add(self.ids.len().saturating_mul(8)),
            0,
        );
        for (index, entry) in self.ids.iter().enumerate() {
            let (name, offset) = match entry {
                Entry::Directory(name, directory) => {
                    (*name, SUBDIRECTORY | directory.lay_out(bytes)?)
                }
                Entry::Data(name, contents) => {
                    let data_entry = bytes.len();
                    bytes.resize(data_entry.saturating_add(16), 0);
                    let contents_at = bytes.len();
                    bytes.extend_from_slice(contents);
                    bytes.resize(bytes.len().next_multiple_of(4), 0);
                    let address = RESOURCES_ADDRESS.saturating_add(u32::try_from(contents_at)?);
                    put(bytes, data_entry, &address.to_le_bytes())?;
                    put(
                        bytes,
                        data_entry.saturating_add(4),
                        &u32::try_from(contents.len())?.to_le_bytes(),
                    )?;
                    (*name, u32::try_from(data_entry)?)
                }
                Entry::Raw(name, offset) => (*name, *offset),
            };
            let entry_at = first_entry.saturating_add(index.saturating_mul(8));
            put(bytes, entry_at, &name.to_le_bytes())?;
            put(bytes, entry_at.saturating_add(4), &offset.to_le_bytes())?;
        }
        Ok(u32::try_from(at)?)
    }
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) -> Outcome {
    bytes
        .get_mut(at..at.saturating_add(field.len()))
        .ok_or("a field lies past the end")?
        .copy_from_slice(field);
    Ok(())
}

fn program(root: &Directory, characteristics: u16) -> Outcome<Vec<u8>> {
    let mut resources = Vec::new();
    root.lay_out(&mut resources)?;
    let resources_length = u32::try_from(resources.len())?;
    let mut bytes = vec![0u8; RESOURCES_AT];
    put(&mut bytes, 0, b"MZ")?;
    put(&mut bytes, 0x3c, &0x80u32.to_le_bytes())?;
    put(&mut bytes, 0x80, b"PE\0\0")?;
    put(&mut bytes, 0x86, &2u16.to_le_bytes())?;
    put(&mut bytes, 0x94, &0xe0u16.to_le_bytes())?;
    put(&mut bytes, 0x96, &characteristics.to_le_bytes())?;
    put(&mut bytes, 0x98, &0x10bu16.to_le_bytes())?;
    put(&mut bytes, 0x98 + 16, &0x1000u32.to_le_bytes())?;
    put(&mut bytes, 0x98 + 32, &0x1000u32.to_le_bytes())?;
    put(&mut bytes, 0x98 + 36, &0x200u32.to_le_bytes())?;
    put(&mut bytes, 0x98 + 60, &0x200u32.to_le_bytes())?;
    put(&mut bytes, 0x98 + 92, &16u32.to_le_bytes())?;
    put(&mut bytes, 0x98 + 112, &RESOURCES_ADDRESS.to_le_bytes())?;
    put(&mut bytes, 0x98 + 116, &resources_length.to_le_bytes())?;
    for (index, (address, raw_pointer, raw_size)) in [
        (0x1000u32, 0x200u32, 0x200u32),
        (RESOURCES_ADDRESS, 0x400u32, resources_length),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x178usize.saturating_add(index.saturating_mul(40));
        put(&mut bytes, at.saturating_add(8), &raw_size.to_le_bytes())?;
        put(&mut bytes, at.saturating_add(12), &address.to_le_bytes())?;
        put(&mut bytes, at.saturating_add(16), &raw_size.to_le_bytes())?;
        put(
            &mut bytes,
            at.saturating_add(20),
            &raw_pointer.to_le_bytes(),
        )?;
    }
    bytes.extend_from_slice(&resources);
    Ok(bytes)
}

fn group(icon_ids: &[u16]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 1, 0];
    bytes.extend(u16::try_from(icon_ids.len()).unwrap_or(0).to_le_bytes());
    for id in icon_ids {
        bytes.extend([32, 32, 0, 0, 1, 0, 32, 0, 0, 0, 0, 0]);
        bytes.extend(id.to_le_bytes());
    }
    bytes
}

fn icons_program(groups: Vec<(u32, Vec<u16>)>, icons: Vec<(u16, Vec<u8>)>) -> Outcome<Vec<u8>> {
    program(&icons_tree(groups, icons), 0)
}

fn icons_tree(groups: Vec<(u32, Vec<u16>)>, icons: Vec<(u16, Vec<u8>)>) -> Directory {
    Directory::of(vec![
        Entry::Directory(
            ICON_TYPE,
            Directory::of(
                icons
                    .into_iter()
                    .map(|(id, bitmap)| {
                        Entry::Directory(
                            u32::from(id),
                            Directory::of(vec![Entry::Data(ENGLISH, bitmap)]),
                        )
                    })
                    .collect(),
            ),
        ),
        Entry::Directory(
            ICON_GROUP_TYPE,
            Directory::of(
                groups
                    .into_iter()
                    .map(|(name, ids)| {
                        Entry::Directory(
                            name,
                            Directory::of(vec![Entry::Data(ENGLISH, group(&ids))]),
                        )
                    })
                    .collect(),
            ),
        ),
    ])
}

struct Bitmap {
    width: u32,
    height: u32,
    depth: u16,
    palette: Vec<u32>,
    rows: Vec<Vec<u8>>,
}

impl Bitmap {
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(40u32.to_le_bytes());
        bytes.extend(self.width.to_le_bytes());
        bytes.extend(self.height.saturating_mul(2).to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        bytes.extend(self.depth.to_le_bytes());
        bytes.resize(40, 0);
        let mut palette = self.palette.clone();
        if self.depth <= 8 {
            palette.resize(1 << self.depth, 0);
        }
        for entry in &palette {
            bytes.extend(entry.to_le_bytes());
        }
        let row_bytes = usize::try_from(
            (self.width.saturating_mul(u32::from(self.depth)))
                .div_ceil(32)
                .saturating_mul(4),
        )
        .unwrap_or(0);
        for row in self.rows.iter().rev() {
            let mut padded = row.clone();
            padded.resize(row_bytes, 0);
            bytes.extend(padded);
        }
        let mask_row_bytes =
            usize::try_from(self.width.div_ceil(32).saturating_mul(4)).unwrap_or(0);
        bytes.resize(
            bytes.len().saturating_add(
                mask_row_bytes.saturating_mul(usize::try_from(self.height).unwrap_or(0)),
            ),
            0,
        );
        bytes
    }
}

fn red_square() -> Vec<u8> {
    let rows = (0..16)
        .map(|y| {
            (0..16u32)
                .flat_map(|x| {
                    if (4..=11).contains(&x) && (4..=11).contains(&y) {
                        [0, 0, 0xFF]
                    } else {
                        [0xFF, 0xFF, 0xFF]
                    }
                })
                .collect()
        })
        .collect();
    Bitmap {
        width: 16,
        height: 16,
        depth: 24,
        palette: Vec::new(),
        rows,
    }
    .bytes()
}

fn black_ring() -> Vec<u8> {
    let black = |x: u32, y: u32| {
        (4..=27).contains(&x)
            && (4..=27).contains(&y)
            && !((10..=21).contains(&x) && (10..=21).contains(&y))
    };
    let rows = (0..32)
        .map(|y| {
            (0..16u32)
                .map(|pair| {
                    let index = |x: u32| u8::from(!black(x, y));
                    (index(pair.saturating_mul(2)) << 4)
                        | index(pair.saturating_mul(2).saturating_add(1))
                })
                .collect()
        })
        .collect();
    Bitmap {
        width: 32,
        height: 32,
        depth: 4,
        palette: vec![0x0000_0000, 0x00FF_FFFF],
        rows,
    }
    .bytes()
}

fn printed(icon: &MeasuredIcon) -> Outcome<String> {
    let mut text = format!("{:02x}", icon.side);
    for points in [&icon.colour, &icon.gray] {
        for point in points {
            write!(text, "{:03x}{:02x}{:02x}", point.average, point.x, point.y)?;
        }
    }
    for points in [&icon.bright, &icon.dark, &icon.edge, &icon.no_edge] {
        for point in points {
            write!(text, "{:02x}{:02x}{:02x}", point.average, point.x, point.y)?;
        }
    }
    let spread = icon.spread;
    write!(
        text,
        "{:02x}{:02x}{:02x}{:02x}",
        spread.red, spread.green, spread.blue, spread.coloured_share
    )?;
    Ok(text)
}

fn measured(program: &[u8], most_entries: u64) -> Outcome<ExecutableIcons> {
    measured_within(program, most_entries, None)
}

fn measured_within(
    program: &[u8],
    most_entries: u64,
    most_held: Option<u64>,
) -> Outcome<ExecutableIcons> {
    Ok(executable_icons(
        &program,
        &WorkMeter::unlimited(),
        most_entries,
        &BoundedMemory::bounded_by(most_held),
    )?)
}

fn printed_icons(program: &[u8]) -> Outcome<Vec<String>> {
    measured(program, DEFAULT_ICON_GROUP_ENTRIES)?
        .icons
        .iter()
        .map(printed)
        .collect()
}

#[test]
fn a_sixteen_pixel_true_colour_icon_measures_as_the_reference_measures_it() -> Outcome {
    let program = icons_program(vec![(1, vec![1])], vec![(1, red_square())])?;
    assert_eq!(printed_icons(&program)?, [RED_SQUARE_SIGNATURE]);
    Ok(())
}

#[test]
fn a_black_and_white_icon_takes_its_colour_and_gray_points_from_the_later_edge_windows() -> Outcome
{
    let program = icons_program(vec![(1, vec![7])], vec![(7, black_ring())])?;
    assert_eq!(printed_icons(&program)?, [BLACK_RING_SIGNATURE]);
    Ok(())
}

#[test]
fn a_library_has_no_icons_measured() -> Outcome {
    let tree = icons_tree(vec![(1, vec![1])], vec![(1, red_square())]);
    assert_eq!(
        measured(&program(&tree, LIBRARY_FLAG)?, DEFAULT_ICON_GROUP_ENTRIES)?.icons,
        Vec::<MeasuredIcon>::new()
    );
    assert_eq!(
        measured(&program(&tree, 0)?, DEFAULT_ICON_GROUP_ENTRIES)?
            .icons
            .len(),
        1
    );
    Ok(())
}

#[test]
fn only_the_first_icon_group_name_is_measured() -> Outcome {
    let program = icons_program(
        vec![(1, vec![1]), (2, vec![2])],
        vec![(1, red_square()), (2, black_ring())],
    )?;
    assert_eq!(printed_icons(&program)?, [RED_SQUARE_SIGNATURE]);
    Ok(())
}

#[test]
fn the_first_icon_group_name_holding_a_group_is_the_one_measured() -> Outcome {
    let tree = Directory::of(vec![
        Entry::Directory(
            ICON_TYPE,
            Directory::of(vec![
                Entry::Directory(1, Directory::of(vec![Entry::Data(ENGLISH, red_square())])),
                Entry::Directory(2, Directory::of(vec![Entry::Data(ENGLISH, black_ring())])),
            ]),
        ),
        Entry::Directory(
            ICON_GROUP_TYPE,
            Directory::of(vec![
                Entry::Directory(1, Directory::of(Vec::new())),
                Entry::Directory(2, Directory::of(vec![Entry::Data(ENGLISH, group(&[2]))])),
                Entry::Directory(3, Directory::of(vec![Entry::Data(ENGLISH, group(&[1]))])),
            ]),
        ),
    ]);
    assert_eq!(printed_icons(&program(&tree, 0)?)?, [BLACK_RING_SIGNATURE]);
    Ok(())
}

#[test]
fn a_name_level_counting_named_and_id_entries_past_sixty_five_thousand_is_walked_in_full() -> Outcome
{
    let mut names = vec![Entry::Directory(
        SUBDIRECTORY | 0x100,
        Directory::of(vec![Entry::Data(ENGLISH, group(&[1]))]),
    )];
    names.extend((0..u32::from(u16::MAX)).map(|id| Entry::Raw(id, 0)));
    let tree = Directory::of(vec![
        Entry::Directory(
            ICON_TYPE,
            Directory::of(vec![Entry::Directory(
                1,
                Directory::of(vec![Entry::Data(ENGLISH, red_square())]),
            )]),
        ),
        Entry::Directory(ICON_GROUP_TYPE, Directory::with_named_first(1, names)),
    ]);
    assert_eq!(printed_icons(&program(&tree, 0)?)?, [RED_SQUARE_SIGNATURE]);
    Ok(())
}

#[test]
fn the_first_icon_group_name_is_kept_even_when_its_group_cannot_be_read() -> Outcome {
    let tree = Directory::of(vec![
        Entry::Directory(
            ICON_TYPE,
            Directory::of(vec![Entry::Directory(
                1,
                Directory::of(vec![Entry::Data(ENGLISH, red_square())]),
            )]),
        ),
        Entry::Directory(
            ICON_GROUP_TYPE,
            Directory::of(vec![
                Entry::Directory(
                    1,
                    Directory::of(vec![Entry::Data(ENGLISH, vec![0, 0, 1, 0])]),
                ),
                Entry::Directory(2, Directory::of(vec![Entry::Data(ENGLISH, group(&[1]))])),
            ]),
        ),
    ]);
    assert_eq!(printed_icons(&program(&tree, 0)?)?, Vec::<String>::new());
    Ok(())
}

fn red_square_with_groups_named(names: &[(u32, u32)]) -> Outcome<Vec<u8>> {
    let tree = Directory::of(vec![
        Entry::Directory(
            ICON_GROUP_TYPE,
            Directory::of(
                names
                    .iter()
                    .map(|&(name, directory)| Entry::Raw(name, SUBDIRECTORY | directory))
                    .collect(),
            ),
        ),
        Entry::Directory(
            ICON_TYPE,
            Directory::of(vec![
                Entry::Directory(1, Directory::of(vec![Entry::Data(ENGLISH, red_square())])),
                Entry::Directory(2, Directory::of(vec![Entry::Data(ENGLISH, group(&[1]))])),
                Entry::Directory(
                    3,
                    Directory::of(vec![Entry::Data(ENGLISH, vec![0, 0, 1, 0])]),
                ),
                Entry::Directory(4, Directory::of(vec![Entry::Raw(ENGLISH, SUBDIRECTORY)])),
            ]),
        ),
    ]);
    program(&tree, 0)
}

fn languages_of_each_icon(names_of_groups: usize) -> Outcome<[u32; 4]> {
    let program = red_square_with_groups_named(&vec![(1, 0); names_of_groups])?;
    let icons_at = 32usize
        .saturating_add(16)
        .saturating_add(names_of_groups.saturating_mul(8));
    let mut directories = [0u32; 4];
    for (index, directory) in directories.iter_mut().enumerate() {
        let at = RESOURCES_AT
            .saturating_add(icons_at)
            .saturating_add(16 + 4)
            .saturating_add(index.saturating_mul(8));
        let offset = program
            .get(at..at.saturating_add(4))
            .ok_or("the entry lies in the program")?;
        *directory = u32::from_le_bytes(offset.try_into()?) & !SUBDIRECTORY;
    }
    Ok(directories)
}

#[test]
fn a_group_under_another_name_ends_the_walk_also_where_the_first_name_listed_it_already() -> Outcome
{
    let [_, holding_a_group, holding_a_damaged_group, holding_no_data] = languages_of_each_icon(3)?;
    for (second_name, second, measured) in [
        (2, holding_a_damaged_group, 0),
        (1, holding_a_damaged_group, 1),
        (2, holding_no_data, 1),
    ] {
        let program = red_square_with_groups_named(&[
            (1, holding_a_damaged_group),
            (second_name, second),
            (1, holding_a_group),
        ])?;
        assert_eq!(
            printed_icons(&program)?,
            vec![RED_SQUARE_SIGNATURE; measured],
            "a second name {second_name}"
        );
    }
    Ok(())
}

#[test]
fn a_name_whose_languages_cannot_be_read_ends_the_walk() -> Outcome {
    const PAST_THE_END: u32 = 0x10_0000;
    let [_, holding_a_group, ..] = languages_of_each_icon(2)?;
    for (first, measured) in [(PAST_THE_END, 0), (holding_a_group, 1)] {
        let program = red_square_with_groups_named(&[(1, first), (1, holding_a_group)])?;
        assert_eq!(
            printed_icons(&program)?,
            vec![RED_SQUARE_SIGNATURE; measured]
        );
    }
    Ok(())
}

#[test]
fn a_group_listed_again_counts_its_entries_again() -> Outcome {
    let [_, holding_a_group, ..] = languages_of_each_icon(2)?;
    let program = red_square_with_groups_named(&[(1, holding_a_group), (1, holding_a_group)])?;
    for (most_entries, limit_reached) in [(1, true), (2, false)] {
        let measured = measured(&program, most_entries)?;
        assert_eq!(measured.icons.len(), 1);
        assert_eq!(measured.icon_entry_limit_reached, limit_reached);
    }
    Ok(())
}

#[test]
fn icons_past_the_room_to_remember_them_are_told_to_be_left_out() -> Outcome {
    let program = icons_program(
        vec![(1, vec![1, 2])],
        vec![(1, red_square()), (2, black_ring())],
    )?;
    let of_the_records = 768 + 576 + 48;
    let of_an_icon = 512;
    for (most_held, icons, some_left_out) in [
        (of_an_icon - 1, 0, true),
        (of_an_icon, 1, true),
        (2 * of_an_icon + of_the_records - 1, 1, true),
        (2 * of_an_icon + 2 * of_the_records, 2, false),
    ] {
        let measured = measured_within(&program, DEFAULT_ICON_GROUP_ENTRIES, Some(most_held))?;
        assert_eq!(measured.icons.len(), icons, "{most_held} bytes");
        assert_eq!(
            measured.some_resources_left_out, some_left_out,
            "{most_held} bytes"
        );
    }
    Ok(())
}

#[test]
fn icons_are_measured_up_to_the_icon_group_entry_limit() -> Outcome {
    let program = icons_program(
        vec![(1, vec![1, 2, 3])],
        vec![(1, red_square()), (2, black_ring()), (3, red_square())],
    )?;
    let cut = measured(&program, 2)?;
    assert_eq!(cut.icons.len(), 2);
    assert!(cut.icon_entry_limit_reached);
    let whole = measured(&program, 3)?;
    assert_eq!(whole.icons.len(), 3);
    assert!(!whole.icon_entry_limit_reached);
    let first_only = measured(&program, 1)?;
    assert_eq!(first_only.icons.len(), 1);
    Ok(())
}

#[test]
fn running_out_of_work_while_reading_icons_is_reported_and_no_icon_is_kept() -> Outcome {
    let program = icons_program(
        vec![(1, vec![1, 2, 3])],
        vec![(1, red_square()), (2, black_ring()), (3, red_square())],
    )?;
    let whole = WorkMeter::unlimited();
    executable_icons(
        &program.as_slice(),
        &whole,
        DEFAULT_ICON_GROUP_ENTRIES,
        &BoundedMemory::default(),
    )?;

    for allowed in [0, whole.spent() / 2, whole.spent().saturating_sub(1)] {
        let work = WorkMeter::allowing(allowed);
        let measured = executable_icons(
            &program.as_slice(),
            &work,
            DEFAULT_ICON_GROUP_ENTRIES,
            &BoundedMemory::default(),
        );
        assert!(
            matches!(measured, Err(InputError::WorkSpent)),
            "{allowed} of {} units: {measured:?}",
            whole.spent()
        );
        assert!(work.ran_out(), "{allowed} units");
    }
    Ok(())
}

#[test]
fn an_icon_is_charged_for_its_pixels_its_windows_and_its_colours() -> Outcome {
    const INSTRUCTIONS_A_UNIT: u64 = 35;
    let units_for = |side: u32, colours: u32| -> Outcome<u64> {
        let rows = (0..side)
            .map(|y| {
                (0..side)
                    .flat_map(|x| {
                        let pixel = y.saturating_mul(side).saturating_add(x);
                        let [_, _, _, shade] =
                            pixel.checked_rem(colours).unwrap_or(0).to_be_bytes();
                        [shade, 0, 0xFF]
                    })
                    .collect()
            })
            .collect();
        let bitmap = Bitmap {
            width: side,
            height: side,
            depth: 24,
            palette: Vec::new(),
            rows,
        }
        .bytes();
        let program = icons_program(vec![(1, vec![1])], vec![(1, bitmap)])?;
        let work = WorkMeter::unlimited();
        let measured = executable_icons(
            &program.as_slice(),
            &work,
            DEFAULT_ICON_GROUP_ENTRIES,
            &BoundedMemory::default(),
        )?;
        assert!(!measured.icons.is_empty(), "{side} pixels a side");
        Ok(work.spent())
    };
    for (side, colours, instructions) in [
        (16, 1, 700_000),
        (24, 1, 2_000_000),
        (32, 1, 4_800_000),
        (256, 1, 10_000_000),
        (16, 256, 32_000_000),
    ] {
        let units = units_for(side, colours)?;
        let per_unit: u64 = instructions / units;
        assert!(
            (INSTRUCTIONS_A_UNIT / 2..=INSTRUCTIONS_A_UNIT * 2).contains(&per_unit),
            "{units} units for {colours} colours at {side} pixels a side"
        );
    }
    Ok(())
}

fn first_name_in_two_languages(second_language_group: Vec<u8>) -> Outcome<Vec<u8>> {
    let tree = Directory::of(vec![
        Entry::Directory(
            ICON_TYPE,
            Directory::of(vec![
                Entry::Directory(1, Directory::of(vec![Entry::Data(ENGLISH, red_square())])),
                Entry::Directory(2, Directory::of(vec![Entry::Data(ENGLISH, black_ring())])),
            ]),
        ),
        Entry::Directory(
            ICON_GROUP_TYPE,
            Directory::of(vec![Entry::Directory(
                1,
                Directory::of(vec![
                    Entry::Data(ENGLISH, group(&[1])),
                    Entry::Data(SECOND_LANGUAGE, second_language_group),
                ]),
            )]),
        ),
    ]);
    program(&tree, 0)
}

#[test]
fn the_entry_limit_is_reached_only_when_an_entry_is_left_unmeasured() -> Outcome {
    let mut without_entries = group(&[]);
    without_entries.resize(without_entries.len().saturating_add(2), 0);
    let exactly_used = measured(&first_name_in_two_languages(without_entries)?, 1)?;
    assert_eq!(exactly_used.icons.len(), 1);
    assert!(!exactly_used.icon_entry_limit_reached);
    let one_left = measured(&first_name_in_two_languages(group(&[2]))?, 1)?;
    assert_eq!(one_left.icons.len(), 1);
    assert!(one_left.icon_entry_limit_reached);
    Ok(())
}

#[test]
fn an_icon_group_entry_naming_no_icon_still_counts_toward_the_limit() -> Outcome {
    let program = icons_program(vec![(1, vec![9, 1])], vec![(1, red_square())])?;
    assert_eq!(measured(&program, 1)?.icons, Vec::<MeasuredIcon>::new());
    assert_eq!(measured(&program, 2)?.icons.len(), 1);
    Ok(())
}

#[test]
fn a_png_icon_and_an_icon_not_square_enough_are_not_measured() -> Outcome {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.resize(64, 0);
    let mut flat = red_square();
    put(&mut flat, 4, &32u32.to_le_bytes())?;
    put(&mut flat, 8, &46u32.to_le_bytes())?;
    let program = icons_program(vec![(1, vec![1, 2])], vec![(1, png), (2, flat)])?;
    assert_eq!(printed_icons(&program)?, Vec::<String>::new());
    Ok(())
}

#[test]
fn a_large_square_icon_is_halved_to_eighteen_pixels() -> Outcome {
    let rows = (0..72)
        .map(|y: u32| {
            (0..72u32)
                .flat_map(|x| {
                    if x.saturating_add(y).is_multiple_of(9) {
                        [0, 0, 0xFF]
                    } else {
                        [0xFF, 0xFF, 0]
                    }
                })
                .collect()
        })
        .collect();
    let bitmap = Bitmap {
        width: 72,
        height: 72,
        depth: 24,
        palette: Vec::new(),
        rows,
    }
    .bytes();
    let program = icons_program(vec![(1, vec![1])], vec![(1, bitmap)])?;
    let icons = measured(&program, DEFAULT_ICON_GROUP_ENTRIES)?.icons;
    assert_eq!(icons.iter().map(|icon| icon.side).collect::<Vec<_>>(), [18]);
    Ok(())
}

#[test]
fn a_resource_directory_pointing_back_at_itself_ends() -> Outcome {
    let tree = Directory::of(vec![
        Entry::Raw(ICON_GROUP_TYPE, SUBDIRECTORY),
        Entry::Raw(ICON_TYPE, SUBDIRECTORY),
    ]);
    assert_eq!(
        measured(&program(&tree, 0)?, DEFAULT_ICON_GROUP_ENTRIES)?.icons,
        Vec::<MeasuredIcon>::new()
    );
    Ok(())
}

#[test]
fn a_damaged_icon_bitmap_is_skipped_and_the_next_is_measured() -> Outcome {
    let mut cut = red_square();
    put(&mut cut, 0, &12u32.to_le_bytes())?;
    let program = icons_program(vec![(1, vec![1, 2])], vec![(1, cut), (2, red_square())])?;
    assert_eq!(printed_icons(&program)?, [RED_SQUARE_SIGNATURE]);
    Ok(())
}

#[test]
fn every_point_of_a_measured_icon_lies_inside_it() -> Outcome {
    let program = icons_program(vec![(1, vec![1])], vec![(1, red_square())])?;
    for icon in measured(&program, DEFAULT_ICON_GROUP_ENTRIES)?.icons {
        let inside = |point: &MeasuredPoint| point.x < icon.side && point.y < icon.side;
        assert!(icon.colour.iter().chain(&icon.edge).all(inside));
    }
    Ok(())
}
