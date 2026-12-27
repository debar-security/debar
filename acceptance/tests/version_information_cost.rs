#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

use acceptance::windows_executable::{program_resources_address, program_with_resources, utf16};
use work_cost::Shape;

const FILE_TYPES: &str = "0:0:4d5a:DOS executable:CL_TYPE_ANY:CL_TYPE_MSEXE\n";
const RULE_ON_VERSION_INFORMATION: &str =
    "Test.Version:1:VI:43006f006d00700061006e0079004e0061006d0065\n";
const SUBDIRECTORY: u32 = 0x8000_0000;
const VERSION_TYPE: u32 = 0x10;
const ENGLISH: u32 = 0x409;
const MOST_ENTRIES_LISTED_BY_ID: usize = 60_000;
const DIRECTORY_BYTES: usize = 16;
const DIRECTORY_ENTRY_BYTES: usize = 8;
const DATA_ENTRY_BYTES: usize = 16;
const HEADER_BYTES: usize = 200;
const HEADER_AT: usize = 8;
const FILE_INFORMATION_AT: usize = 0x5c;
const FIRST_TABLE_AT: usize = FILE_INFORMATION_AT + 0x24;
const EMPTY_TABLE_BYTES: usize = 28;
const STRING_ALIGNMENT: usize = 4;
const RESOURCES_IN_A_WINDOW: usize = 160;
const RESOURCES_OVER_FEWER_STRINGS: usize = 300;
const SHORT_STRING_BYTES: usize = 20;
const SHORT_STRINGS_IN_A_WINDOW: usize = 1_600;
const FEWER_SHORT_STRINGS: usize = 250;
const LONG_STRING_BYTES: u16 = 0x4000;
const RESOURCES_OVER_STAGGERED_STRINGS: usize = 10;
const LENGTHS_IN_STAGGERED_STRINGS: usize = 31_000;
const EMPTY_TABLES_IN_A_WINDOW: usize = 1_100;
const RESOURCES_OVER_STRINGS_AT_EVERY_BYTE: usize = 260;
const STRINGS_BEGINNING_AT_EVERY_BYTE: usize = 13_000;
const MOST_UNITS_A_BYTE_OF_A_PROGRAM_COSTS: u64 = 100;

struct Window {
    bytes: Vec<u8>,
    resources: Vec<(usize, usize)>,
}

fn block_header(length: usize, value_length: u16, key: &str) -> Vec<u8> {
    let mut header = u16::try_from(length).unwrap().to_le_bytes().to_vec();
    header.extend(value_length.to_le_bytes());
    header.extend(1u16.to_le_bytes());
    header.extend(utf16(key));
    header
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes[at..at + field.len()].copy_from_slice(field);
}

fn nested_resources(
    count: usize,
    strings: &[u8],
    ends_before: impl Fn(usize) -> usize,
    skips: impl Fn(usize) -> usize,
) -> Window {
    let strings_at = HEADER_BYTES * count;
    let mut bytes = vec![0; strings_at];
    bytes.extend_from_slice(strings);
    let mut resources = Vec::new();
    for resource in 0..count {
        let start = HEADER_BYTES * resource + HEADER_AT + skips(resource) % STRING_ALIGNMENT;
        let end = bytes.len() - ends_before(resource);
        let file_info = start + FILE_INFORMATION_AT;
        let table = start + FIRST_TABLE_AT;
        let first_string = table + 24;
        put(
            &mut bytes,
            start,
            &block_header(end - start, 0x34, "VS_VERSION_INFO"),
        );
        put(&mut bytes, start + 0x28, &0xfeef_04bd_u32.to_le_bytes());
        put(
            &mut bytes,
            file_info,
            &block_header(end - file_info, 0, "StringFileInfo"),
        );
        put(&mut bytes, table, &block_header(end - table, 0, "040904b0"));
        let passed_over = strings_at + skips(resource) - first_string;
        put(
            &mut bytes,
            first_string,
            &u16::try_from(passed_over).unwrap().to_le_bytes(),
        );
        resources.push((start, end - start));
    }
    Window { bytes, resources }
}

fn nested_resources_over_empty_tables(count: usize, tables: usize) -> Window {
    let mut table = block_header(EMPTY_TABLE_BYTES, 0, "040904b0");
    table.resize(EMPTY_TABLE_BYTES, 0);
    let mut window = nested_resources(count, &table.repeat(tables), |_| 0, |_| 0);
    for (start, _) in window.resources.clone() {
        let first_table = start + FIRST_TABLE_AT;
        let before_the_next = u16::try_from(HEADER_BYTES * count - first_table).unwrap();
        put(
            &mut window.bytes,
            first_table,
            &before_the_next.to_le_bytes(),
        );
    }
    window
}

fn short_strings(count: usize) -> Vec<u8> {
    let mut string = block_header(SHORT_STRING_BYTES, 1, "A");
    string.extend([0, 0]);
    string.extend(utf16("B"));
    string.resize(SHORT_STRING_BYTES, 0);
    string.repeat(count)
}

fn long_strings() -> Vec<u8> {
    LONG_STRING_BYTES
        .to_le_bytes()
        .repeat(usize::from(LONG_STRING_BYTES))
}

fn strings_beginning_at_every_byte() -> Vec<u8> {
    vec![1; STRINGS_BEGINNING_AT_EVERY_BYTE]
}

fn staggered_strings() -> Vec<u8> {
    u16::try_from(SHORT_STRING_BYTES)
        .unwrap()
        .to_le_bytes()
        .repeat(LENGTHS_IN_STAGGERED_STRINGS)
}

fn directory(entries: &[(u32, u32)]) -> Vec<u8> {
    let named = entries.len().saturating_sub(MOST_ENTRIES_LISTED_BY_ID);
    let mut bytes = vec![0; DIRECTORY_BYTES - 4];
    bytes.extend(u16::try_from(named).unwrap().to_le_bytes());
    bytes.extend(u16::try_from(entries.len() - named).unwrap().to_le_bytes());
    for (name, offset) in entries {
        bytes.extend(name.to_le_bytes());
        bytes.extend(offset.to_le_bytes());
    }
    bytes
}

fn directory_length(entries: usize) -> usize {
    DIRECTORY_BYTES + DIRECTORY_ENTRY_BYTES * entries
}

fn offset(at: usize) -> u32 {
    u32::try_from(at).unwrap()
}

fn program(windows: &[Window], times_named: usize) -> Vec<u8> {
    let resources: usize = windows.iter().map(|window| window.resources.len()).sum();
    let names_at = directory_length(1);
    let languages_at = names_at + directory_length(times_named);
    let data_entries_at = languages_at + directory_length(resources);
    let mut tree = directory(&[(VERSION_TYPE, SUBDIRECTORY | offset(names_at))]);
    tree.extend(directory(&vec![
        (1, SUBDIRECTORY | offset(languages_at));
        times_named
    ]));
    tree.extend(directory(
        &(0..resources)
            .map(|resource| {
                (
                    ENGLISH,
                    offset(data_entries_at + DATA_ENTRY_BYTES * resource),
                )
            })
            .collect::<Vec<_>>(),
    ));
    let mut window_at = data_entries_at + DATA_ENTRY_BYTES * resources;
    let mut contents = Vec::new();
    for window in windows {
        for (start, length) in &window.resources {
            let address = program_resources_address() + offset(window_at + start);
            for field in [address, offset(*length), 0, 0] {
                tree.extend(field.to_le_bytes());
            }
        }
        window_at += window.bytes.len();
        contents.extend_from_slice(&window.bytes);
    }
    tree.extend(contents);
    program_with_resources(&tree)
}

fn windows(count: usize, window: impl Fn() -> Window) -> Vec<Window> {
    (0..count).map(|_| window()).collect()
}

fn one_resource_listed(times: usize) -> Window {
    let mut window = nested_resources(
        RESOURCES_IN_A_WINDOW,
        &short_strings(SHORT_STRINGS_IN_A_WINDOW),
        |_| 0,
        |_| 0,
    );
    window.resources = vec![window.resources[0]; times];
    window
}

fn strings_that_begin_at_every_byte() -> Shape {
    Shape::new("strings that begin at every byte", 1, |count| {
        program(
            &windows(count, || {
                nested_resources(
                    RESOURCES_OVER_STRINGS_AT_EVERY_BYTE,
                    &strings_beginning_at_every_byte(),
                    |_| 0,
                    |resource| resource,
                )
            }),
            1,
        )
    })
}

fn costly_shapes() -> [Shape; 9] {
    [
        Shape::new("resources nested over the same strings", 2, |count| {
            program(
                &windows(count, || {
                    nested_resources(
                        RESOURCES_IN_A_WINDOW,
                        &short_strings(SHORT_STRINGS_IN_A_WINDOW),
                        |_| 0,
                        |_| 0,
                    )
                }),
                1,
            )
        }),
        Shape::new("resources each with an end of its own", 1, |count| {
            program(
                &windows(count, || {
                    nested_resources(
                        RESOURCES_IN_A_WINDOW,
                        &short_strings(SHORT_STRINGS_IN_A_WINDOW),
                        |resource| 4 * resource,
                        |_| 0,
                    )
                }),
                1,
            )
        }),
        Shape::new(
            "resources that end at one of two strings in turn",
            16,
            |count| {
                program(
                    &windows(count, || {
                        nested_resources(
                            RESOURCES_OVER_FEWER_STRINGS,
                            &short_strings(FEWER_SHORT_STRINGS),
                            |resource| SHORT_STRING_BYTES * (resource % 2),
                            |_| 0,
                        )
                    }),
                    1,
                )
            },
        ),
        Shape::new("strings that lie over one another", 1, |count| {
            program(
                &windows(count, || {
                    nested_resources(
                        RESOURCES_IN_A_WINDOW,
                        &long_strings(),
                        |_| 0,
                        |resource| 4 * resource,
                    )
                }),
                1,
            )
        }),
        Shape::new("strings that begin at every second byte", 16, |count| {
            program(
                &windows(count, || {
                    nested_resources(
                        RESOURCES_OVER_STAGGERED_STRINGS,
                        &staggered_strings(),
                        |_| 0,
                        |resource| 2 * resource,
                    )
                }),
                1,
            )
        }),
        strings_that_begin_at_every_byte(),
        Shape::new("resources nested over the same empty tables", 1, |count| {
            program(
                &windows(count, || {
                    nested_resources_over_empty_tables(
                        RESOURCES_IN_A_WINDOW,
                        EMPTY_TABLES_IN_A_WINDOW,
                    )
                }),
                1,
            )
        }),
        Shape::new("a resource listed again and again", 20_000, |count| {
            program(&[one_resource_listed(count)], 1)
        }),
        Shape::new("languages named again and again", 20_000, |count| {
            program(&[one_resource_listed(1)], count)
        }),
    ]
}

#[test]
fn reading_version_information_is_charged_what_it_costs() {
    work_cost::each_costs_what_it_is_charged_under(
        "version-information-cost",
        FILE_TYPES,
        &[("version.ndb", RULE_ON_VERSION_INFORMATION)],
        &costly_shapes(),
    );
}

#[test]
fn reading_version_information_takes_work_in_proportion_to_the_program() {
    work_cost::each_takes_work_in_proportion_to_its_size_under(
        "version-information-growth",
        FILE_TYPES,
        &[("version.ndb", RULE_ON_VERSION_INFORMATION)],
        &costly_shapes(),
        MOST_UNITS_A_BYTE_OF_A_PROGRAM_COSTS,
    );
}
