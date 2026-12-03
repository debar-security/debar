#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

use debar_formats::executable_layout;
use debar_image::ObjectKind;

const RESOURCES_ADDRESS: u32 = 0x2000;
const RESOURCES_AT: usize = 0x400;
const SUBDIRECTORY: u32 = 0x8000_0000;
const VERSION_TYPE: u32 = 0x10;
const NO_KEYS: [&str; 0] = [];

enum Entry {
    Directory(u32, Directory),
    Data(u32, Vec<u8>),
    DataPointer(u32, u32, u32),
    Raw(u32, u32),
}

#[derive(Default)]
struct Directory {
    named: Vec<Entry>,
    ids: Vec<Entry>,
    claimed_ids: Option<u16>,
}

impl Directory {
    fn of_ids(ids: Vec<Entry>) -> Self {
        Self {
            ids,
            ..Self::default()
        }
    }

    fn laid_out(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.lay_out(&mut bytes);
        bytes
    }

    fn lay_out(&self, bytes: &mut Vec<u8>) -> u32 {
        let at = bytes.len();
        bytes.resize(at + 16, 0);
        bytes[at + 12..at + 14].copy_from_slice(&(self.named.len() as u16).to_le_bytes());
        let ids = self.claimed_ids.unwrap_or(self.ids.len() as u16);
        bytes[at + 14..at + 16].copy_from_slice(&ids.to_le_bytes());
        let entries: Vec<&Entry> = self.named.iter().chain(&self.ids).collect();
        let first_entry = bytes.len();
        bytes.resize(first_entry + 8 * entries.len(), 0);
        for (index, entry) in entries.iter().enumerate() {
            let (name, offset) = match entry {
                Entry::Directory(name, directory) => {
                    (*name, SUBDIRECTORY | directory.lay_out(bytes))
                }
                Entry::Data(name, contents) => {
                    let data_entry = bytes.len();
                    bytes.resize(data_entry + 16, 0);
                    let contents_at = bytes.len();
                    bytes.extend_from_slice(contents);
                    bytes.resize(bytes.len().next_multiple_of(4), 0);
                    put_u32(bytes, data_entry, RESOURCES_ADDRESS + contents_at as u32);
                    put_u32(bytes, data_entry + 4, contents.len() as u32);
                    (*name, data_entry as u32)
                }
                Entry::DataPointer(name, address, size) => {
                    let data_entry = bytes.len();
                    bytes.resize(data_entry + 16, 0);
                    put_u32(bytes, data_entry, *address);
                    put_u32(bytes, data_entry + 4, *size);
                    (*name, data_entry as u32)
                }
                Entry::Raw(name, offset) => (*name, *offset),
            };
            let entry_at = first_entry + 8 * index;
            put_u32(bytes, entry_at, name);
            put_u32(bytes, entry_at + 4, offset);
        }
        at as u32
    }
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn block(key: &str, value: &[u8], value_length: u16, children: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 6];
    bytes.extend(utf16(key));
    bytes.extend([0, 0]);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes.extend_from_slice(value);
    if !children.is_empty() {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes.extend_from_slice(children);
    }
    let length = bytes.len() as u16;
    bytes[0..2].copy_from_slice(&length.to_le_bytes());
    bytes[2..4].copy_from_slice(&value_length.to_le_bytes());
    bytes
}

fn string(key: &str, value: &str) -> Vec<u8> {
    let mut value = utf16(value);
    value.extend([0, 0]);
    let mut bytes = block(key, &value, (value.len() / 2) as u16, &[]);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

fn string_table(strings: &[Vec<u8>]) -> Vec<u8> {
    block("040904b0", &[], 0, &strings.concat())
}

fn version_info(children: &[Vec<u8>]) -> Vec<u8> {
    let mut fixed = vec![0u8; 0x34];
    fixed[0..4].copy_from_slice(&0xfeef_04bdu32.to_le_bytes());
    block("VS_VERSION_INFO", &fixed, 0x34, &children.concat())
}

fn string_file_info(tables: &[Vec<u8>]) -> Vec<u8> {
    block("StringFileInfo", &[], 0, &tables.concat())
}

fn var_file_info() -> Vec<u8> {
    block(
        "VarFileInfo",
        &[],
        0,
        &block("Translation", &[9, 4, 0xb0, 4], 4, &[]),
    )
}

fn version_resource(strings: &[(&str, &str)]) -> Vec<u8> {
    let strings: Vec<Vec<u8>> = strings
        .iter()
        .map(|(key, value)| string(key, value))
        .collect();
    version_info(&[string_file_info(&[string_table(&strings)])])
}

fn versions(languages: Vec<Entry>) -> Directory {
    Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![Entry::Directory(1, Directory::of_ids(languages))]),
    )])
}

fn pe_with_resources(resources: &[u8], directory_size: u32, data_directories: u32) -> Vec<u8> {
    let resources_length = resources.len().next_multiple_of(0x200).max(0x200);
    let mut bytes = vec![0u8; RESOURCES_AT + resources_length];
    let mut put = |at: usize, field: &[u8]| bytes[at..at + field.len()].copy_from_slice(field);
    let new_header = 0x80;
    put(0, b"MZ");
    put(0x3c, &(new_header as u32).to_le_bytes());
    put(new_header, b"PE\0\0");
    put(new_header + 6, &2u16.to_le_bytes());
    put(new_header + 20, &0xe0u16.to_le_bytes());
    let optional = new_header + 24;
    put(optional, &0x10bu16.to_le_bytes());
    put(optional + 16, &0x1000u32.to_le_bytes());
    put(optional + 32, &0x1000u32.to_le_bytes());
    put(optional + 36, &0x200u32.to_le_bytes());
    put(optional + 60, &0x200u32.to_le_bytes());
    put(optional + 92, &data_directories.to_le_bytes());
    put(optional + 96 + 16, &RESOURCES_ADDRESS.to_le_bytes());
    put(optional + 96 + 20, &directory_size.to_le_bytes());
    let table = optional + 0xe0;
    for (index, (address, raw_pointer, raw_size)) in [
        (0x1000u32, 0x200u32, 0x200u32),
        (
            RESOURCES_ADDRESS,
            RESOURCES_AT as u32,
            resources_length as u32,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let at = table + index * 40;
        put(at + 8, &raw_size.to_le_bytes());
        put(at + 12, &address.to_le_bytes());
        put(at + 16, &raw_size.to_le_bytes());
        put(at + 20, &raw_pointer.to_le_bytes());
    }
    put(RESOURCES_AT, resources);
    bytes
}

fn pe_with(tree: &Directory) -> Vec<u8> {
    let resources = tree.laid_out();
    let size = resources.len() as u32;
    pe_with_resources(&resources, size, 16)
}

fn keys_found(bytes: &[u8]) -> Vec<String> {
    let layout = executable_layout(ObjectKind::WindowsExecutable, &bytes).unwrap();
    layout
        .unwrap()
        .version_information
        .iter()
        .map(|at| key_at(bytes, *at as usize))
        .collect()
}

fn key_at(bytes: &[u8], at: usize) -> String {
    let units: Vec<u16> = bytes[at..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16(&units).unwrap()
}

fn data(strings: &[(&str, &str)]) -> Entry {
    Entry::Data(0x409, version_resource(strings))
}

#[test]
fn each_string_key_in_the_version_information_is_listed_at_its_offset_in_the_file() {
    let pe = pe_with(&versions(vec![data(&[
        ("CompanyName", "Acme Widgets"),
        ("ProductName", "Gizmo"),
    ])]));

    assert_eq!(keys_found(&pe), ["CompanyName", "ProductName"]);
}

#[test]
fn several_string_tables_are_all_read() {
    let strings = string_file_info(&[
        string_table(&[string("CompanyName", "Acme")]),
        string_table(&[string("ProductName", "Gizmo")]),
    ]);
    let pe = pe_with(&versions(vec![Entry::Data(
        0x409,
        version_info(&[strings]),
    )]));

    assert_eq!(keys_found(&pe), ["CompanyName", "ProductName"]);
}

#[test]
fn one_var_file_info_before_the_strings_is_passed_over_and_a_second_ends_the_walk() {
    let strings = string_file_info(&[string_table(&[string("Comments", "Hello")])]);
    let one = pe_with(&versions(vec![Entry::Data(
        0x409,
        version_info(&[var_file_info(), strings.clone()]),
    )]));
    let two = pe_with(&versions(vec![Entry::Data(
        0x409,
        version_info(&[var_file_info(), var_file_info(), strings]),
    )]));

    assert_eq!(keys_found(&one), ["Comments"]);
    assert_eq!(keys_found(&two), NO_KEYS);
}

#[test]
fn only_the_first_sixteen_version_resources_listed_are_read() {
    let languages: Vec<Entry> = (1..=17)
        .map(|index| data(&[(&format!("K{index:02}"), "value")]))
        .collect();
    let pe = pe_with(&versions(languages));

    let expected: Vec<String> = (1..=16).map(|index| format!("K{index:02}")).collect();
    assert_eq!(keys_found(&pe), expected);
}

#[test]
fn resources_that_cannot_be_read_still_count_towards_the_sixteen() {
    let mut languages: Vec<Entry> = (0..16)
        .map(|_| Entry::DataPointer(0x409, RESOURCES_ADDRESS, 0x10_0000))
        .collect();
    languages.push(data(&[("Comments", "late")]));
    let pe = pe_with(&versions(languages));

    assert_eq!(keys_found(&pe), NO_KEYS);
}

#[test]
fn a_resource_running_past_the_end_of_the_file_is_skipped_and_the_next_is_read() {
    let pe = pe_with(&versions(vec![
        Entry::DataPointer(0x409, RESOURCES_ADDRESS, 0x10_0000),
        data(&[("Comments", "kept")]),
    ]));

    assert_eq!(keys_found(&pe), ["Comments"]);
}

#[test]
fn only_the_first_version_type_entry_with_a_subdirectory_is_walked() {
    let empty = Directory::of_ids(vec![Entry::Directory(1, Directory::default())]);
    let tree = Directory::of_ids(vec![
        Entry::Raw(VERSION_TYPE, 0x0000_0100),
        Entry::Directory(VERSION_TYPE, empty),
        Entry::Directory(
            VERSION_TYPE,
            Directory::of_ids(vec![Entry::Directory(
                1,
                Directory::of_ids(vec![data(&[("Comments", "second")])]),
            )]),
        ),
    ]);

    assert_eq!(keys_found(&pe_with(&tree)), NO_KEYS);
}

#[test]
fn a_version_type_listed_by_name_is_not_found() {
    let tree = Directory {
        named: vec![Entry::Directory(
            VERSION_TYPE,
            Directory::of_ids(vec![Entry::Directory(
                1,
                Directory::of_ids(vec![data(&[("Comments", "named")])]),
            )]),
        )],
        ..Directory::default()
    };

    assert_eq!(keys_found(&pe_with(&tree)), NO_KEYS);
}

#[test]
fn named_entries_are_walked_below_the_type() {
    let tree = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory {
            named: vec![Entry::Directory(
                0x8000_0100,
                Directory {
                    named: vec![data(&[("Comments", "named")])],
                    ..Directory::default()
                },
            )],
            ..Directory::default()
        },
    )]);

    assert_eq!(keys_found(&pe_with(&tree)), ["Comments"]);
}

#[test]
fn a_directory_pointing_at_itself_or_the_root_ends_without_looping() {
    let name_directory_at = 16 + 8;
    let looping = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![
            Entry::Raw(1, SUBDIRECTORY | name_directory_at),
            Entry::Directory(2, Directory::of_ids(vec![data(&[("Comments", "after")])])),
        ]),
    )]);
    let to_the_root = Directory::of_ids(vec![Entry::Raw(VERSION_TYPE, SUBDIRECTORY)]);

    assert_eq!(keys_found(&pe_with(&looping)), ["Comments"]);
    assert_eq!(keys_found(&pe_with(&to_the_root)), NO_KEYS);
}

#[test]
fn a_directory_claiming_more_entries_than_the_file_holds_keeps_those_read() {
    let languages = Directory {
        ids: vec![data(&[("Comments", "kept")])],
        claimed_ids: Some(0xffff),
        ..Directory::default()
    };
    let tree = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![Entry::Directory(1, languages)]),
    )]);

    assert_eq!(keys_found(&pe_with(&tree)), ["Comments"]);
}

#[test]
fn no_version_information_without_a_resource_directory() {
    let resources = versions(vec![data(&[("Comments", "x")])]).laid_out();
    let size = resources.len() as u32;

    for pe in [
        pe_with_resources(&resources, 0, 16),
        pe_with_resources(&resources, size, 2),
    ] {
        assert_eq!(keys_found(&pe), NO_KEYS);
    }
}

#[test]
fn a_version_resource_with_the_wrong_fixed_part_is_not_read() {
    let mut resource = version_resource(&[("Comments", "x")]);
    resource[2] = 0x30;

    assert_eq!(
        keys_found(&pe_with(&versions(vec![Entry::Data(0x409, resource)]))),
        NO_KEYS
    );
}

#[test]
fn a_damaged_string_ends_the_resource_and_keeps_the_keys_before_it() {
    let mut short = string("Bad", "");
    short[0..2].copy_from_slice(&16u16.to_le_bytes());
    short.truncate(16);
    let table = string_table(&[
        string("CompanyName", "Acme"),
        short,
        string("ProductName", "Gizmo"),
    ]);
    let pe = pe_with(&versions(vec![Entry::Data(
        0x409,
        version_info(&[string_file_info(&[table])]),
    )]));

    assert_eq!(keys_found(&pe), ["CompanyName"]);
}

#[test]
fn a_string_whose_key_fills_it_is_passed_over() {
    let mut keyless = string("Comments", "");
    keyless[0..2].copy_from_slice(&24u16.to_le_bytes());
    keyless.truncate(24);
    keyless[22..24].copy_from_slice(&utf16("s"));
    let table = string_table(&[keyless, string("CompanyName", "Acme")]);
    let pe = pe_with(&versions(vec![Entry::Data(
        0x409,
        version_info(&[string_file_info(&[table])]),
    )]));

    assert_eq!(keys_found(&pe), ["CompanyName"]);
}

#[test]
fn a_header_that_does_not_parse_has_no_layout_and_so_no_version_information() {
    let mut pe = pe_with(&versions(vec![data(&[("Comments", "x")])]));
    pe[0x80..0x84].copy_from_slice(b"XX\0\0");

    assert_eq!(
        executable_layout(ObjectKind::WindowsExecutable, &pe.as_slice()).unwrap(),
        None
    );
}
