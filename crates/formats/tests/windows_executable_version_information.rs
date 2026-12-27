#![forbid(unsafe_code)]

use std::cell::Cell;
use std::error::Error;

use debar_formats::{BoundedMemory, RoomForVersionInformation, executable_layout};
use debar_image::ObjectKind;
use debar_matching::{PlacesMarked, VersionInformationNeed, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

const RESOURCES_ADDRESS: u32 = 0x2000;
const RESOURCES_AT: usize = 0x400;
const SUBDIRECTORY: u32 = 0x8000_0000;
const VERSION_TYPE: u32 = 0x10;
const ENGLISH: u32 = 0x409;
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

    fn laid_out(&self) -> Outcome<Vec<u8>> {
        let mut bytes = Vec::new();
        self.lay_out(&mut bytes)?;
        Ok(bytes)
    }

    fn lay_out(&self, bytes: &mut Vec<u8>) -> Outcome<u32> {
        let at = bytes.len();
        bytes.resize(at.saturating_add(16), 0);
        put(
            bytes,
            at.saturating_add(12),
            &u16::try_from(self.named.len())?.to_le_bytes(),
        )?;
        let ids = match self.claimed_ids {
            Some(claimed) => claimed,
            None => u16::try_from(self.ids.len())?,
        };
        put(bytes, at.saturating_add(14), &ids.to_le_bytes())?;
        let entries: Vec<&Entry> = self.named.iter().chain(&self.ids).collect();
        let first_entry = bytes.len();
        bytes.resize(
            first_entry.saturating_add(entries.len().saturating_mul(8)),
            0,
        );
        for (index, entry) in entries.iter().enumerate() {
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
                Entry::DataPointer(name, address, size) => {
                    let data_entry = bytes.len();
                    bytes.resize(data_entry.saturating_add(16), 0);
                    put(bytes, data_entry, &address.to_le_bytes())?;
                    put(bytes, data_entry.saturating_add(4), &size.to_le_bytes())?;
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

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn block(key: &str, value: &[u8], value_length: usize, children: &[u8]) -> Outcome<Vec<u8>> {
    let mut bytes = vec![0u8; 6];
    bytes.extend(utf16(key));
    bytes.extend([0, 0]);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes.extend_from_slice(value);
    if !children.is_empty() {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes.extend_from_slice(children);
    }
    let length = u16::try_from(bytes.len())?;
    put(&mut bytes, 0, &length.to_le_bytes())?;
    put(&mut bytes, 2, &u16::try_from(value_length)?.to_le_bytes())?;
    Ok(bytes)
}

fn string(key: &str, value: &str) -> Outcome<Vec<u8>> {
    let mut value = utf16(value);
    value.extend([0, 0]);
    let mut bytes = block(key, &value, value.len().div_ceil(2), &[])?;
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    Ok(bytes)
}

fn string_table(strings: &[Vec<u8>]) -> Outcome<Vec<u8>> {
    block("040904b0", &[], 0, &strings.concat())
}

fn version_info(children: &[Vec<u8>]) -> Outcome<Vec<u8>> {
    let mut fixed = vec![0u8; 0x34];
    put(&mut fixed, 0, &0xfeef_04bdu32.to_le_bytes())?;
    block("VS_VERSION_INFO", &fixed, 0x34, &children.concat())
}

fn string_file_info(tables: &[Vec<u8>]) -> Outcome<Vec<u8>> {
    block("StringFileInfo", &[], 0, &tables.concat())
}

fn var_file_info() -> Outcome<Vec<u8>> {
    let translation = block("Translation", &[9, 4, 0xb0, 4], 4, &[])?;
    block("VarFileInfo", &[], 0, &translation)
}

fn version_resource(strings: &[(&str, &str)]) -> Outcome<Vec<u8>> {
    let strings = strings
        .iter()
        .map(|(key, value)| string(key, value))
        .collect::<Outcome<Vec<_>>>()?;
    version_info(&[string_file_info(&[string_table(&strings)?])?])
}

fn data(strings: &[(&str, &str)]) -> Outcome<Entry> {
    Ok(Entry::Data(ENGLISH, version_resource(strings)?))
}

fn one_table(strings: &[Vec<u8>]) -> Outcome<Entry> {
    Ok(Entry::Data(
        ENGLISH,
        version_info(&[string_file_info(&[string_table(strings)?])?])?,
    ))
}

fn versions(languages: Vec<Entry>) -> Directory {
    Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![Entry::Directory(1, Directory::of_ids(languages))]),
    )])
}

fn pe_with_resources(
    resources: &[u8],
    directory_size: u32,
    data_directories: u32,
) -> Outcome<Vec<u8>> {
    let resources_length = resources.len().next_multiple_of(0x200).max(0x200);
    let mut bytes = vec![0u8; RESOURCES_AT.saturating_add(resources_length)];
    let new_header = 0x80usize;
    put(&mut bytes, 0, b"MZ")?;
    put(&mut bytes, 0x3c, &u32::try_from(new_header)?.to_le_bytes())?;
    put(&mut bytes, new_header, b"PE\0\0")?;
    put(
        &mut bytes,
        new_header.saturating_add(6),
        &2u16.to_le_bytes(),
    )?;
    put(
        &mut bytes,
        new_header.saturating_add(20),
        &0xe0u16.to_le_bytes(),
    )?;
    let optional = new_header.saturating_add(24);
    put(&mut bytes, optional, &0x10bu16.to_le_bytes())?;
    for (at, value) in [
        (16, 0x1000u32),
        (32, 0x1000),
        (36, 0x200),
        (60, 0x200),
        (92, data_directories),
        (96 + 16, RESOURCES_ADDRESS),
        (96 + 20, directory_size),
    ] {
        put(
            &mut bytes,
            optional.saturating_add(at),
            &value.to_le_bytes(),
        )?;
    }
    let table = optional.saturating_add(0xe0);
    let sections = [
        (0x1000u32, 0x200u32, 0x200u32),
        (
            RESOURCES_ADDRESS,
            u32::try_from(RESOURCES_AT)?,
            u32::try_from(resources_length)?,
        ),
    ];
    for (index, (address, raw_pointer, raw_size)) in sections.into_iter().enumerate() {
        let at = table.saturating_add(index.saturating_mul(40));
        put(&mut bytes, at.saturating_add(8), &raw_size.to_le_bytes())?;
        put(&mut bytes, at.saturating_add(12), &address.to_le_bytes())?;
        put(&mut bytes, at.saturating_add(16), &raw_size.to_le_bytes())?;
        put(
            &mut bytes,
            at.saturating_add(20),
            &raw_pointer.to_le_bytes(),
        )?;
    }
    put(&mut bytes, RESOURCES_AT, resources)?;
    Ok(bytes)
}

fn pe_with(tree: &Directory) -> Outcome<Vec<u8>> {
    let resources = tree.laid_out()?;
    let size = u32::try_from(resources.len())?;
    pe_with_resources(&resources, size, 16)
}

fn keys_found(bytes: &[u8]) -> Outcome<Vec<String>> {
    let layout = executable_layout(
        ObjectKind::WindowsExecutable,
        &bytes,
        &WorkMeter::unlimited(),
        VersionInformationNeed::Wanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )?
    .ok_or("the header parses")?;
    layout
        .version_information
        .iter()
        .map(|at| key_at(bytes, usize::try_from(at)?))
        .collect()
}

fn key_at(bytes: &[u8], at: usize) -> Outcome<String> {
    let units: Vec<u16> = bytes
        .get(at..)
        .ok_or("a key lies inside the file")?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    Ok(String::from_utf16(&units)?)
}

#[test]
fn each_string_key_in_the_version_information_is_listed_at_its_offset_in_the_file() -> Outcome {
    let pe = pe_with(&versions(vec![data(&[
        ("CompanyName", "Acme Widgets"),
        ("ProductName", "Gizmo"),
    ])?]))?;

    assert_eq!(keys_found(&pe)?, ["CompanyName", "ProductName"]);
    Ok(())
}

#[test]
fn several_string_tables_are_all_read() -> Outcome {
    let strings = string_file_info(&[
        string_table(&[string("CompanyName", "Acme")?])?,
        string_table(&[string("ProductName", "Gizmo")?])?,
    ])?;
    let pe = pe_with(&versions(vec![Entry::Data(
        ENGLISH,
        version_info(&[strings])?,
    )]))?;

    assert_eq!(keys_found(&pe)?, ["CompanyName", "ProductName"]);
    Ok(())
}

#[test]
fn one_var_file_info_before_the_strings_is_passed_over_and_a_second_ends_the_walk() -> Outcome {
    let strings = string_file_info(&[string_table(&[string("Comments", "Hello")?])?])?;
    let one = pe_with(&versions(vec![Entry::Data(
        ENGLISH,
        version_info(&[var_file_info()?, strings.clone()])?,
    )]))?;
    let two = pe_with(&versions(vec![Entry::Data(
        ENGLISH,
        version_info(&[var_file_info()?, var_file_info()?, strings])?,
    )]))?;

    assert_eq!(keys_found(&one)?, ["Comments"]);
    assert_eq!(keys_found(&two)?, NO_KEYS);
    Ok(())
}

#[test]
fn every_version_resource_listed_is_read() -> Outcome {
    let keys: Vec<String> = (1..=20).map(|index| format!("K{index:02}")).collect();
    let languages = keys
        .iter()
        .map(|key| data(&[(key.as_str(), "value")]))
        .collect::<Outcome<Vec<_>>>()?;
    let pe = pe_with(&versions(languages))?;

    assert_eq!(keys_found(&pe)?, keys);
    Ok(())
}

#[test]
fn a_resource_that_cannot_be_read_is_skipped_and_the_others_are_read() -> Outcome {
    let mut languages: Vec<Entry> = (0..16)
        .map(|_| Entry::DataPointer(ENGLISH, RESOURCES_ADDRESS, 0x10_0000))
        .collect();
    languages.push(data(&[("Comments", "late")])?);
    let pe = pe_with(&versions(languages))?;

    assert_eq!(keys_found(&pe)?, ["Comments"]);
    Ok(())
}

#[test]
fn only_the_first_version_type_entry_with_a_subdirectory_is_walked() -> Outcome {
    let empty = Directory::of_ids(vec![Entry::Directory(1, Directory::default())]);
    let tree = Directory::of_ids(vec![
        Entry::Raw(VERSION_TYPE, 0x0000_0100),
        Entry::Directory(VERSION_TYPE, empty),
        Entry::Directory(
            VERSION_TYPE,
            Directory::of_ids(vec![Entry::Directory(
                1,
                Directory::of_ids(vec![data(&[("Comments", "second")])?]),
            )]),
        ),
    ]);

    assert_eq!(keys_found(&pe_with(&tree)?)?, NO_KEYS);
    Ok(())
}

#[test]
fn a_version_type_listed_by_name_is_not_found() -> Outcome {
    let tree = Directory {
        named: vec![Entry::Directory(
            VERSION_TYPE,
            Directory::of_ids(vec![Entry::Directory(
                1,
                Directory::of_ids(vec![data(&[("Comments", "named")])?]),
            )]),
        )],
        ..Directory::default()
    };

    assert_eq!(keys_found(&pe_with(&tree)?)?, NO_KEYS);
    Ok(())
}

#[test]
fn named_entries_are_walked_below_the_type() -> Outcome {
    let tree = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory {
            named: vec![Entry::Directory(
                0x8000_0100,
                Directory {
                    named: vec![data(&[("Comments", "named")])?],
                    ..Directory::default()
                },
            )],
            ..Directory::default()
        },
    )]);

    assert_eq!(keys_found(&pe_with(&tree)?)?, ["Comments"]);
    Ok(())
}

#[test]
fn a_directory_pointing_at_itself_or_the_root_ends_without_looping() -> Outcome {
    let name_directory_at = 16 + 8;
    let looping = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![
            Entry::Raw(1, SUBDIRECTORY | name_directory_at),
            Entry::Directory(2, Directory::of_ids(vec![data(&[("Comments", "after")])?])),
        ]),
    )]);
    let to_the_root = Directory::of_ids(vec![Entry::Raw(VERSION_TYPE, SUBDIRECTORY)]);

    assert_eq!(keys_found(&pe_with(&looping)?)?, ["Comments"]);
    assert_eq!(keys_found(&pe_with(&to_the_root)?)?, NO_KEYS);
    Ok(())
}

#[test]
fn a_directory_claiming_more_entries_than_the_file_holds_keeps_those_read() -> Outcome {
    let languages = Directory {
        ids: vec![data(&[("Comments", "kept")])?],
        claimed_ids: Some(u16::MAX),
        ..Directory::default()
    };
    let tree = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![Entry::Directory(1, languages)]),
    )]);

    assert_eq!(keys_found(&pe_with(&tree)?)?, ["Comments"]);
    Ok(())
}

#[test]
fn no_version_information_without_a_resource_directory() -> Outcome {
    let resources = versions(vec![data(&[("Comments", "x")])?]).laid_out()?;
    let size = u32::try_from(resources.len())?;

    for pe in [
        pe_with_resources(&resources, 0, 16)?,
        pe_with_resources(&resources, size, 2)?,
    ] {
        assert_eq!(keys_found(&pe)?, NO_KEYS);
    }
    Ok(())
}

#[test]
fn a_version_resource_with_the_wrong_fixed_part_is_not_read() -> Outcome {
    let mut resource = version_resource(&[("Comments", "x")])?;
    put(&mut resource, 2, &0x30u16.to_le_bytes())?;

    assert_eq!(
        keys_found(&pe_with(&versions(vec![Entry::Data(ENGLISH, resource)]))?)?,
        NO_KEYS
    );
    Ok(())
}

#[test]
fn a_damaged_string_ends_the_resource_and_keeps_the_keys_before_it() -> Outcome {
    let mut short = string("Bad", "")?;
    put(&mut short, 0, &16u16.to_le_bytes())?;
    short.truncate(16);
    let table = [
        string("CompanyName", "Acme")?,
        short,
        string("ProductName", "Gizmo")?,
    ];

    assert_eq!(
        keys_found(&pe_with(&versions(vec![one_table(&table)?]))?)?,
        ["CompanyName"]
    );
    Ok(())
}

#[test]
fn a_string_whose_key_fills_it_is_passed_over() -> Outcome {
    let mut keyless = string("Comments", "")?;
    put(&mut keyless, 0, &24u16.to_le_bytes())?;
    keyless.truncate(24);
    put(&mut keyless, 22, &utf16("s"))?;
    let table = [keyless, string("CompanyName", "Acme")?];

    assert_eq!(
        keys_found(&pe_with(&versions(vec![one_table(&table)?]))?)?,
        ["CompanyName"]
    );
    Ok(())
}

#[test]
fn a_header_that_does_not_parse_has_no_layout_and_so_no_version_information() -> Outcome {
    let mut pe = pe_with(&versions(vec![data(&[("Comments", "x")])?]))?;
    put(&mut pe, 0x80, b"XX\0\0")?;

    assert_eq!(
        executable_layout(
            ObjectKind::WindowsExecutable,
            &pe.as_slice(),
            &WorkMeter::unlimited(),
            VersionInformationNeed::Wanted,
            &mut RoomForVersionInformation::within(&BoundedMemory::default())
        )?,
        None
    );
    Ok(())
}

struct CountedReads<'b> {
    bytes: &'b [u8],
    read: Cell<u64>,
}

impl ObjectBytes for CountedReads<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        self.read.set(self.read.get().saturating_add(wanted));
        self.bytes.read_at(offset, into)
    }
}

const NAME_ENTRIES: u32 = 0xffff;
const ENTRY_BYTES: u32 = 8;
const SUBDIRECTORY_CLAIMING_EVERY_ENTRY: u32 = 0xffff_0000;

fn language_directories_overlapping_in_one_run() -> Outcome<Vec<u8>> {
    let name_directory_at = 0x18u32;
    let run_at = name_directory_at
        .saturating_add(16)
        .saturating_add(NAME_ENTRIES.saturating_mul(ENTRY_BYTES));
    let run_entries = NAME_ENTRIES.saturating_mul(2).saturating_add(4);
    let length = run_at.saturating_add(run_entries.saturating_mul(ENTRY_BYTES));
    let mut tree = vec![0u8; usize::try_from(length)?];
    put(&mut tree, 14, &1u16.to_le_bytes())?;
    put(&mut tree, 16, &VERSION_TYPE.to_le_bytes())?;
    put(
        &mut tree,
        20,
        &(SUBDIRECTORY | name_directory_at).to_le_bytes(),
    )?;
    let names = usize::try_from(name_directory_at)?;
    put(&mut tree, names.saturating_add(14), &u16::MAX.to_le_bytes())?;
    for index in 0..NAME_ENTRIES {
        let entry = names
            .saturating_add(16)
            .saturating_add(usize::try_from(index.saturating_mul(ENTRY_BYTES))?);
        let language_directory = run_at.saturating_add(index.saturating_mul(ENTRY_BYTES));
        put(&mut tree, entry, &1u32.to_le_bytes())?;
        put(
            &mut tree,
            entry.saturating_add(4),
            &(SUBDIRECTORY | language_directory).to_le_bytes(),
        )?;
    }
    for index in 0..run_entries {
        let entry = usize::try_from(run_at.saturating_add(index.saturating_mul(ENTRY_BYTES)))?;
        put(
            &mut tree,
            entry.saturating_add(4),
            &SUBDIRECTORY_CLAIMING_EVERY_ENTRY.to_le_bytes(),
        )?;
    }
    pe_with_resources(&tree, length, 16)
}

#[test]
fn language_directories_overlapping_in_one_run_are_read_once_in_work_bounded_by_the_file() -> Outcome
{
    let pe = language_directories_overlapping_in_one_run()?;
    let counted = CountedReads {
        bytes: &pe,
        read: Cell::new(0),
    };
    let work = WorkMeter::unlimited();

    let layout = executable_layout(
        ObjectKind::WindowsExecutable,
        &counted,
        &work,
        VersionInformationNeed::Wanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )?
    .ok_or("the header parses")?;

    let length = u64::try_from(pe.len())?;
    assert_eq!(layout.version_information, PlacesMarked::default());
    assert!(
        counted.read.get() <= length.saturating_mul(2),
        "{} bytes read from a {length}-byte file",
        counted.read.get()
    );
    assert!(
        work.spent() <= length.saturating_mul(2),
        "{} units of work for a {length}-byte file",
        work.spent()
    );
    Ok(())
}

#[test]
fn version_information_is_not_read_unless_wanted() -> Outcome {
    let pe = pe_with(&versions(vec![data(&[("Comments", "x")])?]))?;

    let layout = executable_layout(
        ObjectKind::WindowsExecutable,
        &pe.as_slice(),
        &WorkMeter::unlimited(),
        VersionInformationNeed::NotWanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )?
    .ok_or("the header parses")?;

    assert_eq!(layout.version_information, PlacesMarked::default());
    assert_eq!(layout.sections.len(), 2);
    Ok(())
}

#[test]
fn running_out_of_work_in_the_version_information_is_reported_and_no_layout_is_given() -> Outcome {
    let pe = pe_with(&versions(vec![data(&[("Comments", "x")])?]))?;
    let whole = WorkMeter::unlimited();
    executable_layout(
        ObjectKind::WindowsExecutable,
        &pe.as_slice(),
        &whole,
        VersionInformationNeed::Wanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )?;

    for allowed in [0, whole.spent().saturating_sub(1)] {
        let work = WorkMeter::allowing(allowed);
        let layout = executable_layout(
            ObjectKind::WindowsExecutable,
            &pe.as_slice(),
            &work,
            VersionInformationNeed::Wanted,
            &mut RoomForVersionInformation::within(&BoundedMemory::default()),
        );

        assert!(
            matches!(layout, Err(InputError::WorkSpent)),
            "{allowed} of {} units: {layout:?}",
            whole.spent()
        );
        assert!(work.ran_out(), "{allowed} units");
    }
    Ok(())
}

#[test]
fn a_language_directory_listing_more_entries_than_a_sixteen_bit_count_holds_is_read_whole()
-> Outcome {
    let half = 0x8000u16;
    let mut ids = vec![data(&[("Comments", "kept")])?];
    ids.extend((1..half).map(|_| Entry::Raw(ENGLISH, SUBDIRECTORY)));
    let named: Vec<Entry> = (0..half)
        .map(|_| Entry::Raw(ENGLISH, SUBDIRECTORY))
        .collect();
    let languages = Directory {
        named,
        ids,
        claimed_ids: None,
    };
    let tree = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![Entry::Directory(1, languages)]),
    )]);

    assert_eq!(keys_found(&pe_with(&tree)?)?, ["Comments"]);
    Ok(())
}

#[test]
fn a_language_directory_that_cannot_be_read_or_is_cut_short_is_passed_over() -> Outcome {
    let cut_short = Directory {
        ids: vec![data(&[("ProductName", "kept")])?],
        claimed_ids: Some(u16::MAX),
        ..Directory::default()
    };
    let tree = Directory::of_ids(vec![Entry::Directory(
        VERSION_TYPE,
        Directory::of_ids(vec![
            Entry::Raw(1, SUBDIRECTORY | 0x7fff_fff0),
            Entry::Directory(
                2,
                Directory::of_ids(vec![data(&[("CompanyName", "first")])?]),
            ),
            Entry::Directory(3, cut_short),
            Entry::Directory(4, Directory::of_ids(vec![data(&[("Comments", "after")])?])),
        ]),
    )]);
    let resources = tree.laid_out()?;
    let mut pe = pe_with_resources(&resources, u32::try_from(resources.len())?, 16)?;
    pe.truncate(RESOURCES_AT.saturating_add(resources.len()));

    assert_eq!(keys_found(&pe)?, ["CompanyName", "ProductName", "Comments"]);
    Ok(())
}

fn work_spent_with_aliases(aliases: u32) -> Outcome<u64> {
    let strings: Vec<(String, String)> = (0..100)
        .map(|index| (format!("Key{index:03}"), "value".to_owned()))
        .collect();
    let strings: Vec<(&str, &str)> = strings
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let resource = version_resource(&strings)?;
    let language_directory_at = 48u32;
    let blob_at = language_directory_at
        .saturating_add(16)
        .saturating_add(aliases.saturating_add(1).saturating_mul(8))
        .saturating_add(16);
    let size = u32::try_from(resource.len())?;
    let mut languages = vec![Entry::Data(ENGLISH, resource)];
    languages.extend(
        (0..aliases)
            .map(|_| Entry::DataPointer(ENGLISH, RESOURCES_ADDRESS.saturating_add(blob_at), size)),
    );
    let pe = pe_with(&versions(languages))?;
    let work = WorkMeter::unlimited();
    let layout = executable_layout(
        ObjectKind::WindowsExecutable,
        &pe.as_slice(),
        &work,
        VersionInformationNeed::Wanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )?
    .ok_or("the header parses")?;
    assert_eq!(layout.version_information.count(), 100);
    Ok(work.spent())
}

#[test]
fn a_resource_listed_many_times_has_its_keys_kept_once() -> Outcome {
    let aliases = 4000u32;
    let once = work_spent_with_aliases(0)?;
    let many = work_spent_with_aliases(aliases)?;

    assert!(
        many.saturating_sub(once) <= u64::from(aliases).saturating_mul(once) / 50,
        "{many} units of work with {aliases} aliases, {once} with none"
    );
    Ok(())
}

struct Sparse {
    length: u64,
    regions: Vec<(u64, Vec<u8>)>,
}

impl ObjectBytes for Sparse {
    fn length(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        into.fill(0);
        for (start, bytes) in &self.regions {
            for (index, byte) in into.iter_mut().enumerate() {
                let at = offset.saturating_add(u64::try_from(index).unwrap_or(u64::MAX));
                if let Some(found) = at
                    .checked_sub(*start)
                    .and_then(|inside| usize::try_from(inside).ok())
                    .and_then(|inside| bytes.get(inside))
                {
                    *byte = *found;
                }
            }
        }
        Ok(())
    }
}

const BEYOND_FOUR_GIB_SECTION: u32 = 0x1000_0000;
const BEYOND_FOUR_GIB_RAW: u32 = 0x7fff_fe00;
const BEYOND_FOUR_GIB_DATA_AT: u64 = 0xffff_fd00;

fn executable_with_a_key_beyond_four_gibibytes() -> Outcome<Sparse> {
    let strings: Vec<(String, String)> = (0..40)
        .map(|index| (format!("Key{index:02}"), "value".to_owned()))
        .collect();
    let strings: Vec<(&str, &str)> = strings
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let resource = version_resource(&strings)?;
    let data_address = BEYOND_FOUR_GIB_SECTION.saturating_add(u32::try_from(
        BEYOND_FOUR_GIB_DATA_AT.saturating_sub(u64::from(BEYOND_FOUR_GIB_RAW)),
    )?);
    let size = u32::try_from(resource.len())?;
    let tree = versions(vec![Entry::DataPointer(ENGLISH, data_address, size)]).laid_out()?;
    let mut headers = pe_with_resources(&tree, u32::try_from(tree.len())?, 16)?;
    let new_header = 0x80usize;
    put(
        &mut headers,
        new_header.saturating_add(6),
        &3u16.to_le_bytes(),
    )?;
    let third_section = new_header
        .saturating_add(24)
        .saturating_add(0xe0)
        .saturating_add(80);
    for (at, value) in [
        (8, 0x1000u32),
        (12, BEYOND_FOUR_GIB_SECTION),
        (16, 0x7fff_ffff),
        (20, BEYOND_FOUR_GIB_RAW),
    ] {
        put(
            &mut headers,
            third_section.saturating_add(at),
            &value.to_le_bytes(),
        )?;
    }
    let length = BEYOND_FOUR_GIB_DATA_AT.saturating_add(u64::try_from(resource.len())?);
    Ok(Sparse {
        length,
        regions: vec![(0, headers), (BEYOND_FOUR_GIB_DATA_AT, resource)],
    })
}

#[test]
fn a_key_beyond_four_gibibytes_keeps_its_whole_offset() -> Outcome {
    let executable = executable_with_a_key_beyond_four_gibibytes()?;

    let layout = executable_layout(
        ObjectKind::WindowsExecutable,
        &executable,
        &WorkMeter::unlimited(),
        VersionInformationNeed::Wanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )?
    .ok_or("the header parses")?;

    assert_eq!(layout.version_information.count(), 40);
    let beyond = layout
        .version_information
        .iter()
        .filter(|at| *at > u64::from(u32::MAX))
        .count();
    assert!(beyond > 0, "{:x?}", layout.version_information);
    for at in layout.version_information.iter() {
        let mut key = [0u8; 6];
        executable.read_at(at, &mut key)?;
        assert_eq!(&key, b"K\0e\0y\0");
    }
    Ok(())
}

fn many_resources(resources: u32) -> Outcome<Vec<u8>> {
    let strings: Vec<(String, String)> = (0..1500)
        .map(|index| (format!("K{index:04}"), "v".to_owned()))
        .collect();
    let strings: Vec<(&str, &str)> = strings
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let languages = (0..resources)
        .map(|_| data(&strings))
        .collect::<Outcome<Vec<Entry>>>()?;
    pe_with(&versions(languages))
}

fn keys_within(pe: &[u8], most: u64) -> Outcome<(Vec<u64>, bool, u64)> {
    let memory = BoundedMemory::bounded_by(Some(most));
    let mut room = RoomForVersionInformation::within(&memory);
    let layout = executable_layout(
        ObjectKind::WindowsExecutable,
        &pe,
        &WorkMeter::unlimited(),
        VersionInformationNeed::Wanted,
        &mut room,
    )?
    .ok_or("the header parses")?;
    Ok((
        layout.version_information.iter().collect(),
        room.left_some_out(),
        memory.held(),
    ))
}

#[test]
fn the_keys_of_the_version_information_are_held_in_less_than_a_seventh_of_the_file() -> Outcome {
    let pe = many_resources(40)?;

    let (keys, left_some_out, held) = keys_within(&pe, u64::MAX)?;

    assert_eq!(keys.len(), 60_000);
    assert!(!left_some_out);
    let length = u64::try_from(pe.len())?;
    assert!(
        held > 0 && held <= length / 7 + 2 * 768,
        "{held} bytes held for the keys of a {length}-byte file"
    );
    Ok(())
}

#[test]
fn keys_of_the_version_information_past_the_room_are_told_to_be_left_out() -> Outcome {
    let pe = many_resources(8)?;
    let (every_key, ..) = keys_within(&pe, u64::MAX)?;

    for most in [0, 3_000, 30_000] {
        let (keys, left_some_out, held) = keys_within(&pe, most)?;

        assert!(left_some_out, "{most} bytes");
        assert!(held <= most, "{held} of {most} bytes");
        assert!(
            keys.len() < every_key.len() && keys.iter().all(|key| every_key.contains(key)),
            "{} keys within {most} bytes",
            keys.len()
        );
        assert_eq!(keys.is_empty(), most == 0, "{most} bytes");
    }
    Ok(())
}

fn languages_pointing_at(resources: &[(u32, u32)]) -> Vec<Entry> {
    resources
        .iter()
        .map(|&(at, size)| Entry::DataPointer(ENGLISH, RESOURCES_ADDRESS.saturating_add(at), size))
        .collect()
}

fn read_counting(pe: &[u8]) -> Outcome<(Vec<String>, u64, u64)> {
    let counted = CountedReads {
        bytes: pe,
        read: Cell::new(0),
    };
    let work = WorkMeter::unlimited();
    let layout = executable_layout(
        ObjectKind::WindowsExecutable,
        &counted,
        &work,
        VersionInformationNeed::Wanted,
        &mut RoomForVersionInformation::within(&BoundedMemory::default()),
    )?
    .ok_or("the header parses")?;
    let keys = layout
        .version_information
        .iter()
        .map(|at| key_at(pe, usize::try_from(at)?))
        .collect::<Outcome<Vec<String>>>()?;
    Ok((keys, counted.read.get(), work.spent()))
}

fn string_without_zeros(key: &str) -> Outcome<Vec<u8>> {
    let mut bytes = string(key, "v")?;
    put(&mut bytes, 4, &0x0101u16.to_le_bytes())?;
    Ok(bytes)
}

#[test]
fn resources_met_out_of_order_across_pages_are_read_whole_without_reading_the_file_again() -> Outcome
{
    const PAGE: usize = 4096;
    const PAGES: usize = 90;
    let resource = |name: String| -> Outcome<Vec<u8>> {
        version_info(&[string_file_info(&[string_table(&[
            string_without_zeros(&name)?,
        ])?])?])
    };
    let mut tree = Directory::laid_out(&versions(languages_pointing_at(&vec![(0, 0); PAGES * 2])))?;
    let first_page = RESOURCES_AT
        .saturating_add(tree.len())
        .next_multiple_of(PAGE)
        .saturating_sub(RESOURCES_AT);
    let page_at = |page: usize| first_page.saturating_add(page.saturating_mul(PAGE));
    tree.resize(page_at(PAGES), 0);
    let mut inside = Vec::new();
    let mut across = Vec::new();
    for visited in 0..PAGES {
        let page = visited.saturating_mul(37) % PAGES;
        inside.push((page_at(page).saturating_add(1024), format!("Inside{page}")));
    }
    for page in 0..PAGES.saturating_sub(1) {
        let key = format!("{}{page}", "Across".repeat(20));
        across.push((page_at(page).saturating_add(PAGE - 256), key));
    }
    let mut pointed_at = Vec::new();
    for (at, name) in inside.iter().chain(&across) {
        let contents = resource(name.clone())?;
        put(&mut tree, *at, &contents)?;
        pointed_at.push((u32::try_from(*at)?, u32::try_from(contents.len())?));
    }
    let listed = versions(languages_pointing_at(&pointed_at)).laid_out()?;
    put(&mut tree, 0, &listed)?;
    let pe = pe_with_resources(&tree, u32::try_from(tree.len())?, 16)?;

    let (mut keys, read, _) = read_counting(&pe)?;

    let mut expected: Vec<String> = inside
        .into_iter()
        .chain(across)
        .map(|(_, name)| name)
        .collect();
    keys.sort();
    expected.sort();
    assert!(
        keys == expected,
        "{} of {} keys as they are written",
        keys.iter().filter(|key| expected.contains(key)).count(),
        expected.len()
    );
    let length = u64::try_from(pe.len())?;
    assert!(
        read <= length.saturating_mul(3) / 2,
        "{read} bytes read from a {length}-byte file"
    );
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shared {
    Strings,
    Tables,
}

fn resources_inside_one_another(
    kind: Shared,
    shared: &[u8],
    resources: usize,
    listed: usize,
) -> Outcome<Vec<u8>> {
    let whole = version_info(&[string_file_info(&[string_table(&[string("F", "v")?])?])?])?;
    let headers = whole.len().saturating_sub(string("F", "v")?.len());
    let opening = headers.saturating_add(16 + 4);
    let shared_at = opening.saturating_mul(resources).saturating_add(headers);
    let end = shared_at.saturating_add(shared.len());
    let table_end = match kind {
        Shared::Strings => end,
        Shared::Tables => shared_at,
    };
    let mut nested = vec![0u8; end];
    put(&mut nested, shared_at, shared)?;
    let mut pointed_at = Vec::new();
    for at in (0..resources).map(|index| index.saturating_mul(opening)) {
        put(
            &mut nested,
            at,
            whole.get(..headers).ok_or("the headers come first")?,
        )?;
        let left = end.saturating_sub(at);
        for (block_at, length) in [
            (0, left),
            (0x5c, left.saturating_sub(0x5c)),
            (
                0x5c + 0x24,
                table_end.saturating_sub(at.saturating_add(0x5c + 0x24)),
            ),
            (headers, opening),
        ] {
            let length = u16::try_from(length)?;
            put(
                &mut nested,
                at.saturating_add(block_at),
                &length.to_le_bytes(),
            )?;
        }
        put(
            &mut nested,
            at.saturating_add(headers).saturating_add(6),
            &utf16("F"),
        )?;
        pointed_at.push((at, left));
    }
    let listing = |start: usize| -> Outcome<Vec<u8>> {
        let listed = pointed_at
            .iter()
            .take(listed)
            .map(|&(at, size)| {
                Ok((
                    u32::try_from(start.saturating_add(at))?,
                    u32::try_from(size)?,
                ))
            })
            .collect::<Outcome<Vec<(u32, u32)>>>()?;
        versions(languages_pointing_at(&listed)).laid_out()
    };
    let mut tree = listing(listing(0)?.len())?;
    tree.extend_from_slice(&nested);
    pe_with_resources(&tree, u32::try_from(tree.len())?, 16)
}

#[test]
fn what_resources_inside_one_another_share_is_followed_once_in_work_linear_in_the_file() -> Outcome
{
    const RESOURCES: usize = 150;
    const MOST_UNITS_FOR_A_RESOURCE: usize = 350;
    let with_a_key = string("K", "value")?;
    let mut without_a_key = vec![b'K'; with_a_key.len()];
    put(
        &mut without_a_key,
        0,
        &u16::try_from(with_a_key.len())?.to_le_bytes(),
    )?;
    let mut empty_table = vec![0; 28];
    put(&mut empty_table, 0, &28u16.to_le_bytes())?;
    for (name, kind, shared, keys_in_each) in [
        ("strings with keys", Shared::Strings, with_a_key, 1),
        ("strings without a key", Shared::Strings, without_a_key, 0),
        ("empty tables", Shared::Tables, empty_table, 0),
    ] {
        let repeated = 30_000 / shared.len();
        let shared = shared.repeat(repeated);
        let once = resources_inside_one_another(kind, &shared, RESOURCES, 1)?;
        let each = resources_inside_one_another(kind, &shared, RESOURCES, RESOURCES)?;

        let (keys, _, units_of_one) = read_counting(&once)?;
        assert_eq!(keys.len(), repeated * keys_in_each + RESOURCES, "{name}");
        let (keys, _, units_of_each) = read_counting(&each)?;
        assert_eq!(keys.len(), repeated * keys_in_each + RESOURCES, "{name}");
        assert!(
            units_of_each.saturating_sub(units_of_one)
                <= u64::try_from(RESOURCES * MOST_UNITS_FOR_A_RESOURCE)?,
            "{name}: {units_of_one} units for one resource, {units_of_each} for {RESOURCES}"
        );
        assert!(
            units_of_each <= u64::try_from(each.len() * 2)?,
            "{name}: {units_of_each} units for {} bytes",
            each.len()
        );
    }
    Ok(())
}

#[test]
fn a_read_from_a_page_kept_long_ago_costs_more_than_one_from_the_page_last_read() -> Outcome {
    const PAGE: usize = 4096;
    const PAGES: usize = 24;
    const READS: usize = 2_000;
    let units_reading_from = |pages: usize| -> Outcome<u64> {
        let pointing_at = |first_page: usize| -> Outcome<Vec<u8>> {
            let resources = (0..READS)
                .map(|read| {
                    let page = read.checked_rem(pages).unwrap_or(0);
                    let at = first_page
                        .saturating_add(page.saturating_mul(PAGE))
                        .saturating_add(read.saturating_mul(2));
                    Ok((u32::try_from(at)?, 0x100))
                })
                .collect::<Outcome<Vec<(u32, u32)>>>()?;
            versions(languages_pointing_at(&resources)).laid_out()
        };
        let first_page = pointing_at(0)?.len().next_multiple_of(PAGE);
        let mut tree = pointing_at(first_page)?;
        tree.resize(first_page.saturating_add(PAGES.saturating_mul(PAGE)), 0);
        let pe = pe_with_resources(&tree, u32::try_from(tree.len())?, 16)?;
        let (_, _, units) = read_counting(&pe)?;
        Ok(units)
    };

    let from_one_page = units_reading_from(1)?;
    let from_many = units_reading_from(PAGES)?;

    assert!(
        from_many.saturating_sub(from_one_page) >= u64::try_from(READS.saturating_mul(5))?,
        "{from_many} units reading from {PAGES} pages in turn, {from_one_page} from one"
    );
    Ok(())
}
