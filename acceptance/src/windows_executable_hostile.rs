use super::windows_executable::{WindowsExecutable, WindowsSection, with_resource_directory};

pub const NAME_OF_EVERY_RESOURCE: u32 = 11111;
const SUBDIRECTORY: u32 = 0x8000_0000;
const DIRECTORY_BYTES: usize = 16;
const ENTRY_BYTES: usize = 8;
const ICON_TYPE: u32 = 3;
const RAW_DATA_TYPE: u32 = 10;
const ICON_GROUP_TYPE: u32 = 14;
const VERSION_TYPE: u32 = 16;
const EVERY_BYTE: u8 = 1;
const EVERY_ENTRY: u32 = 0x0101_0101;
const ENTRIES_OF_A_DIRECTORY: usize = 2 * 0x0101;
const BYTES_BETWEEN_DIRECTORIES: usize = 512;
const TREE_ADDRESS: u32 = 0x2000;
const DATA_ENTRY_ADDRESS: u32 = TREE_ADDRESS + EVERY_ENTRY;
const DATA_ADDRESS: u32 = DATA_ENTRY_ADDRESS & !0xfff;
const DATA_ENTRY_AT: usize = 0x101;
const DATA_BYTES: u32 = 0x1000;
const TREE_AT: usize = 0x400;
const RESOURCE_BYTES: u32 = 0x60;
const ICONS_OF_THE_GROUP: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourcesWalked {
    Versions,
    InstallerData,
    IconGroups,
    IconsOfAGroup,
}

pub const EVERY_WALK: [ResourcesWalked; 4] = [
    ResourcesWalked::Versions,
    ResourcesWalked::InstallerData,
    ResourcesWalked::IconGroups,
    ResourcesWalked::IconsOfAGroup,
];

#[must_use]
pub fn languages_at_every_byte_naming_one_refused_data_entry(
    walked: ResourcesWalked,
    bytes_of_languages: usize,
    text_after: &[u8],
) -> Vec<u8> {
    let tree = tree(walked, bytes_of_languages);
    let tree_bytes = tree.len().next_multiple_of(0x1000);
    let data_at = TREE_AT.saturating_add(tree_bytes);
    let data_end = data_at.saturating_add(low_32(DATA_BYTES));
    let mut bytes = WindowsExecutable {
        entry_point_address: TREE_ADDRESS,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![
            WindowsSection {
                virtual_address: TREE_ADDRESS,
                virtual_size: as_u32(tree_bytes),
                raw_pointer: as_u32(TREE_AT),
                raw_size: as_u32(tree_bytes),
            },
            WindowsSection {
                virtual_address: DATA_ADDRESS,
                virtual_size: DATA_BYTES,
                raw_pointer: as_u32(data_at),
                raw_size: DATA_BYTES,
            },
        ],
        length: data_end,
    }
    .bytes();
    put(&mut bytes, TREE_AT, &tree);
    let data_entry_at = data_at.saturating_add(DATA_ENTRY_AT);
    put_u32(&mut bytes, data_entry_at, DATA_ENTRY_ADDRESS + 16);
    put_u32(&mut bytes, data_entry_at.saturating_add(4), RESOURCE_BYTES);
    put(
        &mut bytes,
        data_entry_at.saturating_add(16),
        &version_information_with_the_wrong_fixed_part(),
    );
    with_resource_directory(&mut bytes, TREE_ADDRESS, as_u32(tree.len()));
    bytes.extend_from_slice(text_after);
    bytes
}

fn tree(walked: ResourcesWalked, bytes_of_languages: usize) -> Vec<u8> {
    let last_directory = bytes_of_languages
        .saturating_sub(DIRECTORY_BYTES.saturating_add(ENTRIES_OF_A_DIRECTORY * ENTRY_BYTES));
    let directories: Vec<usize> = (0..ENTRY_BYTES)
        .flat_map(|residue| (residue..last_directory).step_by(BYTES_BETWEEN_DIRECTORIES))
        .collect();
    let mut tree = Vec::new();
    let resource_type = match walked {
        ResourcesWalked::Versions => VERSION_TYPE,
        ResourcesWalked::InstallerData => RAW_DATA_TYPE,
        ResourcesWalked::IconGroups => ICON_GROUP_TYPE,
        ResourcesWalked::IconsOfAGroup => ICON_TYPE,
    };
    let mut types = vec![resource_type];
    if walked == ResourcesWalked::IconsOfAGroup {
        types.push(ICON_GROUP_TYPE);
    }
    directory(&mut tree, types.len());
    let names_at = directory(&mut tree, directories.len());
    if let [first, rest @ ..] = types.as_slice() {
        entry(&mut tree, 0, 0, *first, SUBDIRECTORY | as_u32(names_at));
        for group in rest {
            let group_at = group_of_icons(&mut tree);
            entry(&mut tree, 0, 1, *group, SUBDIRECTORY | as_u32(group_at));
        }
    }
    let languages_at = tree.len();
    for (index, directory) in directories.iter().enumerate() {
        let directory_at = as_u32(languages_at.saturating_add(*directory));
        entry(
            &mut tree,
            names_at,
            index,
            NAME_OF_EVERY_RESOURCE,
            SUBDIRECTORY | directory_at,
        );
    }
    tree.resize(languages_at.saturating_add(bytes_of_languages), EVERY_BYTE);
    tree
}

fn group_of_icons(tree: &mut Vec<u8>) -> usize {
    let names_at = directory(tree, 1);
    let languages_at = directory(tree, 1);
    entry(tree, names_at, 0, 1, SUBDIRECTORY | as_u32(languages_at));
    let data_entry_at = tree.len();
    entry(tree, languages_at, 0, 1, as_u32(data_entry_at));
    let mut group = vec![0, 0, 1, 0];
    group.extend(as_u16(ICONS_OF_THE_GROUP).to_le_bytes());
    for _ in 0..ICONS_OF_THE_GROUP {
        group.extend([0; 12]);
        group.extend(
            u16::try_from(NAME_OF_EVERY_RESOURCE)
                .unwrap_or(0)
                .to_le_bytes(),
        );
    }
    let group_address = TREE_ADDRESS.saturating_add(as_u32(data_entry_at.saturating_add(16)));
    tree.resize(data_entry_at.saturating_add(16), 0);
    put_u32(tree, data_entry_at, group_address);
    put_u32(tree, data_entry_at.saturating_add(4), as_u32(group.len()));
    tree.extend(group);
    names_at
}

fn version_information_with_the_wrong_fixed_part() -> Vec<u8> {
    let mut header = Vec::new();
    header.extend(as_u16(low_32(RESOURCE_BYTES)).to_le_bytes());
    header.extend(0x34u16.to_le_bytes());
    header.extend(0u16.to_le_bytes());
    header.extend(
        "VS_VERSION_INFO\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    header.resize(low_32(RESOURCE_BYTES), 0);
    header
}

fn directory(tree: &mut Vec<u8>, ids: usize) -> usize {
    let at = tree.len();
    let entries_at = at.saturating_add(DIRECTORY_BYTES);
    tree.resize(
        entries_at.saturating_add(ids.saturating_mul(ENTRY_BYTES)),
        0,
    );
    put(tree, at.saturating_add(14), &as_u16(ids).to_le_bytes());
    at
}

fn entry(tree: &mut [u8], directory_at: usize, index: usize, name: u32, offset: u32) {
    let at = directory_at
        .saturating_add(DIRECTORY_BYTES)
        .saturating_add(index.saturating_mul(ENTRY_BYTES));
    put_u32(tree, at, name);
    put_u32(tree, at.saturating_add(4), offset);
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    put(bytes, at, &value.to_le_bytes());
}

fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    if let Some(place) = bytes.get_mut(at..at.saturating_add(field.len())) {
        place.copy_from_slice(field);
    }
}

fn as_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn as_u16(value: usize) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

fn low_32(value: u32) -> usize {
    usize::try_from(value).unwrap_or(0)
}
