const NEW_HEADER_AT: usize = 0x80;
const NEW_HEADER_POINTER_AT: usize = 0x3c;
const FILE_HEADER_BYTES: usize = 20;
const OPTIONAL_HEADER_BYTES: usize = 0xe0;
const SECTION_HEADER_BYTES: usize = 40;
const PE32_MAGIC: u16 = 0x10b;
const I386: u16 = 0x14c;
const EXECUTABLE_IMAGE: u16 = 0x0102;
const DATA_DIRECTORIES: u32 = 16;

#[derive(Debug, Clone)]
pub struct WindowsSection {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_pointer: u32,
    pub raw_size: u32,
}

#[derive(Debug, Clone)]
pub struct WindowsExecutable {
    pub entry_point_address: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub headers_size: u32,
    pub sections: Vec<WindowsSection>,
    pub length: usize,
}

impl WindowsExecutable {
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; self.length];
        let mut put = |at: usize, field: &[u8]| {
            if let Some(place) = bytes.get_mut(at..at.saturating_add(field.len())) {
                place.copy_from_slice(field);
            }
        };
        put(0, b"MZ");
        put(
            NEW_HEADER_POINTER_AT,
            &u32::try_from(NEW_HEADER_AT).unwrap_or(0).to_le_bytes(),
        );
        put(NEW_HEADER_AT, b"PE\0\0");
        let file_header = NEW_HEADER_AT.saturating_add(4);
        put(file_header, &I386.to_le_bytes());
        put(
            file_header.saturating_add(2),
            &u16::try_from(self.sections.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        put(
            file_header.saturating_add(16),
            &u16::try_from(OPTIONAL_HEADER_BYTES)
                .unwrap_or(0)
                .to_le_bytes(),
        );
        put(
            file_header.saturating_add(18),
            &EXECUTABLE_IMAGE.to_le_bytes(),
        );
        let optional = file_header.saturating_add(FILE_HEADER_BYTES);
        let last_end = self
            .sections
            .iter()
            .map(|section| section.virtual_address.saturating_add(section.virtual_size))
            .max()
            .unwrap_or(self.headers_size);
        let fields: [(usize, u32); 7] = [
            (16, self.entry_point_address),
            (28, 0x0040_0000),
            (32, self.section_alignment),
            (36, self.file_alignment),
            (56, last_end),
            (60, self.headers_size),
            (92, DATA_DIRECTORIES),
        ];
        put(optional, &PE32_MAGIC.to_le_bytes());
        for (at, value) in fields {
            put(optional.saturating_add(at), &value.to_le_bytes());
        }
        put(optional.saturating_add(68), &2u16.to_le_bytes());
        let table = optional.saturating_add(OPTIONAL_HEADER_BYTES);
        for (index, section) in self.sections.iter().enumerate() {
            let at = table.saturating_add(index.saturating_mul(SECTION_HEADER_BYTES));
            put(at, format!(".s{index}").as_bytes());
            for (offset, value) in [
                (8, section.virtual_size),
                (12, section.virtual_address),
                (16, section.raw_size),
                (20, section.raw_pointer),
                (36, 0x6000_0020),
            ] {
                put(at.saturating_add(offset), &value.to_le_bytes());
            }
        }
        bytes
    }
}

const IMPORT_DIRECTORY_AT: usize = NEW_HEADER_AT + 4 + FILE_HEADER_BYTES + 96 + 8;
const RESOURCE_DIRECTORY_AT: usize = NEW_HEADER_AT + 4 + FILE_HEADER_BYTES + 96 + 16;
const VERSION_TYPE: u32 = 0x10;
const SUBDIRECTORY: u32 = 0x8000_0000;
const ENGLISH: u32 = 0x409;

pub enum VersionResource<'s> {
    Strings(&'s [(&'s str, &'s str)]),
    StringsThenDamage(&'s [(&'s str, &'s str)], (&'s str, &'s str)),
    PastTheEnd,
}

pub fn with_resource_directory(bytes: &mut [u8], address: u32, size: u32) {
    for (at, value) in [(0, address), (4, size)] {
        let at = RESOURCE_DIRECTORY_AT.saturating_add(at);
        if let Some(place) = bytes.get_mut(at..at.saturating_add(4)) {
            place.copy_from_slice(&value.to_le_bytes());
        }
    }
}

pub const VERSION_NAMES_AT: usize = 0x18;
pub const VERSION_LANGUAGES_AT: usize = 0x38;

#[must_use]
pub fn version_resources(address: u32, resources: &[VersionResource<'_>]) -> Vec<u8> {
    let languages_at = VERSION_LANGUAGES_AT;
    let data_entries_at = placed(languages_at.saturating_add(16), 8, resources.len());
    let mut bytes = vec![0u8; placed(data_entries_at, 16, resources.len())];
    let put = |bytes: &mut Vec<u8>, at: usize, value: u32| {
        if let Some(place) = bytes.get_mut(at..at.saturating_add(4)) {
            place.copy_from_slice(&value.to_le_bytes());
        }
    };
    put(&mut bytes, 12, 1 << 16);
    put(&mut bytes, 16, VERSION_TYPE);
    put(&mut bytes, 20, SUBDIRECTORY | 0x18);
    put(&mut bytes, VERSION_NAMES_AT + 12, 2 << 16);
    for name in [1u32, 2] {
        let entry = placed(
            VERSION_NAMES_AT.saturating_add(16),
            8,
            usize::try_from(name).unwrap_or(0).saturating_sub(1),
        );
        put(&mut bytes, entry, name);
        put(
            &mut bytes,
            entry.saturating_add(4),
            SUBDIRECTORY | u32::try_from(VERSION_LANGUAGES_AT).unwrap_or(0),
        );
    }
    let languages = u32::try_from(resources.len()).unwrap_or(0);
    put(&mut bytes, languages_at + 12, languages << 16);
    for (index, resource) in resources.iter().enumerate() {
        let data_entry = placed(data_entries_at, 16, index);
        let language = placed(languages_at.saturating_add(16), 8, index);
        put(&mut bytes, language, ENGLISH);
        put(
            &mut bytes,
            language.saturating_add(4),
            u32::try_from(data_entry).unwrap_or(0),
        );
        let (contents_address, size) = match resource {
            VersionResource::Strings(_) | VersionResource::StringsThenDamage(..) => {
                let contents = version_information(resource);
                let contents_at = bytes.len();
                bytes.extend_from_slice(&contents);
                bytes.resize(bytes.len().next_multiple_of(4), 0);
                (
                    address.saturating_add(u32::try_from(contents_at).unwrap_or(0)),
                    u32::try_from(contents.len()).unwrap_or(0),
                )
            }
            VersionResource::PastTheEnd => (address, 0x10_0000),
        };
        put(&mut bytes, data_entry, contents_address);
        put(&mut bytes, data_entry.saturating_add(4), size);
    }
    bytes
}

pub const VERSIONS_ADDRESS: u32 = 0x2000;
pub const VERSIONS_AT: usize = 0x600;
const SECTION_ALIGNMENT: usize = 0x1000;

#[must_use]
pub fn program_with_versions(resources: &[VersionResource<'_>]) -> Vec<u8> {
    let tree = version_resources(VERSIONS_ADDRESS, resources);
    let raw_size = tree.len().next_multiple_of(SECTION_ALIGNMENT);
    let section_size = u32::try_from(raw_size).unwrap_or(0);
    let mut bytes = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![
            WindowsSection {
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_pointer: 0x400,
                raw_size: 0x200,
            },
            WindowsSection {
                virtual_address: VERSIONS_ADDRESS,
                virtual_size: section_size,
                raw_pointer: 0x600,
                raw_size: section_size,
            },
        ],
        length: VERSIONS_AT.saturating_add(raw_size),
    }
    .bytes();
    if let Some(place) = bytes.get_mut(VERSIONS_AT..VERSIONS_AT.saturating_add(tree.len())) {
        place.copy_from_slice(&tree);
    }
    with_resource_directory(
        &mut bytes,
        VERSIONS_ADDRESS,
        u32::try_from(tree.len()).unwrap_or(0),
    );
    bytes
}

const fn placed(first: usize, stride: usize, index: usize) -> usize {
    first.saturating_add(stride.saturating_mul(index))
}

#[must_use]
pub fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[must_use]
pub fn version_string_from_its_key(key: &str, value: &str) -> Vec<u8> {
    let mut bytes = utf16(key);
    bytes.extend([0, 0]);
    let key_end = bytes.len().saturating_add(6).next_multiple_of(4);
    bytes.resize(key_end.saturating_sub(6), 0);
    bytes.extend(utf16(value));
    bytes
}

const DAMAGED_STRING_LENGTH: u16 = 16;

fn version_string(key: &str, value: &str) -> Vec<u8> {
    let mut value = utf16(value);
    value.extend([0, 0]);
    let mut string = block(key, &value, value.len() / 2, &[]);
    string.resize(string.len().next_multiple_of(4), 0);
    string
}

fn damaged_string() -> Vec<u8> {
    let mut string = vec![0u8; usize::from(DAMAGED_STRING_LENGTH)];
    if let Some(length) = string.get_mut(..2) {
        length.copy_from_slice(&DAMAGED_STRING_LENGTH.to_le_bytes());
    }
    string
}

fn version_information(resource: &VersionResource<'_>) -> Vec<u8> {
    let mut strings: Vec<u8> = Vec::new();
    let (before, after) = match resource {
        VersionResource::Strings(strings) => (*strings, None),
        VersionResource::StringsThenDamage(strings, after) => (*strings, Some(*after)),
        VersionResource::PastTheEnd => (&[][..], None),
    };
    for (key, value) in before {
        strings.extend(version_string(key, value));
    }
    if let Some((key, value)) = after {
        strings.extend(damaged_string());
        strings.extend(version_string(key, value));
    }
    let table = block("040904b0", &[], 0, &strings);
    let string_file_info = block("StringFileInfo", &[], 0, &table);
    let mut fixed = vec![0u8; 0x34];
    if let Some(signature) = fixed.get_mut(..4) {
        signature.copy_from_slice(&0xfeef_04bdu32.to_le_bytes());
    }
    block("VS_VERSION_INFO", &fixed, 0x34, &string_file_info)
}

fn block(key: &str, value: &[u8], value_length: usize, children: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 6];
    bytes.extend(utf16(key));
    bytes.extend([0, 0]);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes.extend_from_slice(value);
    if !children.is_empty() {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes.extend_from_slice(children);
    }
    let length = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    let value_length = u16::try_from(value_length).unwrap_or(u16::MAX);
    if let Some(header) = bytes.get_mut(..4) {
        header.copy_from_slice(&[length.to_le_bytes(), value_length.to_le_bytes()].concat());
    }
    bytes
}

type ResourcesOfOneType<'c> = (u32, Vec<(u32, Vec<&'c [u8]>)>);

const ICON_TYPE: u32 = 3;
const RAW_DATA_TYPE: u32 = 10;
const ICON_GROUP_TYPE: u32 = 14;
const DIRECTORY_BYTES: usize = 16;
const DIRECTORY_ENTRY_BYTES: usize = 8;
const DATA_ENTRY_BYTES: usize = 16;
const BITMAP_HEADER_BYTES: u32 = 40;

pub struct IconBitmap<'r> {
    pub side: u32,
    pub depth: u16,
    pub palette: &'r [u32],
    pub rows_from_the_top: &'r [Vec<u8>],
}

impl IconBitmap<'_> {
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(BITMAP_HEADER_BYTES.to_le_bytes());
        bytes.extend(self.side.to_le_bytes());
        bytes.extend(self.side.saturating_mul(2).to_le_bytes());
        bytes.extend(1u16.to_le_bytes());
        bytes.extend(self.depth.to_le_bytes());
        bytes.resize(usize::try_from(BITMAP_HEADER_BYTES).unwrap_or(0), 0);
        let mut palette = self.palette.to_vec();
        if self.depth <= 8 {
            palette.resize(1usize.checked_shl(u32::from(self.depth)).unwrap_or(0), 0);
        }
        for entry in palette {
            bytes.extend(entry.to_le_bytes());
        }
        let padded = |bits: u32| {
            usize::try_from(
                self.side
                    .saturating_mul(bits)
                    .div_ceil(32)
                    .saturating_mul(4),
            )
            .unwrap_or(0)
        };
        for row in self.rows_from_the_top.iter().rev() {
            let mut row = row.clone();
            row.resize(padded(u32::from(self.depth)), 0);
            bytes.extend(row);
        }
        let mask = padded(1).saturating_mul(self.rows_from_the_top.len());
        bytes.resize(bytes.len().saturating_add(mask), 0);
        bytes
    }
}

#[must_use]
pub fn icon_group(icon_ids: &[u16]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 1, 0];
    bytes.extend(u16::try_from(icon_ids.len()).unwrap_or(0).to_le_bytes());
    for id in icon_ids {
        bytes.extend([32, 32, 0, 0, 1, 0, 32, 0, 0, 0, 0, 0]);
        bytes.extend(id.to_le_bytes());
    }
    bytes
}

#[must_use]
pub fn icon_resources(
    address: u32,
    groups: &[(u32, Vec<Vec<u8>>)],
    icons: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let types: [ResourcesOfOneType<'_>; 2] = [
        (
            ICON_TYPE,
            icons
                .iter()
                .map(|(id, bitmap)| (u32::from(*id), vec![bitmap.as_slice()]))
                .collect(),
        ),
        (
            ICON_GROUP_TYPE,
            groups
                .iter()
                .map(|(name, languages)| (*name, languages.iter().map(Vec::as_slice).collect()))
                .collect(),
        ),
    ];
    resource_tree(address, &types)
}

#[must_use]
pub fn raw_data_resource(address: u32, name: u32, contents: &[u8]) -> Vec<u8> {
    resource_tree(address, &[(RAW_DATA_TYPE, vec![(name, vec![contents])])])
}

fn resource_tree(address: u32, types: &[ResourcesOfOneType<'_>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    directory(&mut bytes, types.len());
    for (index, (resource_type, names)) in types.iter().enumerate() {
        let entry_at = DIRECTORY_BYTES.saturating_add(index.saturating_mul(DIRECTORY_ENTRY_BYTES));
        put_at(&mut bytes, entry_at, &resource_type.to_le_bytes());
        let names_at = directory(&mut bytes, names.len());
        put_at(
            &mut bytes,
            entry_at.saturating_add(4),
            &(SUBDIRECTORY | offset(names_at)).to_le_bytes(),
        );
        for (position, (name, languages)) in names.iter().enumerate() {
            let name_entry = names_at
                .saturating_add(DIRECTORY_BYTES)
                .saturating_add(position.saturating_mul(DIRECTORY_ENTRY_BYTES));
            let languages_at = directory(&mut bytes, languages.len());
            put_at(&mut bytes, name_entry, &name.to_le_bytes());
            put_at(
                &mut bytes,
                name_entry.saturating_add(4),
                &(SUBDIRECTORY | offset(languages_at)).to_le_bytes(),
            );
            for (language, contents) in (ENGLISH..).zip(languages) {
                let language_entry = languages_at.saturating_add(DIRECTORY_BYTES).saturating_add(
                    usize::try_from(language.saturating_sub(ENGLISH))
                        .unwrap_or(0)
                        .saturating_mul(DIRECTORY_ENTRY_BYTES),
                );
                let data_entry = data(&mut bytes, address, contents);
                put_at(&mut bytes, language_entry, &language.to_le_bytes());
                put_at(
                    &mut bytes,
                    language_entry.saturating_add(4),
                    &offset(data_entry).to_le_bytes(),
                );
            }
        }
    }
    bytes
}

const PROGRAM_RESOURCES_ADDRESS: u32 = 0x2000;
const PROGRAM_RESOURCES_AT: usize = 0x600;

#[must_use]
pub const fn program_resources_address() -> u32 {
    PROGRAM_RESOURCES_ADDRESS
}

#[must_use]
pub fn program_with_resources(tree: &[u8]) -> Vec<u8> {
    let raw_size = u32::try_from(tree.len().next_multiple_of(0x200)).unwrap_or(u32::MAX);
    let executable = WindowsExecutable {
        entry_point_address: 0x1010,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![
            WindowsSection {
                virtual_address: 0x1000,
                virtual_size: 0x200,
                raw_pointer: 0x400,
                raw_size: 0x200,
            },
            WindowsSection {
                virtual_address: PROGRAM_RESOURCES_ADDRESS,
                virtual_size: raw_size,
                raw_pointer: 0x600,
                raw_size,
            },
        ],
        length: PROGRAM_RESOURCES_AT.saturating_add(usize::try_from(raw_size).unwrap_or(0)),
    };
    let mut bytes = executable.bytes();
    put_at(&mut bytes, PROGRAM_RESOURCES_AT, tree);
    with_resource_directory(
        &mut bytes,
        PROGRAM_RESOURCES_ADDRESS,
        u32::try_from(tree.len()).unwrap_or(u32::MAX),
    );
    bytes
}

#[must_use]
pub fn icon_resources_after_a_named_group_and_id_entries(
    address: u32,
    id_entries: u16,
    group: &[u8],
    icon: (u16, &[u8]),
) -> Vec<u8> {
    let mut bytes = vec![0u8; DIRECTORY_BYTES];
    put_at(&mut bytes, 14, &2u16.to_le_bytes());
    bytes.resize(DIRECTORY_BYTES.saturating_add(2 * DIRECTORY_ENTRY_BYTES), 0);
    let icon_names = directory(&mut bytes, 1);
    let icon_languages = directory(&mut bytes, 1);
    let icon_data = data(&mut bytes, address, icon.1);
    let first_entry = |directory: usize| directory.saturating_add(DIRECTORY_BYTES);
    put_entry(
        &mut bytes,
        DIRECTORY_BYTES,
        ICON_TYPE,
        SUBDIRECTORY | offset(icon_names),
    );
    put_entry(
        &mut bytes,
        first_entry(icon_names),
        u32::from(icon.0),
        SUBDIRECTORY | offset(icon_languages),
    );
    put_entry(
        &mut bytes,
        first_entry(icon_languages),
        ENGLISH,
        offset(icon_data),
    );
    let group_names = directory(&mut bytes, usize::from(id_entries).saturating_add(1));
    put_at(
        &mut bytes,
        group_names.saturating_add(12),
        &1u16.to_le_bytes(),
    );
    put_at(
        &mut bytes,
        group_names.saturating_add(14),
        &id_entries.to_le_bytes(),
    );
    for (position, id) in (1usize..).zip(0..u32::from(id_entries)) {
        let entry =
            first_entry(group_names).saturating_add(position.saturating_mul(DIRECTORY_ENTRY_BYTES));
        put_at(&mut bytes, entry, &id.to_le_bytes());
    }
    let group_name_text = bytes.len();
    bytes.extend(1u16.to_le_bytes());
    bytes.extend(u16::from(b'G').to_le_bytes());
    let group_languages = directory(&mut bytes, 1);
    let group_data = data(&mut bytes, address, group);
    put_entry(
        &mut bytes,
        DIRECTORY_BYTES.saturating_add(DIRECTORY_ENTRY_BYTES),
        ICON_GROUP_TYPE,
        SUBDIRECTORY | offset(group_names),
    );
    put_entry(
        &mut bytes,
        first_entry(group_names),
        SUBDIRECTORY | offset(group_name_text),
        SUBDIRECTORY | offset(group_languages),
    );
    put_entry(
        &mut bytes,
        first_entry(group_languages),
        ENGLISH,
        offset(group_data),
    );
    bytes
}

fn put_entry(bytes: &mut [u8], at: usize, name: u32, offset: u32) {
    put_at(bytes, at, &name.to_le_bytes());
    put_at(bytes, at.saturating_add(4), &offset.to_le_bytes());
}

fn directory(bytes: &mut Vec<u8>, ids: usize) -> usize {
    let at = bytes.len();
    bytes.resize(
        at.saturating_add(DIRECTORY_BYTES)
            .saturating_add(ids.saturating_mul(DIRECTORY_ENTRY_BYTES)),
        0,
    );
    put_at(
        bytes,
        at.saturating_add(14),
        &u16::try_from(ids).unwrap_or(0).to_le_bytes(),
    );
    at
}

fn data(bytes: &mut Vec<u8>, address: u32, contents: &[u8]) -> usize {
    let data_entry = bytes.len();
    bytes.resize(data_entry.saturating_add(DATA_ENTRY_BYTES), 0);
    let contents_at = bytes.len();
    bytes.extend_from_slice(contents);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    put_at(
        bytes,
        data_entry,
        &address.saturating_add(offset(contents_at)).to_le_bytes(),
    );
    put_at(
        bytes,
        data_entry.saturating_add(4),
        &u32::try_from(contents.len()).unwrap_or(0).to_le_bytes(),
    );
    data_entry
}

fn offset(at: usize) -> u32 {
    u32::try_from(at).unwrap_or(u32::MAX)
}

fn put_at(bytes: &mut [u8], at: usize, field: &[u8]) {
    if let Some(place) = bytes.get_mut(at..at.saturating_add(field.len())) {
        place.copy_from_slice(field);
    }
}

const PROGRAM_IMPORTS_ADDRESS: u32 = 0x1000;
const PROGRAM_IMPORTS_AT: usize = 0x400;
const IMPORTED_LIBRARY_BYTES: usize = 20;
const NUMBERED_IMPORT: u32 = 0x8000_0000;
const LONGEST_IMPORT_NAME_READ: usize = 0x200;

#[derive(Debug, Clone, Copy)]
pub enum Imported<'n> {
    Named(&'n str),
    Numbered(u16),
}

fn in_the_imports(offset: usize) -> u32 {
    PROGRAM_IMPORTS_ADDRESS.saturating_add(u32::try_from(offset).unwrap_or(u32::MAX))
}

#[must_use]
pub fn program_importing(libraries: &[(&str, &[Imported<'_>])]) -> Vec<u8> {
    let table_bytes = libraries
        .len()
        .saturating_add(1)
        .saturating_mul(IMPORTED_LIBRARY_BYTES);
    let mut imports = vec![0; table_bytes];
    for (index, (library, functions)) in libraries.iter().enumerate() {
        let mut list = Vec::new();
        for function in *functions {
            let entry = match function {
                Imported::Named(name) => {
                    let at = in_the_imports(imports.len());
                    imports.extend_from_slice(&[0, 0]);
                    imports.extend_from_slice(name.as_bytes());
                    imports.push(0);
                    at
                }
                Imported::Numbered(ordinal) => NUMBERED_IMPORT | u32::from(*ordinal),
            };
            list.extend_from_slice(&entry.to_le_bytes());
        }
        list.extend_from_slice(&[0; 4]);
        let library_at = in_the_imports(imports.len());
        imports.extend_from_slice(library.as_bytes());
        imports.push(0);
        let list_at = in_the_imports(imports.len());
        imports.extend_from_slice(&list);
        let entry = index.saturating_mul(IMPORTED_LIBRARY_BYTES);
        put_at(
            &mut imports,
            entry.saturating_add(12),
            &library_at.to_le_bytes(),
        );
        put_at(
            &mut imports,
            entry.saturating_add(16),
            &list_at.to_le_bytes(),
        );
    }
    imports.resize(imports.len().saturating_add(LONGEST_IMPORT_NAME_READ), 0);
    program_with_imports(&imports, table_bytes)
}

#[must_use]
pub fn program_with_imports(imports: &[u8], table_bytes: usize) -> Vec<u8> {
    let raw_size = u32::try_from(imports.len().next_multiple_of(0x200)).unwrap_or(u32::MAX);
    let executable = WindowsExecutable {
        entry_point_address: PROGRAM_IMPORTS_ADDRESS,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        headers_size: 0x400,
        sections: vec![WindowsSection {
            virtual_address: PROGRAM_IMPORTS_ADDRESS,
            virtual_size: raw_size,
            raw_pointer: 0x400,
            raw_size,
        }],
        length: PROGRAM_IMPORTS_AT.saturating_add(usize::try_from(raw_size).unwrap_or(0)),
    };
    let mut bytes = executable.bytes();
    put_at(&mut bytes, PROGRAM_IMPORTS_AT, imports);
    let table_bytes = u32::try_from(table_bytes).unwrap_or(u32::MAX);
    put_at(
        &mut bytes,
        IMPORT_DIRECTORY_AT,
        &PROGRAM_IMPORTS_ADDRESS.to_le_bytes(),
    );
    put_at(
        &mut bytes,
        IMPORT_DIRECTORY_AT.saturating_add(4),
        &table_bytes.to_le_bytes(),
    );
    bytes
}
