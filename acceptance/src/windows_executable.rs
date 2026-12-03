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
