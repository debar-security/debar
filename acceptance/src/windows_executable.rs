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
