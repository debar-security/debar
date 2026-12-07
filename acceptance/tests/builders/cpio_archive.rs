const OLD_BINARY_MAGIC: u16 = 0o070_707;
const REGULAR_FILE: u32 = 0o100_644;
const DIRECTORY: u32 = 0o040_755;
const TRAILER_NAME: &str = "TRAILER!!!";
const NEWC_HEADER_BYTES: usize = 110;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    OldBinaryLittleEndian,
    OldBinaryBigEndian,
    Odc,
    Newc,
    Crc,
}

impl Variant {
    pub const ALL: [Self; 5] = [
        Self::OldBinaryLittleEndian,
        Self::OldBinaryBigEndian,
        Self::Odc,
        Self::Newc,
        Self::Crc,
    ];

    #[must_use]
    pub const fn type_name(self) -> &'static str {
        match self {
            Self::OldBinaryLittleEndian | Self::OldBinaryBigEndian => "CL_TYPE_CPIO_OLD",
            Self::Odc => "CL_TYPE_CPIO_ODC",
            Self::Newc => "CL_TYPE_CPIO_NEWC",
            Self::Crc => "CL_TYPE_CPIO_CRC",
        }
    }

    #[must_use]
    pub const fn header_bytes(self) -> usize {
        match self {
            Self::OldBinaryLittleEndian | Self::OldBinaryBigEndian => 26,
            Self::Odc => 76,
            Self::Newc | Self::Crc => NEWC_HEADER_BYTES,
        }
    }

    #[must_use]
    pub const fn scans_only_regular_files(self) -> bool {
        matches!(self, Self::OldBinaryLittleEndian | Self::OldBinaryBigEndian)
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: Vec<u8>,
    pub mode: u32,
    pub data: Vec<u8>,
    pub declared_size: usize,
    pub declared_name_size: Option<usize>,
}

impl Entry {
    #[must_use]
    pub fn file(name: &str, contents: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            mode: REGULAR_FILE,
            data: contents.to_vec(),
            declared_size: contents.len(),
            declared_name_size: None,
        }
    }

    #[must_use]
    pub fn directory(name: &str) -> Self {
        Self {
            mode: DIRECTORY,
            ..Self::file(name, b"")
        }
    }

    #[must_use]
    pub fn trailer() -> Self {
        Self::file(TRAILER_NAME, b"")
    }

    #[must_use]
    pub fn with_mode(self, mode: u32) -> Self {
        Self { mode, ..self }
    }

    #[must_use]
    pub fn without_a_name(self) -> Self {
        Self {
            name: Vec::new(),
            ..self
        }
    }

    #[must_use]
    pub fn declaring_a_name_of(self, declared_name_size: usize) -> Self {
        Self {
            declared_name_size: Some(declared_name_size),
            ..self
        }
    }

    #[must_use]
    pub fn declaring(self, declared_size: usize) -> Self {
        Self {
            declared_size,
            ..self
        }
    }

    #[must_use]
    pub fn record(&self, variant: Variant) -> Vec<u8> {
        match variant {
            Variant::OldBinaryLittleEndian => self.old_binary_record(u16::to_le_bytes),
            Variant::OldBinaryBigEndian => self.old_binary_record(u16::to_be_bytes),
            Variant::Odc => self.odc_record(),
            Variant::Newc => self.newc_record(b"070701"),
            Variant::Crc => self.newc_record(b"070702"),
        }
    }

    fn name_size(&self, name_with_terminator: &[u8]) -> usize {
        self.declared_name_size
            .unwrap_or(name_with_terminator.len())
    }

    fn name_with_terminator(&self) -> Vec<u8> {
        if self.name.is_empty() {
            return Vec::new();
        }
        let mut name = self.name.clone();
        name.push(0);
        name
    }

    fn old_binary_record(&self, order: fn(u16) -> [u8; 2]) -> Vec<u8> {
        let name = self.name_with_terminator();
        let size = u32::try_from(self.declared_size).unwrap();
        let words = [
            OLD_BINARY_MAGIC,
            0,
            0,
            u16::try_from(self.mode & 0xffff).unwrap(),
            0,
            0,
            1,
            0,
            0,
            0,
            u16::try_from(self.name_size(&name)).unwrap(),
            u16::try_from(size >> 16).unwrap(),
            u16::try_from(size & 0xffff).unwrap(),
        ];
        let mut record: Vec<u8> = words.into_iter().flat_map(order).collect();
        record.extend_from_slice(&name);
        pad_to(&mut record, 2);
        record.extend_from_slice(&self.data);
        pad_to(&mut record, 2);
        record
    }

    fn odc_record(&self) -> Vec<u8> {
        let name = self.name_with_terminator();
        let mut record = b"070707".to_vec();
        for (value, width) in [
            (0, 6),
            (0, 6),
            (u64::from(self.mode), 6),
            (0, 6),
            (0, 6),
            (1, 6),
            (0, 6),
            (0, 11),
            (wide(self.name_size(&name)), 6),
            (wide(self.declared_size), 11),
        ] {
            record.extend_from_slice(format!("{value:0width$o}").as_bytes());
        }
        record.extend_from_slice(&name);
        record.extend_from_slice(&self.data);
        record
    }

    fn newc_record(&self, magic: &[u8]) -> Vec<u8> {
        let name = self.name_with_terminator();
        let mut record = magic.to_vec();
        for value in [
            0,
            u64::from(self.mode),
            0,
            0,
            1,
            0,
            wide(self.declared_size),
            0,
            0,
            0,
            0,
            wide(self.name_size(&name)),
            0,
        ] {
            record.extend_from_slice(format!("{value:08x}").as_bytes());
        }
        assert_eq!(record.len(), NEWC_HEADER_BYTES);
        record.extend_from_slice(&name);
        if !name.is_empty() {
            pad_to(&mut record, 4);
        }
        record.extend_from_slice(&self.data);
        record.resize(record.len() + (4 - self.data.len() % 4) % 4, 0);
        record
    }
}

fn wide(number: usize) -> u64 {
    u64::try_from(number).unwrap()
}

fn pad_to(record: &mut Vec<u8>, multiple: usize) {
    let padded = record.len().div_ceil(multiple) * multiple;
    record.resize(padded, 0);
}

#[must_use]
pub fn cpio_archive(variant: Variant, entries: &[Entry]) -> Vec<u8> {
    let mut archive: Vec<u8> = entries
        .iter()
        .flat_map(|entry| entry.record(variant))
        .collect();
    archive.extend(Entry::trailer().record(variant));
    archive
}
