const BLOCK: usize = 512;
const SIZE_AT: usize = 124;
const CHECKSUM_AT: usize = 148;
const CHECKSUM_END: usize = 156;
const TYPE_AT: usize = 156;
const MAGIC_AT: usize = 257;
const STANDARD_MAGIC: &[u8] = b"ustar\x0000";
const END_OF_ARCHIVE_BLOCKS: usize = 2;

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: Vec<u8>,
    pub type_flag: u8,
    pub declared_size: usize,
    pub data: Vec<u8>,
    pub standard_magic: bool,
    pub checksum_holds: bool,
}

impl Entry {
    #[must_use]
    pub fn file(name: &str, contents: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            type_flag: b'0',
            declared_size: contents.len(),
            data: contents.to_vec(),
            standard_magic: true,
            checksum_holds: true,
        }
    }

    #[must_use]
    pub fn of_type(name: &str, type_flag: u8, contents: &[u8]) -> Self {
        Self {
            type_flag,
            ..Self::file(name, contents)
        }
    }

    #[must_use]
    pub fn without_magic(self) -> Self {
        Self {
            standard_magic: false,
            ..self
        }
    }

    #[must_use]
    pub fn with_a_wrong_checksum(self) -> Self {
        Self {
            checksum_holds: false,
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
    #[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
    pub fn header(&self) -> Vec<u8> {
        let mut header = vec![0u8; BLOCK];
        let name_length = self.name.len().min(100);
        header[..name_length].copy_from_slice(&self.name[..name_length]);
        for (at, field) in [(100, "0000644"), (108, "0001750"), (116, "0001750")] {
            header[at..at + field.len()].copy_from_slice(field.as_bytes());
        }
        let size = format!("{:011o}", self.declared_size);
        header[SIZE_AT..SIZE_AT + size.len()].copy_from_slice(size.as_bytes());
        header[136..147].copy_from_slice(b"14400000000");
        header[TYPE_AT] = self.type_flag;
        if self.standard_magic {
            header[MAGIC_AT..MAGIC_AT + STANDARD_MAGIC.len()].copy_from_slice(STANDARD_MAGIC);
        }
        header[CHECKSUM_AT..CHECKSUM_END].copy_from_slice(b"        ");
        let mut sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        if !self.checksum_holds {
            sum += 1;
        }
        let checksum = format!("{sum:06o}\0 ");
        header[CHECKSUM_AT..CHECKSUM_END].copy_from_slice(checksum.as_bytes());
        header
    }

    #[must_use]
    #[allow(clippy::arithmetic_side_effects)]
    pub fn record(&self) -> Vec<u8> {
        let mut record = self.header();
        record.extend_from_slice(&self.data);
        let padding = (BLOCK - self.data.len() % BLOCK) % BLOCK;
        record.resize(record.len() + padding, 0);
        record
    }
}

#[must_use]
pub fn tar_archive(entries: &[Entry]) -> Vec<u8> {
    let mut archive: Vec<u8> = entries.iter().flat_map(Entry::record).collect();
    archive.resize(
        archive.len().saturating_add(END_OF_ARCHIVE_BLOCKS * BLOCK),
        0,
    );
    archive
}
