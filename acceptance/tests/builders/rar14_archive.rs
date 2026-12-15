const MARKER: &[u8] = b"RE~^";
const PREFIX: &[u8] = b"Rar!\0\0\0";
const MAIN_HEADER: u16 = 7;
const FILE_HEADER: u16 = 21;
const COMMENT: u8 = 0x02;
const SOLID: u8 = 0x08;
const PACKED_COMMENT: u8 = 0x10;
const ENCRYPTED: u8 = 0x04;
const DIRECTORY: u8 = 0x10;
const VERSION_13: u8 = 2;
const COMMENT_KEYS: [u8; 3] = [0, 7, 77];

#[derive(Debug, Clone)]
pub struct Entry14 {
    pub name: Vec<u8>,
    pub contents: Vec<u8>,
    pub packed: Option<Vec<u8>>,
    pub declared: Option<u32>,
    pub version: u8,
    pub flags: u8,
    pub attributes: u8,
    pub checksum: Option<u16>,
}

impl Entry14 {
    #[must_use]
    pub fn stored(name: &str, contents: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            contents: contents.to_vec(),
            packed: None,
            declared: None,
            version: VERSION_13,
            flags: 0,
            attributes: 0x20,
            checksum: None,
        }
    }

    #[must_use]
    pub fn packed_as(self, packed: Vec<u8>) -> Self {
        Self {
            packed: Some(packed),
            ..self
        }
    }

    #[must_use]
    pub fn declaring(self, size: u32) -> Self {
        Self {
            declared: Some(size),
            ..self
        }
    }

    #[must_use]
    pub fn of_version_byte(self, version: u8) -> Self {
        Self { version, ..self }
    }

    #[must_use]
    pub fn encrypted(self) -> Self {
        Self {
            flags: self.flags | ENCRYPTED,
            ..self
        }
    }

    #[must_use]
    pub fn with_flags(self, flags: u8) -> Self {
        Self {
            flags: self.flags | flags,
            ..self
        }
    }

    #[must_use]
    pub fn directory(name: &str) -> Self {
        Self {
            attributes: DIRECTORY,
            ..Self::stored(name, b"")
        }
    }

    #[must_use]
    pub fn with_checksum(self, checksum: u16) -> Self {
        Self {
            checksum: Some(checksum),
            ..self
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let data = self.packed.clone().unwrap_or_else(|| self.contents.clone());
        let declared = self
            .declared
            .unwrap_or_else(|| u32::try_from(self.contents.len()).unwrap());
        let mut header = Vec::new();
        header.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
        header.extend(declared.to_le_bytes());
        header.extend(
            self.checksum
                .unwrap_or_else(|| checksum(&self.contents))
                .to_le_bytes(),
        );
        let size = FILE_HEADER + u16::try_from(self.name.len()).unwrap();
        header.extend(size.to_le_bytes());
        header.extend([0, 0, 0x21, 0x5a]);
        header.push(self.attributes);
        header.push(self.flags);
        header.push(self.version);
        header.push(u8::try_from(self.name.len()).unwrap());
        header.push(u8::from(self.packed.is_some()));
        header.extend(&self.name);
        header.extend(data);
        header
    }
}

#[derive(Debug, Clone)]
pub enum Comment14 {
    Stored(Vec<u8>),
    Packed { declared: u16, packed: Vec<u8> },
}

#[derive(Debug, Clone)]
pub struct Archive14 {
    pub prefix: Vec<u8>,
    pub entries: Vec<Entry14>,
    pub flags: u8,
    pub comment: Option<Comment14>,
}

impl Archive14 {
    #[must_use]
    pub fn new(entries: &[Entry14]) -> Self {
        Self {
            prefix: PREFIX.to_vec(),
            entries: entries.to_vec(),
            flags: 0,
            comment: None,
        }
    }

    #[must_use]
    pub fn marked_as_solid(self) -> Self {
        Self {
            flags: self.flags | SOLID,
            ..self
        }
    }

    #[must_use]
    pub fn with_main_flags(self, flags: u8) -> Self {
        Self {
            flags: self.flags | flags,
            ..self
        }
    }

    #[must_use]
    pub fn behind(self, prefix: &[u8]) -> Self {
        Self {
            prefix: prefix.to_vec(),
            ..self
        }
    }

    #[must_use]
    pub fn with_comment(self, comment: Comment14) -> Self {
        Self {
            comment: Some(comment),
            ..self
        }
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let mut flags = self.flags;
        let mut comment_bytes = Vec::new();
        match &self.comment {
            None => {}
            Some(Comment14::Stored(text)) => {
                flags |= COMMENT;
                comment_bytes.extend(u16::try_from(text.len()).unwrap().to_le_bytes());
                comment_bytes.extend(text);
            }
            Some(Comment14::Packed { declared, packed }) => {
                flags |= COMMENT | PACKED_COMMENT;
                comment_bytes.extend(u16::try_from(packed.len() + 2).unwrap().to_le_bytes());
                comment_bytes.extend(declared.to_le_bytes());
                comment_bytes.extend(encrypted_comment(packed));
            }
        }
        let mut archive = self.prefix.clone();
        archive.extend(MARKER);
        let size = MAIN_HEADER + u16::try_from(comment_bytes.len()).unwrap();
        archive.extend(size.to_le_bytes());
        archive.push(flags);
        archive.extend(comment_bytes);
        for entry in &self.entries {
            archive.extend(entry.bytes());
        }
        archive
    }
}

#[must_use]
pub fn checksum(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0u16, |checksum, byte| {
        checksum.wrapping_add(u16::from(*byte)).rotate_left(1)
    })
}

#[must_use]
pub fn encrypted_comment(plain: &[u8]) -> Vec<u8> {
    let [mut first, mut second, third] = COMMENT_KEYS;
    plain
        .iter()
        .map(|byte| {
            second = second.wrapping_add(third);
            first = first.wrapping_add(second);
            byte.wrapping_add(first)
        })
        .collect()
}
