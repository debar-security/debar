use flate2::Crc;

const RAR4_MARKER: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5_MARKER: &[u8] = b"Rar!\x1a\x07\x01\x00";

const RAR4_MAIN: u8 = 0x73;
const RAR4_FILE: u8 = 0x74;
const RAR4_SERVICE: u8 = 0x7a;
const RAR4_END: u8 = 0x7b;
const RAR4_DATA_FOLLOWS: u16 = 0x8000;
const RAR4_SPLIT_BEFORE: u16 = 0x0001;
const RAR4_SPLIT_AFTER: u16 = 0x0002;
const RAR4_ENCRYPTED: u16 = 0x0004;
const RAR4_DIRECTORY: u16 = 0x00e0;
const RAR4_LARGE: u16 = 0x0100;
const RAR4_UNICODE_NAME: u16 = 0x0200;
const RAR4_HEADERS_ENCRYPTED: u16 = 0x0080;
const RAR4_VOLUME: u16 = 0x0001;
const RAR4_STORED: u8 = 0x30;
const RAR4_BEST: u8 = 0x35;
const RAR4_VERSION: u8 = 29;
const RAR4_SOLID: u16 = 0x0010;
const RAR4_SOLID_ARCHIVE: u16 = 0x0008;
const RAR4_WINDOW_SHIFT: u16 = 5;
const RAR4_HOST_WINDOWS: u8 = 2;
const RAR4_HOST_UNIX: u8 = 3;
const UNIX_SYMBOLIC_LINK: u32 = 0o120_777;
const UNIX_REGULAR_FILE: u32 = 0o100_644;

const RAR5_MAIN: u64 = 1;
const RAR5_FILE: u64 = 2;
const RAR5_SERVICE: u64 = 3;
const RAR5_ENCRYPTION: u64 = 4;
const RAR5_END: u64 = 5;
const RAR5_HAS_EXTRA: u64 = 0x01;
const RAR5_HAS_DATA: u64 = 0x02;
const RAR5_SPLIT_BEFORE: u64 = 0x08;
const RAR5_SPLIT_AFTER: u64 = 0x10;
const RAR5_DIRECTORY: u64 = 0x01;
const RAR5_CRC_PRESENT: u64 = 0x04;
const RAR5_SIZE_UNKNOWN: u64 = 0x08;
const RAR5_HOST_WINDOWS: u64 = 0;
const RAR5_HOST_UNIX: u64 = 1;
const RAR5_ENCRYPTION_RECORD: u64 = 1;
const RAR5_HASH_RECORD: u64 = 2;
const RAR5_BLAKE2SP: u64 = 0;
const RAR5_VERSION_RECORD: u64 = 4;
const RAR5_REDIRECTION_RECORD: u64 = 5;
const RAR5_UNIX_SYMBOLIC_LINK: u64 = 1;
const RAR5_BEST_METHOD: u64 = 5;
const RAR5_SOLID: u64 = 0x40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Rar4,
    Rar5,
}

impl Format {
    pub const ALL: [Self; 2] = [Self::Rar4, Self::Rar5];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    Windows,
    Unix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    SymbolicLink,
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    Whole,
    ContinuedFromBefore,
    ContinuedAfter,
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    pub declared_size: Option<u64>,
    pub kind: EntryKind,
    pub host: Host,
    pub encrypted: bool,
    pub encryption_version: u64,
    pub compressed: bool,
    pub version_record: Option<u64>,
    pub split: Split,
    pub size_unknown: bool,
    pub unicode_name: Option<Vec<u16>>,
    pub packed: Option<Vec<u8>>,
    pub compression_information: u64,
    pub method: u64,
    pub checksum: Checksum,
    pub rar4_version: u8,
    pub rar4_window: u16,
}

impl Entry {
    #[must_use]
    pub fn file(name: &str, contents: &[u8]) -> Self {
        Self::named(name.as_bytes(), contents)
    }

    #[must_use]
    pub fn named(name: &[u8], contents: &[u8]) -> Self {
        Self {
            name: name.to_vec(),
            data: contents.to_vec(),
            declared_size: None,
            kind: EntryKind::File,
            host: Host::Windows,
            encrypted: false,
            encryption_version: 0,
            compressed: false,
            version_record: None,
            split: Split::Whole,
            size_unknown: false,
            unicode_name: None,
            packed: None,
            compression_information: 0,
            method: RAR5_BEST_METHOD,
            checksum: Checksum::Stored,
            rar4_version: RAR4_VERSION,
            rar4_window: 0,
        }
    }

    #[must_use]
    pub fn directory(name: &str) -> Self {
        Self {
            kind: EntryKind::Directory,
            ..Self::file(name, b"")
        }
    }

    #[must_use]
    pub fn service(name: &str, contents: &[u8]) -> Self {
        Self {
            kind: EntryKind::Service,
            ..Self::file(name, contents)
        }
    }

    #[must_use]
    pub fn from(self, host: Host) -> Self {
        Self { host, ..self }
    }

    #[must_use]
    pub fn encrypted(self) -> Self {
        Self {
            encrypted: true,
            ..self
        }
    }

    #[must_use]
    pub fn encrypted_by_an_unknown_version(self) -> Self {
        Self {
            encrypted: true,
            encryption_version: 1,
            ..self
        }
    }

    #[must_use]
    pub fn compressed(self) -> Self {
        Self {
            compressed: true,
            ..self
        }
    }

    #[must_use]
    pub fn packed_as(self, packed: Vec<u8>) -> Self {
        Self {
            compressed: true,
            packed: Some(packed),
            ..self
        }
    }

    #[must_use]
    pub fn by_method(self, method: u64) -> Self {
        assert!(
            (1..=RAR5_METHOD_MASK).contains(&method),
            "a compression method is 1 to 7"
        );
        Self { method, ..self }
    }

    #[must_use]
    pub fn solid(self) -> Self {
        Self {
            compression_information: self.compression_information | RAR5_SOLID,
            ..self
        }
    }

    #[must_use]
    pub fn with_a_dictionary_of(self, shift: u64) -> Self {
        assert!(
            shift <= RAR5_DICTIONARY_MASK,
            "a dictionary shift fits four bits"
        );
        Self {
            compression_information: (self.compression_information
                & !(RAR5_DICTIONARY_MASK << RAR5_DICTIONARY_SHIFT))
                | (shift << RAR5_DICTIONARY_SHIFT),
            ..self
        }
    }

    #[must_use]
    pub fn of_algorithm_version(self, version: u64) -> Self {
        assert!(
            version <= RAR5_VERSION_MASK,
            "an algorithm version fits six bits"
        );
        Self {
            compression_information: (self.compression_information & !RAR5_VERSION_MASK) | version,
            ..self
        }
    }

    #[must_use]
    pub fn of_rar4_version(self, rar4_version: u8) -> Self {
        Self {
            rar4_version,
            ..self
        }
    }

    #[must_use]
    pub fn with_a_rar4_window_of(self, shift: u16) -> Self {
        assert!(shift < 7, "a RAR 4 window shift is 0 to 6");
        Self {
            rar4_window: shift,
            ..self
        }
    }

    fn stored(&self) -> &[u8] {
        self.packed.as_deref().unwrap_or(&self.data)
    }

    #[must_use]
    pub fn declaring(self, size: u64) -> Self {
        Self {
            declared_size: Some(size),
            ..self
        }
    }

    #[must_use]
    pub fn of_unknown_size(self) -> Self {
        Self {
            size_unknown: true,
            ..self
        }
    }

    #[must_use]
    pub fn with_version(self, version: u64) -> Self {
        Self {
            version_record: Some(version),
            ..self
        }
    }

    #[must_use]
    pub fn continued_from_before(self) -> Self {
        Self {
            split: Split::ContinuedFromBefore,
            ..self
        }
    }

    #[must_use]
    pub fn continued_after(self) -> Self {
        Self {
            split: Split::ContinuedAfter,
            ..self
        }
    }

    #[must_use]
    pub fn symbolic_link(self) -> Self {
        Self {
            kind: EntryKind::SymbolicLink,
            host: Host::Unix,
            ..self
        }
    }

    #[must_use]
    pub fn with_unicode_name(self, name: &str) -> Self {
        Self {
            unicode_name: Some(name.encode_utf16().collect()),
            ..self
        }
    }

    fn declared(&self) -> u64 {
        self.declared_size
            .unwrap_or_else(|| u64::try_from(self.data.len()).unwrap())
    }
}

#[derive(Debug, Clone)]
pub struct Archive {
    pub format: Format,
    pub entries: Vec<Entry>,
    pub comment: Option<Comment>,
    pub headers_encrypted: bool,
    pub ended: bool,
    pub volume: bool,
    pub rar4_main_flags: u16,
    pub before_the_main_header: Vec<Entry>,
}

impl Archive {
    #[must_use]
    pub fn new(format: Format, entries: &[Entry]) -> Self {
        Self {
            format,
            entries: entries.to_vec(),
            comment: None,
            headers_encrypted: false,
            ended: true,
            volume: false,
            rar4_main_flags: 0,
            before_the_main_header: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_comment(self, comment: &[u8]) -> Self {
        Self {
            comment: Some(Comment::InAServiceHeader(comment.to_vec())),
            ..self
        }
    }

    #[must_use]
    pub fn with_packed_comment(self, text: &[u8], packed: Vec<u8>) -> Self {
        Self {
            comment: Some(Comment::PackedInAServiceHeader {
                text: text.to_vec(),
                packed,
                checksummed: true,
            }),
            ..self
        }
    }

    #[must_use]
    pub fn with_packed_comment_without_a_checksum(self, text: &[u8], packed: Vec<u8>) -> Self {
        Self {
            comment: Some(Comment::PackedInAServiceHeader {
                text: text.to_vec(),
                packed,
                checksummed: false,
            }),
            ..self
        }
    }

    #[must_use]
    pub fn with_comment_header(self, header: Entry) -> Self {
        Self {
            comment: Some(Comment::Header(Box::new(header))),
            ..self
        }
    }

    #[must_use]
    pub fn with_comment_flagged_as_a_directory(self, text: &[u8]) -> Self {
        self.with_comment_flagged_as_a_directory_by_method(text, 0)
    }

    #[must_use]
    pub fn with_comment_flagged_as_a_directory_by_method(self, text: &[u8], method: u64) -> Self {
        assert!(method <= RAR5_METHOD_MASK, "a method fits three bits");
        Self {
            comment: Some(Comment::FlaggedAsADirectory {
                text: text.to_vec(),
                method,
                continued_after: false,
            }),
            ..self
        }
    }

    #[must_use]
    pub fn with_empty_comment_flagged_as_a_directory_continued_after(self) -> Self {
        Self {
            comment: Some(Comment::FlaggedAsADirectory {
                text: Vec::new(),
                method: 0,
                continued_after: true,
            }),
            ..self
        }
    }

    #[must_use]
    pub fn with_packed_old_style_comment(
        self,
        text: &[u8],
        packed: Vec<u8>,
        declared: u16,
    ) -> Self {
        Self {
            comment: Some(Comment::PackedInTheMainHeader {
                text: text.to_vec(),
                packed,
                declared,
                version: RAR4_VERSION,
            }),
            ..self
        }
    }

    #[must_use]
    pub fn with_packed_old_style_comment_of_version(
        self,
        text: &[u8],
        packed: Vec<u8>,
        declared: u16,
        version: u8,
    ) -> Self {
        Self {
            comment: Some(Comment::PackedInTheMainHeader {
                text: text.to_vec(),
                packed,
                declared,
                version,
            }),
            ..self
        }
    }

    #[must_use]
    pub fn marked_as_solid(self) -> Self {
        Self {
            rar4_main_flags: self.rar4_main_flags | RAR4_SOLID_ARCHIVE,
            ..self
        }
    }

    #[must_use]
    pub fn with_old_style_comment(self, comment: &[u8]) -> Self {
        Self {
            comment: Some(Comment::InTheMainHeader(comment.to_vec())),
            ..self
        }
    }

    #[must_use]
    pub fn with_encrypted_headers(self) -> Self {
        Self {
            headers_encrypted: true,
            ..self
        }
    }

    #[must_use]
    pub fn marked_as_a_volume(self) -> Self {
        Self {
            volume: true,
            ..self
        }
    }

    #[must_use]
    pub fn with_a_file_before_its_main_header(self, entry: Entry) -> Self {
        Self {
            before_the_main_header: vec![entry],
            ..self
        }
    }

    #[must_use]
    pub fn without_an_end(self) -> Self {
        Self {
            ended: false,
            ..self
        }
    }

    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        match self.format {
            Format::Rar4 => self.rar4(),
            Format::Rar5 => self.rar5(),
        }
    }

    #[must_use]
    pub fn entry_offsets(&self) -> Vec<usize> {
        let mut offsets = Vec::new();
        let mut at = self.head().len();
        for entry in &self.entries {
            offsets.push(at);
            at += match self.format {
                Format::Rar4 => rar4_file(entry).len(),
                Format::Rar5 => rar5_file(entry).len(),
            };
        }
        offsets
    }

    fn head(&self) -> Vec<u8> {
        match self.format {
            Format::Rar4 => self.rar4_head(),
            Format::Rar5 => {
                let mut head = RAR5_MARKER.to_vec();
                if self.headers_encrypted {
                    let mut fields = vint(0);
                    fields.extend(vint(0));
                    fields.push(15);
                    fields.extend([0x5a; 16]);
                    head.extend(rar5_block(RAR5_ENCRYPTION, 0, &fields, &[], None));
                }
                for entry in &self.before_the_main_header {
                    head.extend(rar5_file(entry));
                }
                head.extend(rar5_block(
                    RAR5_MAIN,
                    0,
                    &vint(u64::from(self.volume)),
                    &[],
                    None,
                ));
                match &self.comment {
                    None => {}
                    Some(
                        Comment::InAServiceHeader(comment) | Comment::InTheMainHeader(comment),
                    ) => {
                        head.extend(rar5_service(b"CMT", comment));
                    }
                    Some(Comment::PackedInTheMainHeader { .. }) => {
                        panic!("the builder writes a packed main-header comment only in RAR 4")
                    }
                    Some(Comment::FlaggedAsADirectory {
                        text,
                        method,
                        continued_after,
                    }) => {
                        let named = Entry::named(b"CMT", text);
                        let flagged = Entry {
                            kind: EntryKind::Directory,
                            compression_information: method << 7,
                            ..if *continued_after {
                                named.continued_after()
                            } else {
                                named
                            }
                        };
                        head.extend(rar5_record(RAR5_SERVICE, &flagged));
                    }
                    Some(Comment::Header(header)) => {
                        head.extend(rar5_record(RAR5_SERVICE, header));
                    }
                    Some(Comment::PackedInAServiceHeader {
                        text,
                        packed,
                        checksummed,
                    }) => {
                        head.extend(rar5_record(
                            RAR5_SERVICE,
                            &Entry {
                                checksum: if *checksummed {
                                    Checksum::Stored
                                } else {
                                    Checksum::Absent
                                },
                                ..Entry::named(b"CMT", text).packed_as(packed.clone())
                            },
                        ));
                    }
                }
                head
            }
        }
    }

    fn rar4_head(&self) -> Vec<u8> {
        let mut head = RAR4_MARKER.to_vec();
        let mut flags = if self.headers_encrypted {
            RAR4_HEADERS_ENCRYPTED
        } else {
            0
        };
        if self.volume {
            flags |= RAR4_VOLUME;
        }
        flags |= self.rar4_main_flags;
        for entry in &self.before_the_main_header {
            head.extend(rar4_file(entry));
        }
        match &self.comment {
            None => head.extend(rar4_block(RAR4_MAIN, flags, &[0; 6])),
            Some(Comment::InAServiceHeader(comment)) => {
                head.extend(rar4_block(RAR4_MAIN, flags, &[0; 6]));
                head.extend(rar4_service(b"CMT", comment));
            }
            Some(Comment::PackedInAServiceHeader {
                text,
                packed,
                checksummed: true,
            }) => {
                head.extend(rar4_block(RAR4_MAIN, flags, &[0; 6]));
                head.extend(rar4_record(
                    RAR4_SERVICE,
                    &Entry::named(b"CMT", text).packed_as(packed.clone()),
                    0,
                ));
            }
            Some(
                Comment::PackedInAServiceHeader {
                    checksummed: false, ..
                }
                | Comment::FlaggedAsADirectory { .. }
                | Comment::Header(_),
            ) => panic!("the builder writes these comments only in RAR 5"),
            Some(Comment::InTheMainHeader(comment)) => {
                head.extend(rar4_main_with_old_style_comment(
                    flags,
                    &OldStyleComment {
                        stored: comment,
                        declared: u16::try_from(comment.len()).unwrap(),
                        version: RAR4_COMMENT_VERSION,
                        method: RAR4_STORED,
                        text: comment,
                    },
                ));
            }
            Some(Comment::PackedInTheMainHeader {
                text,
                packed,
                declared,
                version,
            }) => {
                head.extend(rar4_main_with_old_style_comment(
                    flags,
                    &OldStyleComment {
                        stored: packed,
                        declared: *declared,
                        version: *version,
                        method: RAR4_BEST,
                        text,
                    },
                ));
            }
        }
        head
    }

    fn rar4(&self) -> Vec<u8> {
        let mut archive = self.head();
        for entry in &self.entries {
            archive.extend(rar4_file(entry));
        }
        if self.ended {
            archive.extend(rar4_block(RAR4_END, 0x4000, &[]));
        }
        archive
    }

    fn rar5(&self) -> Vec<u8> {
        let mut archive = self.head();
        for entry in &self.entries {
            archive.extend(rar5_file(entry));
        }
        if self.ended {
            archive.extend(rar5_block(RAR5_END, 0, &vint(0), &[], None));
        }
        archive
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checksum {
    Stored,
    Absent,
    Blake2sp([u8; 32]),
    Blake2spBesideAnotherCrc([u8; 32]),
    HashOfAnotherType,
}

#[derive(Debug, Clone)]
pub enum Comment {
    InAServiceHeader(Vec<u8>),
    InTheMainHeader(Vec<u8>),
    PackedInTheMainHeader {
        text: Vec<u8>,
        packed: Vec<u8>,
        declared: u16,
        version: u8,
    },
    PackedInAServiceHeader {
        text: Vec<u8>,
        packed: Vec<u8>,
        checksummed: bool,
    },
    FlaggedAsADirectory {
        text: Vec<u8>,
        method: u64,
        continued_after: bool,
    },
    Header(Box<Entry>),
}

const RAR4_HAS_OLD_STYLE_COMMENT: u16 = 0x0002;
const RAR4_OLD_STYLE_COMMENT: u8 = 0x75;
const RAR4_COMMENT_VERSION: u8 = 20;

fn low_crc16(bytes: &[u8]) -> [u8; 2] {
    u16::try_from(crc32(bytes) & 0xffff).unwrap().to_le_bytes()
}

struct OldStyleComment<'c> {
    stored: &'c [u8],
    declared: u16,
    version: u8,
    method: u8,
    text: &'c [u8],
}

fn rar4_main_with_old_style_comment(flags: u16, comment: &OldStyleComment<'_>) -> Vec<u8> {
    let length = u16::try_from(comment.stored.len()).unwrap();
    let mut comment_header = vec![RAR4_OLD_STYLE_COMMENT];
    comment_header.extend(0u16.to_le_bytes());
    comment_header.extend((13 + length).to_le_bytes());
    comment_header.extend(comment.declared.to_le_bytes());
    comment_header.push(comment.version);
    comment_header.push(comment.method);
    comment_header.extend(low_crc16(comment.text));
    let mut main = vec![RAR4_MAIN];
    main.extend((flags | RAR4_HAS_OLD_STYLE_COMMENT).to_le_bytes());
    main.extend((13 + 13 + length).to_le_bytes());
    main.extend([0; 6]);
    let mut block = low_crc16(&main).to_vec();
    block.extend(main);
    block.extend(low_crc16(&comment_header));
    block.extend(comment_header);
    block.extend_from_slice(comment.stored);
    block
}

#[must_use]
pub fn rar_archive(format: Format, entries: &[Entry]) -> Vec<u8> {
    Archive::new(format, entries).bytes()
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[must_use]
pub fn block_of_an_unknown_kind(format: Format, data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap();
    let mut block = match format {
        Format::Rar4 => rar4_block(0x7f, 0x8000, &length.to_le_bytes()),
        Format::Rar5 => rar5_block(9, 0, &[], &[], Some(u64::from(length))),
    };
    block.extend_from_slice(data);
    block
}

fn rar4_block(kind: u8, flags: u16, fields: &[u8]) -> Vec<u8> {
    let size = u16::try_from(7 + fields.len()).unwrap();
    let mut header = vec![kind];
    header.extend(flags.to_le_bytes());
    header.extend(size.to_le_bytes());
    header.extend_from_slice(fields);
    let crc = u16::try_from(crc32(&header) & 0xffff).unwrap();
    let mut block = crc.to_le_bytes().to_vec();
    block.extend(header);
    block
}

fn rar4_name(entry: &Entry) -> (Vec<u8>, u16) {
    let Some(wide) = &entry.unicode_name else {
        return (entry.name.clone(), 0);
    };
    let mut name = entry.name.clone();
    name.push(0);
    name.push(0);
    for four in wide.chunks(4) {
        let flags = four
            .iter()
            .enumerate()
            .fold(0u8, |flags, (index, _)| flags | (2 << (6 - 2 * index)));
        name.push(flags);
        for unit in four {
            name.extend(unit.to_le_bytes());
        }
    }
    (name, RAR4_UNICODE_NAME)
}

fn rar4_record(kind: u8, entry: &Entry, extra_flags: u16) -> Vec<u8> {
    let (name, name_flag) = rar4_name(entry);
    let mut flags = RAR4_DATA_FOLLOWS | name_flag | extra_flags;
    if entry.kind == EntryKind::Directory {
        flags |= RAR4_DIRECTORY;
    }
    if entry.encrypted {
        flags |= RAR4_ENCRYPTED;
    }
    if entry.kind != EntryKind::Directory {
        flags |= entry.rar4_window << RAR4_WINDOW_SHIFT;
    }
    if entry.compression_information & RAR5_SOLID != 0 {
        flags |= RAR4_SOLID;
    }
    flags |= match entry.split {
        Split::Whole => 0,
        Split::ContinuedFromBefore => RAR4_SPLIT_BEFORE,
        Split::ContinuedAfter => RAR4_SPLIT_AFTER,
    };
    let packed = u64::try_from(entry.stored().len()).unwrap();
    let declared = if entry.size_unknown {
        u64::MAX
    } else {
        entry.declared()
    };
    let large =
        packed > u64::from(u32::MAX) || (declared > u64::from(u32::MAX) && !entry.size_unknown);
    if large {
        flags |= RAR4_LARGE;
    }
    let host = match entry.host {
        Host::Windows => RAR4_HOST_WINDOWS,
        Host::Unix => RAR4_HOST_UNIX,
    };
    let attributes = match (entry.host, entry.kind) {
        (Host::Unix, EntryKind::SymbolicLink) => UNIX_SYMBOLIC_LINK,
        (Host::Unix, EntryKind::File | EntryKind::Directory | EntryKind::Service) => {
            UNIX_REGULAR_FILE
        }
        (Host::Windows, _) => 0x20,
    };
    let mut fields = Vec::new();
    fields.extend(u32::try_from(packed & 0xffff_ffff).unwrap().to_le_bytes());
    fields.extend(u32::try_from(declared & 0xffff_ffff).unwrap().to_le_bytes());
    fields.push(host);
    fields.extend(crc32(&entry.data).to_le_bytes());
    fields.extend(0x5a21_0000u32.to_le_bytes());
    fields.push(entry.rar4_version);
    fields.push(if entry.compressed {
        RAR4_BEST
    } else {
        RAR4_STORED
    });
    fields.extend(u16::try_from(name.len()).unwrap().to_le_bytes());
    fields.extend(attributes.to_le_bytes());
    if large {
        fields.extend(u32::try_from(packed >> 32).unwrap().to_le_bytes());
        fields.extend(u32::try_from(declared >> 32).unwrap().to_le_bytes());
    }
    fields.extend(name);
    let mut record = rar4_block(kind, flags, &fields);
    record.extend_from_slice(entry.stored());
    record
}

const RAR5_DICTIONARY_SHIFT: u64 = 10;
const RAR5_DICTIONARY_MASK: u64 = 0x0f;
const RAR5_VERSION_MASK: u64 = 0x3f;
const RAR5_METHOD_MASK: u64 = 0x07;

fn rar4_file(entry: &Entry) -> Vec<u8> {
    let kind = if entry.kind == EntryKind::Service {
        RAR4_SERVICE
    } else {
        RAR4_FILE
    };
    rar4_record(kind, entry, 0)
}

fn rar4_service(name: &[u8], data: &[u8]) -> Vec<u8> {
    rar4_record(RAR4_SERVICE, &Entry::named(name, data), 0)
}

#[must_use]
pub fn vint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let low = u8::try_from(value & 0x7f).unwrap();
        value >>= 7;
        if value == 0 {
            bytes.push(low);
            return bytes;
        }
        bytes.push(low | 0x80);
    }
}

fn rar5_block(kind: u64, flags: u64, fields: &[u8], extra: &[u8], data: Option<u64>) -> Vec<u8> {
    let mut flags = flags;
    if !extra.is_empty() {
        flags |= RAR5_HAS_EXTRA;
    }
    if data.is_some() {
        flags |= RAR5_HAS_DATA;
    }
    let mut header = vint(kind);
    header.extend(vint(flags));
    if !extra.is_empty() {
        header.extend(vint(u64::try_from(extra.len()).unwrap()));
    }
    if let Some(data) = data {
        header.extend(vint(data));
    }
    header.extend_from_slice(fields);
    header.extend_from_slice(extra);
    let mut sized = vint(u64::try_from(header.len()).unwrap());
    sized.extend(header);
    let mut block = crc32(&sized).to_le_bytes().to_vec();
    block.extend(sized);
    block
}

fn rar5_extra_record(kind: u64, data: &[u8]) -> Vec<u8> {
    let mut body = vint(kind);
    body.extend_from_slice(data);
    let mut record = vint(u64::try_from(body.len()).unwrap());
    record.extend(body);
    record
}

fn rar5_record(kind: u64, entry: &Entry) -> Vec<u8> {
    let listed_crc = match entry.checksum {
        Checksum::Stored => Some(crc32(&entry.data)),
        Checksum::Blake2spBesideAnotherCrc(_) => Some(!crc32(&entry.data)),
        Checksum::Absent | Checksum::Blake2sp(_) | Checksum::HashOfAnotherType => None,
    };
    let mut file_flags = if listed_crc.is_some() {
        RAR5_CRC_PRESENT
    } else {
        0
    };
    if entry.kind == EntryKind::Directory {
        file_flags |= RAR5_DIRECTORY;
    }
    if entry.size_unknown {
        file_flags |= RAR5_SIZE_UNKNOWN;
    }
    let mut fields = vint(file_flags);
    fields.extend(vint(if entry.size_unknown {
        0
    } else {
        entry.declared()
    }));
    fields.extend(vint(0x20));
    if let Some(crc) = listed_crc {
        fields.extend(crc.to_le_bytes());
    }
    let method = if entry.compressed { entry.method } else { 0 };
    fields.extend(vint(entry.compression_information | (method << 7)));
    fields.extend(vint(match entry.host {
        Host::Windows => RAR5_HOST_WINDOWS,
        Host::Unix => RAR5_HOST_UNIX,
    }));
    fields.extend(vint(u64::try_from(entry.name.len()).unwrap()));
    fields.extend_from_slice(&entry.name);
    let mut extra = Vec::new();
    if entry.encrypted {
        let mut record = vint(entry.encryption_version);
        record.extend(vint(0));
        record.push(15);
        record.extend([0x11; 16]);
        record.extend([0x22; 16]);
        extra.extend(rar5_extra_record(RAR5_ENCRYPTION_RECORD, &record));
    }
    let hash = match entry.checksum {
        Checksum::Stored | Checksum::Absent => None,
        Checksum::Blake2sp(digest) | Checksum::Blake2spBesideAnotherCrc(digest) => {
            Some((RAR5_BLAKE2SP, digest))
        }
        Checksum::HashOfAnotherType => Some((RAR5_BLAKE2SP + 1, [0; 32])),
    };
    if let Some((kind, digest)) = hash {
        let mut record = vint(kind);
        record.extend(digest);
        extra.extend(rar5_extra_record(RAR5_HASH_RECORD, &record));
    }
    if let Some(version) = entry.version_record {
        let mut record = vint(0);
        record.extend(vint(version));
        extra.extend(rar5_extra_record(RAR5_VERSION_RECORD, &record));
    }
    if entry.kind == EntryKind::SymbolicLink {
        let mut record = vint(RAR5_UNIX_SYMBOLIC_LINK);
        record.extend(vint(0));
        record.extend(vint(u64::try_from(entry.data.len()).unwrap()));
        record.extend_from_slice(&entry.data);
        extra.extend(rar5_extra_record(RAR5_REDIRECTION_RECORD, &record));
    }
    let flags = match entry.split {
        Split::Whole => 0,
        Split::ContinuedFromBefore => RAR5_SPLIT_BEFORE,
        Split::ContinuedAfter => RAR5_SPLIT_AFTER,
    };
    let packed = u64::try_from(entry.stored().len()).unwrap();
    let mut record = rar5_block(kind, flags, &fields, &extra, Some(packed));
    record.extend_from_slice(entry.stored());
    record
}

fn rar5_file(entry: &Entry) -> Vec<u8> {
    let kind = if entry.kind == EntryKind::Service {
        RAR5_SERVICE
    } else {
        RAR5_FILE
    };
    rar5_record(kind, entry)
}

fn rar5_service(name: &[u8], data: &[u8]) -> Vec<u8> {
    rar5_record(RAR5_SERVICE, &Entry::named(name, data))
}
