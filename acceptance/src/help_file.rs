use std::collections::BTreeMap;
use std::ops::Range;

use crate::lzx_compression::{FRAME_BYTES, LzxBlocks, LzxSettings, lzx_frames};

const FILE_HEADER_BYTES: usize = 96;
const FIRST_HEADER_SECTION_BYTES: usize = 24;
const DIRECTORY_HEADER_BYTES: usize = 84;
const LISTING_ENTRIES_AT: usize = 20;
const INDEX_ENTRIES_AT: usize = 8;
const ENTRY_COUNT_BYTES: usize = 2;
const QUICK_REFERENCE_BYTES: usize = 2;
const QUICK_REFERENCE_DENSITY: u32 = 2;
const ENTRIES_FOR_A_QUICK_REFERENCE: usize = 5;
const ENGLISH: u32 = 0x409;
const NONE: u32 = u32::MAX;
const FORMAT_GUIDS: &[u8] = b"\x10\xfd\x01\x7c\xaa\x7b\xd0\x11\x9e\x0c\x00\xa0\xc9\x22\xe6\xec\x11\xfd\x01\x7c\xaa\x7b\xd0\x11\x9e\x0c\x00\xa0\xc9\x22\xe6\xec";
const DIRECTORY_GUID: &[u8] = b"\x6a\x92\x02\x5d\x2e\x21\xd0\x11\x9d\xf9\x00\xa0\xc9\x22\xe6\xec";
pub const CONTENT: &str = "::DataSpace/Storage/MSCompressed/Content";
pub const CONTROL_DATA: &str = "::DataSpace/Storage/MSCompressed/ControlData";
pub const SECTION_LENGTH: &str = "::DataSpace/Storage/MSCompressed/SpanInfo";
pub const RESET_TABLE: &str = "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";
const TRANSFORM_LIST: &str = "::DataSpace/Storage/MSCompressed/Transform/List";
const SECTION_NAMES: &str = "::DataSpace/NameList";
const HALF_OF_THE_TRANSFORM_GUID: &str = "{7FC28940-9D31-11D0";
pub const RESET_TABLE_HEADER_BYTES: usize = 40;
pub const RESET_TABLE_ENTRY_BYTES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: Vec<u8>,
    pub section: u64,
    pub offset: usize,
    pub length: usize,
}

impl Entry {
    #[must_use]
    pub fn new(name: &str, section: u64, offset: usize, length: usize) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            section,
            offset,
            length,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HelpFile {
    pub entries: Vec<Entry>,
    pub stored: Vec<u8>,
    pub compressed: Vec<u8>,
    pub compressed_with: LzxSettings,
    pub interval_frames: usize,
    pub each_interval_begins_anew: bool,
    pub intervals_that_translate_calls: Option<usize>,
    pub chunk_bytes: usize,
    pub declared_length: Option<u64>,
    pub table: Option<Vec<u8>>,
    pub in_the_unused_space_of_each_chunk: Vec<u8>,
    pub after_the_compressed_data: Vec<u8>,
    pub after_the_file: Vec<u8>,
    pub encoded: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Written {
    pub bytes: Vec<u8>,
    pub structure: Range<usize>,
    pub system_files: BTreeMap<&'static str, Range<usize>>,
    pub frames_at: Vec<usize>,
}

impl Default for HelpFile {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            stored: Vec::new(),
            compressed: Vec::new(),
            compressed_with: LzxSettings {
                window_bits: 16,
                blocks: LzxBlocks::Verbatim,
                translation_size: None,
            },
            interval_frames: 2,
            each_interval_begins_anew: true,
            intervals_that_translate_calls: None,
            chunk_bytes: 4096,
            declared_length: None,
            table: None,
            in_the_unused_space_of_each_chunk: Vec::new(),
            after_the_compressed_data: Vec::new(),
            after_the_file: Vec::new(),
            encoded: None,
        }
    }
}

impl HelpFile {
    #[must_use]
    pub fn of(files: &[(&str, &[u8])]) -> Self {
        files.iter().fold(Self::default(), |help, (name, bytes)| {
            help.with_compressed(name, bytes)
        })
    }

    #[must_use]
    pub fn with_compressed(mut self, name: &str, bytes: &[u8]) -> Self {
        self.entries
            .push(Entry::new(name, 1, self.compressed.len(), bytes.len()));
        self.compressed.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub fn with_stored(mut self, name: &str, bytes: &[u8]) -> Self {
        self.entries
            .push(Entry::new(name, 0, self.stored.len(), bytes.len()));
        self.stored.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub fn with_entry(mut self, name: &str, section: u64, offset: usize, length: usize) -> Self {
        self.entries.push(Entry::new(name, section, offset, length));
        self
    }

    #[must_use]
    pub fn with_unlisted_compressed(mut self, bytes: &[u8]) -> Self {
        self.compressed.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub fn with_unlisted_stored(mut self, bytes: &[u8]) -> Self {
        self.stored.extend_from_slice(bytes);
        self
    }

    #[must_use]
    pub fn compressed_by(mut self, settings: LzxSettings) -> Self {
        self.compressed_with = settings;
        self
    }

    fn frames(&self) -> Option<Vec<Vec<u8>>> {
        if let Some(encoded) = &self.encoded {
            return Some(vec![encoded.clone()]);
        }
        let mut whole = self.compressed.clone();
        whole.resize(whole.len().next_multiple_of(FRAME_BYTES), 0);
        if !self.each_interval_begins_anew {
            return lzx_frames(&whole, self.compressed_with);
        }
        let mut frames = Vec::new();
        for (at, interval) in whole
            .chunks(self.interval_frames.checked_mul(FRAME_BYTES)?)
            .enumerate()
        {
            let mut settings = self.compressed_with;
            if self
                .intervals_that_translate_calls
                .is_some_and(|translating| at >= translating)
            {
                settings.translation_size = None;
            }
            frames.extend(lzx_frames(interval, settings)?);
        }
        Some(frames)
    }

    #[must_use]
    pub fn written(&self) -> Option<Written> {
        let frames = self.frames()?;
        let mut stored = self.stored.clone();
        let mut entries = self.entries.clone();
        let mut system = Vec::new();
        for (name, bytes) in [
            (CONTROL_DATA, self.control_data()?),
            (SECTION_LENGTH, self.length().to_le_bytes().to_vec()),
            (
                RESET_TABLE,
                match &self.table {
                    Some(table) => table.clone(),
                    None => self.reset_table(&frames)?,
                },
            ),
            (TRANSFORM_LIST, wide(HALF_OF_THE_TRANSFORM_GUID)),
            (SECTION_NAMES, section_names()?),
            (CONTENT, frames.concat()),
        ] {
            let at = stored.len();
            stored.extend_from_slice(&bytes);
            system.push((name, at..stored.len()));
            entries.push(Entry::new(name, 0, at, bytes.len()));
        }
        entries.sort_by_key(|entry| entry.name.to_ascii_lowercase());
        let directory = directory(
            &entries,
            self.chunk_bytes,
            &self.in_the_unused_space_of_each_chunk,
        )?;
        let directory_at = FILE_HEADER_BYTES.checked_add(FIRST_HEADER_SECTION_BYTES)?;
        let stored_at = directory_at.checked_add(directory.len())?;
        let mut bytes = file_header(directory_at, directory.len(), stored_at)?;
        let mut starts = system.last()?.1.start.checked_add(stored_at)?;
        let mut frames_at = Vec::new();
        for frame in &frames {
            frames_at.push(starts);
            starts = starts.checked_add(frame.len())?;
        }
        let whole = [
            stored.len(),
            stored_at,
            self.after_the_compressed_data.len(),
        ]
        .into_iter()
        .try_fold(0usize, usize::checked_add)?;
        bytes.extend_from_slice(&first_header_section(whole)?);
        bytes.extend_from_slice(&directory);
        bytes.extend_from_slice(&stored);
        bytes.extend_from_slice(&self.after_the_compressed_data);
        bytes.extend_from_slice(&self.after_the_file);
        Some(Written {
            bytes,
            structure: 0..stored_at,
            system_files: system
                .into_iter()
                .map(|(name, at)| {
                    let start = at.start.checked_add(stored_at)?;
                    Some((name, start..at.end.checked_add(stored_at)?))
                })
                .collect::<Option<_>>()?,
            frames_at,
        })
    }

    fn length(&self) -> u64 {
        self.declared_length
            .unwrap_or_else(|| u64::try_from(self.compressed.len()).unwrap_or(u64::MAX))
    }

    fn control_data(&self) -> Option<Vec<u8>> {
        let window = 1u32
            .checked_shl(self.compressed_with.window_bits)?
            .checked_div(u32::try_from(FRAME_BYTES).ok()?)?;
        let interval = u32::try_from(self.interval_frames).ok()?;
        Some(
            [
                numbers(&[6]),
                b"LZXC".to_vec(),
                numbers(&[2, interval, window, 1, 0]),
            ]
            .concat(),
        )
    }

    fn reset_table(&self, frames: &[Vec<u8>]) -> Option<Vec<u8>> {
        let mut table = numbers(&[
            2,
            u32::try_from(frames.len()).ok()?,
            u32::try_from(RESET_TABLE_ENTRY_BYTES).ok()?,
            u32::try_from(RESET_TABLE_HEADER_BYTES).ok()?,
        ]);
        table.extend_from_slice(&self.length().to_le_bytes());
        let mut at = 0usize;
        let mut starts = Vec::new();
        for frame in frames {
            starts.extend_from_slice(&u64::try_from(at).ok()?.to_le_bytes());
            at = at.checked_add(frame.len())?;
        }
        table.extend_from_slice(&u64::try_from(at).ok()?.to_le_bytes());
        table.extend_from_slice(&u64::try_from(FRAME_BYTES).ok()?.to_le_bytes());
        table.extend_from_slice(&starts);
        Some(table)
    }
}

fn numbers(numbers: &[u32]) -> Vec<u8> {
    numbers
        .iter()
        .flat_map(|number| number.to_le_bytes())
        .collect()
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn section_names() -> Option<Vec<u8>> {
    let names = ["Uncompressed", "MSCompressed"];
    let mut listed = u16::try_from(names.len()).ok()?.to_le_bytes().to_vec();
    for name in names {
        listed.extend_from_slice(&u16::try_from(name.len()).ok()?.to_le_bytes());
        listed.extend_from_slice(&wide(name));
        listed.extend_from_slice(&[0, 0]);
    }
    let units = u16::try_from(listed.len().checked_div(2)?.checked_add(1)?).ok()?;
    Some([&units.to_le_bytes()[..], &listed].concat())
}

fn file_header(directory_at: usize, directory: usize, stored_at: usize) -> Option<Vec<u8>> {
    let mut header = b"ITSF".to_vec();
    header.extend(numbers(&[
        3,
        u32::try_from(FILE_HEADER_BYTES).ok()?,
        1,
        0,
        ENGLISH,
    ]));
    header.extend_from_slice(FORMAT_GUIDS);
    for number in [
        FILE_HEADER_BYTES,
        FIRST_HEADER_SECTION_BYTES,
        directory_at,
        directory,
        stored_at,
    ] {
        header.extend_from_slice(&u64::try_from(number).ok()?.to_le_bytes());
    }
    Some(header)
}

fn first_header_section(whole: usize) -> Option<Vec<u8>> {
    let mut section = numbers(&[0x1fe, 0]);
    section.extend_from_slice(&u64::try_from(whole).ok()?.to_le_bytes());
    section.extend(numbers(&[0, 0]));
    Some(section)
}

fn directory(entries: &[Entry], chunk_bytes: usize, unused: &[u8]) -> Option<Vec<u8>> {
    let coded: Vec<Vec<u8>> = entries
        .iter()
        .map(|entry| {
            Some(
                [
                    named(&entry.name)?,
                    big_endian_sevens(entry.section),
                    big_endian_sevens(u64::try_from(entry.offset).ok()?),
                    big_endian_sevens(u64::try_from(entry.length).ok()?),
                ]
                .concat(),
            )
        })
        .collect::<Option<_>>()?;
    let mut chunks: Vec<Vec<usize>> = vec![Vec::new()];
    for (index, _) in coded.iter().enumerate() {
        let chunk = chunks.last_mut()?;
        chunk.push(index);
        if filled(chunk, &coded, LISTING_ENTRIES_AT)? > chunk_bytes {
            chunk.pop();
            chunks.push(vec![index]);
        }
    }
    let listing = u32::try_from(chunks.len()).ok()?;
    let mut written = Vec::new();
    let mut indexed = Vec::new();
    for (number, chunk) in (0u32..).zip(&chunks) {
        indexed.push(
            [
                named(&entries.get(*chunk.first()?)?.name)?,
                big_endian_sevens(u64::from(number)),
            ]
            .concat(),
        );
        let next = number.checked_add(1).filter(|next| *next < listing);
        let links = numbers(&[
            0,
            number.checked_sub(1).unwrap_or(NONE),
            next.unwrap_or(NONE),
        ]);
        let coded: Vec<&[u8]> = chunk
            .iter()
            .map(|index| Some(coded.get(*index)?.as_slice()))
            .collect::<Option<_>>()?;
        written.extend(chunk_of(b"PMGL", &links, &coded, chunk_bytes, unused)?);
    }
    let has_an_index = listing > 1;
    if has_an_index {
        let indexed: Vec<&[u8]> = indexed.iter().map(Vec::as_slice).collect();
        written.extend(chunk_of(b"PMGI", &[], &indexed, chunk_bytes, unused)?);
    }
    let header_bytes = u32::try_from(DIRECTORY_HEADER_BYTES).ok()?;
    let mut directory = b"ITSP".to_vec();
    directory.extend(numbers(&[
        1,
        header_bytes,
        10,
        u32::try_from(chunk_bytes).ok()?,
        QUICK_REFERENCE_DENSITY,
        if has_an_index { 2 } else { 1 },
        if has_an_index { listing } else { NONE },
        0,
        listing.checked_sub(1)?,
        NONE,
        listing.checked_add(u32::from(has_an_index))?,
        ENGLISH,
    ]));
    directory.extend_from_slice(DIRECTORY_GUID);
    directory.extend(numbers(&[header_bytes, NONE, NONE, NONE]));
    directory.extend(written);
    Some(directory)
}

fn filled(chunk: &[usize], coded: &[Vec<u8>], entries_at: usize) -> Option<usize> {
    let quick_references = chunk
        .len()
        .checked_sub(1)?
        .checked_div(ENTRIES_FOR_A_QUICK_REFERENCE)?
        .checked_mul(QUICK_REFERENCE_BYTES)?;
    chunk
        .iter()
        .map(|index| coded.get(*index).map_or(0, Vec::len))
        .chain([entries_at, ENTRY_COUNT_BYTES, quick_references])
        .try_fold(0usize, usize::checked_add)
}

fn chunk_of(
    signature: &[u8],
    links: &[u8],
    entries: &[&[u8]],
    chunk_bytes: usize,
    unused: &[u8],
) -> Option<Vec<u8>> {
    let mut quick_references = Vec::new();
    let mut listed = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 && index.is_multiple_of(ENTRIES_FOR_A_QUICK_REFERENCE) {
            quick_references.push(u16::try_from(listed.len()).ok()?);
        }
        listed.extend_from_slice(entry);
    }
    let mut end: Vec<u8> = quick_references
        .iter()
        .rev()
        .flat_map(|at| at.to_le_bytes())
        .collect();
    end.extend_from_slice(&u16::try_from(entries.len()).ok()?.to_le_bytes());
    let entries_at = if links.is_empty() {
        INDEX_ENTRIES_AT
    } else {
        LISTING_ENTRIES_AT
    };
    let free = chunk_bytes
        .checked_sub(entries_at)?
        .checked_sub(listed.len())?;
    let gap = free.checked_sub(end.len())?;
    let mut left = unused.get(..unused.len().min(gap))?.to_vec();
    left.resize(gap, 0);
    Some(
        [
            signature,
            &u32::try_from(free).ok()?.to_le_bytes(),
            links,
            &listed,
            &left,
            &end,
        ]
        .concat(),
    )
}

fn named(name: &[u8]) -> Option<Vec<u8>> {
    Some(
        [
            big_endian_sevens(u64::try_from(name.len()).ok()?),
            name.to_vec(),
        ]
        .concat(),
    )
}

fn big_endian_sevens(number: u64) -> Vec<u8> {
    let mut coded = vec![u8::try_from(number & 0x7f).unwrap_or(0)];
    let mut left = number >> 7;
    while left > 0 {
        coded.insert(0, u8::try_from(left & 0x7f).unwrap_or(0) | 0x80);
        left >>= 7;
    }
    coded
}
