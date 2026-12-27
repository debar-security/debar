use crate::assembling::FilePart;

const SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const HEADER_BYTES: usize = 512;
const SHIFT_AT: usize = 30;
const FIRST_DIRECTORY_SECTOR_AT: usize = 48;
const SHORT_STREAM_CUTOFF_AT: usize = 56;
const FIRST_SHORT_TABLE_SECTOR_AT: usize = 60;
const TABLE_SECTORS_AT: usize = 76;
const TABLE_SECTORS_LISTED: usize = 109;
const ENTRY_BYTES: usize = 128;
const NAME_LENGTH_AT: usize = 64;
const TYPE_AT: usize = 66;
const LEFT_AT: usize = 68;
const RIGHT_AT: usize = 72;
const CHILD_AT: usize = 76;
const START_AT: usize = 116;
const SIZE_AT: usize = 120;
const STREAM: u8 = 2;
const NO_ENTRY: u32 = u32::MAX;
const LAST_REGULAR_SECTOR: u32 = 0xffff_fffa;
const SHORT_SECTOR_BYTES: usize = 64;

struct Document<'d> {
    bytes: &'d [u8],
    sector_bytes: usize,
    next: Vec<u32>,
    next_short: Vec<u32>,
    directory: Vec<u8>,
    short_streams: Vec<u8>,
    cutoff: usize,
}

#[must_use]
pub fn ole2_parts(bytes: &[u8]) -> Vec<FilePart> {
    Document::opened(bytes).map_or_else(Vec::new, |document| {
        let mut parts = Vec::new();
        let first = document
            .entry(0)
            .and_then(|root| number_at(root, CHILD_AT))
            .unwrap_or(NO_ENTRY);
        let mut left = document
            .directory
            .len()
            .checked_div(ENTRY_BYTES)
            .unwrap_or(0);
        document.collect(first, "", &mut left, &mut parts);
        parts
    })
}

fn number_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn numbers(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<{ size_of::<u32>() }>()
        .0
        .iter()
        .map(|number| u32::from_le_bytes(*number))
        .collect()
}

fn chain(start: u32, next: &[u32], mut sector: impl FnMut(usize) -> Vec<u8>) -> Vec<u8> {
    let mut contents = Vec::new();
    let mut at = start;
    for _ in 0..=next.len() {
        if at > LAST_REGULAR_SECTOR {
            break;
        }
        let index = usize::try_from(at).unwrap_or(usize::MAX);
        contents.extend(sector(index));
        let Some(following) = next.get(index) else {
            break;
        };
        at = *following;
    }
    contents
}

impl<'d> Document<'d> {
    fn opened(bytes: &'d [u8]) -> Option<Self> {
        if !bytes.starts_with(&SIGNATURE) {
            return None;
        }
        let shift = u32::from(*bytes.get(SHIFT_AT)?);
        let sector_bytes = 1usize.checked_shl(shift).filter(|bytes| *bytes >= 128)?;
        let mut document = Self {
            bytes,
            sector_bytes,
            next: Vec::new(),
            next_short: Vec::new(),
            directory: Vec::new(),
            short_streams: Vec::new(),
            cutoff: usize::try_from(number_at(bytes, SHORT_STREAM_CUTOFF_AT)?).ok()?,
        };
        let table_sectors = bytes.get(TABLE_SECTORS_AT..HEADER_BYTES)?;
        for sector in numbers(table_sectors)
            .into_iter()
            .take(TABLE_SECTORS_LISTED)
        {
            if sector <= LAST_REGULAR_SECTOR {
                let entries = numbers(&document.sector(usize::try_from(sector).ok()?));
                document.next.extend(entries);
            }
        }
        document.directory = document.long_stream(number_at(bytes, FIRST_DIRECTORY_SECTOR_AT)?);
        document.next_short =
            numbers(&document.long_stream(number_at(bytes, FIRST_SHORT_TABLE_SECTOR_AT)?));
        let root = number_at(document.entry(0)?, START_AT)?;
        document.short_streams = document.long_stream(root);
        Some(document)
    }

    fn sector(&self, index: usize) -> Vec<u8> {
        let start = index.saturating_add(1).saturating_mul(self.sector_bytes);
        let end = start
            .saturating_add(self.sector_bytes)
            .min(self.bytes.len());
        self.bytes.get(start..end).unwrap_or_default().to_vec()
    }

    fn long_stream(&self, start: u32) -> Vec<u8> {
        chain(start, &self.next, |sector| self.sector(sector))
    }

    fn short_stream(&self, start: u32) -> Vec<u8> {
        chain(start, &self.next_short, |sector| {
            let start = sector.saturating_mul(SHORT_SECTOR_BYTES);
            let end = start.saturating_add(SHORT_SECTOR_BYTES);
            self.short_streams
                .get(start..end)
                .unwrap_or_default()
                .to_vec()
        })
    }

    fn entry(&self, index: u32) -> Option<&[u8]> {
        let start = usize::try_from(index).ok()?.checked_mul(ENTRY_BYTES)?;
        self.directory.get(start..start.checked_add(ENTRY_BYTES)?)
    }

    fn collect(&self, index: u32, within: &str, left: &mut usize, parts: &mut Vec<FilePart>) {
        let Some(entry) = self.entry(index).filter(|_| *left > 0) else {
            return;
        };
        *left = left.saturating_sub(1);
        let below = |at| number_at(entry, at).unwrap_or(NO_ENTRY);
        self.collect(below(LEFT_AT), within, left, parts);
        let name = format!("{within}{}", name_of(entry));
        if entry.get(TYPE_AT) == Some(&STREAM) {
            let size = usize::try_from(below(SIZE_AT)).unwrap_or(usize::MAX);
            let mut contents = if size < self.cutoff {
                self.short_stream(below(START_AT))
            } else {
                self.long_stream(below(START_AT))
            };
            contents.truncate(size);
            parts.push(FilePart {
                name: name.into_bytes(),
                contents,
            });
        } else {
            self.collect(below(CHILD_AT), &format!("{name}/"), left, parts);
        }
        self.collect(below(RIGHT_AT), within, left, parts);
    }
}

fn name_of(entry: &[u8]) -> String {
    let length = entry
        .get(NAME_LENGTH_AT)
        .map_or(0, |bytes| usize::from(*bytes).saturating_sub(2));
    let units: Vec<u16> = entry
        .get(..length)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .collect();
    String::from_utf16_lossy(&units)
}
