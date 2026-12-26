use debar_platform::input::InputError;

use crate::little_endian::Fields;
use crate::ole2::protected_part::ProtectedPart;
use crate::ole2::sectors::{ChainOf, Sector, Sectors, Span};
use crate::ole2::stream_bytes::StreamChain;

const ENTRY_BYTES: u64 = 128;
const ENTRY_LENGTH: usize = 128;
const ENTRIES_PER_PIECE: i32 = 4;
const NAME_BYTES: u16 = 64;
const UNITS_OF_A_NAME: usize = 32;
const NAME_SIZE_AT: usize = 64;
const TYPE_AT: usize = 66;
const LEFT_AT: usize = 68;
const RIGHT_AT: usize = 72;
const CHILD_AT: usize = 76;
const START_AT: usize = 116;
const SIZE_AT: usize = 120;
const LONGEST_DECODED_NAME_SOURCE: u16 = 128;
const NO_ENTRY: i32 = -1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryIndex(pub i32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    Storage,
    Stream,
    Root,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct DirectoryEntry {
    pub index: EntryIndex,
    pub entry_type: EntryType,
    pub name: Option<String>,
    pub left: Option<EntryIndex>,
    pub right: Option<EntryIndex>,
    pub child: Option<EntryIndex>,
    pub chain: StreamChain,
    pub protected_part: Option<ProtectedPart>,
}

pub struct RawEntry {
    bytes: [u8; ENTRY_LENGTH],
    present: u64,
}

pub fn entry_at(
    sectors: &Sectors<'_>,
    index: EntryIndex,
) -> Result<Option<DirectoryEntry>, InputError> {
    if index.0 < 0 || sectors.is_beyond_the_highest_unit(index.0) {
        return Ok(None);
    }
    let entries = sectors.geometry().sectors_hold.directory_entries;
    let step = u64::try_from(index.0.checked_div(entries).unwrap_or(0)).unwrap_or(0);
    let slot = index.0.checked_rem(entries).unwrap_or(0);
    let sector = sectors.chain_from(ChainOf::Directory, step)?;
    let Some(raw) = raw_entry(sectors, sector, slot)? else {
        return Ok(None);
    };
    Ok(raw.entry_with_a_readable_name(index))
}

pub fn raw_entry(
    sectors: &Sectors<'_>,
    sector: Sector,
    slot: i32,
) -> Result<Option<RawEntry>, InputError> {
    let piece = slot.checked_div(ENTRIES_PER_PIECE).unwrap_or(0);
    let within = slot.checked_rem(ENTRIES_PER_PIECE).unwrap_or(0);
    let Some(holding) = sectors.piece(sector, piece) else {
        return Ok(None);
    };
    let start = u64::try_from(within)
        .unwrap_or(0)
        .saturating_mul(ENTRY_BYTES);
    let read = sectors.read(Span {
        offset: holding.offset.saturating_add(start),
        present: holding.present.saturating_sub(start).min(ENTRY_BYTES),
        length: ENTRY_BYTES,
    })?;
    let mut bytes = [0u8; ENTRY_LENGTH];
    if let Some(read) = read.get(..ENTRY_LENGTH) {
        bytes.copy_from_slice(read);
    }
    Ok(Some(RawEntry {
        bytes,
        present: holding.present.saturating_sub(start),
    }))
}

impl RawEntry {
    fn entry_with_a_readable_name(&self, index: EntryIndex) -> Option<DirectoryEntry> {
        let name_size = Fields::of(&self.bytes).u16_at(NAME_SIZE_AT);
        if self.is_marked_empty() || name_size > NAME_BYTES || name_size % 2 == 1 {
            return None;
        }
        Some(self.entry(index))
    }

    pub const fn lies_whole_in_the_document(&self) -> bool {
        self.present >= ENTRY_BYTES
    }

    pub fn is_unused(&self) -> bool {
        self.is_marked_empty() && usize::try_from(self.present).is_ok_and(|held| held > TYPE_AT)
    }

    fn is_marked_empty(&self) -> bool {
        self.bytes.get(TYPE_AT).copied().unwrap_or(0) == 0
    }

    pub fn whole_name(&self) -> Option<String> {
        let mut name = String::new();
        let (units, _) = self.bytes.as_chunks::<2>();
        for [low, high] in units.iter().take(UNITS_OF_A_NAME) {
            if (*low, *high) == (0, 0) {
                break;
            }
            decode_unit(*low, *high, &mut name);
        }
        (!name.is_empty()).then_some(name)
    }

    pub fn chain(&self) -> StreamChain {
        chain_of(&Fields::of(&self.bytes))
    }

    pub fn protected_part(&self) -> Option<ProtectedPart> {
        protected_part_in(&self.bytes)
    }

    pub fn entry(&self, index: EntryIndex) -> DirectoryEntry {
        entry_from(&self.bytes, index)
    }
}

fn entry_from(raw: &[u8], index: EntryIndex) -> DirectoryEntry {
    let fields = Fields::of(raw);
    let name_size = fields.u16_at(NAME_SIZE_AT);
    let entry_type = match raw.get(TYPE_AT).copied().unwrap_or(0) {
        1 => EntryType::Storage,
        2 => EntryType::Stream,
        5 => EntryType::Root,
        _ => EntryType::Unknown,
    };
    DirectoryEntry {
        index,
        entry_type,
        name: decoded_name(raw, name_size),
        left: linked(fields.u32_at(LEFT_AT)),
        right: linked(fields.u32_at(RIGHT_AT)),
        child: linked(fields.u32_at(CHILD_AT)),
        chain: chain_of(&fields),
        protected_part: protected_part_in(raw),
    }
}

fn chain_of(entry: &Fields<'_>) -> StreamChain {
    StreamChain {
        start: i32::from_ne_bytes(entry.u32_at(START_AT).to_ne_bytes()),
        declared_size: entry.u32_at(SIZE_AT),
    }
}

fn protected_part_in(raw: &[u8]) -> Option<ProtectedPart> {
    let (units, _) = raw.as_chunks::<2>();
    ProtectedPart::begins_the_name(units.get(..UNITS_OF_A_NAME)?)
}

fn linked(field: u32) -> Option<EntryIndex> {
    let index = i32::from_ne_bytes(field.to_ne_bytes());
    (index != NO_ENTRY).then_some(EntryIndex(index))
}

pub fn decoded_name(raw: &[u8], name_size: u16) -> Option<String> {
    if raw.get(..2) == Some([0, 0].as_slice())
        || name_size == 0
        || name_size > LONGEST_DECODED_NAME_SOURCE
    {
        return None;
    }
    let units = usize::from(name_size.saturating_sub(2)) / 2;
    let mut name = String::new();
    let (pairs, _) = raw.as_chunks::<2>();
    for [low, high] in pairs.iter().take(units) {
        decode_unit(*low, *high, &mut name);
    }
    (!name.is_empty()).then_some(name)
}

fn decode_unit(low: u8, high: u8, name: &mut String) {
    if high == 0 && (0x20..0x7f).contains(&low) {
        name.push(char::from(low.to_ascii_lowercase()));
        return;
    }
    if high == 0 && low <= 9 {
        name.push('_');
        name.push(char::from(b'0'.saturating_add(low)));
        name.push('_');
        return;
    }
    let mixed = (u16::from(low) << 8) | u16::from(high);
    name.push('_');
    for shift in [0u16, 4, 8] {
        let nibble = u8::try_from((mixed >> shift) & 0xf).unwrap_or(0);
        name.push(char::from(b'a'.saturating_add(nibble)));
    }
    name.push('_');
}

impl DirectoryEntry {
    pub const fn start_sector(&self) -> Sector {
        Sector(self.chain.start)
    }
}
