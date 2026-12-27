use crate::choice_by_number::choice_of;

const LISTING: &[u8; 4] = b"PMGL";
const INDEX: &[u8; 4] = b"PMGI";
const NEITHER: &[u8; 4] = b"PMG?";
const LISTING_ENTRIES_AT: usize = 20;
const INDEX_ENTRIES_AT: usize = 8;
const COUNT_BYTES: usize = 2;
const QUICK_REFERENCE_BYTES: usize = 2;
const LONGEST_NUMBER: usize = 9;
const NUMBERS_OF_A_LISTED_ENTRY: usize = 3;
const NUMBERS_OF_AN_INDEXED_ENTRY: usize = 1;
const NO_CHUNK: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkKind {
    signature: &'static [u8; 4],
    filled_with_its_entries: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk<'e> {
    pub kind: ChunkKind,
    pub link: u8,
    pub counted: u8,
    pub entries: &'e [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRead<'e> {
    pub kind: ChunkKind,
    pub entries: &'e [u8],
}

const KINDS: [ChunkKind; 5] = [
    ChunkKind {
        signature: LISTING,
        filled_with_its_entries: false,
    },
    ChunkKind {
        signature: INDEX,
        filled_with_its_entries: false,
    },
    ChunkKind {
        signature: LISTING,
        filled_with_its_entries: true,
    },
    ChunkKind {
        signature: INDEX,
        filled_with_its_entries: true,
    },
    ChunkKind {
        signature: NEITHER,
        filled_with_its_entries: false,
    },
];

impl ChunkKind {
    #[must_use]
    pub fn from_byte(byte: u8) -> Self {
        let [listing, ..] = KINDS;
        choice_of(&KINDS, usize::from(byte), listing)
    }

    #[must_use]
    pub fn to_byte(self) -> u8 {
        KINDS
            .iter()
            .position(|kind| *kind == self)
            .and_then(|at| u8::try_from(at).ok())
            .unwrap_or_default()
    }

    fn is_an_index(self) -> bool {
        self.signature == INDEX
    }

    fn entries_at(self) -> usize {
        if self.is_an_index() {
            INDEX_ENTRIES_AT
        } else {
            LISTING_ENTRIES_AT
        }
    }

    fn numbers_of_an_entry(self) -> usize {
        if self.is_an_index() {
            NUMBERS_OF_AN_INDEXED_ENTRY
        } else {
            NUMBERS_OF_A_LISTED_ENTRY
        }
    }
}

impl<'e> ChunkRead<'e> {
    #[must_use]
    pub fn of(chunk: &'e [u8]) -> Option<Self> {
        let kind = *KINDS
            .iter()
            .find(|kind| chunk.starts_with(kind.signature))?;
        let free: [u8; 4] = *chunk.get(kind.signature.len()..)?.first_chunk()?;
        let end = chunk
            .len()
            .checked_sub(usize::try_from(u32::from_le_bytes(free)).ok()?)?;
        Some(Self {
            kind,
            entries: chunk.get(kind.entries_at()..end)?,
        })
    }
}

impl Chunk<'_> {
    #[must_use]
    pub fn written(&self, at: usize, chunks: usize, bytes: usize, density: u32) -> Vec<u8> {
        let entries_at = self.kind.entries_at();
        let room = bytes.saturating_sub(entries_at).saturating_sub(COUNT_BYTES);
        let entries_to_a_reference = 1usize
            .checked_shl(density)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let mut listed = Vec::new();
        let mut count = 0usize;
        let mut references: Vec<usize> = Vec::new();
        for entry in self.each_entry(at, chunks) {
            let needs_a_reference = count > 0 && count.is_multiple_of(entries_to_a_reference);
            let references_bytes = references
                .len()
                .saturating_add(usize::from(needs_a_reference))
                .saturating_mul(QUICK_REFERENCE_BYTES);
            let filled = listed
                .len()
                .saturating_add(entry.len())
                .saturating_add(references_bytes);
            if filled > room {
                break;
            }
            if needs_a_reference {
                references.push(listed.len());
            }
            listed.extend_from_slice(&entry);
            count = count.saturating_add(1);
        }
        if count == 0 {
            listed.extend(self.entries.iter().take(room));
            count = 1;
        }
        let free = bytes
            .saturating_sub(entries_at)
            .saturating_sub(listed.len());
        let mut chunk = self.kind.signature.to_vec();
        chunk.extend_from_slice(&number_of(free).to_le_bytes());
        if !self.kind.is_an_index() {
            for link in [0, 0, self.next_listing_chunk(at, chunks)] {
                chunk.extend_from_slice(&link.to_le_bytes());
            }
        }
        chunk.extend_from_slice(&listed);
        let end = references
            .iter()
            .rev()
            .copied()
            .chain([self.said_to_hold(count)])
            .flat_map(|number| u16::try_from(number).unwrap_or(u16::MAX).to_le_bytes());
        let end: Vec<u8> = end.collect();
        chunk.resize(bytes.saturating_sub(end.len()), 0);
        chunk.extend_from_slice(&end);
        chunk
    }

    fn said_to_hold(&self, count: usize) -> usize {
        match self.counted {
            0 => count,
            1 => usize::from(u16::MAX),
            said => usize::from(said).saturating_sub(2),
        }
    }

    fn next_listing_chunk(&self, at: usize, chunks: usize) -> u32 {
        let next = at.saturating_add(1);
        self.linked(at, chunks)
            .or((next < chunks).then_some(next))
            .map_or(NO_CHUNK, number_of)
    }

    fn linked(&self, at: usize, chunks: usize) -> Option<usize> {
        match self.link {
            0 => None,
            1 => Some(at),
            other => usize::from(other).saturating_sub(2).checked_rem(chunks),
        }
    }

    fn each_entry(&self, at: usize, chunks: usize) -> impl Iterator<Item = Vec<u8>> {
        let leads_to = self
            .linked(at, chunks)
            .filter(|_| self.kind.is_an_index())
            .map(|linked| in_sevens(number_of(linked)));
        let mut entries = Vec::new();
        let mut rest = self.entries;
        while let Some((name, numbers, after)) = first_entry(rest, self.kind.numbers_of_an_entry())
        {
            let numbers = leads_to.as_deref().unwrap_or(numbers);
            entries.push([name, numbers].concat());
            rest = after;
        }
        let times = if self.kind.filled_with_its_entries {
            usize::MAX
        } else {
            1
        };
        let is_empty = entries.is_empty();
        std::iter::repeat_n(entries, times)
            .take_while(move |_| !is_empty)
            .flatten()
    }
}

fn first_entry(bytes: &[u8], numbers: usize) -> Option<(&[u8], &[u8], &[u8])> {
    let (length, name_at) = number_at(bytes, 0)?;
    let numbers_at = name_at.checked_add(usize::try_from(length).ok()?)?;
    let mut end = numbers_at;
    for _ in 0..numbers {
        (_, end) = number_at(bytes, end)?;
    }
    Some((
        bytes.get(..numbers_at)?,
        bytes.get(numbers_at..end)?,
        bytes.get(end..)?,
    ))
}

fn number_at(bytes: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut number = 0u64;
    let mut at = at;
    for _ in 0..LONGEST_NUMBER {
        let byte = *bytes.get(at)?;
        number = number.wrapping_shl(7) | u64::from(byte & 0x7f);
        at = at.checked_add(1)?;
        if byte & 0x80 == 0 {
            break;
        }
    }
    Some((number, at))
}

fn in_sevens(number: u32) -> Vec<u8> {
    let mut coded = vec![number.to_le_bytes()[0] & 0x7f];
    let mut left = number >> 7;
    while left > 0 {
        coded.insert(0, left.to_le_bytes()[0] | 0x80);
        left >>= 7;
    }
    coded
}

fn number_of(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}
