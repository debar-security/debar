const SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const HEADER_BYTES: usize = 512;
const HEADER_FAT_LIST: usize = 76;
const HEADER_FAT_SECTORS: usize = 109;
const FREE: u32 = 0xffff_ffff;
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FAT_SECTOR: u32 = 0xffff_fffd;
const STREAM: u8 = 2;
const ROOT: u8 = 5;
const DIRECTORY_ENTRY_BYTES: usize = 128;
const ORDINARY_CUTOFF: u32 = 4096;
const EVERY_LENGTH_IS_BELOW: u32 = 0x7fff_ffff;

pub struct Drawn(u64);

impl Drawn {
    pub const fn from(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn below(&mut self, count: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 16) % u64::try_from(count).unwrap()).unwrap()
    }

    pub fn one_of<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }

    fn shuffled<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            items.swap(last, self.below(last + 1));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    InLine,
    Backwards,
    RunsOf(usize),
    Scattered,
}

impl Order {
    fn of_sectors(self, count: usize, drawn: &mut Drawn) -> Vec<usize> {
        let mut sectors: Vec<usize> = (0..count).collect();
        match self {
            Self::InLine => {}
            Self::Backwards => sectors.reverse(),
            Self::RunsOf(length) => {
                let mut runs: Vec<&[usize]> = sectors.chunks(length).collect();
                drawn.shuffled(&mut runs);
                sectors = runs.concat();
            }
            Self::Scattered => drawn.shuffled(&mut sectors),
        }
        sectors
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub sector_shift: u32,
    pub mini_sector_shift: u32,
    pub is_in_small_sectors: bool,
    pub order: Order,
}

struct Chains {
    sector_bytes: usize,
    free: std::vec::IntoIter<usize>,
    next: Vec<u32>,
    contents: Vec<u8>,
}

impl Chains {
    fn of(sectors: Vec<usize>, sector_bytes: usize) -> Self {
        Self {
            sector_bytes,
            next: vec![FREE; sectors.len()],
            contents: vec![0; sectors.len() * sector_bytes],
            free: sectors.into_iter(),
        }
    }

    fn hold(&mut self, content: &[u8]) -> u32 {
        let count = content.len().div_ceil(self.sector_bytes);
        let chain: Vec<usize> = self.free.by_ref().take(count).collect();
        assert_eq!(chain.len(), count);
        for (place, piece) in content.chunks(self.sector_bytes).enumerate() {
            let at = chain[place] * self.sector_bytes;
            self.contents[at..at + piece.len()].copy_from_slice(piece);
            self.next[chain[place]] = chain
                .get(place + 1)
                .map_or(END_OF_CHAIN, |next| field(*next));
        }
        chain.first().map_or(END_OF_CHAIN, |first| field(*first))
    }
}

pub fn document_of_one_stream(contents: &[u8], layout: Layout, drawn: &mut Drawn) -> Vec<u8> {
    let sector_bytes = 1usize << layout.sector_shift;
    let entries = sector_bytes / 4;
    let mut small = Chains::of(Vec::new(), 1 << layout.mini_sector_shift);
    if layout.is_in_small_sectors {
        let count = contents.len().div_ceil(small.sector_bytes);
        small = Chains::of(layout.order.of_sectors(count, drawn), small.sector_bytes);
    }
    let mut stream_starts_at = END_OF_CHAIN;
    if layout.is_in_small_sectors {
        stream_starts_at = small.hold(contents);
    }
    let mini_table = padded(table_of(&small.next), sector_bytes);
    let in_large_sectors = if layout.is_in_small_sectors {
        &[]
    } else {
        contents
    };
    let directory_sectors = (2 * DIRECTORY_ENTRY_BYTES).div_ceil(sector_bytes);
    let held = [&small.contents, &mini_table, in_large_sectors]
        .iter()
        .map(|content| content.len().div_ceil(sector_bytes))
        .sum::<usize>()
        + directory_sectors;
    let tables = held.div_ceil(entries - 1);
    assert!(tables <= HEADER_FAT_SECTORS);
    let order = layout.order.of_sectors(held + tables, drawn);
    let mut sectors = Chains::of(order, sector_bytes);
    let table_sectors: Vec<usize> = sectors.free.by_ref().take(tables).collect();
    let mini_stream_starts_at = sectors.hold(&small.contents);
    let mini_table_starts_at = sectors.hold(&mini_table);
    if !layout.is_in_small_sectors {
        stream_starts_at = sectors.hold(contents);
    }
    let directory = [
        entry(
            "Root Entry",
            ROOT,
            mini_stream_starts_at,
            small.contents.len(),
        ),
        entry("Mail", STREAM, stream_starts_at, contents.len()),
    ]
    .concat();
    let directory_starts_at = sectors.hold(&padded(directory, sector_bytes));
    for table in &table_sectors {
        sectors.next[*table] = FAT_SECTOR;
    }
    let table = padded(table_of(&sectors.next), sector_bytes);
    for (sector, piece) in table_sectors.iter().zip(table.chunks(sector_bytes)) {
        let at = sector * sector_bytes;
        sectors.contents[at..at + sector_bytes].copy_from_slice(piece);
    }
    let cutoff = if layout.is_in_small_sectors {
        EVERY_LENGTH_IS_BELOW
    } else {
        ORDINARY_CUTOFF
    };
    let mut document = SIGNATURE.to_vec();
    document.resize(24, 0);
    for half in [
        0x3e,
        3,
        0xfffe,
        layout.sector_shift,
        layout.mini_sector_shift,
    ] {
        document.extend_from_slice(&u16::try_from(half).unwrap().to_le_bytes());
    }
    document.resize(44, 0);
    for number in [
        field(tables),
        directory_starts_at,
        0,
        cutoff,
        mini_table_starts_at,
        field(mini_table.len() / sector_bytes),
        END_OF_CHAIN,
        0,
    ] {
        document.extend_from_slice(&number.to_le_bytes());
    }
    assert_eq!(document.len(), HEADER_FAT_LIST);
    for sector in table_sectors {
        document.extend_from_slice(&field(sector).to_le_bytes());
    }
    document.resize(HEADER_BYTES, 0xff);
    document.resize(HEADER_BYTES.max(sector_bytes), 0);
    document.extend_from_slice(&sectors.contents);
    document
}

fn field(number: usize) -> u32 {
    u32::try_from(number).unwrap()
}

fn table_of(next: &[u32]) -> Vec<u8> {
    next.iter().flat_map(|next| next.to_le_bytes()).collect()
}

fn padded(mut bytes: Vec<u8>, sector_bytes: usize) -> Vec<u8> {
    bytes.resize(bytes.len().next_multiple_of(sector_bytes), 0xff);
    bytes
}

fn entry(name: &str, kind: u8, start: u32, length: usize) -> Vec<u8> {
    let mut entry: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let name_bytes = u16::try_from(entry.len() + 2).unwrap();
    entry.resize(64, 0);
    entry.extend_from_slice(&name_bytes.to_le_bytes());
    entry.extend_from_slice(&[kind, 1]);
    let child = if kind == ROOT { 1 } else { FREE };
    for beside in [FREE, FREE, child] {
        entry.extend_from_slice(&beside.to_le_bytes());
    }
    entry.resize(116, 0);
    entry.extend_from_slice(&start.to_le_bytes());
    entry.extend_from_slice(&u64::try_from(length).unwrap().to_le_bytes());
    assert_eq!(entry.len(), DIRECTORY_ENTRY_BYTES);
    entry
}
