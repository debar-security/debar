use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt as _, KeyInit as _};
use sha1::{Digest as _, Sha1};

pub const SECTOR: usize = 512;
pub const INFORMATION_AT: usize = 4 * SECTOR;
pub const KEY_OF_THE_DEFAULT_PASSWORD: [u8; 16] = [
    0xa8, 0x17, 0x42, 0x95, 0xe8, 0xb2, 0x70, 0xd1, 0x05, 0x80, 0xd3, 0x57, 0x83, 0x90, 0xfd, 0x5e,
];
pub const KEY_WITH_A_SALT_OF_100_BYTES: [u8; 16] = [
    0x37, 0x2a, 0x50, 0x79, 0x0c, 0x99, 0xde, 0x09, 0x27, 0x67, 0xe2, 0x75, 0xac, 0x6e, 0xbe, 0xcf,
];
pub const KEY_OF_ANOTHER_PASSWORD: [u8; 16] = [
    0x34, 0x0f, 0xc9, 0x3a, 0x8e, 0x21, 0x54, 0xdb, 0x83, 0x04, 0xd0, 0x55, 0xdf, 0x81, 0xce, 0xbc,
];
pub const KEY_WITH_ANOTHER_SALT: [u8; 16] = [
    0x64, 0xb2, 0x4a, 0x12, 0xef, 0x9d, 0x15, 0x03, 0x9f, 0x09, 0xb2, 0x2a, 0x3b, 0xba, 0x0a, 0xcb,
];
pub const ANOTHER_SALT: [u8; 16] = [0x77; 16];
const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const VERIFIER: [u8; 16] = *b"debar-verifier!!";
const PROVIDER_NAME: &str = "Microsoft Enhanced RSA and AES Cryptographic Provider";
const CUTOFF: usize = 4096;
const ENTRY: usize = 128;
const FREE: u32 = 0xffff_ffff;
const END: u32 = 0xffff_fffe;
const TABLE: u32 = 0xffff_fffd;

pub struct Information {
    pub version: [u16; 2],
    pub provider: String,
    pub behind_the_name: Vec<u8>,
    pub salt: [u8; 16],
    pub hash_size: u32,
    pub flags: u32,
    pub header_flags: u32,
    pub extra_size: u32,
    pub algorithm: u32,
    pub hash_algorithm: u32,
    pub key_bits: u32,
    pub provider_type: u32,
    pub reserved: u32,
    pub salt_size: u32,
    pub key: [u8; 16],
    pub hash: [u8; 32],
}

impl Default for Information {
    fn default() -> Self {
        let mut hash = [0; 32];
        hash[..20].copy_from_slice(&Sha1::digest(VERIFIER));
        Self {
            version: [3, 2],
            provider: PROVIDER_NAME.to_owned(),
            behind_the_name: Vec::new(),
            salt: SALT,
            hash_size: 20,
            flags: 0x24,
            header_flags: 0x24,
            extra_size: 0,
            algorithm: 0x660e,
            hash_algorithm: 0x8004,
            key_bits: 128,
            provider_type: 0x18,
            reserved: 0,
            salt_size: 16,
            key: KEY_OF_THE_DEFAULT_PASSWORD,
            hash,
        }
    }
}

impl Information {
    pub fn bytes(&self) -> Vec<u8> {
        let name: Vec<u8> = self
            .provider
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let header_size = count(32 + name.len() + self.behind_the_name.len());
        let mut bytes = self.version.map(u16::to_le_bytes).concat();
        for field in [
            self.flags,
            header_size,
            self.header_flags,
            self.extra_size,
            self.algorithm,
            self.hash_algorithm,
            self.key_bits,
            self.provider_type,
            0,
            self.reserved,
        ] {
            bytes.extend(field.to_le_bytes());
        }
        bytes.extend(name);
        bytes.extend(&self.behind_the_name);
        bytes.extend(self.verifier());
        bytes
    }

    pub fn verifier(&self) -> Vec<u8> {
        [
            &self.salt_size.to_le_bytes()[..],
            &self.salt,
            &enciphered_blocks(&self.key, &VERIFIER),
            &self.hash_size.to_le_bytes(),
            &enciphered_blocks(&self.key, &self.hash),
        ]
        .concat()
    }
}

pub fn enciphered_blocks(key: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(&Array::from(*key));
    plain
        .chunks(16)
        .flat_map(|chunk| {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            let mut block = Array::from(block);
            cipher.encrypt_block(&mut block);
            <[u8; 16]>::from(block)
        })
        .collect()
}

pub fn deciphered_blocks(key: &[u8; 16], ciphered: &[u8]) -> Vec<u8> {
    use aes::cipher::BlockCipherDecrypt as _;
    let cipher = Aes128::new(&Array::from(*key));
    ciphered
        .as_chunks::<16>()
        .0
        .iter()
        .flat_map(|chunk| {
            let mut block = Array::from(*chunk);
            cipher.decrypt_block(&mut block);
            <[u8; 16]>::from(block)
        })
        .collect()
}

pub fn package_stating(stated_length: u64, plain: &[u8]) -> Vec<u8> {
    package_under(&KEY_OF_THE_DEFAULT_PASSWORD, stated_length, plain)
}

pub fn package_under(key: &[u8; 16], stated_length: u64, plain: &[u8]) -> Vec<u8> {
    [
        &stated_length.to_le_bytes()[..],
        &enciphered_blocks(key, plain),
    ]
    .concat()
}

pub fn package(plain: &[u8]) -> Vec<u8> {
    package_stating(u64::try_from(plain.len()).unwrap(), plain)
}

pub fn default_password_document(package: &[u8], beside: &[(&str, &[u8])]) -> Vec<u8> {
    protected_document(&Information::default(), package, beside)
}

pub fn protected_document(
    information: &Information,
    package: &[u8],
    beside: &[(&str, &[u8])],
) -> Vec<u8> {
    let information = information.bytes();
    let mut streams = vec![
        ("EncryptionInfo", information.as_slice()),
        ("EncryptedPackage", package),
    ];
    streams.extend(beside);
    document(&streams)
}

pub fn document(streams: &[(&str, &[u8])]) -> Vec<u8> {
    Layout::default().document(streams)
}

pub struct Layout {
    pub sector: usize,
    pub mini_sector: usize,
    pub stated_cutoff: usize,
    pub begins_with_the_mini_stream: bool,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            sector: SECTOR,
            mini_sector: 64,
            stated_cutoff: CUTOFF,
            begins_with_the_mini_stream: false,
        }
    }
}

#[derive(Default, Clone, Copy)]
pub struct EntryChange {
    pub name_size: Option<u16>,
    pub kind: Option<u8>,
    pub next: Option<u32>,
    pub chain: Option<(u32, u32)>,
}

pub fn chain_of_an_entry(document: &[u8], entry: usize) -> (u32, u32) {
    let at = place_of_an_entry(document, entry);
    (number_at(document, at + 116), number_at(document, at + 120))
}

pub fn with_an_entry_changed(mut document: Vec<u8>, entry: usize, change: EntryChange) -> Vec<u8> {
    let at = place_of_an_entry(&document, entry);
    let mut write = |within: usize, bytes: &[u8]| {
        document[at + within..][..bytes.len()].copy_from_slice(bytes);
    };
    if let Some(name_size) = change.name_size {
        write(64, &name_size.to_le_bytes());
    }
    if let Some(kind) = change.kind {
        write(66, &[kind]);
    }
    if let Some(next) = change.next {
        write(72, &next.to_le_bytes());
    }
    if let Some((start, size)) = change.chain {
        write(116, &start.to_le_bytes());
        write(120, &size.to_le_bytes());
    }
    document
}

fn place_of_an_entry(document: &[u8], entry: usize) -> usize {
    let place = |sector: u32| (usize::try_from(sector).unwrap() + 1) * SECTOR;
    let table_entries = SECTOR / 4;
    let mut sector = number_at(document, 0x30);
    for _ in 0..entry / (SECTOR / ENTRY) {
        let held = usize::try_from(sector).unwrap();
        let table = number_at(document, 0x4c + 4 * (held / table_entries));
        sector = number_at(document, place(table) + 4 * (held % table_entries));
    }
    place(sector) + ENTRY * (entry % (SECTOR / ENTRY))
}

fn number_at(document: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(document[at..at + 4].try_into().unwrap())
}

struct Entry<'n> {
    name: &'n str,
    kind: u8,
    next: u32,
    child: u32,
    start: usize,
    size: usize,
}

impl Layout {
    pub fn document(&self, streams: &[(&str, &[u8])]) -> Vec<u8> {
        let table_entries = self.sector / 4;
        let mut mini_stream = Vec::new();
        let mut mini_table = Vec::new();
        let mut starts = Vec::new();
        for (_, contents) in streams {
            if contents.len() < CUTOFF {
                let first = mini_table.len();
                starts.push(first);
                mini_stream.extend_from_slice(contents);
                mini_stream.resize(mini_stream.len().next_multiple_of(self.mini_sector), 0);
                let ended = mini_stream.len() / self.mini_sector;
                mini_table.extend((first + 1..ended).map(count));
                mini_table.push(END);
            } else {
                starts.push(usize::MAX);
            }
        }
        let mini_sectors = mini_stream.len().div_ceil(self.sector);
        let (first_mini_sector, directory_sector) = if self.begins_with_the_mini_stream {
            (0, mini_sectors)
        } else {
            (3, 0)
        };
        let mini_table_sector = directory_sector + 1;
        let mut sectors = Sectors {
            sector: self.sector,
            bytes: Vec::new(),
            next: Vec::new(),
        };
        for reserved in directory_sector..directory_sector + 3 {
            sectors.place(&[reserved], &[]);
        }
        if mini_sectors > 0 {
            let at: Vec<usize> = (first_mini_sector..).take(mini_sectors).collect();
            sectors.place(&at, &mini_stream);
        }
        mini_table.resize(mini_table.len().next_multiple_of(table_entries), FREE);
        let mut at = vec![mini_table_sector];
        at.extend((sectors.next.len()..).take((mini_table.len() / table_entries).max(1) - 1));
        sectors.place(&at, &numbers(&mini_table));
        for (start, (_, contents)) in starts.iter_mut().zip(streams) {
            if contents.len() >= CUTOFF {
                *start = sectors.next.len();
                let at: Vec<usize> = (*start..)
                    .take(contents.len().div_ceil(self.sector))
                    .collect();
                sectors.place(&at, contents);
            }
        }
        let mut directory: Vec<u8> = entries(streams, &starts, first_mini_sector, &mini_stream)
            .iter()
            .flat_map(Entry::bytes)
            .collect();
        while !directory.len().is_multiple_of(self.sector) {
            directory.extend([[0; 68].as_slice(), &[0xff; 12], &[0; 48]].concat());
        }
        let mut at = vec![directory_sector];
        at.extend((sectors.next.len()..).take(directory.len() / self.sector - 1));
        sectors.place(&at, &directory);
        self.with_its_header(sectors, directory_sector, mini_table_sector)
    }

    fn with_its_header(
        &self,
        mut sectors: Sectors,
        directory_sector: usize,
        mini_table_sector: usize,
    ) -> Vec<u8> {
        let table_entries = self.sector / 4;
        let first_table = sectors.next.len();
        let mut tables = 1;
        while tables * table_entries < first_table + tables {
            tables += 1;
        }
        sectors.next.resize(first_table + tables, TABLE);
        sectors.next.resize(tables * table_entries, FREE);
        let mut header = vec![0u8; SECTOR];
        header[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        for (at, field) in [
            (0x18, 0x3e),
            (0x1a, if self.sector == SECTOR { 3 } else { 4 }),
            (0x1c, 0xfffe),
            (0x1e, self.sector.ilog2()),
            (0x20, self.mini_sector.ilog2()),
        ] {
            header[at..at + 2].copy_from_slice(&u16::try_from(field).unwrap().to_le_bytes());
        }
        for (at, field) in [
            (0x2c, count(tables)),
            (0x30, count(directory_sector)),
            (0x38, count(self.stated_cutoff)),
            (0x3c, count(mini_table_sector)),
            (0x40, 1),
            (0x44, END),
        ] {
            header[at..at + 4].copy_from_slice(&u32::to_le_bytes(field));
        }
        header[0x4c..].fill(0xff);
        for table in 0..tables {
            let at = 0x4c + table * 4;
            header[at..at + 4].copy_from_slice(&count(first_table + table).to_le_bytes());
        }
        header.resize(self.sector, 0);
        [header, sectors.bytes, numbers(&sectors.next)].concat()
    }
}

fn entries<'n>(
    streams: &[(&'n str, &[u8])],
    starts: &[usize],
    first_mini_sector: usize,
    mini_stream: &[u8],
) -> Vec<Entry<'n>> {
    let mut entries = vec![Entry {
        name: "Root Entry",
        kind: 5,
        next: FREE,
        child: FREE,
        start: first_mini_sector,
        size: mini_stream.len(),
    }];
    let mut last_in: Vec<(&str, usize, Option<usize>)> = vec![("", 0, None)];
    for ((path, contents), start) in streams.iter().zip(starts) {
        let (storage, name) = path.split_once('/').unwrap_or(("", path));
        if !last_in.iter().any(|(held, ..)| *held == storage) {
            let place = entries.len();
            linked(&mut entries, &mut last_in[0]);
            entries.push(Entry {
                name: storage,
                kind: 1,
                next: FREE,
                child: FREE,
                start: 0,
                size: 0,
            });
            last_in.push((storage, place, None));
        }
        let within = last_in.iter_mut().find(|(held, ..)| *held == storage);
        linked(&mut entries, within.unwrap());
        entries.push(Entry {
            name,
            kind: 2,
            next: FREE,
            child: FREE,
            start: *start,
            size: contents.len(),
        });
    }
    entries
}

fn linked(entries: &mut [Entry<'_>], (_, storage, last): &mut (&str, usize, Option<usize>)) {
    let added = entries.len();
    match last.replace(added) {
        Some(before) => entries[before].next = count(added),
        None => entries[*storage].child = count(added),
    }
}

struct Sectors {
    sector: usize,
    bytes: Vec<u8>,
    next: Vec<u32>,
}

impl Sectors {
    fn place(&mut self, at: &[usize], contents: &[u8]) {
        let last = at.iter().copied().max().unwrap_or(0) + 1;
        if self.next.len() < last {
            self.next.resize(last, FREE);
            self.bytes.resize(last * self.sector, 0);
        }
        for (step, sector) in at.iter().enumerate() {
            let held = contents.chunks(self.sector).nth(step).unwrap_or_default();
            self.bytes[sector * self.sector..][..held.len()].copy_from_slice(held);
            self.next[*sector] = at.get(step + 1).map_or(END, |next| count(*next));
        }
    }
}

fn count(number: usize) -> u32 {
    u32::try_from(number).unwrap()
}

fn numbers(numbers: &[u32]) -> Vec<u8> {
    numbers.iter().copied().flat_map(u32::to_le_bytes).collect()
}

impl Entry<'_> {
    fn bytes(&self) -> Vec<u8> {
        let mut entry = vec![0u8; ENTRY];
        let units: Vec<u8> = self
            .name
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        entry[..units.len()].copy_from_slice(&units);
        entry[64..66].copy_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
        entry[66] = self.kind;
        entry[67] = 1;
        for (at, field) in [
            (68, FREE),
            (72, self.next),
            (76, self.child),
            (116, count(self.start)),
            (120, count(self.size)),
        ] {
            entry[at..at + 4].copy_from_slice(&field.to_le_bytes());
        }
        entry
    }
}
