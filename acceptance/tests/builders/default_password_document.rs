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
const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const VERIFIER: [u8; 16] = *b"debar-verifier!!";
const PROVIDER_NAME: &str = "Microsoft Enhanced RSA and AES Cryptographic Provider";
const CUTOFF: usize = 4096;
const MINI_SECTOR: usize = 64;
const ENTRY: usize = 128;
const TABLE_ENTRIES: usize = SECTOR / 4;
const FREE: u32 = 0xffff_ffff;
const END: u32 = 0xffff_fffe;
const TABLE: u32 = 0xffff_fffd;
const DIRECTORY_SECTOR: usize = 0;
const MINI_TABLE_SECTOR: usize = 1;
const UNUSED_SECTOR: usize = 2;
const MINI_STREAM_SECTOR: usize = 3;

pub struct Information {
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
        let name: Vec<u8> = PROVIDER_NAME
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let header_size = 32 + u32::try_from(name.len()).unwrap();
        let mut bytes = [3u16.to_le_bytes(), 2u16.to_le_bytes()].concat();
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
        bytes.extend(self.salt_size.to_le_bytes());
        bytes.extend(SALT);
        bytes.extend(enciphered_blocks(&self.key, &VERIFIER));
        bytes.extend(20u32.to_le_bytes());
        bytes.extend(enciphered_blocks(&self.key, &self.hash));
        bytes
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
    [
        &stated_length.to_le_bytes()[..],
        &enciphered_blocks(&KEY_OF_THE_DEFAULT_PASSWORD, plain),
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
    let mut sectors = Sectors::default();
    sectors.place(&[DIRECTORY_SECTOR], &[]);
    sectors.place(&[MINI_TABLE_SECTOR], &[]);
    sectors.place(&[UNUSED_SECTOR], &[]);
    let mut mini_stream = Vec::new();
    let mut mini_table = Vec::new();
    let mut starts = Vec::new();
    for (_, contents) in streams {
        if contents.len() < CUTOFF {
            let first = mini_table.len();
            starts.push(first);
            mini_stream.extend_from_slice(contents);
            mini_stream.resize(mini_stream.len().next_multiple_of(MINI_SECTOR), 0);
            let ended = mini_stream.len() / MINI_SECTOR;
            mini_table.extend((first + 1..ended).map(|next| u32::try_from(next).unwrap()));
            mini_table.push(END);
        } else {
            starts.push(usize::MAX);
        }
    }
    let mini_sectors: Vec<usize> = (MINI_STREAM_SECTOR..)
        .take(mini_stream.len().div_ceil(SECTOR).max(1))
        .collect();
    sectors.place(&mini_sectors, &mini_stream);
    assert!(mini_table.len() <= TABLE_ENTRIES);
    mini_table.resize(TABLE_ENTRIES, FREE);
    sectors.place(&[MINI_TABLE_SECTOR], &numbers(&mini_table));
    for (start, (_, contents)) in starts.iter_mut().zip(streams) {
        if contents.len() >= CUTOFF {
            *start = sectors.next.len();
            let at: Vec<usize> = (*start..).take(contents.len().div_ceil(SECTOR)).collect();
            sectors.place(&at, contents);
        }
    }
    let mut directory = entry(
        "Root Entry",
        5,
        FREE,
        1,
        MINI_STREAM_SECTOR,
        mini_stream.len(),
    );
    for (at, ((name, contents), start)) in streams.iter().zip(&starts).enumerate() {
        let next = if at + 1 < streams.len() {
            u32::try_from(at + 2).unwrap()
        } else {
            FREE
        };
        directory.extend(entry(name, 2, next, FREE, *start, contents.len()));
    }
    while !directory.len().is_multiple_of(SECTOR) {
        directory.extend([[0; 68].as_slice(), &[0xff; 12], &[0; 48]].concat());
    }
    let mut directory_sectors = vec![DIRECTORY_SECTOR];
    directory_sectors.extend((sectors.next.len()..).take(directory.len() / SECTOR - 1));
    sectors.place(&directory_sectors, &directory);
    sectors.with_its_header()
}

#[derive(Default)]
struct Sectors {
    bytes: Vec<u8>,
    next: Vec<u32>,
}

impl Sectors {
    fn place(&mut self, at: &[usize], contents: &[u8]) {
        let last = at.iter().copied().max().unwrap_or(0) + 1;
        if self.next.len() < last {
            self.next.resize(last, FREE);
            self.bytes.resize(last * SECTOR, 0);
        }
        for (step, sector) in at.iter().enumerate() {
            let held = contents.chunks(SECTOR).nth(step).unwrap_or_default();
            self.bytes[sector * SECTOR..][..held.len()].copy_from_slice(held);
            self.next[*sector] = at
                .get(step + 1)
                .map_or(END, |next| u32::try_from(*next).unwrap());
        }
    }

    fn with_its_header(mut self) -> Vec<u8> {
        let first_table = self.next.len();
        let mut tables = 1;
        while tables * TABLE_ENTRIES < first_table + tables {
            tables += 1;
        }
        self.next.resize(first_table + tables, TABLE);
        self.next.resize(tables * TABLE_ENTRIES, FREE);
        let mut header = vec![0u8; SECTOR];
        header[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
        for (at, field) in [
            (0x18, 0x3e),
            (0x1a, 3),
            (0x1c, 0xfffe),
            (0x1e, 9),
            (0x20, 6),
        ] {
            header[at..at + 2].copy_from_slice(&u16::to_le_bytes(field));
        }
        let count = |number: usize| u32::try_from(number).unwrap();
        for (at, field) in [
            (0x2c, count(tables)),
            (0x30, count(DIRECTORY_SECTOR)),
            (0x38, count(CUTOFF)),
            (0x3c, count(MINI_TABLE_SECTOR)),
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
        [header, self.bytes, numbers(&self.next)].concat()
    }
}

fn numbers(numbers: &[u32]) -> Vec<u8> {
    numbers.iter().copied().flat_map(u32::to_le_bytes).collect()
}

fn entry(name: &str, kind: u8, right: u32, child: u32, start: usize, size: usize) -> Vec<u8> {
    let mut entry = vec![0u8; ENTRY];
    let units: Vec<u8> = name
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    entry[..units.len()].copy_from_slice(&units);
    entry[64..66].copy_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
    entry[66] = kind;
    entry[67] = 1;
    for (at, field) in [
        (68, FREE),
        (72, right),
        (76, child),
        (116, u32::try_from(start).unwrap()),
        (120, u32::try_from(size).unwrap()),
    ] {
        entry[at..at + 4].copy_from_slice(&field.to_le_bytes());
    }
    entry
}
