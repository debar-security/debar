#[path = "cabinet/mszip_frames.rs"]
mod mszip_frames;

use std::io;

use crate::cabinet::mszip_frames::mszip_deflated;
use crate::lzx_compression::{LzxBlocks, LzxSettings, lzx_frames};
use crate::quantum_compression::{
    QUANTUM_WINDOW_BITS, QuantumMatches, QuantumSettings, quantum_frames, quantum_steps,
};

const SIGNATURE: &[u8] = b"MSCF";
const HEADER_BYTES: usize = 36;
const FOLDER_BYTES: usize = 8;
const FILE_FIXED_BYTES: usize = 16;
pub const DATA_HEADER_BYTES: usize = 8;
pub const FOLDER_INDEX_AT: usize = 8;
const VERSION_MINOR: u8 = 3;
const VERSION_MAJOR: u8 = 1;
const STORED: u16 = 0;
const MSZIP: u16 = 1;
const QUANTUM: u16 = 2;
const LZX: u16 = 3;
const WINDOW_BITS_SHIFT: u32 = 8;
const LZX_WINDOW_BITS: std::ops::RangeInclusive<u32> = 15..=21;
const MSZIP_MARK: &[u8] = b"CK";
pub const BLOCK_BYTES: usize = 32 * 1024;
pub const LARGEST_PACKED_BLOCK_BYTES: usize = BLOCK_BYTES + 6 * 1024;
const ARCHIVE_ATTRIBUTE: u16 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Stored,
    Mszip,
    Lzx(LzxSettings),
    Quantum(QuantumSettings),
    Declared(u16),
}

impl Compression {
    #[must_use]
    pub const fn lzx(window_bits: u32, blocks: LzxBlocks) -> Self {
        Self::Lzx(LzxSettings {
            window_bits,
            blocks,
            translation_size: None,
        })
    }

    #[must_use]
    pub const fn quantum(window_bits: u32, matches: QuantumMatches) -> Self {
        Self::Quantum(QuantumSettings {
            window_bits,
            matches,
        })
    }

    fn code(self) -> io::Result<u16> {
        Ok(match self {
            Self::Stored => STORED,
            Self::Mszip => MSZIP,
            Self::Lzx(settings) => windowed(LZX, "LZX", settings.window_bits, &LZX_WINDOW_BITS)?,
            Self::Quantum(settings) => windowed(
                QUANTUM,
                "Quantum",
                settings.window_bits,
                &QUANTUM_WINDOW_BITS,
            )?,
            Self::Declared(code) => code,
        })
    }
}

fn windowed(
    method: u16,
    named: &str,
    window_bits: u32,
    allowed: &std::ops::RangeInclusive<u32>,
) -> io::Result<u16> {
    if !allowed.contains(&window_bits) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{named} has no window of 2^{window_bits} bytes; declare it with Compression::Declared"
            ),
        ));
    }
    let window = u16_of(usize::try_from(window_bits).map_err(|_| beyond_its_field())?)?;
    Ok(method | window << WINDOW_BITS_SHIFT)
}

#[derive(Debug, Clone)]
pub struct File {
    pub name: Vec<u8>,
    pub contents: Vec<u8>,
}

impl File {
    #[must_use]
    pub fn new(name: &str, contents: &[u8]) -> Self {
        Self {
            name: name.as_bytes().to_vec(),
            contents: contents.to_vec(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Folder {
    pub compression: Compression,
    pub files: Vec<File>,
    pub packed_block_lengths: Option<Vec<usize>>,
    pub packed_frames: Option<Vec<Vec<u8>>>,
}

impl Folder {
    #[must_use]
    pub fn of(compression: Compression, files: Vec<File>) -> Self {
        Self {
            compression,
            files,
            packed_block_lengths: None,
            packed_frames: None,
        }
    }

    #[must_use]
    pub fn with_packed_frames(mut self, frames: Vec<Vec<u8>>) -> Self {
        self.packed_frames = Some(frames);
        self
    }

    #[must_use]
    pub fn with_packed_blocks_of(mut self, lengths: Vec<usize>) -> Self {
        self.packed_block_lengths = Some(lengths);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    pub blocks_at: Vec<Vec<usize>>,
    pub file_entries_at: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct Built {
    pub bytes: Vec<u8>,
    pub layout: Layout,
}

pub fn cabinet(folders: &[Folder]) -> io::Result<Vec<u8>> {
    let listing: Vec<(usize, usize)> = folders
        .iter()
        .enumerate()
        .flat_map(|(folder, contents)| (0..contents.files.len()).map(move |file| (folder, file)))
        .collect();
    Ok(cabinet_listing(folders, &listing)?.bytes)
}

pub fn cabinet_listing(folders: &[Folder], listing: &[(usize, usize)]) -> io::Result<Built> {
    let listed = listing
        .iter()
        .map(|&(folder, file)| listed_file(folders, folder, file))
        .collect::<io::Result<Vec<Listed<'_>>>>()?;
    let mut folder_data = Vec::new();
    for folder in folders {
        let joined: Vec<u8> = folder
            .files
            .iter()
            .flat_map(|file| file.contents.iter().copied())
            .collect();
        folder_data.push(data_blocks(folder, &joined)?);
    }
    let files_start = sum([HEADER_BYTES, product(FOLDER_BYTES, folders.len())?])?;
    let file_table_bytes = listed.iter().try_fold(0usize, |total, listed| {
        sum([total, FILE_FIXED_BYTES, listed.file.name.len(), 1])
    })?;
    let mut data_start = sum([files_start, file_table_bytes])?;
    let mut layout = Layout::default();
    let mut folder_table = Vec::new();
    for (folder, blocks) in folders.iter().zip(&folder_data) {
        folder_table.extend_from_slice(&u32_of(data_start)?.to_le_bytes());
        folder_table.extend_from_slice(&u16_of(blocks.len())?.to_le_bytes());
        folder_table.extend_from_slice(&folder.compression.code()?.to_le_bytes());
        let mut starts = Vec::new();
        for block in blocks {
            starts.push(data_start);
            data_start = sum([data_start, block.len()])?;
        }
        layout.blocks_at.push(starts);
    }
    let mut out = Vec::with_capacity(data_start);
    out.extend_from_slice(SIGNATURE);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&u32_of(data_start)?.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&u32_of(files_start)?.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(VERSION_MINOR);
    out.push(VERSION_MAJOR);
    out.extend_from_slice(&u16_of(folders.len())?.to_le_bytes());
    out.extend_from_slice(&u16_of(listing.len())?.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&folder_table);
    for listed in &listed {
        layout.file_entries_at.push(out.len());
        out.extend_from_slice(&u32_of(listed.file.contents.len())?.to_le_bytes());
        out.extend_from_slice(&u32_of(listed.offset)?.to_le_bytes());
        out.extend_from_slice(&u16_of(listed.folder)?.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&ARCHIVE_ATTRIBUTE.to_le_bytes());
        out.extend_from_slice(&listed.file.name);
        out.push(0);
    }
    for blocks in &folder_data {
        for block in blocks {
            out.extend_from_slice(block);
        }
    }
    Ok(Built { bytes: out, layout })
}

struct Listed<'f> {
    folder: usize,
    offset: usize,
    file: &'f File,
}

fn listed_file(folders: &[Folder], folder: usize, file: usize) -> io::Result<Listed<'_>> {
    let files = &folders
        .get(folder)
        .ok_or_else(|| not_listed(folder, file))?
        .files;
    let earlier = files.get(..file).ok_or_else(|| not_listed(folder, file))?;
    Ok(Listed {
        folder,
        offset: earlier.iter().try_fold(0usize, |total, earlier| {
            sum([total, earlier.contents.len()])
        })?,
        file: files.get(file).ok_or_else(|| not_listed(folder, file))?,
    })
}

fn not_listed(folder: usize, file: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("the listing names file {file} of folder {folder}, which the folders do not hold"),
    )
}

fn sum<const N: usize>(terms: [usize; N]) -> io::Result<usize> {
    terms
        .into_iter()
        .try_fold(0usize, usize::checked_add)
        .ok_or_else(too_large)
}

fn product(left: usize, right: usize) -> io::Result<usize> {
    left.checked_mul(right).ok_or_else(too_large)
}

fn too_large() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "the cabinet is larger than memory can address",
    )
}

fn data_blocks(folder: &Folder, joined: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let packed = match (&folder.packed_frames, folder.compression) {
        (Some(frames), _) => frames.clone(),
        (None, compression) => packed_by(compression, joined)?,
    };
    blocks_of(folder, joined, &packed)
}

fn packed_by(compression: Compression, joined: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    Ok(match compression {
        Compression::Stored | Compression::Declared(_) => {
            joined.chunks(BLOCK_BYTES).map(<[u8]>::to_vec).collect()
        }
        Compression::Mszip => joined
            .chunks(BLOCK_BYTES)
            .map(|block| Ok([MSZIP_MARK, mszip_deflated(block)?.as_slice()].concat()))
            .collect::<io::Result<Vec<_>>>()?,
        Compression::Lzx(settings) => lzx_frames(joined, settings).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the LZX test encoder could not encode these contents",
            )
        })?,
        Compression::Quantum(settings) => {
            quantum_frames(&quantum_steps(joined, settings), settings.window_bits).ok_or_else(
                || {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "the Quantum test encoder could not encode these contents",
                    )
                },
            )?
        }
    })
}

fn blocks_of(folder: &Folder, joined: &[u8], packed: &[Vec<u8>]) -> io::Result<Vec<Vec<u8>>> {
    let Some(lengths) = &folder.packed_block_lengths else {
        return packed
            .iter()
            .zip(joined.chunks(BLOCK_BYTES))
            .map(|(packed, block)| data_block(packed, block.len()))
            .collect();
    };
    let stream = packed.concat();
    let mut blocks = Vec::new();
    let mut taken = 0usize;
    let mut decoded_left = joined.len();
    for (index, length) in lengths.iter().enumerate() {
        if *length > LARGEST_PACKED_BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a packed block of {length} bytes is over the {LARGEST_PACKED_BLOCK_BYTES} a CAB data block holds"
                ),
            ));
        }
        let end = sum([taken, *length])?;
        let Some(packed_block) = stream.get(taken..end) else {
            return Err(not_a_partition(stream.len()));
        };
        let last = index == lengths.len().saturating_sub(1);
        let decoded = if last {
            decoded_left
        } else {
            decoded_left.min(BLOCK_BYTES)
        };
        if decoded > BLOCK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "the last block would decode to {decoded} bytes, over the {BLOCK_BYTES} a CAB data block holds"
                ),
            ));
        }
        decoded_left = decoded_left.saturating_sub(decoded);
        blocks.push(data_block(packed_block, decoded)?);
        taken = end;
    }
    if taken != stream.len() {
        return Err(not_a_partition(stream.len()));
    }
    Ok(blocks)
}

fn not_a_partition(packed: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("the packed block lengths do not add up to the {packed} packed bytes"),
    )
}

pub fn data_block(packed: &[u8], decoded_length: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::with_capacity(packed.len().saturating_add(DATA_HEADER_BYTES));
    data.extend_from_slice(&0u32.to_le_bytes());
    data.extend_from_slice(&u16_of(packed.len())?.to_le_bytes());
    data.extend_from_slice(&u16_of(decoded_length)?.to_le_bytes());
    data.extend_from_slice(packed);
    Ok(data)
}

fn beyond_its_field() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "a value does not fit its field in the cabinet",
    )
}

fn u32_of(value: usize) -> io::Result<u32> {
    u32::try_from(value).map_err(|_| beyond_its_field())
}

fn u16_of(value: usize) -> io::Result<u16> {
    u16::try_from(value).map_err(|_| beyond_its_field())
}
