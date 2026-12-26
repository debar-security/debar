use debar_matching::DecodingWork;
use std::sync::LazyLock;

use flate2::Crc;
use sha2::{Digest as _, Sha256};

const CRC64_POLYNOMIAL: u64 = 0xc96c_5795_d787_0f42;
const NONE_ID: u8 = 0x00;
const CRC32_ID: u8 = 0x01;
const CRC64_ID: u8 = 0x04;
const SHA256_ID: u8 = 0x0a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    None,
    Crc32,
    Crc64,
    Sha256,
    Unsupported { id: u8 },
}

impl CheckKind {
    pub const fn from_id(id: u8) -> Self {
        match id {
            NONE_ID => Self::None,
            CRC32_ID => Self::Crc32,
            CRC64_ID => Self::Crc64,
            SHA256_ID => Self::Sha256,
            _ => Self::Unsupported { id },
        }
    }

    pub const fn length(self) -> usize {
        match self {
            Self::None => 0,
            Self::Crc32 => 4,
            Self::Crc64 => 8,
            Self::Sha256 => 32,
            Self::Unsupported { id } => match id {
                0x01..=0x03 => 4,
                0x04..=0x06 => 8,
                0x07..=0x09 => 16,
                0x0a..=0x0c => 32,
                _ => 64,
            },
        }
    }
}

pub enum BlockCheck {
    None,
    Crc32(Crc),
    Crc64(u64),
    Sha256(Sha256),
    Unsupported,
}

impl BlockCheck {
    pub fn new(kind: CheckKind) -> Self {
        match kind {
            CheckKind::None => Self::None,
            CheckKind::Crc32 => Self::Crc32(Crc::new()),
            CheckKind::Crc64 => Self::Crc64(u64::MAX),
            CheckKind::Sha256 => Self::Sha256(Sha256::new()),
            CheckKind::Unsupported { .. } => Self::Unsupported,
        }
    }

    pub const fn work_to_check(&self, bytes: u64) -> Option<DecodingWork> {
        match self {
            Self::None | Self::Unsupported | Self::Crc32(_) => None,
            Self::Crc64(_) => Some(DecodingWork::CheckedByCrc64 { bytes }),
            Self::Sha256(_) => Some(DecodingWork::CheckedBySha256 { bytes }),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::None | Self::Unsupported => {}
            Self::Crc32(crc) => crc.update(bytes),
            Self::Crc64(crc) => *crc = crc64_update(*crc, bytes),
            Self::Sha256(digest) => digest.update(bytes),
        }
    }

    pub fn holds(self, stored: &[u8]) -> bool {
        match self {
            Self::None | Self::Unsupported => true,
            Self::Crc32(crc) => stored == crc.sum().to_le_bytes(),
            Self::Crc64(crc) => stored == (!crc).to_le_bytes(),
            Self::Sha256(digest) => stored == digest.finalize().as_slice(),
        }
    }
}

static CRC64_TABLE: LazyLock<[u64; 256]> = LazyLock::new(|| {
    std::array::from_fn(|entry| {
        let entry = u64::try_from(entry).unwrap_or(0);
        (0..8).fold(entry, |crc, _| {
            if crc & 1 == 1 {
                (crc >> 1) ^ CRC64_POLYNOMIAL
            } else {
                crc >> 1
            }
        })
    })
});

fn crc64_update(crc: u64, bytes: &[u8]) -> u64 {
    let table = &*CRC64_TABLE;
    bytes.iter().fold(crc, |crc, byte| {
        let low_byte = crc.to_le_bytes()[0] ^ byte;
        table
            .get(usize::from(low_byte))
            .map_or(crc, |entry| entry ^ (crc >> 8))
    })
}
