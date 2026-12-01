use debar_formats::{Fact, Limit};
use debar_image::ObjectKind;
use debar_matching::{DigestNeed, DigestsInProgress};
use debar_platform::input::{InputError, ObjectBytes};

use crate::object_bytes::CHUNK_LENGTH;

const SHA256_ONLY: DigestNeed = DigestNeed {
    md5: false,
    sha1: false,
    sha256: true,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub depth: u32,
    pub ancestors: Vec<ObjectKind>,
    pub within: ObjectKind,
    pub kind: ObjectKind,
    pub sight: Sight,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sight {
    Matched {
        matched_as: ObjectKind,
        length: u64,
        content: ContentDigest,
    },
    Entry(EntrySeen),
    Fact(Fact),
    Alert(String),
    Limit(Limit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySeen {
    pub container: ObjectKind,
    pub container_size: u64,
    pub name: Option<Vec<u8>>,
    pub compressed_size: u64,
    pub real_size: u64,
    pub encrypted: bool,
    pub position: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentDigest {
    Sha256([u8; 32]),
    Unreadable(String),
}

impl EntrySeen {
    pub(crate) fn of(entry: &debar_matching::ContainerEntry<'_>) -> Self {
        Self {
            container: entry.container,
            container_size: entry.container_size,
            name: entry.name.map(<[u8]>::to_vec),
            compressed_size: entry.compressed_size,
            real_size: entry.real_size,
            encrypted: entry.encrypted,
            position: entry.position,
        }
    }
}

impl ContentDigest {
    pub(crate) fn read_again(bytes: &dyn ObjectBytes) -> Self {
        match sha256_read_again(bytes) {
            Ok(sha256) => Self::Sha256(sha256),
            Err(error) => Self::Unreadable(error.to_string()),
        }
    }
}

fn sha256_read_again(bytes: &dyn ObjectBytes) -> Result<[u8; 32], InputError> {
    let mut digesting = DigestsInProgress::new(SHA256_ONLY);
    let length = bytes.length();
    let chunk_length = usize::try_from(length)
        .unwrap_or(CHUNK_LENGTH)
        .min(CHUNK_LENGTH);
    let mut chunk = vec![0u8; chunk_length];
    let mut offset = 0u64;
    while offset < length {
        let wanted = length
            .saturating_sub(offset)
            .min(u64::try_from(chunk_length).unwrap_or(u64::MAX));
        let filled = chunk
            .get_mut(..usize::try_from(wanted).unwrap_or(chunk_length))
            .unwrap_or_default();
        bytes.read_again_at(offset, filled)?;
        digesting.update(filled);
        offset = offset.saturating_add(wanted);
    }
    Ok(digesting.finish().sha256.unwrap_or_default())
}
