use debar_formats::{Fact, Limit};
use debar_image::ObjectKind;
use debar_matching::{DigestNeed, DigestsInProgress};
use debar_platform::input::ObjectBytes;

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
        read: ContentRead,
    },
    Entry(EntrySeen),
    Fact(Fact),
    Alert(String),
    Limit(Limit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentRead {
    pub through: u64,
    pub sha256: [u8; 32],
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

pub(crate) struct ReadWatched {
    digesting: DigestsInProgress,
    through: u64,
}

impl ReadWatched {
    pub(crate) fn new() -> Self {
        Self {
            digesting: DigestsInProgress::new(SHA256_ONLY),
            through: 0,
        }
    }

    pub(crate) fn update(&mut self, chunk: &[u8]) {
        self.digesting.update(chunk);
        self.through = self.through.saturating_add(chunk.length());
    }

    pub(crate) fn finish(self) -> ContentRead {
        ContentRead {
            through: self.through,
            sha256: self.digesting.finish().sha256.unwrap_or_default(),
        }
    }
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
