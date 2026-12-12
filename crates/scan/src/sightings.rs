use debar_formats::{Fact, Limit};
use debar_image::ObjectKind;
use std::cell::RefCell;

use debar_matching::{ChargedObjectBytes, DigestNeed, DigestsInProgress, ObjectDigests, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::report::LayerId;

const SHA256_ONLY: DigestNeed = DigestNeed {
    md5: false,
    sha1: false,
    sha256: true,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sighting {
    pub object: LayerId,
    pub parent: Option<LayerId>,
    pub depth: u32,
    pub ancestors: Vec<ObjectKind>,
    pub within: ObjectKind,
    pub kind: ObjectKind,
    pub sight: Sight,
}

impl Sighting {
    #[must_use]
    pub fn seen_alike(&self, other: &Self) -> bool {
        self.depth == other.depth
            && self.ancestors == other.ancestors
            && self.within == other.within
            && self.kind == other.kind
            && self.sight == other.sight
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sight {
    Matched {
        matched_as: ObjectKind,
        length: u64,
        reads: Vec<ContentRead>,
    },
    Hashed(ObjectDigests),
    TrustTested(ObjectDigests),
    SectionHashed {
        start: u32,
        length: u32,
        digests: ObjectDigests,
    },
    Entry(EntrySeen),
    Fact(Fact),
    Alert {
        name: String,
        class: AlertClass,
        trusted: Option<bool>,
    },
    Limit(Limit),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertClass {
    Weak,
    Strong,
    PotentiallyUnwanted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentRead {
    pub offset: u64,
    pub length: u64,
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

pub(crate) struct ReadsWatched<'b> {
    bytes: &'b dyn ChargedObjectBytes,
    runs: Option<RefCell<Vec<ReadRun>>>,
}

struct ReadRun {
    offset: u64,
    length: u64,
    digesting: DigestsInProgress,
}

impl<'b> ReadsWatched<'b> {
    pub(crate) fn new(bytes: &'b dyn ChargedObjectBytes, watching: bool) -> Self {
        Self {
            bytes,
            runs: watching.then(|| RefCell::new(Vec::new())),
        }
    }

    pub(crate) fn finish(self) -> Option<Vec<ContentRead>> {
        let runs = self.runs?.into_inner();
        Some(
            runs.into_iter()
                .map(|run| ContentRead {
                    offset: run.offset,
                    length: run.length,
                    sha256: run.digesting.finish().sha256.unwrap_or_default(),
                })
                .collect(),
        )
    }

    pub(crate) fn whole_in_memory(&self) -> Result<Option<&[u8]>, InputError> {
        let Some(in_memory) = self.bytes.bytes_in_memory() else {
            return Ok(None);
        };
        self.watched(0, in_memory)?;
        Ok(Some(in_memory))
    }

    fn watched(&self, offset: u64, read: &[u8]) -> Result<(), InputError> {
        let Some(runs) = &self.runs else {
            return Ok(());
        };
        let mut runs = runs.borrow_mut();
        let continues = runs
            .last()
            .is_some_and(|run| run.offset.saturating_add(run.length) == offset);
        if !continues {
            runs.push(ReadRun {
                offset,
                length: 0,
                digesting: DigestsInProgress::new(SHA256_ONLY, WorkMeter::unlimited()),
            });
        }
        if let Some(run) = runs.last_mut() {
            run.digesting.update(read)?;
            run.length = run.length.saturating_add(read.length());
        }
        Ok(())
    }
}

impl ObjectBytes for ReadsWatched<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)?;
        self.watched(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_again_at(offset, into)?;
        self.watched(offset, into)
    }

    fn bytes_in_memory(&self) -> Option<&[u8]> {
        if self.runs.is_some() {
            return None;
        }
        self.bytes.bytes_in_memory()
    }
}

impl ChargedObjectBytes for ReadsWatched<'_> {
    fn meter_each_read_charges(&self) -> &WorkMeter {
        self.bytes.meter_each_read_charges()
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
