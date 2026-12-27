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
    ImportsHashed {
        text_length: u64,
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
    mark: Option<RefCell<MarkSought>>,
}

const MARK_LENGTH: usize = 4;
const BYTES_A_MARK_MAY_HAVE_BEGUN_IN: usize = MARK_LENGTH - 1;

struct MarkSought {
    mark: [u8; MARK_LENGTH],
    searched_to: u64,
    before: Vec<u8>,
    is_found: bool,
}

impl MarkSought {
    const fn of(mark: [u8; MARK_LENGTH]) -> Self {
        Self {
            mark,
            searched_to: 0,
            before: Vec::new(),
            is_found: false,
        }
    }

    fn look_in(&mut self, offset: u64, read: &[u8]) {
        if self.is_found {
            return;
        }
        let Some(new) = self
            .searched_to
            .checked_sub(offset)
            .and_then(|known| read.get(usize::try_from(known).ok()?..))
        else {
            return;
        };
        let begins = new.len().min(BYTES_A_MARK_MAY_HAVE_BEGUN_IN);
        self.before
            .extend_from_slice(new.get(..begins).unwrap_or_default());
        self.is_found = holds(&self.before, self.mark) || holds(new, self.mark);
        if new.len() > BYTES_A_MARK_MAY_HAVE_BEGUN_IN {
            self.before.clear();
            self.before
                .extend_from_slice(last_bytes_of(new, BYTES_A_MARK_MAY_HAVE_BEGUN_IN));
        } else {
            let kept = last_bytes_of(&self.before, BYTES_A_MARK_MAY_HAVE_BEGUN_IN).to_vec();
            self.before = kept;
        }
        self.searched_to = self.searched_to.saturating_add(new.length());
    }

    fn is_known_to_be_missing_from(&self, length: u64) -> Option<bool> {
        (self.searched_to == length).then_some(false)
    }
}

fn last_bytes_of(bytes: &[u8], length: usize) -> &[u8] {
    bytes
        .get(bytes.len().saturating_sub(length)..)
        .unwrap_or_default()
}

fn holds(bytes: &[u8], mark: [u8; MARK_LENGTH]) -> bool {
    memchr::memmem::find(bytes, &mark).is_some()
}

struct ReadRun {
    offset: u64,
    length: u64,
    digesting: DigestsInProgress,
}

impl<'b> ReadsWatched<'b> {
    pub(crate) fn new(
        bytes: &'b dyn ChargedObjectBytes,
        watching: bool,
        mark: Option<[u8; MARK_LENGTH]>,
    ) -> Self {
        Self {
            bytes,
            runs: watching.then(|| RefCell::new(Vec::new())),
            mark: mark.map(|mark| RefCell::new(MarkSought::of(mark))),
        }
    }

    pub(crate) fn holds_the_mark(&self) -> Option<bool> {
        let sought = self.mark.as_ref()?.borrow();
        if sought.is_found {
            return Some(true);
        }
        if let Some(in_memory) = self.bytes.bytes_in_memory() {
            return Some(holds(in_memory, sought.mark));
        }
        sought.is_known_to_be_missing_from(self.length())
    }

    fn look_for_the_mark_in(&self, offset: u64, read: &[u8]) {
        if let Some(mark) = &self.mark {
            mark.borrow_mut().look_in(offset, read);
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
        self.look_for_the_mark_in(offset, into);
        self.watched(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_again_at(offset, into)?;
        self.look_for_the_mark_in(offset, into);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sought_in_reads_of(bytes: &[u8], at_once: usize) -> MarkSought {
        let mut sought = MarkSought::of(*b"MARK");
        let mut offset = 0;
        for read in bytes.chunks(at_once) {
            sought.look_in(offset, read);
            offset = offset.saturating_add(read.length());
        }
        sought
    }

    #[test]
    fn a_mark_is_found_however_the_reads_cut_it() {
        for before in 0..9 {
            let bytes = [&b"MAMARMAR."[..before], b"MARK", b"after"].concat();
            for at_once in 1..=bytes.len() {
                assert!(sought_in_reads_of(&bytes, at_once).is_found, "{at_once}");
            }
        }
    }

    #[test]
    fn a_mark_is_missing_only_where_every_byte_was_read() {
        let bytes = b"MAR and no other letter of it";
        let length = bytes.as_slice().length();
        for at_once in 1..=bytes.len() {
            let sought = sought_in_reads_of(bytes, at_once);
            assert!(!sought.is_found);
            assert_eq!(sought.is_known_to_be_missing_from(length), Some(false));
        }
        let mut skipped = MarkSought::of(*b"MARK");
        skipped.look_in(0, b"MA");
        skipped.look_in(4, b" more");
        assert_eq!(skipped.is_known_to_be_missing_from(9), None);
        skipped.look_in(1, b"ARK, read again");
        assert!(skipped.is_found);
    }
}
