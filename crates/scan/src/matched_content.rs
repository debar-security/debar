use debar_image::ObjectKind;
use debar_matching::{DigestNeed, DigestsInProgress};
use debar_platform::input::{InputError, ObjectBytes};

use crate::object_bytes::CHUNK_LENGTH;
use crate::report::{Completion, LayerId, ScanReport};
use crate::scan::{FinishedObject, MatchedObject, ObjectObserver};

const SHA256_ONLY: DigestNeed = DigestNeed {
    md5: false,
    sha1: false,
    sha256: true,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedContent {
    pub handed: Vec<HandedToMatching>,
    pub ending: ScanEnding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandedToMatching {
    pub depth: u32,
    pub ancestors: Vec<ObjectKind>,
    pub within: ObjectKind,
    pub matched_as: ObjectKind,
    pub length: u64,
    pub content: ContentDigest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentDigest {
    Sha256([u8; 32]),
    Unreadable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanEnding {
    Complete,
    Incomplete(String),
}

pub fn matched_content(
    also_observing: &mut dyn ObjectObserver,
    scanning: impl FnOnce(&mut dyn ObjectObserver) -> ScanReport,
) -> MatchedContent {
    let mut recorder = HandedRecorder {
        handed: Vec::new(),
        also_observing,
    };
    let report = scanning(&mut recorder);
    MatchedContent {
        handed: recorder.handed,
        ending: match report.completion {
            Completion::Complete => ScanEnding::Complete,
            Completion::Incomplete(failure) => ScanEnding::Incomplete(failure.to_string()),
        },
    }
}

impl MatchedContent {
    #[must_use]
    pub fn first_difference_from(&self, other: &Self) -> Option<String> {
        let mut index = 0usize;
        loop {
            match (self.handed.get(index), other.handed.get(index)) {
                (None, None) => break,
                (Some(here), Some(there)) if here == there => {}
                (here, there) => {
                    return Some(format!(
                        "hand-over {index} to matching differs: {here:?} against {there:?}"
                    ));
                }
            }
            index = index.saturating_add(1);
        }
        (self.ending != other.ending).then(|| {
            format!(
                "the scans end differently: {:?} against {:?}",
                self.ending, other.ending
            )
        })
    }
}

struct HandedRecorder<'a> {
    handed: Vec<HandedToMatching>,
    also_observing: &'a mut dyn ObjectObserver,
}

impl ObjectObserver for HandedRecorder<'_> {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.also_observing.object_finished(object);
    }

    fn view_pushed(&mut self, view: LayerId, of: LayerId) {
        self.also_observing.view_pushed(view, of);
    }

    fn object_matched(&mut self, object: &MatchedObject<'_>) {
        self.handed.push(HandedToMatching {
            depth: object.depth,
            ancestors: object.ancestors.to_vec(),
            within: object.within,
            matched_as: object.matched_as,
            length: object.bytes.length(),
            content: match sha256_read_again(object.bytes) {
                Ok(sha256) => ContentDigest::Sha256(sha256),
                Err(error) => ContentDigest::Unreadable(error.to_string()),
            },
        });
        self.also_observing.object_matched(object);
    }
}

fn sha256_read_again(bytes: &dyn ObjectBytes) -> Result<[u8; 32], InputError> {
    let mut digesting = DigestsInProgress::new(SHA256_ONLY);
    let mut chunk = vec![0u8; CHUNK_LENGTH];
    let length = bytes.length();
    let mut offset = 0u64;
    while offset < length {
        let wanted = length
            .saturating_sub(offset)
            .min(u64::try_from(CHUNK_LENGTH).unwrap_or(u64::MAX));
        let filled = chunk
            .get_mut(..usize::try_from(wanted).unwrap_or(CHUNK_LENGTH))
            .unwrap_or_default();
        bytes.read_again_at(offset, filled)?;
        digesting.update(filled);
        offset = offset.saturating_add(wanted);
    }
    Ok(digesting.finish().sha256.unwrap_or_default())
}
