use debar_matching::ByteWork;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::authenticode::algorithms::DigestAlgorithm;
use crate::authenticode::encoded_elements::{Encoded, Reading, Span, Unread};

const DIGEST_CHUNK: usize = 4096;
const LONGEST_DIGEST: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    bytes: [u8; LONGEST_DIGEST],
    length: usize,
}

impl Digest {
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }
}

impl DigestAlgorithm {
    pub const fn length(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

enum Hashing {
    Md5(Md5),
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hashing {
    fn with(algorithm: DigestAlgorithm) -> Self {
        match algorithm {
            DigestAlgorithm::Md5 => Self::Md5(Md5::new()),
            DigestAlgorithm::Sha1 => Self::Sha1(Sha1::new()),
            DigestAlgorithm::Sha256 => Self::Sha256(Sha256::new()),
            DigestAlgorithm::Sha384 => Self::Sha384(Sha384::new()),
            DigestAlgorithm::Sha512 => Self::Sha512(Sha512::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Md5(hashing) => hashing.update(bytes),
            Self::Sha1(hashing) => hashing.update(bytes),
            Self::Sha256(hashing) => hashing.update(bytes),
            Self::Sha384(hashing) => hashing.update(bytes),
            Self::Sha512(hashing) => hashing.update(bytes),
        }
    }

    fn finish(self) -> Digest {
        let mut digest = Digest {
            bytes: [0; LONGEST_DIGEST],
            length: 0,
        };
        let mut copied = |finished: &[u8]| {
            for (slot, byte) in digest.bytes.iter_mut().zip(finished) {
                *slot = *byte;
            }
            digest.length = finished.len().min(LONGEST_DIGEST);
        };
        match self {
            Self::Md5(hashing) => copied(&hashing.finalize()),
            Self::Sha1(hashing) => copied(&hashing.finalize()),
            Self::Sha256(hashing) => copied(&hashing.finalize()),
            Self::Sha384(hashing) => copied(&hashing.finalize()),
            Self::Sha512(hashing) => copied(&hashing.finalize()),
        }
        digest
    }
}

impl Encoded<'_> {
    pub fn digest_of(
        &self,
        algorithm: DigestAlgorithm,
        leading: &[u8],
        spans: &[Span],
    ) -> Reading<Digest> {
        self.work().charge_bytes_within_the_budget(
            ByteWork::Digested,
            u64::try_from(leading.len()).unwrap_or(u64::MAX),
        )?;
        let mut hashing = Hashing::with(algorithm);
        hashing.update(leading);
        let mut chunk = [0u8; DIGEST_CHUNK];
        for span in spans {
            if span.end() > self.length() || span.at.checked_add(span.length).is_none() {
                return Err(Unread::Structure);
            }
            let mut at = span.at;
            while at < span.end() {
                let wanted = usize::try_from(span.end().saturating_sub(at))
                    .map_or(DIGEST_CHUNK, |left| left.min(DIGEST_CHUNK));
                let piece = chunk.get_mut(..wanted).ok_or(Unread::Structure)?;
                self.work().charge_bytes_within_the_budget(
                    ByteWork::Digested,
                    u64::try_from(wanted).unwrap_or(u64::MAX),
                )?;
                self.read(at, piece)?;
                hashing.update(piece);
                at = at.saturating_add(u64::try_from(wanted).unwrap_or(u64::MAX));
            }
        }
        Ok(hashing.finish())
    }
}
