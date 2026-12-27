use debar_image::{
    Category, DigestAlgorithm, HashPurpose, HeldHashPartition, Image, ImageError, Indicator,
    NameId, PartitionKey,
};

use crate::digests::{DigestNeed, ObjectDigests};
use crate::logical_state::UnwantedCategories;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HashSettings<'s> {
    pub potentially_unwanted: bool,
    pub catalogued_files: CataloguedFiles,
    pub unwanted_categories: UnwantedCategories<'s>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CataloguedFiles {
    #[default]
    Trusted,
    NotTrusted,
}

impl CataloguedFiles {
    fn trusting_purposes(self) -> impl Iterator<Item = HashPurpose> {
        [
            Some(HashPurpose::WholeObjectTrust),
            match self {
                Self::Trusted => Some(HashPurpose::CataloguedObjectTrust),
                Self::NotTrusted => None,
            },
        ]
        .into_iter()
        .flatten()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashDetection {
    pub name: NameId,
    pub indicator: Indicator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    Trusted,
    NotTrusted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WholeObjectDigestNeeds {
    pub detection_and_trust: DigestNeed,
    pub trust: DigestNeed,
}

pub fn whole_object_digest_need(
    image: &Image<'_>,
    size: u64,
    settings: HashSettings<'_>,
) -> DigestNeed {
    whole_object_digest_needs(image, size, settings).detection_and_trust
}

#[inline(never)]
#[must_use]
pub fn whole_object_digest_needs(
    image: &Image<'_>,
    size: u64,
    settings: HashSettings<'_>,
) -> WholeObjectDigestNeeds {
    let detecting = || live_partitions(image, HashPurpose::WholeObjectDetection, settings);
    if detecting().next().is_none() {
        return WholeObjectDigestNeeds::default();
    }
    let trust = whole_object_trust_digest_need(image, size, settings.catalogued_files);
    WholeObjectDigestNeeds {
        detection_and_trust: need_at(size, detecting()).joined_with(trust),
        trust,
    }
}

#[must_use]
pub fn whole_object_trust_digest_need(
    image: &Image<'_>,
    size: u64,
    catalogued_files: CataloguedFiles,
) -> DigestNeed {
    need_at(
        size,
        catalogued_files
            .trusting_purposes()
            .flat_map(|purpose| live_partitions(image, purpose, HashSettings::default())),
    )
}

#[must_use]
pub fn catalogued_program_digest_need(image: &Image<'_>) -> DigestNeed {
    let mut need = DigestNeed::default();
    for partition in live_partitions(
        image,
        HashPurpose::CataloguedProgramTrust,
        HashSettings::default(),
    ) {
        needed_too(&mut need, partition.key.algorithm);
    }
    need
}

#[must_use]
pub fn executable_section_digest_need(
    image: &Image<'_>,
    size: u64,
    settings: HashSettings<'_>,
) -> DigestNeed {
    need_at(
        size,
        live_partitions(image, HashPurpose::ExecutableSectionDetection, settings),
    )
}

#[must_use]
pub fn executable_import_digest_need(image: &Image<'_>, settings: HashSettings<'_>) -> DigestNeed {
    let mut need = DigestNeed::default();
    for partition in live_partitions(image, HashPurpose::ExecutableImportDetection, settings) {
        needed_too(&mut need, partition.key.algorithm);
    }
    need
}

#[inline(never)]
pub fn whole_object_detections(
    image: &Image<'_>,
    size: u64,
    digests: &ObjectDigests,
    settings: HashSettings<'_>,
) -> Result<Vec<HashDetection>, ImageError> {
    detections(
        image,
        HashPurpose::WholeObjectDetection,
        size,
        digests,
        settings,
    )
}

pub fn executable_section_detections(
    image: &Image<'_>,
    size: u64,
    digests: &ObjectDigests,
    settings: HashSettings<'_>,
) -> Result<Vec<HashDetection>, ImageError> {
    detections(
        image,
        HashPurpose::ExecutableSectionDetection,
        size,
        digests,
        settings,
    )
}

pub fn executable_import_detections(
    image: &Image<'_>,
    text_length: u64,
    digests: &ObjectDigests,
    settings: HashSettings<'_>,
) -> Result<Vec<HashDetection>, ImageError> {
    detections(
        image,
        HashPurpose::ExecutableImportDetection,
        text_length,
        digests,
        settings,
    )
}

#[inline(never)]
pub fn whole_object_trust(
    image: &Image<'_>,
    size: u64,
    digests: &ObjectDigests,
    catalogued_files: CataloguedFiles,
) -> Result<Trust, ImageError> {
    for purpose in catalogued_files.trusting_purposes() {
        if trust_by(image, purpose, size, digests)? == Trust::Trusted {
            return Ok(Trust::Trusted);
        }
    }
    Ok(Trust::NotTrusted)
}

pub fn catalogued_program_trust(
    image: &Image<'_>,
    size: u64,
    digests: &ObjectDigests,
) -> Result<Trust, ImageError> {
    trust_by(image, HashPurpose::CataloguedProgramTrust, size, digests)
}

fn trust_by(
    image: &Image<'_>,
    purpose: HashPurpose,
    size: u64,
    digests: &ObjectDigests,
) -> Result<Trust, ImageError> {
    let found = detections(image, purpose, size, digests, HashSettings::default())?;
    Ok(if found.is_empty() {
        Trust::NotTrusted
    } else {
        Trust::Trusted
    })
}

fn live_partitions<'i, 'm>(
    image: &'i Image<'m>,
    purpose: HashPurpose,
    settings: HashSettings<'_>,
) -> impl Iterator<Item = &'i HeldHashPartition<'m>> {
    image
        .hash_partitions(purpose)
        .filter(move |held| match held.key.category {
            Category::Malware => true,
            Category::PotentiallyUnwanted => settings.potentially_unwanted,
        })
}

fn need_at<'p, 'm: 'p>(
    size: u64,
    partitions: impl Iterator<Item = &'p HeldHashPartition<'m>>,
) -> DigestNeed {
    let exact_size = u32::try_from(size).ok();
    let mut need = DigestNeed::default();
    for partition in partitions {
        let needed = partition.table.has_any_size_entries()
            || exact_size.is_some_and(|size| partition.table.has_size(size));
        if needed {
            needed_too(&mut need, partition.key.algorithm);
        }
    }
    need
}

const fn needed_too(need: &mut DigestNeed, algorithm: DigestAlgorithm) {
    match algorithm {
        DigestAlgorithm::Md5 => need.md5 = true,
        DigestAlgorithm::Sha1 => need.sha1 = true,
        DigestAlgorithm::Sha256 => need.sha256 = true,
    }
}

fn digest_for(digests: &ObjectDigests, algorithm: DigestAlgorithm) -> Option<&[u8]> {
    match algorithm {
        DigestAlgorithm::Md5 => digests.md5.as_ref().map(|digest| &digest[..]),
        DigestAlgorithm::Sha1 => digests.sha1.as_ref().map(|digest| &digest[..]),
        DigestAlgorithm::Sha256 => digests.sha256.as_ref().map(|digest| &digest[..]),
    }
}

fn detections(
    image: &Image<'_>,
    purpose: HashPurpose,
    size: u64,
    digests: &ObjectDigests,
    settings: HashSettings<'_>,
) -> Result<Vec<HashDetection>, ImageError> {
    let exact_size = u32::try_from(size).ok();
    let mut found = Vec::new();
    for algorithm in DigestAlgorithm::ALL {
        let Some(digest) = digest_for(digests, algorithm) else {
            continue;
        };
        let malformed = |reason| ImageError::HashPartitionMalformed {
            key: PartitionKey {
                purpose,
                category: Category::Malware,
                algorithm,
            },
            reason,
        };
        let admitted = |partition: &HeldHashPartition<'_>, name| -> Result<bool, ImageError> {
            match partition.key.category {
                Category::PotentiallyUnwanted => settings.unwanted_categories.admit(image, name),
                Category::Malware => Ok(true),
            }
        };
        let unwanted_before_malware = [Category::PotentiallyUnwanted, Category::Malware]
            .into_iter()
            .flat_map(|category| {
                live_partitions(image, purpose, settings).filter(move |held| {
                    held.key.algorithm == algorithm && held.key.category == category
                })
            });
        let mut at_exact_size = None;
        let mut at_any_size = None;
        for partition in unwanted_before_malware {
            if at_exact_size.is_none()
                && let Some(size) = exact_size
                && let Some(name) = partition
                    .table
                    .lookup_exact_size(size, digest)
                    .map_err(malformed)?
                && admitted(partition, name)?
            {
                at_exact_size = Some(name);
            }
            if at_any_size.is_none()
                && let Some(name) = partition.table.lookup_any_size(digest).map_err(malformed)?
                && admitted(partition, name)?
            {
                at_any_size = Some(name);
            }
        }
        for name in [at_exact_size, at_any_size].into_iter().flatten() {
            found.push(HashDetection {
                name,
                indicator: image.signature_indicator(name)?,
            });
        }
    }
    Ok(found)
}
