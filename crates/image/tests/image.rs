#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_image::{
    BuildError, ByteSet, Category, DatabaseRecord, Digest, DigestAlgorithm, EmbeddedObject,
    FoundAtAnOffset, FoundBy, HashPurpose, HashSignature, HashedSize, HeldStarts, Hosts, Image,
    ImageBuilder, ImageError, Indicator, KindDescription, MaskedByte, ObjectKind, OffsetsRecorded,
    OwnBytes, PartitionKey, PartitionMalformed, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, Provenance, RecognitionRank, SecondsSinceTheEpoch, SectionKind,
    SignatureGroup, TypeFinding, TypingRules,
};

fn md5(seed: u32) -> Digest {
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let index = u32::try_from(index).unwrap();
        *byte = (seed.wrapping_mul(2_654_435_761).rotate_left(index) ^ index.wrapping_mul(97))
            .to_le_bytes()[0];
    }
    Digest::Md5(bytes)
}

fn signature(size: HashedSize, digest: Digest, name: &str) -> HashSignature<'_> {
    HashSignature {
        purpose: HashPurpose::WholeObjectDetection,
        category: Category::Malware,
        size,
        digest,
        name,
        indicator: Indicator::Strong,
    }
}

const WHOLE_OBJECT_MD5: PartitionKey = PartitionKey {
    purpose: HashPurpose::WholeObjectDetection,
    category: Category::Malware,
    algorithm: DigestAlgorithm::Md5,
};

fn image_of(signatures: &[HashSignature<'_>]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder
        .add_database(DatabaseRecord {
            name: "first".to_owned(),
            version: 7,
            declared_signature_count: 3,
            functionality_level: 90,
            provenance: Provenance::DetachedSignatureVerified,
            built: Some(SecondsSinceTheEpoch(1_700_000_000)),
        })
        .unwrap();
    for signature in signatures {
        builder.add_hash_signature(signature).unwrap();
    }
    builder.finish().unwrap()
}

#[test]
fn every_added_hash_is_found_at_its_size_under_its_name() {
    let names: Vec<String> = (0..5_000)
        .map(|index| format!("Test.Hash-{index}"))
        .collect();
    let signatures: Vec<HashSignature<'_>> = names
        .iter()
        .zip(0u32..)
        .map(|(name, index)| signature(HashedSize::Exactly(100 + index % 300), md5(index), name))
        .collect();
    let bytes = image_of(&signatures);
    let image = Image::open(&bytes).unwrap();
    let partition = image.hash_partition(WHOLE_OBJECT_MD5).unwrap();

    for signature in &signatures {
        let HashedSize::Exactly(size) = signature.size else {
            panic!("every signature here has an exact size")
        };
        let found = partition
            .lookup_exact_size(size, signature.digest.bytes())
            .unwrap()
            .unwrap();
        assert_eq!(image.signature_name(found).unwrap().text, signature.name);
    }
}

#[test]
fn a_hash_at_another_size_or_an_unlisted_hash_is_not_found() {
    let bytes = image_of(&[signature(HashedSize::Exactly(68), md5(1), "Listed")]);
    let image = Image::open(&bytes).unwrap();
    let partition = image.hash_partition(WHOLE_OBJECT_MD5).unwrap();

    assert_eq!(
        partition.lookup_exact_size(69, md5(1).bytes()).unwrap(),
        None
    );
    assert_eq!(
        partition.lookup_exact_size(68, md5(2).bytes()).unwrap(),
        None
    );
    assert!(partition.has_size(68));
    assert!(!partition.has_size(69));
}

#[test]
fn a_hash_listed_for_any_size_is_found_at_every_size() {
    let bytes = image_of(&[signature(HashedSize::Any, md5(9), "Anywhere")]);
    let image = Image::open(&bytes).unwrap();
    let partition = image.hash_partition(WHOLE_OBJECT_MD5).unwrap();

    assert!(partition.has_any_size_entries());
    let found = partition.lookup_any_size(md5(9).bytes()).unwrap().unwrap();
    assert_eq!(image.signature_name(found).unwrap().text, "Anywhere");
    assert_eq!(
        partition.lookup_exact_size(5, md5(9).bytes()).unwrap(),
        None
    );
}

#[test]
fn of_two_entries_with_one_key_the_one_added_last_is_found() {
    let bytes = image_of(&[
        signature(HashedSize::Exactly(10), md5(3), "Added.First"),
        signature(HashedSize::Exactly(10), md5(3), "Added.Last"),
    ]);
    let image = Image::open(&bytes).unwrap();
    let partition = image.hash_partition(WHOLE_OBJECT_MD5).unwrap();

    let found = partition
        .lookup_exact_size(10, md5(3).bytes())
        .unwrap()
        .unwrap();

    assert_eq!(image.signature_name(found).unwrap().text, "Added.Last");
}

#[test]
fn a_name_keeps_the_kind_of_indicator_it_was_added_with() {
    let mut unwanted = signature(HashedSize::Exactly(10), md5(4), "Unwanted.Thing");
    unwanted.indicator = Indicator::PotentiallyUnwanted;
    let bytes = image_of(&[unwanted]);
    let image = Image::open(&bytes).unwrap();
    let partition = image.hash_partition(WHOLE_OBJECT_MD5).unwrap();

    let found = partition
        .lookup_exact_size(10, md5(4).bytes())
        .unwrap()
        .unwrap();

    assert_eq!(
        image.signature_name(found).unwrap().indicator,
        Indicator::PotentiallyUnwanted
    );
}

#[test]
fn a_partition_nothing_was_added_to_is_absent() {
    let bytes = image_of(&[signature(HashedSize::Exactly(10), md5(4), "Only.Md5")]);
    let image = Image::open(&bytes).unwrap();

    let sha256 = PartitionKey {
        algorithm: DigestAlgorithm::Sha256,
        ..WHOLE_OBJECT_MD5
    };

    assert!(image.hash_partition(sha256).is_none());
}

#[test]
fn the_databases_are_recorded_in_the_image() {
    let bytes = image_of(&[]);
    let image = Image::open(&bytes).unwrap();

    let databases = image.databases().unwrap();

    assert_eq!(databases.len(), 1);
    assert_eq!(databases[0].name, "first");
    assert_eq!(databases[0].version, 7);
    assert_eq!(
        databases[0].provenance,
        Provenance::DetachedSignatureVerified
    );
    assert_eq!(
        databases[0].built,
        Some(SecondsSinceTheEpoch(1_700_000_000))
    );
    assert_eq!(
        image.newest_signed_database_build_time().unwrap(),
        Some(SecondsSinceTheEpoch(1_700_000_000))
    );
}

fn image_of_databases(databases: &[(Provenance, i64)]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    for (index, (provenance, built)) in databases.iter().enumerate() {
        builder
            .add_database(DatabaseRecord {
                name: format!("database-{index}"),
                version: 1,
                declared_signature_count: 0,
                functionality_level: 90,
                provenance: *provenance,
                built: Some(SecondsSinceTheEpoch(*built)),
            })
            .unwrap();
    }
    builder.finish().unwrap()
}

#[test]
fn only_a_signed_database_build_time_gives_the_newest_build_time() {
    let signed_and_a_later_unsigned = image_of_databases(&[
        (Provenance::HeaderSignatureVerified, 1_700_000_000),
        (Provenance::UnsignedContainer, 1_700_000_001),
    ]);
    assert_eq!(
        Image::open(&signed_and_a_later_unsigned)
            .unwrap()
            .newest_signed_database_build_time()
            .unwrap(),
        Some(SecondsSinceTheEpoch(1_700_000_000))
    );
    let unsigned_alone = image_of_databases(&[(Provenance::UnsignedContainer, 1_700_000_000)]);
    assert_eq!(
        Image::open(&unsigned_alone)
            .unwrap()
            .newest_signed_database_build_time()
            .unwrap(),
        None
    );
}

#[test]
fn the_same_signatures_build_the_same_bytes() {
    let names: Vec<String> = (0..2_000).map(|index| format!("Same-{index}")).collect();
    let signatures: Vec<HashSignature<'_>> = names
        .iter()
        .zip(0u32..)
        .map(|(name, index)| signature(HashedSize::Exactly(index % 50 + 1), md5(index), name))
        .collect();

    assert_eq!(image_of(&signatures), image_of(&signatures));
}

#[test]
fn sections_start_on_page_boundaries_and_pass_their_checksums() {
    let bytes = image_of(&[signature(HashedSize::Exactly(10), md5(4), "Checked")]);
    let image = Image::open(&bytes).unwrap();

    assert!(
        image
            .sections()
            .iter()
            .all(|section| section.range.start % 4096 == 0)
    );
    assert_eq!(image.verify_sections(), Ok(()));
}

#[test]
fn a_changed_byte_in_a_section_fails_verification_but_not_opening() {
    let mut bytes = image_of(&[signature(HashedSize::Exactly(10), md5(4), "Checked")]);
    let last_section = Image::open(&bytes)
        .unwrap()
        .sections()
        .last()
        .unwrap()
        .range
        .clone();
    bytes[last_section.start] ^= 0xff;

    let image = Image::open(&bytes).unwrap();

    assert!(matches!(
        image.verify_sections(),
        Err(ImageError::SectionChecksumMismatch { .. })
    ));
}

#[test]
fn a_damaged_hash_entry_is_an_error_and_never_counts_as_a_signature() {
    const FIRST_ENTRY_START: usize = 24;
    for purpose in [
        HashPurpose::WholeObjectDetection,
        HashPurpose::ExecutableSectionDetection,
    ] {
        let mut bytes = image_of(&[HashSignature {
            purpose,
            ..signature(HashedSize::Exactly(10), md5(4), "Damaged")
        }]);
        assert_eq!(Image::open(&bytes).unwrap().holds_a_signature(), Ok(true));
        let sizes = Image::open(&bytes)
            .unwrap()
            .sections()
            .iter()
            .find(|section| section.kind == SectionKind::HashSizes)
            .unwrap()
            .range
            .start;
        let at = sizes.wrapping_add(FIRST_ENTRY_START);
        bytes[at..at.wrapping_add(4)].copy_from_slice(&u32::MAX.to_le_bytes());

        assert_eq!(
            Image::open(&bytes).unwrap().holds_a_signature(),
            Err(ImageError::HashPartitionMalformed {
                key: PartitionKey {
                    purpose,
                    ..WHOLE_OBJECT_MD5
                },
                reason: PartitionMalformed::Sizes,
            })
        );
    }
}

#[test]
fn a_changed_byte_in_the_header_is_refused_at_opening() {
    let mut bytes = image_of(&[]);
    bytes[40] ^= 1;

    assert_eq!(
        Image::open(&bytes).err(),
        Some(ImageError::HeaderChecksumMismatch)
    );
}

const LAYOUT_BEFORE_DATABASE_BUILD_TIMES: u32 = 13;
const LAYOUT_BEFORE_THE_CALL_THAT_COMPARES_ICONS: u32 = 28;
const LAYOUT_VERSION_AT: std::ops::Range<usize> = 8..12;

#[test]
fn an_image_of_an_earlier_layout_is_refused_at_opening() {
    for earlier in [
        LAYOUT_BEFORE_DATABASE_BUILD_TIMES,
        LAYOUT_BEFORE_THE_CALL_THAT_COMPARES_ICONS,
    ] {
        let mut bytes = image_of(&[]);
        bytes[LAYOUT_VERSION_AT].copy_from_slice(&earlier.to_le_bytes());

        assert_eq!(
            Image::open(&bytes).err(),
            Some(ImageError::UnsupportedLayout { found: earlier })
        );
    }
}

#[test]
fn a_truncated_image_is_refused() {
    let bytes = image_of(&[]);

    assert!(matches!(
        Image::open(&bytes[..bytes.len() - 1]),
        Err(ImageError::LengthDisagrees { .. })
    ));
    assert_eq!(Image::open(&bytes[..10]).err(), Some(ImageError::TooShort));
}

#[test]
fn a_file_that_is_not_an_image_is_refused() {
    assert_eq!(
        Image::open(&[0u8; 8192]).err(),
        Some(ImageError::NotAnImage)
    );
}

#[test]
fn every_single_byte_change_to_an_image_is_answered_without_a_panic() {
    let names: Vec<String> = (0..40).map(|index| format!("Mutated-{index}")).collect();
    let mut signatures: Vec<HashSignature<'_>> = names
        .iter()
        .zip(0u32..)
        .map(|(name, index)| signature(HashedSize::Exactly(index % 7 + 1), md5(index), name))
        .collect();
    signatures.push(signature(HashedSize::Any, md5(99), "Any"));
    let original = image_of(&signatures);
    let sections = Image::open(&original).unwrap().sections().to_vec();

    for section in &sections {
        for offset in section.range.clone() {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut bytes = original.clone();
                bytes[offset] ^= flip;
                let Ok(image) = Image::open(&bytes) else {
                    continue;
                };
                let _ = image.databases();
                if let Some(partition) = image.hash_partition(WHOLE_OBJECT_MD5) {
                    for index in 0..41u32 {
                        if let Ok(Some(name)) =
                            partition.lookup_exact_size(index % 7 + 1, md5(index).bytes())
                        {
                            let _ = image.signature_name(name);
                        }
                        let _ = partition.lookup_any_size(md5(index).bytes());
                    }
                }
            }
        }
    }
}

fn kind_matched_with(
    groups: Vec<SignatureGroup>,
    matched_again_as: Option<ObjectKind>,
) -> KindDescription {
    KindDescription {
        format_name: "kind".to_owned(),
        groups,
        recognition: RecognitionRank::default(),
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types: false,
        },
        matched_again_as,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset: None,
        executable: false,
    }
}

#[test]
fn the_groups_a_kind_is_matched_again_with_beyond_its_own_have_a_selection_filter() {
    const GENERIC: SignatureGroup = SignatureGroup(0);
    const OTHER_DATA: SignatureGroup = SignatureGroup(14);
    let mut builder = ImageBuilder::new();
    for (group, name) in [(GENERIC, "Generic"), (OTHER_DATA, "Other")] {
        builder
            .add_pattern_signature(&PatternSignature {
                group,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &Pattern {
                    before: None,
                    elements: b"MARK"
                        .iter()
                        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                        .collect(),
                    after: None,
                },
                outcome: PatternOutcome::Detection {
                    name,
                    indicator: Indicator::Strong,
                },
            })
            .unwrap();
    }
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        kind_matched_with(vec![GENERIC], Some(ObjectKind::Other)),
    );
    builder.describe_object_kind(
        ObjectKind::Other,
        kind_matched_with(vec![OTHER_DATA, GENERIC], None),
    );
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();

    assert!(image.selection_filter(&[OTHER_DATA]).unwrap().is_some());
}

fn finding_two_kinds_with_priorities(priorities: [u32; 2]) -> Result<Vec<u8>, BuildError> {
    let recognition = SignatureGroup(0);
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(recognition),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    for (kind, priority) in [ObjectKind::Html, ObjectKind::Mail]
        .into_iter()
        .zip(priorities)
    {
        builder.add_pattern_signature(&PatternSignature {
            group: recognition,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &Pattern {
                before: None,
                elements: vec![PatternElement::Byte(MaskedByte::exactly(b'M'))],
                after: None,
            },
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: kind,
                required: None,
            }),
        })?;
        builder.describe_object_kind(
            kind,
            KindDescription {
                recognition: RecognitionRank {
                    priority,
                    ..RecognitionRank::default()
                },
                ..kind_matched_with(vec![SignatureGroup(0)], None)
            },
        );
    }
    builder.finish()
}

#[test]
fn two_kinds_found_by_type_signatures_never_share_a_recognition_priority() {
    let found_with_priority =
        |priorities| finding_two_kinds_with_priorities(priorities).map(|_| ());

    assert_eq!(found_with_priority([561, 562]), Ok(()));
    assert_eq!(
        found_with_priority([10, 10]),
        Err(BuildError::RecognitionPriorityShared {
            first: ObjectKind::Html,
            second: ObjectKind::Mail,
            priority: 10,
        })
    );
}

#[test]
fn an_image_whose_found_kinds_share_a_recognition_priority_is_refused_at_opening() {
    const FIRST: u32 = 0x5a5a_1234;
    const SECOND: u32 = 0x5a5a_1235;
    let mut bytes = finding_two_kinds_with_priorities([FIRST, SECOND]).unwrap();
    let second = SECOND.to_le_bytes();
    let at = bytes
        .windows(second.len())
        .position(|window| window == second)
        .unwrap();
    bytes[at..at + second.len()].copy_from_slice(&FIRST.to_le_bytes());

    assert!(matches!(
        Image::open(&bytes),
        Err(ImageError::RecognitionPriorityShared {
            priority: FIRST,
            ..
        })
    ));
}

fn found_in_the_recognition_beyond_the_reference(found_by: FoundBy) -> Result<(), BuildError> {
    let beyond_the_reference = SignatureGroup(1);
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(SignatureGroup(0)),
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
        entries_beyond_the_reference: 1,
        recognition_beyond_the_reference: Some(beyond_the_reference),
    });
    builder.add_pattern_signature(&PatternSignature {
        group: beyond_the_reference,
        category: Category::Malware,
        placement: Placement::Anywhere,
        report_rank: 0,
        pattern: &Pattern {
            before: None,
            elements: b"MARK"
                .iter()
                .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                .collect(),
            after: None,
        },
        outcome: PatternOutcome::TypeFound(TypeFinding {
            found: ObjectKind::Rar5SelfExtracting,
            required: None,
        }),
    })?;
    builder.describe_object_kind(
        ObjectKind::Rar5SelfExtracting,
        KindDescription {
            recognition: RecognitionRank {
                found_by,
                ..RecognitionRank::default()
            },
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: ObjectKind::Rar,
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::CompletingStartFirst,
                },
                hosts: Hosts::NotIn(vec![ObjectKind::Rar]),
            }),
            ..kind_matched_with(vec![SignatureGroup(0)], None)
        },
    );
    builder.finish().map(|_| ())
}

#[test]
fn the_recognition_beyond_the_reference_finds_only_kinds_debar_alone_finds() {
    assert_eq!(
        found_in_the_recognition_beyond_the_reference(FoundBy::DebarAlone),
        Ok(())
    );
    assert_eq!(
        found_in_the_recognition_beyond_the_reference(FoundBy::TheReference),
        Err(BuildError::TypeFoundOutsideRecognition {
            group: SignatureGroup(1)
        })
    );
}

#[test]
fn an_unwanted_hash_is_looked_up_among_the_malware_hashes_of_its_size() {
    let unwanted = |size, digest| HashSignature {
        category: Category::PotentiallyUnwanted,
        ..signature(size, digest, "Unwanted")
    };
    let malware = |size, digest| signature(size, digest, "Malware");
    let (repeated, once, other) = (
        HashedSize::Exactly(5),
        HashedSize::Exactly(6),
        HashedSize::Exactly(7),
    );
    let mut builder = ImageBuilder::new();
    let ids: Vec<_> = [
        unwanted(repeated, md5(1)),
        malware(repeated, md5(2)),
        unwanted(repeated, md5(1)),
        malware(once, md5(1)),
        unwanted(once, md5(2)),
        malware(other, md5(3)),
        malware(other, md5(3)),
        unwanted(other, md5(3)),
    ]
    .iter()
    .map(|hash| builder.add_hash_signature(hash).unwrap())
    .collect();

    let buckets: Vec<_> = builder
        .hash_buckets_with_repeated_keys()
        .into_iter()
        .map(|bucket| {
            (
                bucket.key.category,
                bucket.size,
                bucket.entries_in_load_order,
                bucket.looked_up_beside.into_iter().collect::<Vec<_>>(),
            )
        })
        .collect();

    assert_eq!(
        buckets,
        [
            (
                Category::Malware,
                other,
                vec![(ids[5], md5(3)), (ids[6], md5(3))],
                vec![],
            ),
            (
                Category::PotentiallyUnwanted,
                repeated,
                vec![(ids[0], md5(1)), (ids[1], md5(2)), (ids[2], md5(1))],
                vec![ids[1]],
            ),
            (
                Category::PotentiallyUnwanted,
                other,
                vec![(ids[5], md5(3)), (ids[6], md5(3)), (ids[7], md5(3))],
                vec![ids[5], ids[6]],
            ),
        ]
    );
}

#[test]
fn an_unwanted_hash_is_looked_up_among_the_malware_hashes_of_its_purpose() {
    for purpose in [
        HashPurpose::WholeObjectDetection,
        HashPurpose::ExecutableSectionDetection,
    ] {
        for size in [HashedSize::Exactly(5), HashedSize::Any] {
            let mut builder = ImageBuilder::new();
            let mut added = |category, digest| {
                builder
                    .add_hash_signature(&HashSignature {
                        purpose,
                        category,
                        ..signature(size, digest, "Name")
                    })
                    .unwrap()
            };
            added(Category::PotentiallyUnwanted, md5(1));
            added(Category::PotentiallyUnwanted, md5(1));
            let malware = added(Category::Malware, md5(2));

            let buckets = builder.hash_buckets_with_repeated_keys();

            assert_eq!(buckets.len(), 1, "{purpose:?} {size:?}");
            assert_eq!(
                buckets[0].looked_up_beside.iter().collect::<Vec<_>>(),
                [&malware],
                "{purpose:?} {size:?}"
            );
        }
    }
}
