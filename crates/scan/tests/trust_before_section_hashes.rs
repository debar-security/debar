#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_image::{
    ByteSet, Category, CertificateRule, CertificateTrust as RuleTrust, Digest, EngineFeature,
    HashPurpose, HashSignature, HashedSize, Image, ImageBuilder, Indicator, KindDescription,
    MagicTable, ObjectKind, OwnBytes, RecognitionRank, SecondsSinceTheEpoch, SignatureGroup,
    TypingRules,
};
use debar_scan::{
    CertificateTrust, Completion, FinishedObject, Matching, ObjectObserver, ScanSettings, Sight,
    Sighting, ValidityMoment, Verdict, scan,
};

const SIGNED_WITH_TRUST: &[u8] =
    include_bytes!("../../../fuzz/seeds/executable_signatures/trusted_through_a_rule");
const SEED_SETTINGS: usize = 2;
const JUDGED_AT: SecondsSinceTheEpoch = SecondsSinceTheEpoch(1_780_272_000);
const TRUSTED_ROOT_SUBJECT: [u8; 20] = [
    0xe0, 0x47, 0xc2, 0xa6, 0xa6, 0xb6, 0xc8, 0xb4, 0x50, 0xdf, 0x79, 0xca, 0xb9, 0xa7, 0xed, 0x44,
    0x8d, 0xa2, 0x96, 0x1d,
];
const TRUSTED_ROOT_MODULUS: [u8; 128] = [
    0xca, 0xbb, 0xcb, 0xf9, 0x4c, 0xec, 0x32, 0x32, 0x8d, 0x56, 0xce, 0xd8, 0x36, 0xb9, 0xb1, 0xac,
    0x69, 0x20, 0xa7, 0x19, 0x92, 0xa3, 0x46, 0xd0, 0xb1, 0x32, 0x9b, 0x78, 0x44, 0x82, 0xd4, 0x72,
    0xc1, 0xa4, 0xde, 0xf8, 0x29, 0xf8, 0xdd, 0x79, 0x03, 0x46, 0x77, 0xd8, 0xb8, 0x3b, 0x5a, 0xad,
    0xf0, 0xe8, 0x6a, 0x00, 0x9e, 0x56, 0x0d, 0x3d, 0x38, 0x3c, 0x00, 0x32, 0xdc, 0xf4, 0xab, 0x31,
    0xbd, 0x32, 0xd3, 0xea, 0x13, 0xd6, 0x45, 0x11, 0xa2, 0x39, 0x19, 0xd2, 0xbe, 0x7a, 0x49, 0xcf,
    0x17, 0x07, 0x29, 0xf1, 0xef, 0xca, 0xcf, 0xd9, 0x5d, 0xa4, 0x5d, 0xf1, 0x78, 0x87, 0xe8, 0xda,
    0x7e, 0xb3, 0xc6, 0x5d, 0x7b, 0xcc, 0x25, 0xc9, 0x9a, 0x2b, 0xe9, 0x5e, 0x68, 0xbb, 0xc8, 0x21,
    0x64, 0x23, 0xa3, 0xe8, 0x9a, 0xb0, 0xac, 0xc8, 0x6c, 0x91, 0x52, 0x85, 0x77, 0x53, 0x63, 0xff,
];

#[derive(Default)]
struct SectionsHashed(usize);

impl ObjectObserver for SectionsHashed {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        if matches!(sighting.sight, Sight::SectionHashed { .. }) {
            self.0 = self.0.saturating_add(1);
        }
    }
}

fn image_trusting_the_root_with_an_unmatched_section_hash() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    for (kind, executable) in [
        (ObjectKind::BinaryData, false),
        (ObjectKind::WindowsExecutable, true),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![SignatureGroup(0)],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable,
            },
        );
    }
    builder.set_engine_features(&[
        EngineFeature::ExecutableSectionHashes,
        EngineFeature::ExecutableCertificates,
    ]);
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::ExecutableSectionDetection,
            category: Category::Malware,
            size: HashedSize::Any,
            digest: Digest::Md5([0; 16]),
            name: "Test.Section",
            indicator: Indicator::Strong,
        })
        .unwrap();
    builder.add_certificate_rule(CertificateRule {
        reported_name: "Test.Trust.Root".to_owned(),
        indicator: Indicator::Strong,
        trust: RuleTrust::Trusted,
        subject: TRUSTED_ROOT_SUBJECT,
        serial: [0; 20],
        compares_serial: false,
        modulus: TRUSTED_ROOT_MODULUS.to_vec(),
        exponent: 65537,
        code_signing: true,
        time_stamping: true,
        certificate_signing: true,
        not_before: 0,
    });
    builder.finish().unwrap()
}

#[test]
fn a_trusted_executable_is_judged_before_any_section_is_hashed_and_none_is() {
    let image = image_trusting_the_root_with_an_unmatched_section_hash();
    let image = Image::open(&image).unwrap();
    let executable = &SIGNED_WITH_TRUST[SEED_SETTINGS..];
    let scanned = |certificate_trust: CertificateTrust| {
        let mut hashed = SectionsHashed::default();
        let report = scan(
            &image,
            &executable,
            &ScanSettings {
                matching: Matching::EveryMatch,
                certificate_trust,
                validity_moment: ValidityMoment::Fixed(JUDGED_AT),
                ..ScanSettings::default()
            },
            &mut hashed,
        );
        assert!(matches!(report.completion, Completion::Complete));
        (report.verdict, hashed.0)
    };

    let (trusted, hashed_while_trusting) = scanned(CertificateTrust::ByTrustingRules);
    let (untrusted, hashed_with_trust_off) = scanned(CertificateTrust::Never);

    assert_eq!(trusted, Verdict::Trusted);
    assert_eq!(
        hashed_while_trusting, 0,
        "a trusted executable has no section hashed"
    );
    assert_ne!(untrusted, Verdict::Trusted);
    assert!(
        hashed_with_trust_off > 0,
        "the same executable, trust off, has its sections hashed"
    );
}
