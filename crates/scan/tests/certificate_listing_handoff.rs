#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    FeatureSwitch, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object, Part,
    PartBytes, PartRole, PartSource, Stage, nothing_left_unopened,
};
use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, Category, CertificateRule, CertificateTrust as RuleTrust,
    EngineFeature, Image, ImageBuilder, Indicator, KindDescription, ObjectKind, OwnBytes,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SectionKind, SignatureGroup,
};
use debar_matching::EmbeddedCertificate;
use debar_platform::input::InputError;
use debar_scan::{
    CertificateTrust, Completion, FormatModules, Matching, ObjectBytes, ScanFailure, ScanReport,
    ScanSettings, Unobserved, Verdict, scan_with_modules,
};
use std::io;
use test_container::{
    ContainerWriter, TEST_CONTAINER, TEST_CONTAINER_MODULE, add_body, exact,
    signed_test_container_image_builder,
};

const BLOCKED_NAME: &str = "Test.Block";
const BLOCKED_KEY: [u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH] = [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH];
const BLOCKED_MODULUS_BYTE: u8 = 0xc7;
const DETECTED_BODY: &[u8] = b"DETECTEDAFTERTHELISTING";
const DETECTION: &str = "Test.AfterTheListing";
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";
const LATER_BODY: &[u8] = b"DETECTEDINTHELATEREXECUTABLE";
const LATER_DETECTION: &str = "Test.InTheLaterExecutable";
const DECLINED_MARK: &[u8] = b"THIS EXECUTABLE DOES NOT FIT";
const TRUSTED_MARK: &[u8] = b"THIS EXECUTABLE FITS";
const TABLE_KIND: ObjectKind = ObjectKind::Png;
const TABLE_GROUP: SignatureGroup = SignatureGroup(9);
const UNREADABLE_TABLE_LENGTH: u64 = 64;

#[derive(Clone, Copy)]
enum Listing {
    LeavingTheScanBudget,
    SpendingTheScanBudget,
    BlockedThenContent,
    NoneBlockedThenContent,
    NoneBlockedThenContentAsTrustsWorkRunsOut,
    NoneBlockedThenAnUnreadableTable,
    NoneBlockedThenATableOfItsOwnKind,
    NoneBlockedThenAnUnreadableChild,
    NoneBlockedThenATrustJudgementUnread,
    DecliningTrustAsItEnds,
    NothingListed,
}

struct ListingCertificates(Listing);

static LEAVING_THE_SCAN_BUDGET: ListingCertificates =
    ListingCertificates(Listing::LeavingTheScanBudget);
static SPENDING_THE_SCAN_BUDGET: ListingCertificates =
    ListingCertificates(Listing::SpendingTheScanBudget);
static BLOCKED_THEN_CONTENT: ListingCertificates = ListingCertificates(Listing::BlockedThenContent);
static NONE_BLOCKED_THEN_CONTENT: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenContent);
static NONE_BLOCKED_THEN_CONTENT_AS_TRUSTS_WORK_RUNS_OUT: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenContentAsTrustsWorkRunsOut);
static NONE_BLOCKED_THEN_AN_UNREADABLE_TABLE: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenAnUnreadableTable);
static NONE_BLOCKED_THEN_A_TABLE_OF_ITS_OWN_KIND: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenATableOfItsOwnKind);
static NONE_BLOCKED_THEN_AN_UNREADABLE_CHILD: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenAnUnreadableChild);
static NONE_BLOCKED_THEN_A_TRUST_JUDGEMENT_UNREAD: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenATrustJudgementUnread);
static DECLINING_TRUST_AS_IT_ENDS: ListingCertificates =
    ListingCertificates(Listing::DecliningTrustAsItEnds);

const ONLY_LEAVING_THE_SCAN_BUDGET: &[&dyn FormatModule] = &[&LEAVING_THE_SCAN_BUDGET];
const ONLY_SPENDING_THE_SCAN_BUDGET: &[&dyn FormatModule] = &[&SPENDING_THE_SCAN_BUDGET];
const ONLY_BLOCKED_THEN_CONTENT: &[&dyn FormatModule] = &[&BLOCKED_THEN_CONTENT];
const ONLY_NONE_BLOCKED_THEN_CONTENT: &[&dyn FormatModule] = &[&NONE_BLOCKED_THEN_CONTENT];
const ONLY_NONE_BLOCKED_THEN_CONTENT_AS_TRUSTS_WORK_RUNS_OUT: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_CONTENT_AS_TRUSTS_WORK_RUNS_OUT];
const ONLY_NONE_BLOCKED_THEN_AN_UNREADABLE_TABLE: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_AN_UNREADABLE_TABLE];
const ONLY_NONE_BLOCKED_THEN_A_TABLE_OF_ITS_OWN_KIND: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_A_TABLE_OF_ITS_OWN_KIND];
const ONLY_NONE_BLOCKED_THEN_AN_UNREADABLE_CHILD: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_AN_UNREADABLE_CHILD];
const ONLY_NONE_BLOCKED_THEN_A_TRUST_JUDGEMENT_UNREAD: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_A_TRUST_JUDGEMENT_UNREAD];
const ONLY_DECLINING_TRUST_AS_IT_ENDS: &[&dyn FormatModule] = &[&DECLINING_TRUST_AS_IT_ENDS];

struct ListingByItsMark;

static LISTING_BY_ITS_MARK: ListingByItsMark = ListingByItsMark;

const LISTING_BY_ITS_MARK_IN_CONTAINERS: &[&dyn FormatModule] =
    &[&LISTING_BY_ITS_MARK, &TEST_CONTAINER_MODULE];

impl FormatModule for ListingByItsMark {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        LEAVING_THE_SCAN_BUDGET.feature_switch()
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut bytes = vec![0; usize::try_from(object.length()).unwrap()];
        object.read_at(0, &mut bytes)?;
        let holds = |mark: &[u8]| bytes.windows(mark.len()).any(|window| window == mark);
        let listing = if holds(DECLINED_MARK) {
            Listing::DecliningTrustAsItEnds
        } else if holds(TRUSTED_MARK) {
            Listing::LeavingTheScanBudget
        } else {
            Listing::NothingListed
        };
        Ok(Box::new(Outputs { listing, given: 0 }))
    }
}

impl FormatModule for ListingCertificates {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ExecutableCertificates,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Outputs {
            listing: self.0,
            given: 0,
        }))
    }
}

struct Outputs {
    listing: Listing,
    given: u8,
}

impl<'o> PartSource<'o> for Outputs {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        self.given = self.given.saturating_add(1);
        match (self.listing, self.given) {
            (Listing::NoneBlockedThenAnUnreadableChild, 2) => {
                return Err(ModuleError::Input(unreadable()));
            }
            (Listing::NoneBlockedThenATrustJudgementUnread, 2) => {
                return Err(ModuleError::TrustJudgementUnread(unreadable()));
            }
            _ => {}
        }
        Ok(match (self.listing, self.given) {
            (Listing::BlockedThenContent, 1) => {
                Some(ModuleOutput::EmbeddedCertificate(EmbeddedCertificate {
                    subject: BLOCKED_KEY,
                    serial: BLOCKED_KEY,
                    modulus: vec![BLOCKED_MODULUS_BYTE; 128],
                }))
            }
            (Listing::BlockedThenContent, 2)
            | (
                Listing::LeavingTheScanBudget
                | Listing::NoneBlockedThenContent
                | Listing::NoneBlockedThenContentAsTrustsWorkRunsOut
                | Listing::NoneBlockedThenAnUnreadableTable
                | Listing::NoneBlockedThenATableOfItsOwnKind
                | Listing::NoneBlockedThenAnUnreadableChild
                | Listing::NoneBlockedThenATrustJudgementUnread,
                1,
            ) => Some(ModuleOutput::EveryEmbeddedCertificateRead),
            (Listing::NoneBlockedThenContentAsTrustsWorkRunsOut, 2) => {
                context.work().charge(u64::MAX);
                Some(ModuleOutput::Part(Part {
                    bytes: PartBytes::Produced(DETECTED_BODY.to_vec()),
                    role: PartRole::Child { kind: None },
                }))
            }
            (Listing::NoneBlockedThenAnUnreadableTable, 2) => Some(ModuleOutput::ObjectTrusted {
                certificate_table: Part {
                    bytes: PartBytes::Regenerable(Box::new(UnreadableTable)),
                    role: PartRole::Child { kind: None },
                },
            }),
            (Listing::NoneBlockedThenATableOfItsOwnKind, 2) => Some(ModuleOutput::ObjectTrusted {
                certificate_table: Part {
                    bytes: PartBytes::Produced(CLEAN_TABLE.to_vec()),
                    role: PartRole::Child {
                        kind: Some(TABLE_KIND),
                    },
                },
            }),
            (Listing::BlockedThenContent, 3) | (Listing::NoneBlockedThenContent, 2) => {
                Some(ModuleOutput::Part(Part {
                    bytes: PartBytes::Produced(DETECTED_BODY.to_vec()),
                    role: PartRole::Child { kind: None },
                }))
            }
            (Listing::DecliningTrustAsItEnds, 1) => {
                context.trust_declined_for(Limit::SignatureTrustMemory);
                Some(ModuleOutput::EveryEmbeddedCertificateRead)
            }
            (Listing::SpendingTheScanBudget, 1) => {
                context.work().charge(u64::MAX);
                context.reached_silently(Limit::ScanTime);
                Some(ModuleOutput::EveryEmbeddedCertificateRead)
            }
            (
                Listing::SpendingTheScanBudget
                | Listing::LeavingTheScanBudget
                | Listing::DecliningTrustAsItEnds,
                2,
            ) => Some(ModuleOutput::ObjectTrusted {
                certificate_table: Part {
                    bytes: PartBytes::Produced(CLEAN_TABLE.to_vec()),
                    role: PartRole::Child { kind: None },
                },
            }),
            _ => None,
        })
    }
}

fn unreadable() -> InputError {
    InputError::Unreadable {
        offset: 0,
        reason: io::Error::other("the object cannot be read"),
    }
}

struct UnreadableTable;

impl ObjectBytes for UnreadableTable {
    fn length(&self) -> u64 {
        UNREADABLE_TABLE_LENGTH
    }

    fn read_at(&self, offset: u64, _into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::Unreadable {
            offset,
            reason: io::Error::other("the certificate table cannot be read"),
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum BlockingRule {
    InTheImage,
    NoneInTheImage,
}

fn scanned(
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    matching: Matching,
) -> ScanReport {
    scanned_with(
        modules,
        certificate_trust,
        matching,
        BlockingRule::InTheImage,
    )
}

fn scanned_with(
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    matching: Matching,
    blocking_rule: BlockingRule,
) -> ScanReport {
    scanned_file(
        modules,
        certificate_trust,
        matching,
        blocking_rule,
        &ContainerWriter::new().end().finish(),
    )
}

fn scanned_file(
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    matching: Matching,
    blocking_rule: BlockingRule,
    file: &[u8],
) -> ScanReport {
    let image = image_built(blocking_rule).finish().unwrap();
    scanned_by_image(modules, certificate_trust, matching, &image, file)
}

fn image_built(blocking_rule: BlockingRule) -> ImageBuilder {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    add_body(&mut builder, LATER_DETECTION, LATER_BODY).unwrap();
    if matches!(blocking_rule, BlockingRule::InTheImage) {
        builder.add_certificate_rule(blocked_rule());
    }
    builder
}

fn scanned_by_image(
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    matching: Matching,
    image: &[u8],
    file: &[u8],
) -> ScanReport {
    let image = Image::open(image).unwrap();
    let mut settings = ScanSettings {
        matching,
        certificate_trust,
        ..ScanSettings::default()
    };
    settings.limits.most_files = None;
    scan_with_modules(
        &image,
        &file,
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

fn blocked_rule() -> CertificateRule {
    CertificateRule {
        reported_name: BLOCKED_NAME.to_owned(),
        indicator: Indicator::Strong,
        trust: RuleTrust::Blocked,
        subject: BLOCKED_KEY,
        serial: BLOCKED_KEY,
        compares_serial: false,
        modulus: vec![BLOCKED_MODULUS_BYTE; 128],
        exponent: 65537,
        code_signing: true,
        time_stamping: true,
        certificate_signing: true,
        not_before: 0,
    }
}

fn reported_names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

#[test]
fn a_listing_that_leaves_the_scan_budget_hands_over_to_trust() {
    let report = scanned(
        ONLY_LEAVING_THE_SCAN_BUDGET,
        CertificateTrust::ByTrustingRules,
        Matching::FirstMatch,
    );

    assert_eq!(report.verdict, Verdict::Trusted);
}

#[test]
fn a_listing_that_spends_the_scan_budget_hands_nothing_over_to_trust() {
    let report = scanned(
        ONLY_SPENDING_THE_SCAN_BUDGET,
        CertificateTrust::ByTrustingRules,
        Matching::FirstMatch,
    );

    assert_ne!(report.verdict, Verdict::Trusted);
    assert!(matches!(report.completion, Completion::LimitReached));
}

#[test]
fn asked_for_every_detection_a_blocked_listing_goes_on_to_what_follows_it() {
    for certificate_trust in [CertificateTrust::Never, CertificateTrust::ByTrustingRules] {
        let report = scanned(
            ONLY_BLOCKED_THEN_CONTENT,
            certificate_trust,
            Matching::EveryMatch,
        );
        let names = reported_names(&report);

        assert!(
            names.contains(&BLOCKED_NAME),
            "{certificate_trust:?}: {names:?}"
        );
        assert!(
            names.contains(&DETECTION),
            "{certificate_trust:?}: {names:?}"
        );
    }
}

#[test]
fn asked_for_the_first_detection_a_blocked_listing_ends_the_scan() {
    let report = scanned(
        ONLY_BLOCKED_THEN_CONTENT,
        CertificateTrust::Never,
        Matching::FirstMatch,
    );

    assert_eq!(reported_names(&report), vec![BLOCKED_NAME]);
}

#[test]
fn a_listing_that_declines_trust_as_it_ends_never_trusts_whatever_follows() {
    let report = scanned(
        ONLY_DECLINING_TRUST_AS_IT_ENDS,
        CertificateTrust::ByTrustingRules,
        Matching::EveryMatch,
    );

    assert_ne!(report.verdict, Verdict::Trusted);
    assert!(matches!(report.completion, Completion::Complete));
}

#[test]
fn what_a_listing_with_none_blocked_hands_on_after_it_is_scanned_whether_trust_is_on_or_off() {
    let listing_runs = [
        (BlockingRule::InTheImage, CertificateTrust::Never),
        (BlockingRule::InTheImage, CertificateTrust::ByTrustingRules),
        (
            BlockingRule::NoneInTheImage,
            CertificateTrust::ByTrustingRules,
        ),
    ];
    for (blocking_rule, certificate_trust) in listing_runs {
        for matching in [Matching::FirstMatch, Matching::EveryMatch] {
            let report = scanned_with(
                ONLY_NONE_BLOCKED_THEN_CONTENT,
                certificate_trust,
                matching,
                blocking_rule,
            );

            assert_eq!(
                reported_names(&report),
                vec![DETECTION],
                "{blocking_rule:?}, {certificate_trust:?}, {matching:?}"
            );
            assert_ne!(report.verdict, Verdict::Trusted);
        }
    }
}

#[test]
fn an_executable_whose_trust_is_declined_leaves_the_next_one_in_the_file_trusted() {
    let declined = ContainerWriter::new()
        .stored(DECLINED_MARK)
        .stored(DETECTED_BODY)
        .end()
        .finish();
    let trusted = ContainerWriter::new()
        .stored(TRUSTED_MARK)
        .stored(LATER_BODY)
        .end()
        .finish();
    let archive = ContainerWriter::new()
        .inverted(&declined)
        .inverted(&trusted)
        .end()
        .finish();

    for blocking_rule in [BlockingRule::InTheImage, BlockingRule::NoneInTheImage] {
        let report = scanned_file(
            LISTING_BY_ITS_MARK_IN_CONTAINERS,
            CertificateTrust::ByTrustingRules,
            Matching::EveryMatch,
            blocking_rule,
            &archive,
        );

        let names = reported_names(&report);

        assert!(
            names.contains(&DETECTION) && !names.contains(&LATER_DETECTION),
            "{blocking_rule:?}: {names:?}"
        );
    }
}

#[test]
fn a_child_handed_on_as_trusts_work_runs_out_is_scanned_as_when_work_remains() {
    let pulls = [
        ONLY_NONE_BLOCKED_THEN_CONTENT,
        ONLY_NONE_BLOCKED_THEN_CONTENT_AS_TRUSTS_WORK_RUNS_OUT,
    ];
    for modules in pulls {
        for blocking_rule in [BlockingRule::InTheImage, BlockingRule::NoneInTheImage] {
            for matching in [Matching::FirstMatch, Matching::EveryMatch] {
                let report = scanned_with(
                    modules,
                    CertificateTrust::ByTrustingRules,
                    matching,
                    blocking_rule,
                );

                assert_eq!(
                    reported_names(&report),
                    vec![DETECTION],
                    "{blocking_rule:?}, {matching:?}"
                );
                assert_ne!(report.verdict, Verdict::Trusted);
                assert!(
                    matches!(report.completion, Completion::Complete),
                    "{:?}",
                    report.completion
                );
            }
        }
    }
}

#[test]
fn a_certificate_table_that_cannot_be_read_declines_trust_and_the_scan_completes() {
    for blocking_rule in [BlockingRule::InTheImage, BlockingRule::NoneInTheImage] {
        let report = scanned_with(
            ONLY_NONE_BLOCKED_THEN_AN_UNREADABLE_TABLE,
            CertificateTrust::ByTrustingRules,
            Matching::EveryMatch,
            blocking_rule,
        );

        assert_ne!(report.verdict, Verdict::Trusted, "{blocking_rule:?}");
        assert!(
            matches!(report.completion, Completion::Complete),
            "{blocking_rule:?}: {:?}",
            report.completion
        );
    }
}

#[test]
fn an_ordinary_read_that_fails_after_the_listing_reaches_the_caller_whether_trust_is_on_or_off() {
    let listing_runs = [
        (BlockingRule::InTheImage, CertificateTrust::Never),
        (BlockingRule::InTheImage, CertificateTrust::ByTrustingRules),
        (
            BlockingRule::NoneInTheImage,
            CertificateTrust::ByTrustingRules,
        ),
    ];
    for (blocking_rule, certificate_trust) in listing_runs {
        let report = scanned_with(
            ONLY_NONE_BLOCKED_THEN_AN_UNREADABLE_CHILD,
            certificate_trust,
            Matching::EveryMatch,
            blocking_rule,
        );

        assert!(
            matches!(
                report.completion,
                Completion::Incomplete(ScanFailure::Input(InputError::Unreadable { .. }))
            ),
            "{blocking_rule:?}, {certificate_trust:?}: {:?}",
            report.completion
        );
        assert_ne!(report.verdict, Verdict::Trusted);
    }
}

#[test]
fn a_trust_judgement_that_cannot_read_declines_trust_and_the_scan_completes() {
    for blocking_rule in [BlockingRule::InTheImage, BlockingRule::NoneInTheImage] {
        let report = scanned_with(
            ONLY_NONE_BLOCKED_THEN_A_TRUST_JUDGEMENT_UNREAD,
            CertificateTrust::ByTrustingRules,
            Matching::EveryMatch,
            blocking_rule,
        );

        assert_ne!(report.verdict, Verdict::Trusted, "{blocking_rule:?}");
        assert!(
            matches!(report.completion, Completion::Complete),
            "{blocking_rule:?}: {:?}",
            report.completion
        );
    }
}

#[test]
fn a_malformed_pattern_group_reached_only_through_the_certificate_table_reaches_the_caller() {
    let sound = image_with_a_group_for_the_table();
    let malformed = with_the_tables_group_malformed(&sound);
    let file = ContainerWriter::new().end().finish();
    let scanned = |image: &[u8], certificate_trust| {
        scanned_by_image(
            ONLY_NONE_BLOCKED_THEN_A_TABLE_OF_ITS_OWN_KIND,
            certificate_trust,
            Matching::EveryMatch,
            image,
            &file,
        )
    };

    let trusted_while_sound = scanned(&sound, CertificateTrust::ByTrustingRules);
    let untrusted_while_malformed = scanned(&malformed, CertificateTrust::Never);
    let trusted_while_malformed = scanned(&malformed, CertificateTrust::ByTrustingRules);

    assert_eq!(trusted_while_sound.verdict, Verdict::Trusted);
    assert!(matches!(
        untrusted_while_malformed.completion,
        Completion::Complete
    ));
    assert!(
        matches!(
            trusted_while_malformed.completion,
            Completion::Incomplete(ScanFailure::Image(_) | ScanFailure::Patterns(_))
        ),
        "{:?}",
        trusted_while_malformed.completion
    );
}

fn image_with_a_group_for_the_table() -> Vec<u8> {
    let mut builder = image_built(BlockingRule::InTheImage);
    builder.describe_object_kind(
        TABLE_KIND,
        KindDescription {
            format_name: format!("{TABLE_KIND:?}"),
            groups: vec![TABLE_GROUP],
            recognition: RecognitionRank {
                priority: u32::from(TABLE_KIND.code()),
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: false,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: false,
        },
    );
    builder
        .add_pattern_signature(&PatternSignature {
            group: TABLE_GROUP,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(b"ONLY IN A CERTIFICATE TABLE"),
            outcome: PatternOutcome::Detection {
                name: "Test.InTheTable",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.finish().unwrap()
}

fn with_the_tables_group_malformed(sound: &[u8]) -> Vec<u8> {
    let range = Image::open(sound)
        .unwrap()
        .sections()
        .iter()
        .find(|section| {
            section.kind == SectionKind::PatternGroup && section.qualifier == TABLE_GROUP.0
        })
        .unwrap()
        .range
        .clone();
    let mut malformed = sound.to_vec();
    malformed.get_mut(range).unwrap().fill(0xff);
    malformed
}
