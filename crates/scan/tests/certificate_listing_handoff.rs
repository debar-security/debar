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
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust as RuleTrust,
    EngineFeature, Image, Indicator, ObjectKind,
};
use debar_matching::EmbeddedCertificate;
use debar_scan::{
    CertificateTrust, Completion, FormatModules, Matching, ObjectBytes, ScanReport, ScanSettings,
    Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, TEST_CONTAINER, TEST_CONTAINER_MODULE, add_body,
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

#[derive(Clone, Copy)]
enum Listing {
    LeavingTheScanBudget,
    SpendingTheScanBudget,
    BlockedThenContent,
    NoneBlockedThenContent,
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
static DECLINING_TRUST_AS_IT_ENDS: ListingCertificates =
    ListingCertificates(Listing::DecliningTrustAsItEnds);

const ONLY_LEAVING_THE_SCAN_BUDGET: &[&dyn FormatModule] = &[&LEAVING_THE_SCAN_BUDGET];
const ONLY_SPENDING_THE_SCAN_BUDGET: &[&dyn FormatModule] = &[&SPENDING_THE_SCAN_BUDGET];
const ONLY_BLOCKED_THEN_CONTENT: &[&dyn FormatModule] = &[&BLOCKED_THEN_CONTENT];
const ONLY_NONE_BLOCKED_THEN_CONTENT: &[&dyn FormatModule] = &[&NONE_BLOCKED_THEN_CONTENT];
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
        Ok(match (self.listing, self.given) {
            (Listing::BlockedThenContent, 1) => {
                Some(ModuleOutput::EmbeddedCertificate(EmbeddedCertificate {
                    subject: BLOCKED_KEY,
                    serial: BLOCKED_KEY,
                    modulus: vec![BLOCKED_MODULUS_BYTE; 128],
                }))
            }
            (Listing::BlockedThenContent, 2)
            | (Listing::LeavingTheScanBudget | Listing::NoneBlockedThenContent, 1) => {
                Some(ModuleOutput::EveryEmbeddedCertificateRead)
            }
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
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    add_body(&mut builder, LATER_DETECTION, LATER_BODY).unwrap();
    if matches!(blocking_rule, BlockingRule::InTheImage) {
        builder.add_certificate_rule(blocked_rule());
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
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
