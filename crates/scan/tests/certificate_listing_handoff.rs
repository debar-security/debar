#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, Fact, FeatureSwitch, FormatModule, Limit, ModuleContext, ModuleError,
    ModuleOutput, Object, Part, PartBytes, PartRole, PartSource, Regenerable, Stage, StoreFault,
    TrustJudged, TrustJudgement, nothing_left_unopened,
};
use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, Category, CertificateRule, CertificateTrust as RuleTrust,
    EngineFeature, FoundBy, Image, ImageBuilder, Indicator, KindDescription, ObjectKind, OwnBytes,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SectionKind, SignatureGroup,
};
use debar_matching::EmbeddedCertificate;
use debar_platform::input::InputError;
use debar_scan::{
    CertificateTrust, Completion, Facts, FinishedObject, FormatModules, Matching, ObjectBytes,
    ObjectObserver, ScanFailure, ScanReport, ScanSettings, Sight, Sighting, Unobserved, Verdict,
    scan_with_modules,
};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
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
const DAMAGED_AT: u64 = 3;

#[derive(Clone, Copy)]
enum Listing {
    LeavingTheScanBudget,
    SpendingTheScanBudget,
    BlockedThenContent,
    NoneBlockedThenContentAfterTrustsWorkRanOut,
    NoneBlockedThenAnUnreadableTable,
    NoneBlockedThenATableOfItsOwnKind,
    DecliningTrustAsItEnds,
    NothingListed,
}

struct ListingCertificates(Listing);

static LEAVING_THE_SCAN_BUDGET: ListingCertificates =
    ListingCertificates(Listing::LeavingTheScanBudget);
static SPENDING_THE_SCAN_BUDGET: ListingCertificates =
    ListingCertificates(Listing::SpendingTheScanBudget);
static BLOCKED_THEN_CONTENT: ListingCertificates = ListingCertificates(Listing::BlockedThenContent);
static NONE_BLOCKED_THEN_CONTENT_AFTER_TRUSTS_WORK_RAN_OUT: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenContentAfterTrustsWorkRanOut);
static NONE_BLOCKED_THEN_AN_UNREADABLE_TABLE: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenAnUnreadableTable);
static NONE_BLOCKED_THEN_A_TABLE_OF_ITS_OWN_KIND: ListingCertificates =
    ListingCertificates(Listing::NoneBlockedThenATableOfItsOwnKind);
static DECLINING_TRUST_AS_IT_ENDS: ListingCertificates =
    ListingCertificates(Listing::DecliningTrustAsItEnds);

const ONLY_LEAVING_THE_SCAN_BUDGET: &[&dyn FormatModule] = &[&LEAVING_THE_SCAN_BUDGET];
const ONLY_SPENDING_THE_SCAN_BUDGET: &[&dyn FormatModule] = &[&SPENDING_THE_SCAN_BUDGET];
const ONLY_BLOCKED_THEN_CONTENT: &[&dyn FormatModule] = &[&BLOCKED_THEN_CONTENT];
const ONLY_NONE_BLOCKED_THEN_CONTENT_AFTER_TRUSTS_WORK_RAN_OUT: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_CONTENT_AFTER_TRUSTS_WORK_RAN_OUT];
const ONLY_NONE_BLOCKED_THEN_AN_UNREADABLE_TABLE: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_AN_UNREADABLE_TABLE];
const ONLY_NONE_BLOCKED_THEN_A_TABLE_OF_ITS_OWN_KIND: &[&dyn FormatModule] =
    &[&NONE_BLOCKED_THEN_A_TABLE_OF_ITS_OWN_KIND];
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

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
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

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(LISTING_CERTIFICATES)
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

const LISTING_CERTIFICATES: FeatureSwitch = FeatureSwitch {
    feature: EngineFeature::ExecutableCertificates,
    left_unopened_when_off: nothing_left_unopened,
};

#[derive(Clone, Copy)]
enum Judged {
    TrustedWithACleanTable,
    TrustedWithAnUnreadableTable,
    TrustedWithATableOfItsOwnKind,
    TrustedAsTrustsWorkRunsOut,
    NotTrusted,
}

struct Judging(Judged);

impl<'o> TrustJudgement<'o> for Judging {
    fn judged(self: Box<Self>, context: &mut ModuleContext) -> Result<TrustJudged<'o>, StoreFault> {
        let (bytes, kind): (PartBytes<'o>, _) = match self.0 {
            Judged::NotTrusted => return Ok(TrustJudged::NotTrusted),
            Judged::TrustedWithACleanTable => (PartBytes::Produced(CLEAN_TABLE.to_vec()), None),
            Judged::TrustedAsTrustsWorkRunsOut => {
                context.work().charge(u64::MAX);
                (PartBytes::Produced(CLEAN_TABLE.to_vec()), None)
            }
            Judged::TrustedWithAnUnreadableTable => {
                (PartBytes::Regenerable(Box::new(UnreadableTable)), None)
            }
            Judged::TrustedWithATableOfItsOwnKind => {
                (PartBytes::Produced(CLEAN_TABLE.to_vec()), Some(TABLE_KIND))
            }
        };
        Ok(TrustJudged::Trusted {
            certificate_table: Part {
                bytes,
                role: PartRole::Child {
                    kind,
                    found_by: FoundBy::TheReference,
                },
            },
        })
    }
}

fn every_one_read<'o>(judged: Judged) -> ModuleOutput<'o> {
    ModuleOutput::EveryEmbeddedCertificateRead {
        trust_judgement: Some(Box::new(Judging(judged))),
    }
}

fn detected_child<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Produced(DETECTED_BODY.to_vec()),
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    })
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
            (Listing::BlockedThenContent, 2) | (Listing::LeavingTheScanBudget, 1) => {
                Some(every_one_read(Judged::TrustedWithACleanTable))
            }
            (Listing::NoneBlockedThenContentAfterTrustsWorkRanOut, 1) => {
                Some(every_one_read(Judged::TrustedAsTrustsWorkRunsOut))
            }
            (Listing::NoneBlockedThenAnUnreadableTable, 1) => {
                Some(every_one_read(Judged::TrustedWithAnUnreadableTable))
            }
            (Listing::NoneBlockedThenATableOfItsOwnKind, 1) => {
                Some(every_one_read(Judged::TrustedWithATableOfItsOwnKind))
            }
            (Listing::BlockedThenContent, 3)
            | (Listing::NoneBlockedThenContentAfterTrustsWorkRanOut, 2) => Some(detected_child()),
            (Listing::DecliningTrustAsItEnds, 1) => {
                context.trust_declined_for(Limit::SignatureTrustMemory);
                Some(every_one_read(Judged::TrustedWithACleanTable))
            }
            (Listing::SpendingTheScanBudget, 1) => {
                context.work().charge(u64::MAX);
                context.reached_silently(Limit::ScanTime);
                Some(every_one_read(Judged::TrustedWithACleanTable))
            }
            _ => None,
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum OrdinaryOutcome {
    DetectedChild,
    Fact,
    Limit,
    Damage,
    InputError,
    LimitBesideAnInputError,
}

#[derive(Clone, Copy, Debug)]
enum Pulled {
    WhileOpening,
    BeforeTheListingEnds,
    OnceTheListingEnded,
}

struct ListingBeside {
    outcome: OrdinaryOutcome,
    pulled: Pulled,
}

impl FormatModule for ListingBeside {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(LISTING_CERTIFICATES)
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let handed_first = match self.pulled {
            Pulled::WhileOpening => ordinary_outcome(self.outcome, context)?,
            Pulled::BeforeTheListingEnds | Pulled::OnceTheListingEnded => None,
        };
        Ok(Box::new(OutcomeBesideTheListing {
            outcome: self.outcome,
            pulled: self.pulled,
            handed_first,
            given: 0,
        }))
    }
}

struct OutcomeBesideTheListing<'o> {
    outcome: OrdinaryOutcome,
    pulled: Pulled,
    handed_first: Option<ModuleOutput<'o>>,
    given: u8,
}

impl<'o> PartSource<'o> for OutcomeBesideTheListing<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(output) = self.handed_first.take() {
            return Ok(Some(output));
        }
        self.given = self.given.saturating_add(1);
        match (self.pulled, self.given) {
            (Pulled::BeforeTheListingEnds, 1) | (Pulled::OnceTheListingEnded, 2) => {
                ordinary_outcome(self.outcome, context)
            }
            (Pulled::BeforeTheListingEnds, 2)
            | (Pulled::OnceTheListingEnded | Pulled::WhileOpening, 1) => {
                Ok(Some(every_one_read(Judged::NotTrusted)))
            }
            _ => Ok(None),
        }
    }
}

fn ordinary_outcome<'o>(
    outcome: OrdinaryOutcome,
    context: &mut ModuleContext,
) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
    match outcome {
        OrdinaryOutcome::DetectedChild => Ok(Some(detected_child())),
        OrdinaryOutcome::Fact => Ok(Some(ModuleOutput::Fact(Fact::BrokenStructure {
            at: DAMAGED_AT,
        }))),
        OrdinaryOutcome::Limit => {
            context.reached(Limit::LargestVbaModule);
            Ok(None)
        }
        OrdinaryOutcome::Damage => Err(ModuleError::Damaged { at: DAMAGED_AT }),
        OrdinaryOutcome::InputError => Err(ModuleError::Input(unreadable())),
        OrdinaryOutcome::LimitBesideAnInputError => {
            context.reached(Limit::LargestVbaModule);
            Err(ModuleError::Input(unreadable()))
        }
    }
}

fn unreadable() -> InputError {
    InputError::Unreadable {
        offset: 0,
        reason: io::Error::other("the object cannot be read"),
    }
}

struct UnreadableTable;

impl Regenerable for UnreadableTable {
    fn release_reading_state(&self) {}

    fn most_reading_state_bytes(&self) -> u64 {
        0
    }
}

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
fn a_child_handed_on_after_trusts_work_ran_out_is_scanned_as_with_trust_off() {
    for matching in [Matching::FirstMatch, Matching::EveryMatch] {
        let trust_off = scanned(
            ONLY_NONE_BLOCKED_THEN_CONTENT_AFTER_TRUSTS_WORK_RAN_OUT,
            CertificateTrust::Never,
            matching,
        );
        let trust_on = scanned(
            ONLY_NONE_BLOCKED_THEN_CONTENT_AFTER_TRUSTS_WORK_RAN_OUT,
            CertificateTrust::ByTrustingRules,
            matching,
        );

        assert_eq!(reported_names(&trust_off), vec![DETECTION], "{matching:?}");
        assert_eq!(seen(&trust_on), seen(&trust_off), "{matching:?}");
        assert_ne!(trust_on.verdict, Verdict::Trusted);
    }
}

#[test]
fn every_ordinary_outcome_of_a_pull_is_reported_alike_whether_trust_is_on_or_off() {
    let outcomes = [
        OrdinaryOutcome::DetectedChild,
        OrdinaryOutcome::Fact,
        OrdinaryOutcome::Limit,
        OrdinaryOutcome::Damage,
        OrdinaryOutcome::InputError,
        OrdinaryOutcome::LimitBesideAnInputError,
    ];
    for outcome in outcomes {
        for pulled in [
            Pulled::WhileOpening,
            Pulled::BeforeTheListingEnds,
            Pulled::OnceTheListingEnded,
        ] {
            let module: &'static dyn FormatModule =
                Box::leak(Box::new(ListingBeside { outcome, pulled }));
            let modules: &'static [&'static dyn FormatModule] =
                Box::leak(vec![module].into_boxed_slice());
            for blocking_rule in [BlockingRule::InTheImage, BlockingRule::NoneInTheImage] {
                for matching in [Matching::FirstMatch, Matching::EveryMatch] {
                    for alert_on_limits in [false, true] {
                        let scanned_with_trust = |certificate_trust| {
                            scanned_watched(
                                modules,
                                certificate_trust,
                                matching,
                                blocking_rule,
                                alert_on_limits,
                            )
                        };
                        let trust_off = scanned_with_trust(CertificateTrust::Never);
                        let trust_on = scanned_with_trust(CertificateTrust::ByTrustingRules);

                        assert_eq!(
                            trust_on, trust_off,
                            "{outcome:?} {pulled:?}, {blocking_rule:?}, {matching:?}, alert on limits {alert_on_limits}"
                        );
                        match blocking_rule {
                            BlockingRule::InTheImage => assert_outcome_seen(outcome, &trust_off),
                            BlockingRule::NoneInTheImage => assert!(
                                trust_on.reported.contains(&LATER_DETECTION.to_owned())
                                    && trust_on.completion == "Complete",
                                "{outcome:?} {pulled:?}: listed only for trust, ordinary matching finishes: {trust_on:?}"
                            ),
                        }
                    }
                }
            }
        }
    }
}

fn assert_outcome_seen(outcome: OrdinaryOutcome, seen: &Seen) {
    let seen_as_expected = match outcome {
        OrdinaryOutcome::DetectedChild => seen.reported.contains(&DETECTION.to_owned()),
        OrdinaryOutcome::Fact | OrdinaryOutcome::Damage => {
            seen.facts
                .contains(&Fact::BrokenStructure { at: DAMAGED_AT })
                && seen
                    .sightings
                    .contains(&Sight::Fact(Fact::BrokenStructure { at: DAMAGED_AT }))
        }
        OrdinaryOutcome::Limit => seen.limits.contains(&Limit::LargestVbaModule),
        OrdinaryOutcome::InputError | OrdinaryOutcome::LimitBesideAnInputError => {
            seen.completion.starts_with("Incomplete(Input(Unreadable")
        }
    };
    assert!(seen_as_expected, "{outcome:?}: {seen:?}");
}

#[derive(Debug, PartialEq)]
struct Seen {
    verdict: Verdict,
    reported: Vec<String>,
    completion: String,
    limits: Vec<Limit>,
    facts: Vec<Fact>,
    not_scanned: String,
    sightings: Vec<Sight>,
}

fn seen(report: &ScanReport) -> Seen {
    seen_with_sightings(report, Vec::new())
}

fn seen_with_sightings(report: &ScanReport, sightings: Vec<Sight>) -> Seen {
    Seen {
        verdict: report.verdict,
        reported: reported_names(report)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        completion: format!("{:?}", report.completion),
        limits: report
            .limits
            .iter()
            .filter(|event| !event.declined_trust_only)
            .map(|event| event.limit)
            .collect(),
        facts: report.facts.iter().map(|fact| fact.fact).collect(),
        not_scanned: format!("{:?}", report.not_scanned),
        sightings,
    }
}

#[derive(Default)]
struct Sightings(Vec<Sight>);

impl ObjectObserver for Sightings {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        if !matches!(sighting.sight, Sight::TrustTested(_)) {
            self.0.push(sighting.sight);
        }
    }
}

fn scanned_watched(
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    matching: Matching,
    blocking_rule: BlockingRule,
    alert_on_limits: bool,
) -> Seen {
    let image = image_built(blocking_rule).finish().unwrap();
    let image = Image::open(&image).unwrap();
    let file = ContainerWriter::new().end().raw(LATER_BODY).finish();
    let mut settings = ScanSettings {
        matching,
        certificate_trust,
        alert_on_limits,
        facts: Facts::Gathered,
        ..ScanSettings::default()
    };
    settings.limits.most_files = None;
    let mut sightings = Sightings::default();
    let report = scan_with_modules(
        &image,
        &file.as_slice(),
        &settings,
        FormatModules::new(modules),
        &mut sightings,
    );
    seen_with_sightings(&report, sightings.0)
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

const OUTPUT_ALLOWANCE: u64 = 8;

#[derive(Clone, Copy, Debug)]
enum SlotOfTheEnd {
    TheLastAllowed,
    OneBeyondTheAllowance,
}

struct ListingToTheAllowance(SlotOfTheEnd);

static ENDING_IN_THE_LAST_ALLOWED_SLOT: ListingToTheAllowance =
    ListingToTheAllowance(SlotOfTheEnd::TheLastAllowed);
static ENDING_ONE_BEYOND_THE_ALLOWANCE: ListingToTheAllowance =
    ListingToTheAllowance(SlotOfTheEnd::OneBeyondTheAllowance);

impl FormatModule for ListingToTheAllowance {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(LISTING_CERTIFICATES)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let slots = OUTPUT_ALLOWANCE.saturating_add(object.length());
        let certificates_left = match self.0 {
            SlotOfTheEnd::TheLastAllowed => slots.saturating_sub(1),
            SlotOfTheEnd::OneBeyondTheAllowance => slots,
        };
        Ok(Box::new(CertificatesThenTheEnd {
            certificates_left,
            ended: false,
        }))
    }
}

struct CertificatesThenTheEnd {
    certificates_left: u64,
    ended: bool,
}

impl<'o> PartSource<'o> for CertificatesThenTheEnd {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.certificates_left > 0 {
            self.certificates_left = self.certificates_left.saturating_sub(1);
            return Ok(Some(ModuleOutput::EmbeddedCertificate(
                EmbeddedCertificate {
                    subject: [1; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
                    serial: [1; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
                    modulus: vec![1; 128],
                },
            )));
        }
        if self.ended {
            return Ok(None);
        }
        self.ended = true;
        Ok(Some(every_one_read(Judged::TrustedWithACleanTable)))
    }
}

fn scanned_for_trust_alone_with_an_output_allowance(
    module: &'static ListingToTheAllowance,
) -> ScanReport {
    let image = image_built(BlockingRule::NoneInTheImage).finish().unwrap();
    let image = Image::open(&image).unwrap();
    let file = ContainerWriter::new().end().finish();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust: CertificateTrust::ByTrustingRules,
        ..ScanSettings::default()
    };
    settings.limits.most_files = None;
    settings.limits.most_uncounted_module_outputs = OUTPUT_ALLOWANCE;
    let module: &'static dyn FormatModule = module;
    let modules: &'static [&'static dyn FormatModule] = Box::leak(Box::new([module]));
    scan_with_modules(
        &image,
        &file.as_slice(),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

#[test]
fn a_listing_for_trust_alone_that_ends_in_its_last_allowed_output_is_judged() {
    let report = scanned_for_trust_alone_with_an_output_allowance(&ENDING_IN_THE_LAST_ALLOWED_SLOT);

    assert_eq!(report.verdict, Verdict::Trusted, "{:?}", report.completion);
}

#[test]
fn a_listing_for_trust_alone_that_ends_beyond_its_output_allowance_declines_trust() {
    let report = scanned_for_trust_alone_with_an_output_allowance(&ENDING_ONE_BEYOND_THE_ALLOWANCE);

    assert_ne!(report.verdict, Verdict::Trusted);
    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}",
        report.completion
    );
}

struct ListingJudgedByACountedJudgement {
    declining_trust_as_it_ends: bool,
    judgements: &'static AtomicU64,
}

static JUDGEMENTS_AFTER_A_REFUSAL: AtomicU64 = AtomicU64::new(0);
static JUDGEMENTS_WITHOUT_A_REFUSAL: AtomicU64 = AtomicU64::new(0);
static DECLINING_TRUST_BESIDE_A_COUNTED_JUDGEMENT: ListingJudgedByACountedJudgement =
    ListingJudgedByACountedJudgement {
        declining_trust_as_it_ends: true,
        judgements: &JUDGEMENTS_AFTER_A_REFUSAL,
    };
static ENDING_WITH_A_COUNTED_JUDGEMENT: ListingJudgedByACountedJudgement =
    ListingJudgedByACountedJudgement {
        declining_trust_as_it_ends: false,
        judgements: &JUDGEMENTS_WITHOUT_A_REFUSAL,
    };

impl FormatModule for ListingJudgedByACountedJudgement {
    fn kinds(&self) -> &[ObjectKind] {
        &[TEST_CONTAINER]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(LISTING_CERTIFICATES)
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(EndHandingACountedJudgement {
            declining_trust_as_it_ends: self.declining_trust_as_it_ends,
            judgements: Some(self.judgements),
        }))
    }
}

struct EndHandingACountedJudgement {
    declining_trust_as_it_ends: bool,
    judgements: Option<&'static AtomicU64>,
}

impl<'o> PartSource<'o> for EndHandingACountedJudgement {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(judgements) = self.judgements.take() else {
            return Ok(None);
        };
        if self.declining_trust_as_it_ends {
            context.trust_declined_for(Limit::SignatureTrustMemory);
        }
        Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead {
            trust_judgement: Some(Box::new(CountedJudging(judgements))),
        }))
    }
}

struct CountedJudging(&'static AtomicU64);

impl<'o> TrustJudgement<'o> for CountedJudging {
    fn judged(self: Box<Self>, context: &mut ModuleContext) -> Result<TrustJudged<'o>, StoreFault> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::new(Judging(Judged::TrustedWithACleanTable)).judged(context)
    }
}

fn judgements_while_scanned(
    module: &'static ListingJudgedByACountedJudgement,
    blocking_rule: BlockingRule,
) -> (ScanReport, u64) {
    let listing: &'static dyn FormatModule = module;
    let modules: &'static [&'static dyn FormatModule] = Box::leak(Box::new([listing]));
    let before = module.judgements.load(Ordering::Relaxed);
    let report = scanned_with(
        modules,
        CertificateTrust::ByTrustingRules,
        Matching::EveryMatch,
        blocking_rule,
    );
    let judgements = module
        .judgements
        .load(Ordering::Relaxed)
        .saturating_sub(before);
    (report, judgements)
}

#[test]
fn a_listing_that_declines_trust_as_it_ends_has_its_judgement_never_called() {
    for blocking_rule in [BlockingRule::InTheImage, BlockingRule::NoneInTheImage] {
        let (report, judgements) =
            judgements_while_scanned(&DECLINING_TRUST_BESIDE_A_COUNTED_JUDGEMENT, blocking_rule);

        assert_eq!(judgements, 0, "{blocking_rule:?}");
        assert_ne!(report.verdict, Verdict::Trusted, "{blocking_rule:?}");
    }
}

#[test]
fn a_listing_that_ends_without_a_refusal_has_its_judgement_called() {
    for blocking_rule in [BlockingRule::InTheImage, BlockingRule::NoneInTheImage] {
        let (report, judgements) =
            judgements_while_scanned(&ENDING_WITH_A_COUNTED_JUDGEMENT, blocking_rule);

        assert_eq!(judgements, 1, "{blocking_rule:?}");
        assert_eq!(report.verdict, Verdict::Trusted, "{blocking_rule:?}");
    }
}
