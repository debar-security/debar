#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object,
    PartSource, Stage,
};
use debar_image::{Image, ObjectKind};
use debar_platform::input::InputError;
use debar_scan::{
    CertificateTrust, Completion, FormatModules, Matching, ObjectBytes, ScanReport, ScanSettings,
    Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER, add_body,
    signed_test_container_image_builder,
};

const DETECTED_BODY: &[u8] = b"DETECTEDBEFORETHESIGNATURE";
const DETECTION: &str = "Test.BeforeTheSignature";
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";

const LISTING_CERTIFICATES: &[&dyn FormatModule] = &[&SIGNED_TEST_CONTAINER_MODULE];
const SPENDING_THE_BUDGET_THEN_LISTING_CERTIFICATES: &[&dyn FormatModule] =
    &[&SPENDING_THE_SCAN_BUDGET, &SIGNED_TEST_CONTAINER_MODULE];

struct SpendingTheScanBudget;

static SPENDING_THE_SCAN_BUDGET: SpendingTheScanBudget = SpendingTheScanBudget;

struct SpentOnce {
    spent: bool,
}

impl FormatModule for SpendingTheScanBudget {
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

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(SpentOnce { spent: false }))
    }
}

impl<'o> PartSource<'o> for SpentOnce {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if !self.spent {
            self.spent = true;
            context.work().charge(u64::MAX);
            context.reached_silently(Limit::ScanTime);
        }
        Ok(None)
    }
}

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

fn signed_with_a_clean_table() -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00binary part ".to_vec();
    part.extend_from_slice(DETECTED_BODY);
    ContainerWriter::new()
        .stored(&part)
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish()
}

fn scanned(
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust,
        ..ScanSettings::default()
    };
    settings.limits.most_files = None;
    scan_with_modules(
        &image,
        &Held(&signed_with_a_clean_table()),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

#[test]
fn a_clean_table_trusts_the_executable_while_the_scan_budget_lasts() {
    let report = scanned(LISTING_CERTIFICATES, CertificateTrust::ByTrustingRules);

    assert_eq!(report.verdict, Verdict::Trusted);
    assert!(matches!(report.completion, Completion::Complete));
}

#[test]
fn once_the_scan_budget_is_spent_trust_is_not_judged_and_the_scan_ends_as_with_trust_off() {
    let trusting = scanned(
        SPENDING_THE_BUDGET_THEN_LISTING_CERTIFICATES,
        CertificateTrust::ByTrustingRules,
    );
    let not_trusting = scanned(
        SPENDING_THE_BUDGET_THEN_LISTING_CERTIFICATES,
        CertificateTrust::Never,
    );

    assert_ne!(trusting.verdict, Verdict::Trusted);
    assert!(matches!(trusting.completion, Completion::LimitReached));
    assert_eq!(trusting.verdict, not_trusting.verdict);
    assert_eq!(
        format!("{:?}", trusting.completion),
        format!("{:?}", not_trusting.completion)
    );
    let names = |report: &ScanReport| {
        report
            .reported
            .iter()
            .map(|reported| reported.name.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&trusting), names(&not_trusting));
}
