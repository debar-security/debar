#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FeatureSwitch, FormatModule, Limit, ModuleContext, ModuleError,
    ModuleOutput, Object, PartSource, Stage, StoreError, StoreFault, nothing_left_unopened,
};
use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust as RuleTrust,
    EngineFeature, Image, Indicator, ObjectKind,
};
use debar_scan::{
    CertificateTrust, Completion, FormatModules, ScanFailure, ScanReport, ScanSettings, Unobserved,
    Verdict, scan_with_modules,
};
use test_container::{ContainerWriter, TEST_CONTAINER, signed_test_container_image_builder};

#[derive(Clone, Copy, Debug)]
enum Listing {
    FaultedWithAnAlertingRefusalWhenOpened,
    FaultedWithAnAlertingRefusalWhenListed,
    DecliningTrustForTheSpillSpace,
    AdmittingOnceTrustsWorkIsSpent,
    RefusedThenDecliningTrust,
    DecliningTrustThenRefused,
}

thread_local! {
    static ADMITTED_ONCE_SPENT: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

struct ListingCertificates(Listing);

static FAULTED_WHEN_OPENED: ListingCertificates =
    ListingCertificates(Listing::FaultedWithAnAlertingRefusalWhenOpened);
static FAULTED_WHEN_LISTED: ListingCertificates =
    ListingCertificates(Listing::FaultedWithAnAlertingRefusalWhenListed);
static DECLINING_TRUST: ListingCertificates =
    ListingCertificates(Listing::DecliningTrustForTheSpillSpace);

const ONLY_FAULTED_WHEN_OPENED: &[&dyn FormatModule] = &[&FAULTED_WHEN_OPENED];
const ONLY_FAULTED_WHEN_LISTED: &[&dyn FormatModule] = &[&FAULTED_WHEN_LISTED];
const ONLY_DECLINING_TRUST: &[&dyn FormatModule] = &[&DECLINING_TRUST];
static ADMITTING_ONCE_SPENT: ListingCertificates =
    ListingCertificates(Listing::AdmittingOnceTrustsWorkIsSpent);
const ONLY_ADMITTING_ONCE_SPENT: &[&dyn FormatModule] = &[&ADMITTING_ONCE_SPENT];
static REFUSED_THEN_DECLINING: ListingCertificates =
    ListingCertificates(Listing::RefusedThenDecliningTrust);
static DECLINING_THEN_REFUSED: ListingCertificates =
    ListingCertificates(Listing::DecliningTrustThenRefused);
const ONLY_REFUSED_THEN_DECLINING: &[&dyn FormatModule] = &[&REFUSED_THEN_DECLINING];
const ONLY_DECLINING_THEN_REFUSED: &[&dyn FormatModule] = &[&DECLINING_THEN_REFUSED];

fn a_store_defect() -> ModuleError {
    ModuleError::Store(StoreError::Fault(StoreFault::ProducedWhileProducing))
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
        Some(FeatureSwitch {
            feature: EngineFeature::ExecutableCertificates,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        if let Listing::FaultedWithAnAlertingRefusalWhenOpened = self.0 {
            context.reached(Limit::LargestScan);
            return Err(a_store_defect());
        }
        Ok(Box::new(Outputs(self.0)))
    }
}

struct Outputs(Listing);

impl<'o> PartSource<'o> for Outputs {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match self.0 {
            Listing::FaultedWithAnAlertingRefusalWhenOpened => Ok(None),
            Listing::FaultedWithAnAlertingRefusalWhenListed => {
                context.reached(Limit::LargestScan);
                Err(a_store_defect())
            }
            Listing::DecliningTrustForTheSpillSpace => {
                context.trust_declined_for(Limit::SpillSpace);
                Ok(None)
            }
            Listing::RefusedThenDecliningTrust => {
                context.reached(Limit::LargestScan);
                context.trust_declined_for(Limit::SignatureTrustMemory);
                Ok(None)
            }
            Listing::DecliningTrustThenRefused => {
                context.trust_declined_for(Limit::SignatureTrustMemory);
                context.reached(Limit::LargestScan);
                Ok(None)
            }
            Listing::AdmittingOnceTrustsWorkIsSpent => {
                let charged_to_trust = context.signature_trust().is_some();
                context.work().charge(u64::MAX);
                let admitted = context.admit(1024).is_ok();
                if charged_to_trust {
                    ADMITTED_ONCE_SPENT.with(|seen| seen.set(Some(admitted)));
                }
                Ok(None)
            }
        }
    }
}

fn scanned(modules: &'static [&'static dyn FormatModule], blocking_rule: bool) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    if blocking_rule {
        builder.add_certificate_rule(CertificateRule {
            reported_name: "Test.Block".to_owned(),
            indicator: Indicator::Strong,
            trust: RuleTrust::Blocked,
            subject: [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
            serial: [9; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
            compares_serial: false,
            modulus: vec![0xc7; 128],
            exponent: 65537,
            code_signing: true,
            time_stamping: true,
            certificate_signing: true,
            not_before: 0,
        });
    }
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    scan_with_modules(
        &image,
        &ContainerWriter::new().end().finish().as_slice(),
        &ScanSettings {
            certificate_trust: CertificateTrust::ByTrustingRules,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

#[test]
fn a_store_fault_a_module_returns_beside_an_alerting_refusal_fails_the_scan() {
    for modules in [ONLY_FAULTED_WHEN_OPENED, ONLY_FAULTED_WHEN_LISTED] {
        for blocking_rule in [false, true] {
            let report = scanned(modules, blocking_rule);

            assert!(
                matches!(
                    report.completion,
                    Completion::Incomplete(ScanFailure::Store(StoreFault::ProducedWhileProducing))
                ),
                "blocking rule {blocking_rule}: {:?}",
                report.completion
            );
        }
    }
}

#[test]
fn trust_declined_for_the_spill_space_is_named_and_leaves_the_scan_complete() {
    for blocking_rule in [false, true] {
        let report = scanned(ONLY_DECLINING_TRUST, blocking_rule);

        assert!(
            matches!(report.completion, Completion::Complete),
            "blocking rule {blocking_rule}: {:?}",
            report.completion
        );
        assert_eq!(report.verdict, Verdict::NothingFound);
        assert!(
            report
                .limits
                .iter()
                .any(|event| event.limit == Limit::SpillSpace && event.declined_trust_only),
            "blocking rule {blocking_rule}: {:?}",
            report.limits
        );
    }
}

#[test]
fn a_module_on_trusts_meter_is_admitted_nothing_once_that_meter_is_spent() {
    ADMITTED_ONCE_SPENT.with(|seen| seen.set(None));

    let report = scanned(ONLY_ADMITTING_ONCE_SPENT, false);

    assert_eq!(
        ADMITTED_ONCE_SPENT.with(std::cell::Cell::get),
        Some(false),
        "{:?}",
        report.completion
    );
    assert_ne!(report.verdict, Verdict::Trusted);
}

#[test]
fn trust_declined_beside_an_alerting_refusal_is_named_whichever_comes_first() {
    for modules in [ONLY_REFUSED_THEN_DECLINING, ONLY_DECLINING_THEN_REFUSED] {
        let report = scanned(modules, false);

        assert!(
            report.limits.iter().any(|event| {
                event.limit == Limit::SignatureTrustMemory && event.declined_trust_only
            }),
            "{:?}",
            report.limits
        );
        assert!(
            matches!(report.completion, Completion::Complete),
            "{:?}",
            report.completion
        );
        assert_ne!(report.verdict, Verdict::Trusted);
    }
}
