#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, Fact, FeatureSwitch, FormatModule, ModuleContext, ModuleError, ModuleOutput,
    Object, PartSource, Stage, nothing_left_unopened,
};
use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust as RuleTrust,
    EngineFeature, Image, Indicator, ObjectKind,
};
use debar_scan::{
    CertificateTrust, Facts, FinishedObject, FormatModules, ObjectObserver, ScanReport,
    ScanSettings, Sight, Sighting, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER,
    signed_test_container_image_builder,
};

const ONLY_THE_SIGNED_CONTAINER: &[&dyn FormatModule] = &[&SIGNED_TEST_CONTAINER_MODULE];
const AN_UNKNOWN_RECORD: &[u8] = b"?";

struct ReportingDamageWhileListing;

static REPORTING_DAMAGE_WHILE_LISTING: ReportingDamageWhileListing = ReportingDamageWhileListing;

const ONLY_REPORTING_DAMAGE_WHILE_LISTING: &[&dyn FormatModule] =
    &[&REPORTING_DAMAGE_WHILE_LISTING];

impl FormatModule for ReportingDamageWhileListing {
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
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DamageReported(false)))
    }
}

struct DamageReported(bool);

impl<'o> PartSource<'o> for DamageReported {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.0 {
            return Ok(None);
        }
        self.0 = true;
        Ok(Some(ModuleOutput::Fact(Fact::BrokenStructure { at: 0 })))
    }
}

struct DamagedWhenOpened;

static DAMAGED_WHEN_OPENED: DamagedWhenOpened = DamagedWhenOpened;

const ONLY_DAMAGED_WHEN_OPENED: &[&dyn FormatModule] = &[&DAMAGED_WHEN_OPENED];

impl FormatModule for DamagedWhenOpened {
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
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Err(ModuleError::Damaged { at: 0 })
    }
}

fn scanned_seen(
    blocking_rule: bool,
    certificate_trust: CertificateTrust,
    observer: &mut DamageSighted,
) -> ScanReport {
    let damaged = ContainerWriter::new()
        .raw(AN_UNKNOWN_RECORD)
        .end()
        .raw(&[0u8; 64])
        .finish();
    scanned_file_seen(&damaged, blocking_rule, certificate_trust, observer)
}

#[derive(Default)]
struct DamageSighted {
    times: usize,
}

impl ObjectObserver for DamageSighted {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        if matches!(sighting.sight, Sight::Fact(Fact::BrokenStructure { .. })) {
            self.times = self.times.saturating_add(1);
        }
    }
}

fn scanned_file(
    file: &[u8],
    blocking_rule: bool,
    certificate_trust: CertificateTrust,
) -> ScanReport {
    scanned_file_seen(
        file,
        blocking_rule,
        certificate_trust,
        &mut DamageSighted::default(),
    )
}

fn scanned_file_seen(
    file: &[u8],
    blocking_rule: bool,
    certificate_trust: CertificateTrust,
    observer: &mut DamageSighted,
) -> ScanReport {
    scanned_by(
        ONLY_THE_SIGNED_CONTAINER,
        file,
        blocking_rule,
        certificate_trust,
        observer,
    )
}

fn scanned_by(
    modules: &'static [&'static dyn FormatModule],
    file: &[u8],
    blocking_rule: bool,
    certificate_trust: CertificateTrust,
    observer: &mut DamageSighted,
) -> ScanReport {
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
        &file,
        &ScanSettings {
            certificate_trust,
            facts: Facts::Gathered,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        observer,
    )
}

fn broken_structure_recorded(report: &ScanReport) -> bool {
    report
        .facts
        .iter()
        .any(|recorded| matches!(recorded.fact, Fact::BrokenStructure { .. }))
}

#[test]
fn damage_met_listing_certificates_is_recorded_only_when_listed_for_blocking() {
    for (blocking_rule, certificate_trust, recorded, case) in [
        (
            false,
            CertificateTrust::ByTrustingRules,
            false,
            "trusting rules alone, listed only for trust",
        ),
        (
            false,
            CertificateTrust::Never,
            false,
            "trusting rules alone with trust off, under which nothing is listed",
        ),
        (
            true,
            CertificateTrust::ByTrustingRules,
            true,
            "a blocking rule beside the trusting one, trust on",
        ),
        (
            true,
            CertificateTrust::Never,
            true,
            "a blocking rule beside the trusting one, trust off",
        ),
    ] {
        let mut sighted = DamageSighted::default();
        let report = scanned_seen(blocking_rule, certificate_trust, &mut sighted);

        assert_eq!(
            broken_structure_recorded(&report),
            recorded,
            "damage met listing certificates with {case}"
        );
        assert_eq!(
            sighted.times,
            usize::from(recorded),
            "damage met listing certificates with {case} is sighted once"
        );
    }
}

fn signed_with_the_table(table: &[u8]) -> Vec<u8> {
    ContainerWriter::new()
        .stored(b"\x00\x00\x00\x00an ordinary part")
        .trusted_by_its_signature(table)
        .end()
        .finish()
}

#[test]
fn damage_met_listing_a_certificate_table_examined_for_trust_is_never_recorded() {
    let damaged_table = ContainerWriter::new()
        .raw(AN_UNKNOWN_RECORD)
        .end()
        .raw(&[0u8; 64])
        .finish();
    let clean_table = ContainerWriter::new().end().raw(&[0u8; 64]).finish();

    let clean = scanned_file(
        &signed_with_the_table(&clean_table),
        true,
        CertificateTrust::ByTrustingRules,
    );
    assert_eq!(
        clean.verdict,
        Verdict::Trusted,
        "a clean table beside the same blocking rule earns trust"
    );
    let mut sighted = DamageSighted::default();
    let damaged = scanned_file_seen(
        &signed_with_the_table(&damaged_table),
        true,
        CertificateTrust::ByTrustingRules,
        &mut sighted,
    );
    assert_ne!(
        damaged.verdict,
        Verdict::Trusted,
        "the damaged table was examined, and its damage ended trust"
    );
    assert!(!broken_structure_recorded(&damaged));
    assert_eq!(
        sighted.times, 0,
        "damage in a table examined for trust is never sighted"
    );
    assert!(
        !broken_structure_recorded(&scanned_file(
            &signed_with_the_table(&damaged_table),
            true,
            CertificateTrust::Never
        )),
        "trust off: damage in a certificate table was recorded"
    );
}

#[test]
fn damage_met_opening_the_certificate_listing_is_recorded_once_when_listed_for_blocking() {
    let file = ContainerWriter::new().end().finish();
    for blocking_rule in [false, true] {
        let mut sighted = DamageSighted::default();
        let report = scanned_by(
            ONLY_DAMAGED_WHEN_OPENED,
            &file,
            blocking_rule,
            CertificateTrust::ByTrustingRules,
            &mut sighted,
        );

        assert_eq!(
            broken_structure_recorded(&report),
            blocking_rule,
            "blocking rule {blocking_rule}: damage met opening the listing is recorded only when listed for blocking"
        );
        assert_eq!(
            sighted.times,
            usize::from(blocking_rule),
            "blocking rule {blocking_rule}"
        );
    }
}

#[test]
fn damage_reported_as_a_fact_while_listing_certificates_is_recorded_once_when_listed_for_blocking()
{
    let file = ContainerWriter::new().end().finish();
    for blocking_rule in [false, true] {
        let mut sighted = DamageSighted::default();
        let report = scanned_by(
            ONLY_REPORTING_DAMAGE_WHILE_LISTING,
            &file,
            blocking_rule,
            CertificateTrust::ByTrustingRules,
            &mut sighted,
        );

        assert_eq!(
            broken_structure_recorded(&report),
            blocking_rule,
            "blocking rule {blocking_rule}: damage reported while listing is recorded only when listed for blocking"
        );
        assert_eq!(
            sighted.times,
            usize::from(blocking_rule),
            "blocking rule {blocking_rule}"
        );
    }
}
