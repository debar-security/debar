#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AfterTheEntry, ContainerEntry, Fact, FeatureSwitch, FormatModule, ModuleContext, ModuleError,
    ModuleOutput, Object, Part, PartBytes, PartRole, PartSource, Stage, Unsupported,
    nothing_left_unopened,
};
use debar_image::{EngineFeature, Image, ObjectKind};
use debar_matching::EmbeddedCertificate;
use debar_platform::input::InputError;
use debar_scan::{
    CertificateTrust, Completion, Facts, FormatModules, Matching, NotScannedRecords, ObjectBytes,
    ScanReport, ScanSettings, Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER_MODULE, add_body,
    signed_test_container_image_builder,
};

const REQUIREMENT: &str = "A Signature Is Trusted Only When The Executable's Certificate Table Was Read Whole And Found Clean";
const DETECTED_BODY: &[u8] = b"DETECTEDBEFORETHESIGNATURE";
const DETECTION: &str = "Test.BeforeTheSignature";
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";
const AN_UNKNOWN_RECORD: &[u8] = b"?";
const BEYOND_THE_TABLE: u64 = 1 << 20;
const MANY_CERTIFICATES_MARK: &[u8] = b"MANYCERTIFICATES";
const FEW_CERTIFICATES_MARK: &[u8] = b"FEWCERTIFICATES";
const CERTIFICATES_BEYOND_THE_OBJECTS_LENGTH: u64 = 10;

const LISTING_CERTIFICATES: &[&dyn FormatModule] =
    &[&TEST_CONTAINER_MODULE, &SIGNED_TEST_CONTAINER_MODULE];
const TABLE_LEFT_PARTLY_UNOPENED: &[u8] =
    b"\x00\x00\x00\x00a certificate table a switched-off module leaves partly unopened";
const LISTING_CERTIFICATES_BESIDE_A_SWITCHED_OFF_MODULE: &[&dyn FormatModule] = &[
    &TEST_CONTAINER_MODULE,
    &SIGNED_TEST_CONTAINER_MODULE,
    &LEAVING_THE_TABLE_PARTLY_UNOPENED,
];

const LISTING_CERTIFICATES_BESIDE_A_REFINEMENT_THAT_FINDS_DAMAGE: &[&dyn FormatModule] = &[
    &TEST_CONTAINER_MODULE,
    &SIGNED_TEST_CONTAINER_MODULE,
    &REFINING_THE_TABLE_FINDING_DAMAGE,
];
const LISTING_CERTIFICATES_BESIDE_A_REFINEMENT_THAT_FINDS_NONE: &[&dyn FormatModule] = &[
    &TEST_CONTAINER_MODULE,
    &SIGNED_TEST_CONTAINER_MODULE,
    &REFINING_THE_TABLE_FINDING_NONE,
];

const LISTING_CERTIFICATES_BESIDE_A_WALK_REPORTING_DAMAGE: &[&dyn FormatModule] = &[
    &TEST_CONTAINER_MODULE,
    &SIGNED_TEST_CONTAINER_MODULE,
    &REPORTING_DAMAGE_IN_THE_TABLE,
];

struct ReportingDamageInTheTable;

static REPORTING_DAMAGE_IN_THE_TABLE: ReportingDamageInTheTable = ReportingDamageInTheTable;

impl FormatModule for ReportingDamageInTheTable {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::BinaryData]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DamageWhenFactsAreWanted {
            in_the_table: is_the_clean_table(&object)?,
        }))
    }
}

struct DamageWhenFactsAreWanted {
    in_the_table: bool,
}

impl<'o> PartSource<'o> for DamageWhenFactsAreWanted {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.in_the_table) && context.facts_wanted() {
            return Ok(Some(ModuleOutput::Fact(Fact::BrokenStructure { at: 1 })));
        }
        Ok(None)
    }
}

struct RefiningTheTable {
    finds_damage: bool,
}

static REFINING_THE_TABLE_FINDING_DAMAGE: RefiningTheTable =
    RefiningTheTable { finds_damage: true };
static REFINING_THE_TABLE_FINDING_NONE: RefiningTheTable = RefiningTheTable {
    finds_damage: false,
};

impl FormatModule for RefiningTheTable {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::BinaryData]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(NothingInIt))
    }

    fn refined_kind(
        &self,
        object: &Object<'_>,
        _typed_as: ObjectKind,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        if self.finds_damage && is_the_clean_table(object)? {
            return Err(ModuleError::Damaged { at: 1 });
        }
        Ok(None)
    }
}

struct NothingInIt;

impl<'o> PartSource<'o> for NothingInIt {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

fn is_the_clean_table(object: &Object<'_>) -> Result<bool, ModuleError> {
    if usize::try_from(ObjectBytes::length(object)).ok() != Some(CLEAN_TABLE.len()) {
        return Ok(false);
    }
    let mut bytes = vec![0u8; CLEAN_TABLE.len()];
    object.read_at(0, &mut bytes).map_err(ModuleError::Input)?;
    Ok(bytes == CLEAN_TABLE)
}

struct LeavingTheTablePartlyUnopened;

static LEAVING_THE_TABLE_PARTLY_UNOPENED: LeavingTheTablePartlyUnopened =
    LeavingTheTablePartlyUnopened;

impl FormatModule for LeavingTheTablePartlyUnopened {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::BinaryData]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::UnpackUpx,
            left_unopened_when_off: the_table_left_partly_unopened,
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

fn the_table_left_partly_unopened(object: &Object<'_>) -> Result<Option<Unsupported>, InputError> {
    let length = ObjectBytes::length(object);
    if usize::try_from(length).ok() != Some(TABLE_LEFT_PARTLY_UNOPENED.len()) {
        return Ok(None);
    }
    let mut bytes = vec![0u8; TABLE_LEFT_PARTLY_UNOPENED.len()];
    object.read_at(0, &mut bytes)?;
    Ok((bytes == TABLE_LEFT_PARTLY_UNOPENED).then_some(Unsupported::UpxPackedImage))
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

struct ListingCertificatesByMark;

static LISTING_CERTIFICATES_BY_MARK: ListingCertificatesByMark = ListingCertificatesByMark;

const ONLY_LISTING_CERTIFICATES_BY_MARK: &[&dyn FormatModule] = &[&LISTING_CERTIFICATES_BY_MARK];

struct CertificatesThenTrust {
    left: u64,
    every_one_read: bool,
    trusted: bool,
}

impl FormatModule for ListingCertificatesByMark {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Text]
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
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let mut start = vec![0u8; MANY_CERTIFICATES_MARK.len()];
        let read = object.read_at(0, &mut start).is_ok();
        let length = object.length();
        let left = if read && start.starts_with(MANY_CERTIFICATES_MARK) {
            length.saturating_add(CERTIFICATES_BEYOND_THE_OBJECTS_LENGTH)
        } else {
            1
        };
        Ok(Box::new(CertificatesThenTrust {
            left,
            every_one_read: false,
            trusted: false,
        }))
    }
}

impl<'o> PartSource<'o> for CertificatesThenTrust {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if self.left > 0 {
            self.left = self.left.saturating_sub(1);
            let certificate = EmbeddedCertificate {
                subject: [2; 20],
                serial: [2; 20],
                modulus: vec![0xc5; 128],
            };
            return Ok(Some(ModuleOutput::EmbeddedCertificate(certificate)));
        }
        if !self.every_one_read {
            self.every_one_read = true;
            return Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead));
        }
        if !self.trusted {
            self.trusted = true;
            return Ok(Some(ModuleOutput::ObjectTrusted {
                certificate_table: Part {
                    bytes: PartBytes::Produced(CLEAN_TABLE.to_vec()),
                    role: PartRole::Child { kind: None },
                },
            }));
        }
        Ok(None)
    }
}

fn scanned(
    file: &[u8],
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    most_uncounted_module_outputs: Option<u64>,
) -> ScanReport {
    scanned_recording(
        file,
        modules,
        certificate_trust,
        most_uncounted_module_outputs,
        ScanSettings::default().not_scanned,
    )
}

fn scanned_recording(
    file: &[u8],
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    most_uncounted_module_outputs: Option<u64>,
    not_scanned: NotScannedRecords,
) -> ScanReport {
    scanned_gathering(
        file,
        modules,
        certificate_trust,
        most_uncounted_module_outputs,
        (not_scanned, ScanSettings::default().facts),
    )
}

fn scanned_gathering(
    file: &[u8],
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    most_uncounted_module_outputs: Option<u64>,
    (not_scanned, facts): (NotScannedRecords, Facts),
) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut settings = ScanSettings {
        matching: Matching::EveryMatch,
        certificate_trust,
        not_scanned,
        facts,
        ..ScanSettings::default()
    };
    settings.limits.most_files = None;
    if let Some(most) = most_uncounted_module_outputs {
        settings.limits.most_uncounted_module_outputs = most;
    }
    scan_with_modules(
        &image,
        &Held(file),
        &settings,
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

fn reported_names(report: &ScanReport) -> Vec<&str> {
    report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect()
}

fn detected_part() -> Vec<u8> {
    let mut part = b"\x00\x00\x00\x00binary part ".to_vec();
    part.extend_from_slice(DETECTED_BODY);
    part
}

fn signed_with_a_detected_part(table: &[u8]) -> Vec<u8> {
    ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(table)
        .end()
        .finish()
}

fn tables_whose_walk_is_cut_short() -> Vec<(Vec<u8>, &'static str)> {
    vec![
        (
            ContainerWriter::new()
                .raw(AN_UNKNOWN_RECORD)
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "a record the walk cannot read",
        ),
        (
            ContainerWriter::new()
                .window(BEYOND_THE_TABLE, 16)
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "a part beyond the table",
        ),
        (
            ContainerWriter::new()
                .stored(&signed_with_a_detected_part(CLEAN_TABLE))
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "a signed object nested in the table",
        ),
        (
            ContainerWriter::new()
                .stored(&[0u8; 64])
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "a clean object nested in the table",
        ),
        (
            ContainerWriter::new()
                .stored(&[0u8; 5])
                .end()
                .raw(&[0u8; 64])
                .finish(),
            "an object nested in the table too small to scan",
        ),
    ]
}

fn untrusted_and_as_with_trust_off(
    file: &[u8],
    modules: &'static [&'static dyn FormatModule],
    most_uncounted_module_outputs: Option<u64>,
    case: &str,
) {
    let trusting = scanned(
        file,
        modules,
        CertificateTrust::ByTrustingRules,
        most_uncounted_module_outputs,
    );
    let not_trusting = scanned(
        file,
        modules,
        CertificateTrust::Never,
        most_uncounted_module_outputs,
    );
    assert!(
        matches!(trusting.completion, Completion::Complete),
        "{REQUIREMENT}: {case}: {:?}",
        trusting.completion
    );
    assert_ne!(trusting.verdict, Verdict::Trusted, "{REQUIREMENT}: {case}");
    assert!(
        reported_names(&trusting).contains(&DETECTION),
        "{REQUIREMENT}: {case}"
    );
    assert_eq!(
        trusting.verdict, not_trusting.verdict,
        "{REQUIREMENT}: {case}"
    );
    assert_eq!(
        reported_names(&trusting),
        reported_names(&not_trusting),
        "{REQUIREMENT}: {case}"
    );
}

fn listing(mark: &[u8]) -> Vec<u8> {
    let mut file = mark.to_vec();
    file.extend_from_slice(b" ");
    file.extend_from_slice(DETECTED_BODY);
    file
}

fn damage_reported_by_the_tables_walk_ends_trust_whatever_facts_are_gathered() {
    for facts in [Facts::NotGathered, Facts::Gathered] {
        let scanned_with = |certificate_trust| {
            scanned_gathering(
                &signed_with_a_detected_part(CLEAN_TABLE),
                LISTING_CERTIFICATES_BESIDE_A_WALK_REPORTING_DAMAGE,
                certificate_trust,
                None,
                (ScanSettings::default().not_scanned, facts),
            )
        };
        let (trusting, not_trusting) = (
            scanned_with(CertificateTrust::ByTrustingRules),
            scanned_with(CertificateTrust::Never),
        );
        assert!(
            trusting.verdict != Verdict::Trusted
                && reported_names(&trusting).contains(&DETECTION)
                && trusting.verdict == not_trusting.verdict
                && reported_names(&trusting) == reported_names(&not_trusting),
            "{REQUIREMENT}: a table whose walk reports damage, facts {facts:?}: {:?} {:?}, and with trust off {:?} {:?}",
            trusting.verdict,
            reported_names(&trusting),
            not_trusting.verdict,
            reported_names(&not_trusting)
        );
    }
}

#[test]
fn a_signature_is_trusted_only_when_the_executables_certificate_table_was_read_whole_and_found_clean()
 {
    let whole_and_clean = scanned(
        &signed_with_a_detected_part(CLEAN_TABLE),
        LISTING_CERTIFICATES,
        CertificateTrust::ByTrustingRules,
        None,
    );
    assert_eq!(
        whole_and_clean.verdict,
        Verdict::Trusted,
        "{REQUIREMENT}: a table read whole and found clean"
    );
    for (table, case) in tables_whose_walk_is_cut_short() {
        untrusted_and_as_with_trust_off(
            &signed_with_a_detected_part(&table),
            LISTING_CERTIFICATES,
            None,
            case,
        );
    }

    for records in [NotScannedRecords::Dropped, NotScannedRecords::Kept] {
        let partly_unopened = signed_with_a_detected_part(TABLE_LEFT_PARTLY_UNOPENED);
        let scanned_with = |certificate_trust| {
            scanned_recording(
                &partly_unopened,
                LISTING_CERTIFICATES_BESIDE_A_SWITCHED_OFF_MODULE,
                certificate_trust,
                None,
                records,
            )
        };
        let (trusting, not_trusting) = (
            scanned_with(CertificateTrust::ByTrustingRules),
            scanned_with(CertificateTrust::Never),
        );
        assert!(
            trusting.verdict != Verdict::Trusted
                && reported_names(&trusting).contains(&DETECTION)
                && trusting.verdict == not_trusting.verdict
                && reported_names(&trusting) == reported_names(&not_trusting),
            "{REQUIREMENT}: a table a switched-off module leaves partly unopened, not-scanned records {records:?}: {:?} {:?}, and with trust off {:?} {:?}",
            trusting.verdict,
            reported_names(&trusting),
            not_trusting.verdict,
            reported_names(&not_trusting)
        );
    }

    let refined_whole = scanned(
        &signed_with_a_detected_part(CLEAN_TABLE),
        LISTING_CERTIFICATES_BESIDE_A_REFINEMENT_THAT_FINDS_NONE,
        CertificateTrust::ByTrustingRules,
        None,
    );
    assert_eq!(
        refined_whole.verdict,
        Verdict::Trusted,
        "{REQUIREMENT}: a flat table whose type is refined without damage"
    );
    untrusted_and_as_with_trust_off(
        &signed_with_a_detected_part(CLEAN_TABLE),
        LISTING_CERTIFICATES_BESIDE_A_REFINEMENT_THAT_FINDS_DAMAGE,
        None,
        "a flat table whose type refinement finds damage",
    );

    damage_reported_by_the_tables_walk_ends_trust_whatever_facts_are_gathered();

    let within_the_allowance = scanned(
        &listing(FEW_CERTIFICATES_MARK),
        ONLY_LISTING_CERTIFICATES_BY_MARK,
        CertificateTrust::ByTrustingRules,
        Some(0),
    );
    assert_eq!(
        within_the_allowance.verdict,
        Verdict::Trusted,
        "{REQUIREMENT}: outputs within the allowance"
    );
    untrusted_and_as_with_trust_off(
        &listing(MANY_CERTIFICATES_MARK),
        ONLY_LISTING_CERTIFICATES_BY_MARK,
        Some(0),
        "outputs beyond the allowance",
    );
}
