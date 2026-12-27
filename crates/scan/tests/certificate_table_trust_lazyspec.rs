#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, AfterTheEntry, BoundedMemory, ContainerEntry, Fact, FeatureSwitch,
    FormatModule, LeftByASwitch, ModuleContext, ModuleError, ModuleOutput, Object, Part, PartBytes,
    PartRole, PartSource, Stage, StoreFault, TrustJudged, TrustJudgement, executable_icons,
    nothing_left_unopened,
};
use debar_image::{
    Category, ContentSubsignature, EngineFeature, Expression, FoundBy, HookRules, IconGroup,
    IconGroupNames, IconGroups, IconMetrics, IconPoint, IconSignature, Image, ImageBuilder,
    Indicator, KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MagicTable,
    NameClasses, ObjectKind, OwnBytes, Placement, PointerNumbering, ProgramKind, ProgramRules,
    RecognitionRank, SectionRecord, SignatureProgram, SignatureProgramId, Subsignature,
    X86InstructionRecord,
};
use debar_matching::{EmbeddedCertificate, MeasuredIcon, MeasuredPoint, WorkMeter};
use debar_platform::input::InputError;
use debar_scan::{
    CertificateTrust, Completion, Facts, FormatModules, Matching, NotScannedRecords, ObjectBytes,
    ScanReport, ScanSettings, Unobserved, Verdict, scan_with_modules,
};
use test_container::{
    ContainerWriter, GENERIC, SIGNED_TEST_CONTAINER_MODULE, TEST_CONTAINER_MODULE, add_body, exact,
    signed_test_container_image_builder,
};

const REQUIREMENT: &str = "A Signature Is Trusted Only When The Executable's Certificate Table Was Read Whole And Found Clean";
const ALREADY_DETECTED: &str =
    "A Signature Never Trusts An Object Something Was Already Detected In";
const DETECTED_BODY: &[u8] = b"DETECTEDBEFORETHESIGNATURE";
const DETECTION: &str = "Test.BeforeTheSignature";
const CLEAN_TABLE: &[u8] = b"\x00\x00\x00\x00a certificate table with nothing to detect";
const AN_UNKNOWN_RECORD: &[u8] = b"?";
const BEYOND_THE_TABLE: u64 = 1 << 20;
const MANY_CERTIFICATES_MARK: &[u8] = b"MANYCERTIFICATES";
const FEW_CERTIFICATES_MARK: &[u8] = b"FEWCERTIFICATES";
const CERTIFICATES_BEYOND_THE_OBJECTS_LENGTH: u64 = 10;

const LISTING_CERTIFICATES: &[&dyn FormatModule] =
    &[&SIGNED_TEST_CONTAINER_MODULE, &TEST_CONTAINER_MODULE];
const DETECTING_BEFORE_LISTING_CERTIFICATES: &[&dyn FormatModule] =
    &[&TEST_CONTAINER_MODULE, &SIGNED_TEST_CONTAINER_MODULE];
const TABLE_LEFT_PARTLY_UNOPENED: &[u8] =
    b"\x00\x00\x00\x00a certificate table a switched-off module leaves partly unopened";
const LISTING_CERTIFICATES_BESIDE_A_SWITCHED_OFF_MODULE: &[&dyn FormatModule] = &[
    &SIGNED_TEST_CONTAINER_MODULE,
    &TEST_CONTAINER_MODULE,
    &LEAVING_THE_TABLE_PARTLY_UNOPENED,
];

const LISTING_CERTIFICATES_BESIDE_A_MODULE_NOTING_ITS_SWITCH: &[&dyn FormatModule] = &[
    &SIGNED_TEST_CONTAINER_MODULE,
    &TEST_CONTAINER_MODULE,
    &NOTING_THE_TABLE_LEFT_UNOPENED_BY_ITS_SWITCH,
];

const LISTING_CERTIFICATES_BESIDE_AN_EXECUTABLE_MODULE: &[&dyn FormatModule] = &[
    &SIGNED_TEST_CONTAINER_MODULE,
    &TEST_CONTAINER_MODULE,
    &OPENING_EXECUTABLES_TO_NOTHING,
];

struct OpeningExecutablesToNothing;

static OPENING_EXECUTABLES_TO_NOTHING: OpeningExecutablesToNothing = OpeningExecutablesToNothing;

impl FormatModule for OpeningExecutablesToNothing {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::WindowsExecutable]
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
        Ok(Box::new(NothingInIt))
    }
}

const LISTING_CERTIFICATES_BESIDE_A_REFINEMENT_THAT_FINDS_DAMAGE: &[&dyn FormatModule] = &[
    &SIGNED_TEST_CONTAINER_MODULE,
    &TEST_CONTAINER_MODULE,
    &REFINING_THE_TABLE_FINDING_DAMAGE,
];
const LISTING_CERTIFICATES_BESIDE_A_REFINEMENT_THAT_FINDS_NONE: &[&dyn FormatModule] = &[
    &SIGNED_TEST_CONTAINER_MODULE,
    &TEST_CONTAINER_MODULE,
    &REFINING_THE_TABLE_FINDING_NONE,
];

const LISTING_CERTIFICATES_BESIDE_A_WALK_REPORTING_DAMAGE: &[&dyn FormatModule] = &[
    &SIGNED_TEST_CONTAINER_MODULE,
    &TEST_CONTAINER_MODULE,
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

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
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

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "a module of a test",
        }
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

fn the_table_left_partly_unopened(
    object: &Object<'_>,
) -> Result<Option<LeftByASwitch>, InputError> {
    let length = ObjectBytes::length(object);
    if usize::try_from(length).ok() != Some(TABLE_LEFT_PARTLY_UNOPENED.len()) {
        return Ok(None);
    }
    let mut bytes = vec![0u8; TABLE_LEFT_PARTLY_UNOPENED.len()];
    object.read_at(0, &mut bytes)?;
    Ok((bytes == TABLE_LEFT_PARTLY_UNOPENED).then_some(LeftByASwitch::UpxPackedImage))
}

struct NotingTheTableLeftUnopenedByItsSwitch;

static NOTING_THE_TABLE_LEFT_UNOPENED_BY_ITS_SWITCH: NotingTheTableLeftUnopenedByItsSwitch =
    NotingTheTableLeftUnopenedByItsSwitch;

impl FormatModule for NotingTheTableLeftUnopenedByItsSwitch {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::BinaryData]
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
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let noted = the_table_left_partly_unopened(&object).map_err(ModuleError::Input)?;
        Ok(Box::new(SwitchedOffNote(noted)))
    }
}

struct SwitchedOffNote(Option<LeftByASwitch>);

impl<'o> PartSource<'o> for SwitchedOffNote {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.take().map(ModuleOutput::SwitchedOff))
    }
}

fn a_switch_noted_while_running_reports_as_a_switched_off_module(
    requirement: &str,
    partly_unopened: &[u8],
    records: NotScannedRecords,
) {
    for certificate_trust in [CertificateTrust::ByTrustingRules, CertificateTrust::Never] {
        let (noted_while_running, left_by_the_switch) = (
            scanned_recording(
                partly_unopened,
                LISTING_CERTIFICATES_BESIDE_A_MODULE_NOTING_ITS_SWITCH,
                certificate_trust,
                None,
                records,
            ),
            scanned_recording(
                partly_unopened,
                LISTING_CERTIFICATES_BESIDE_A_SWITCHED_OFF_MODULE,
                certificate_trust,
                None,
                records,
            ),
        );
        assert_eq!(
            format!("{noted_while_running:?}"),
            format!("{left_by_the_switch:?}"),
            "{requirement}: a running module noting what its switch leaves unopened reports as a switched-off module does, not-scanned records {records:?}, {certificate_trust:?}"
        );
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

struct ListingCertificatesByMark;

static LISTING_CERTIFICATES_BY_MARK: ListingCertificatesByMark = ListingCertificatesByMark;

const ONLY_LISTING_CERTIFICATES_BY_MARK: &[&dyn FormatModule] = &[&LISTING_CERTIFICATES_BY_MARK];

struct CertificatesThenTrust {
    left: u64,
    every_one_read: bool,
}

struct JudgedTrustedWithACleanTable;

impl<'o> TrustJudgement<'o> for JudgedTrustedWithACleanTable {
    fn judged(
        self: Box<Self>,
        _context: &mut ModuleContext,
    ) -> Result<TrustJudged<'o>, StoreFault> {
        Ok(TrustJudged::Trusted {
            certificate_table: Part {
                bytes: PartBytes::Produced(CLEAN_TABLE.to_vec()),
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            },
        })
    }
}

impl FormatModule for ListingCertificatesByMark {
    fn kinds(&self) -> &[ObjectKind] {
        &[ObjectKind::Text]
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
            return Ok(Some(ModuleOutput::EveryEmbeddedCertificateRead {
                trust_judgement: Some(Box::new(JudgedTrustedWithACleanTable)),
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
    records_and_facts: (NotScannedRecords, Facts),
) -> ScanReport {
    scanned_with_signatures(
        file,
        modules,
        certificate_trust,
        most_uncounted_module_outputs,
        records_and_facts,
        |_| {},
    )
}

fn scanned_with_signatures(
    file: &[u8],
    modules: &'static [&'static dyn FormatModule],
    certificate_trust: CertificateTrust,
    most_uncounted_module_outputs: Option<u64>,
    (not_scanned, facts): (NotScannedRecords, Facts),
    more_signatures: impl Fn(&mut ImageBuilder),
) -> ScanReport {
    let mut builder = signed_test_container_image_builder().unwrap();
    add_body(&mut builder, DETECTION, DETECTED_BODY).unwrap();
    more_signatures(&mut builder);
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

fn untrusted_alike_whether_records_are_kept_or_dropped(
    file: &[u8],
    modules: &'static [&'static dyn FormatModule],
    more_signatures: fn(&mut ImageBuilder),
    case: &str,
) {
    let scanned_with = |certificate_trust, records| {
        scanned_with_signatures(
            file,
            modules,
            certificate_trust,
            None,
            (records, ScanSettings::default().facts),
            more_signatures,
        )
    };
    let mut seen = Vec::new();
    for records in [NotScannedRecords::Dropped, NotScannedRecords::Kept] {
        let (trusting, not_trusting) = (
            scanned_with(CertificateTrust::ByTrustingRules, records),
            scanned_with(CertificateTrust::Never, records),
        );
        assert!(
            trusting.verdict != Verdict::Trusted
                && reported_names(&trusting).contains(&DETECTION)
                && trusting.verdict == not_trusting.verdict
                && reported_names(&trusting) == reported_names(&not_trusting),
            "{REQUIREMENT}: {case}, not-scanned records {records:?}: {:?} {:?}, and with trust off {:?} {:?}",
            trusting.verdict,
            reported_names(&trusting),
            not_trusting.verdict,
            reported_names(&not_trusting)
        );
        seen.push((
            trusting.verdict,
            reported_names(&trusting)
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        ));
    }
    assert!(
        seen.windows(2).all(|pair| pair[0] == pair[1]),
        "{REQUIREMENT}: {case}: the same whether not-scanned records are kept or dropped: {seen:?}"
    );
}

const PROGRAM_BEHIND_THE_ICON: &str = "Test.ProgramBehindTheIcon";
const TRIGGERLESS_HOOK: &str = "Test.TriggerlessHook";
const ICON_GROUP: &[u8] = b"G1";
const SECOND_ICON_GROUP: &[u8] = b"G2";
const ICON_RESOURCES_ADDRESS: u32 = 0x2000;
const ICON_RESOURCES_AT: usize = 0x400;
const SUBDIRECTORY_BIT: u32 = 0x8000_0000;

fn program_rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: 7,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 0,
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

fn add_a_triggerless_hook_into_every_object(builder: &mut ImageBuilder) {
    builder.set_program_rules(program_rules());
    builder
        .add_signature_program(SignatureProgram {
            identifier: TRIGGERLESS_HOOK.to_owned(),
            kind: ProgramKind::BeforeClassification,
            from_signed_container: true,
            triggered: false,
            proven_inert: false,
            body: None,
        })
        .unwrap();
}

fn add_a_program_triggered_by_the_tables_icon(builder: &mut ImageBuilder) {
    builder.add_type_magic(MagicTable::Files, 0, b"MZ", ObjectKind::WindowsExecutable);
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            format_name: "WindowsExecutable".to_owned(),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: u32::from(ObjectKind::WindowsExecutable.code()),
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: None,
            executable: true,
        },
    );
    builder.set_engine_features(&[
        EngineFeature::ExecutableCertificates,
        EngineFeature::ExecutableIcons,
    ]);
    let program = program_with_one_icon(&an_icon());
    let measured = executable_icons(
        &program.as_slice(),
        &WorkMeter::unlimited(),
        1,
        &BoundedMemory::default(),
    )
    .unwrap();
    builder.set_icon_groups(IconGroups {
        first: vec![ICON_GROUP.to_vec()],
        second: vec![SECOND_ICON_GROUP.to_vec()],
        signatures: vec![icon_signature_of(&measured.icons[0])],
    });
    builder.set_program_rules(program_rules());
    let triggered = builder
        .add_signature_program(SignatureProgram {
            identifier: PROGRAM_BEHIND_THE_ICON.to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: true,
            triggered: true,
            proven_inert: false,
            body: None,
        })
        .unwrap();
    assert_eq!(triggered, SignatureProgramId(0));
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::RunProgram(triggered),
            group: GENERIC,
            category: Category::Malware,
            name: "Test.LikeTheTablesIcon",
            indicator: Indicator::Strong,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[Subsignature::Content(ContentSubsignature {
                in_either_case: false,
                placement: Placement::Anywhere,
                patterns: vec![exact(b"MZ")],
            })],
            conditions: &LogicalConditions {
                icon_groups: IconGroupNames {
                    first: Some(IconGroup::Named(ICON_GROUP.to_vec())),
                    second: None,
                },
                ..LogicalConditions::default()
            },
        })
        .unwrap();
}

fn an_icon() -> Vec<u8> {
    let mut bitmap = Vec::new();
    bitmap.extend(40u32.to_le_bytes());
    bitmap.extend(16u32.to_le_bytes());
    bitmap.extend(32u32.to_le_bytes());
    bitmap.extend(1u16.to_le_bytes());
    bitmap.extend(24u16.to_le_bytes());
    bitmap.resize(40, 0);
    for y in 0..16 {
        for x in 0..16 {
            let inside = (4..12).contains(&x) && (4..12).contains(&y);
            bitmap.extend(if inside {
                [0, 0, 0xff]
            } else {
                [0xff, 0xff, 0xff]
            });
        }
    }
    bitmap.resize(bitmap.len() + 16 * 4, 0);
    bitmap
}

fn resource_directory(bytes: &mut Vec<u8>, entries: &[(u32, u32)]) -> usize {
    let at = bytes.len();
    bytes.resize(at + 16, 0);
    bytes[at + 14..at + 16].copy_from_slice(&u16::try_from(entries.len()).unwrap().to_le_bytes());
    for (name, offset) in entries {
        bytes.extend(name.to_le_bytes());
        bytes.extend(offset.to_le_bytes());
    }
    at
}

fn resource_data(bytes: &mut Vec<u8>, contents: &[u8]) -> u32 {
    let entry = bytes.len();
    let contents_at = u32::try_from(entry + 16).unwrap();
    bytes.extend((ICON_RESOURCES_ADDRESS + contents_at).to_le_bytes());
    bytes.extend(u32::try_from(contents.len()).unwrap().to_le_bytes());
    bytes.resize(entry + 16, 0);
    bytes.extend_from_slice(contents);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    u32::try_from(entry).unwrap()
}

fn program_with_one_icon(icon: &[u8]) -> Vec<u8> {
    let mut group = vec![0, 0, 1, 0, 1, 0];
    group.extend([16, 16, 0, 0, 1, 0, 24, 0, 0, 0, 0, 0]);
    group.extend(1u16.to_le_bytes());
    let mut tree = Vec::new();
    resource_directory(&mut tree, &[(3, 0), (14, 0)]);
    let icon_data = resource_data(&mut tree, icon);
    let icon_language = resource_directory(&mut tree, &[(0x409, icon_data)]);
    let group_data = resource_data(&mut tree, &group);
    let group_language = resource_directory(&mut tree, &[(0x409, group_data)]);
    let icon_names = resource_directory(
        &mut tree,
        &[(1, SUBDIRECTORY_BIT | u32::try_from(icon_language).unwrap())],
    );
    let group_names = resource_directory(
        &mut tree,
        &[(1, SUBDIRECTORY_BIT | u32::try_from(group_language).unwrap())],
    );
    tree[20..24]
        .copy_from_slice(&(SUBDIRECTORY_BIT | u32::try_from(icon_names).unwrap()).to_le_bytes());
    tree[28..32]
        .copy_from_slice(&(SUBDIRECTORY_BIT | u32::try_from(group_names).unwrap()).to_le_bytes());
    let resources_length = u32::try_from(tree.len()).unwrap();
    let mut program = vec![0u8; ICON_RESOURCES_AT];
    let mut put = |at: usize, field: &[u8]| program[at..at + field.len()].copy_from_slice(field);
    put(0, b"MZ");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x86, &2u16.to_le_bytes());
    put(0x94, &0xe0u16.to_le_bytes());
    put(0x98, &0x10bu16.to_le_bytes());
    put(0x98 + 16, &0x1000u32.to_le_bytes());
    put(0x98 + 32, &0x1000u32.to_le_bytes());
    put(0x98 + 36, &0x200u32.to_le_bytes());
    put(0x98 + 60, &0x200u32.to_le_bytes());
    put(0x98 + 92, &16u32.to_le_bytes());
    put(0x98 + 112, &ICON_RESOURCES_ADDRESS.to_le_bytes());
    put(0x98 + 116, &resources_length.to_le_bytes());
    for (index, (address, raw_pointer, raw_size)) in [
        (0x1000u32, 0x200u32, 0x200u32),
        (ICON_RESOURCES_ADDRESS, 0x400u32, resources_length),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x178 + index * 40;
        put(at + 8, &raw_size.to_le_bytes());
        put(at + 12, &address.to_le_bytes());
        put(at + 16, &raw_size.to_le_bytes());
        put(at + 20, &raw_pointer.to_le_bytes());
    }
    program.extend(tree);
    program
}

fn listed_points(points: [MeasuredPoint; 3]) -> [IconPoint; 3] {
    points.map(|point| IconPoint {
        average: u16::try_from(point.average).unwrap(),
        x: u8::try_from(point.x).unwrap(),
        y: u8::try_from(point.y).unwrap(),
    })
}

fn icon_signature_of(icon: &MeasuredIcon) -> IconSignature {
    IconSignature {
        name: "Test.Icon".to_owned(),
        first_group: 0,
        second_group: 0,
        metrics: IconMetrics {
            edge_length: u8::try_from(icon.side).unwrap(),
            colour: listed_points(icon.colour),
            gray: listed_points(icon.gray),
            bright: listed_points(icon.bright),
            dark: listed_points(icon.dark),
            edge: listed_points(icon.edge),
            no_edge: listed_points(icon.no_edge),
            red_sum: u8::try_from(icon.spread.red).unwrap(),
            green_sum: u8::try_from(icon.spread.green).unwrap(),
            blue_sum: u8::try_from(icon.spread.blue).unwrap(),
            colour_count: u8::try_from(icon.spread.coloured_share).unwrap(),
        },
    }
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
        a_switch_noted_while_running_reports_as_a_switched_off_module(
            REQUIREMENT,
            &partly_unopened,
            records,
        );
    }
    untrusted_alike_whether_records_are_kept_or_dropped(
        &signed_with_a_detected_part(CLEAN_TABLE),
        LISTING_CERTIFICATES,
        add_a_triggerless_hook_into_every_object,
        "a table a triggerless hook not proven inert reaches",
    );
    untrusted_alike_whether_records_are_kept_or_dropped(
        &signed_with_a_detected_part(&program_with_one_icon(&an_icon())),
        LISTING_CERTIFICATES_BESIDE_AN_EXECUTABLE_MODULE,
        add_a_program_triggered_by_the_tables_icon,
        "a table whose icon triggers a signature program",
    );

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

#[test]
fn a_signature_never_trusts_an_object_something_was_already_detected_in() {
    let file = ContainerWriter::new()
        .stored(&detected_part())
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();
    let clean = ContainerWriter::new()
        .trusted_by_its_signature(CLEAN_TABLE)
        .end()
        .finish();

    let trusting = scanned(
        &file,
        DETECTING_BEFORE_LISTING_CERTIFICATES,
        CertificateTrust::ByTrustingRules,
        None,
    );
    let not_trusting = scanned(
        &file,
        DETECTING_BEFORE_LISTING_CERTIFICATES,
        CertificateTrust::Never,
        None,
    );
    let clean_trusting = scanned(
        &clean,
        DETECTING_BEFORE_LISTING_CERTIFICATES,
        CertificateTrust::ByTrustingRules,
        None,
    );

    assert_eq!(
        trusting.verdict,
        Verdict::StrongIndicator,
        "{ALREADY_DETECTED}"
    );
    assert!(
        reported_names(&trusting).contains(&DETECTION),
        "{ALREADY_DETECTED}"
    );
    assert_eq!(trusting.verdict, not_trusting.verdict, "{ALREADY_DETECTED}");
    assert_eq!(
        reported_names(&trusting),
        reported_names(&not_trusting),
        "{ALREADY_DETECTED}"
    );
    assert_eq!(
        clean_trusting.verdict,
        Verdict::Trusted,
        "{ALREADY_DETECTED}"
    );
}
