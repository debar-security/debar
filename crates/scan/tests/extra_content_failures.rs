#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FeatureSwitch, FormatModule, ModuleContext, ModuleError, Object, PartSource,
    Stage, StoreError, StoreFault,
};
use debar_image::{
    Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, ObjectKind, OwnBytes,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SectionKind, SignatureGroup,
};
use debar_scan::{
    Completion, FormatModules, Limit, Matching, ScanFailure, ScanReport, ScanSettings, Unobserved,
    scan_with_modules,
};
use test_container::{ContainerWriter, TEST_CONTAINER_MODULE, exact, test_container_image_builder};

const FAILING_KIND: ObjectKind = ObjectKind::Zip;
const FAILING_KIND_MAGIC: &[u8] = b"PK\x03\x04";
const FAILING_KIND_GROUP: SignatureGroup = SignatureGroup(3);
const FAILING_KIND_BODY: &[u8] = b"MATCHEDONLYINTHEFAILINGKIND";

struct FaultingStore;

static FAULTING_STORE: FaultingStore = FaultingStore;

impl FormatModule for FaultingStore {
    fn kinds(&self) -> &[ObjectKind] {
        &[FAILING_KIND]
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
        None
    }

    fn open<'o>(
        &self,
        _object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Err(ModuleError::Store(StoreError::Fault(
            StoreFault::ProducedWhileProducing,
        )))
    }
}

#[derive(Clone, Copy, Debug)]
enum Content {
    Required,
    Extra,
}

fn failing_object() -> Vec<u8> {
    let mut object = FAILING_KIND_MAGIC.to_vec();
    object.extend_from_slice(b" an object of the kind whose scan fails ");
    object.extend_from_slice(FAILING_KIND_BODY);
    object
}

fn file_holding_the_failing_object_as(content: Content) -> Vec<u8> {
    let object = failing_object();
    let writer = ContainerWriter::new();
    let writer = match content {
        Content::Required => writer.stored(&object),
        Content::Extra => writer.beyond_the_reference(&object),
    };
    writer.end().finish()
}

fn image_with_the_failing_kind() -> ImageBuilder {
    let mut builder = test_container_image_builder().unwrap();
    builder.add_type_magic(MagicTable::Files, 0, FAILING_KIND_MAGIC, FAILING_KIND);
    builder.describe_object_kind(
        FAILING_KIND,
        KindDescription {
            format_name: format!("{FAILING_KIND:?}"),
            groups: vec![FAILING_KIND_GROUP],
            recognition: RecognitionRank::default(),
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
            group: FAILING_KIND_GROUP,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(FAILING_KIND_BODY),
            outcome: PatternOutcome::Detection {
                name: "Test.FailingKind",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder
}

fn with_the_failing_kind_s_group_malformed(sound: &[u8]) -> Vec<u8> {
    let range = Image::open(sound)
        .unwrap()
        .sections()
        .iter()
        .find(|section| {
            section.kind == SectionKind::PatternGroup && section.qualifier == FAILING_KIND_GROUP.0
        })
        .unwrap()
        .range
        .clone();
    let mut malformed = sound.to_vec();
    malformed.get_mut(range).unwrap().fill(0xff);
    malformed
}

fn scanned(image: &[u8], modules: &[&dyn FormatModule], content: Content) -> ScanReport {
    let image = Image::open(image).unwrap();
    let file = file_holding_the_failing_object_as(content);
    scan_with_modules(
        &image,
        &file.as_slice(),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::new(modules),
        &mut Unobserved,
    )
}

fn names_extra_content_failed(report: &ScanReport) -> bool {
    report
        .limits
        .iter()
        .any(|event| event.limit == Limit::ExtraContentFailed)
}

#[test]
fn a_store_fault_while_scanning_extra_content_fails_the_scan_as_in_required_content() {
    let image = image_with_the_failing_kind().finish().unwrap();
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE, &FAULTING_STORE];

    for content in [Content::Required, Content::Extra] {
        let report = scanned(&image, modules, content);

        assert!(
            matches!(
                report.completion,
                Completion::Incomplete(ScanFailure::Store(StoreFault::ProducedWhileProducing))
            ),
            "{content:?}: {report:?}"
        );
        assert!(
            !names_extra_content_failed(&report),
            "{content:?}: {report:?}"
        );
    }
}

#[test]
fn an_image_fault_met_while_scanning_extra_content_fails_the_scan_as_in_required_content() {
    let sound = image_with_the_failing_kind().finish().unwrap();
    let malformed = with_the_failing_kind_s_group_malformed(&sound);
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    for content in [Content::Required, Content::Extra] {
        let found_in_a_sound_image = scanned(&sound, modules, content);
        let report = scanned(&malformed, modules, content);

        assert_eq!(
            found_in_a_sound_image
                .reported
                .iter()
                .map(|reported| reported.name.as_str())
                .collect::<Vec<_>>(),
            ["Test.FailingKind"],
            "{content:?}: {found_in_a_sound_image:?}"
        );
        assert!(
            matches!(
                report.completion,
                Completion::Incomplete(ScanFailure::Image(_) | ScanFailure::Patterns(_))
            ),
            "{content:?}: {report:?}"
        );
        assert!(
            !names_extra_content_failed(&report),
            "{content:?}: {report:?}"
        );
    }
}
