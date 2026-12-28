#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, Object, PartSource, Stage,
};
use debar_image::{Image, KindDescription, ObjectKind, OwnBytes, RecognitionRank};
use debar_scan::{
    FormatModules, Limit, OmittedContent, ScanSettings, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, GENERIC, TEST_CONTAINER_MODULE, add_body, test_container_image_builder,
};

const LATER_BODY: &[u8] = b"LATERREQUIREDBODY";

struct LeavingExtraContentOutForAShareOfTheWork;

impl FormatModule for LeavingExtraContentOutForAShareOfTheWork {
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
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        context.reached_beyond_the_reference(Limit::ScanTime);
        Err(ModuleError::Damaged { at: 0 })
    }
}

#[test]
fn extra_content_left_out_for_a_share_of_the_work_ends_no_scan_that_has_work_left() {
    let container = ContainerWriter::new()
        .stored(&[0; 5_000])
        .stored(LATER_BODY)
        .end()
        .finish();
    let mut builder = test_container_image_builder().unwrap();
    builder.describe_object_kind(
        ObjectKind::BinaryData,
        KindDescription {
            format_name: "BinaryData".to_owned(),
            groups: vec![GENERIC],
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
    add_body(&mut builder, "Test.Later", LATER_BODY).unwrap();
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();

    let report = scan_with_modules(
        &image,
        &container.as_slice(),
        &ScanSettings::default(),
        FormatModules::new(&[
            &TEST_CONTAINER_MODULE,
            &LeavingExtraContentOutForAShareOfTheWork,
        ]),
        &mut Unobserved,
    );

    assert!(
        report
            .limits
            .iter()
            .any(|event| event.limit == Limit::ScanTime && event.omitted == OmittedContent::Extra),
        "{report:?}"
    );
    let names: Vec<_> = report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect();
    assert_eq!(names, ["Test.Later"], "{report:?}");
}
