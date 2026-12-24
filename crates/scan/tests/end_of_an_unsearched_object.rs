#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{
    AccountsForItself, FormatModule, ModuleContext, ModuleError, Object, PartSource, Stage,
};
use debar_image::{Image, KindDescription, ObjectKind, OwnBytes, RecognitionRank};
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    FormatModules, Limit, Limits, ScanSettings, ScanTime, Unobserved, scan_with_modules,
};
use test_container::{
    ContainerWriter, GENERIC, TEST_CONTAINER_MODULE, add_body, test_container_image_builder,
};

const LATER_BODY: &[u8] = b"LATERREQUIREDBODY";
const UNSEARCHED_LENGTH: usize = 5_000;
const READS_OF_THE_WHOLE_OBJECT: usize = 1_000;

struct ReadingTheWholeObjectAgainAndAgain;

impl FormatModule for ReadingTheWholeObjectAgainAndAgain {
    fn kinds(&self) -> &[ObjectKind] {
        &[]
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
        Err(ModuleError::Damaged { at: 0 })
    }

    fn ends_with_an_archive_found_beyond_the_reference(
        &self,
        object: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        let mut whole = vec![0u8; usize::try_from(object.length()).unwrap()];
        for _ in 0..READS_OF_THE_WHOLE_OBJECT {
            object.read_at(0, &mut whole)?;
        }
        Ok(false)
    }
}

const MODULES: &[&dyn FormatModule] =
    &[&TEST_CONTAINER_MODULE, &ReadingTheWholeObjectAgainAndAgain];

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

#[test]
fn asking_whether_an_unsearched_object_ends_with_an_archive_spends_only_the_extra_meter() {
    let unsearched = vec![0u8; UNSEARCHED_LENGTH];
    let container = ContainerWriter::new()
        .charged_on_every_read(&unsearched)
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
    let settings = ScanSettings {
        limits: Limits {
            longest_scan: Some(ScanTime::from_milliseconds(2)),
            most_produced_bytes_held: Some(0),
            ..Limits::default()
        },
        ..ScanSettings::default()
    };

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(MODULES),
        &mut Unobserved,
    );

    let names: Vec<_> = report
        .reported
        .iter()
        .map(|reported| reported.name.as_str())
        .collect();
    assert_eq!(names, ["Test.Later"], "{report:?}");
    assert!(
        report
            .limits
            .iter()
            .all(|event| event.limit != Limit::ScanTime),
        "{:?}",
        report.limits
    );
}
