#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::{FormatModule, Limit};
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    ExtraContentLimits, FinishedObject, FormatModules, Limits, ObjectBytes, ObjectObserver,
    ScanSettings, scan_with_modules,
};
use test_container::{ContainerWriter, TEST_CONTAINER_MODULE, test_container_image_builder};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];
const OBJECTS_FOUND_BEYOND_THE_REFERENCE: usize = 500;
const MOST_EXTRA_FILES: u64 = 3;

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

#[derive(Default)]
struct MostWaiting(usize);

impl ObjectObserver for MostWaiting {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {}

    fn extra_content_waiting(&mut self, waiting: usize) {
        self.0 = self.0.max(waiting);
    }
}

#[test]
fn no_more_objects_wait_as_extra_content_than_limits_extra_content_objects_allows() {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let container = (0..OBJECTS_FOUND_BEYOND_THE_REFERENCE)
        .fold(ContainerWriter::new(), |writer, found| {
            writer.beyond_the_reference(format!("an object only Debar finds, {found}").as_bytes())
        })
        .end()
        .finish();
    let defaults = ScanSettings::default();
    let settings = ScanSettings {
        limits: Limits {
            extra_content: ExtraContentLimits {
                most_files: MOST_EXTRA_FILES,
                ..defaults.limits.extra_content
            },
            ..defaults.limits
        },
        ..defaults
    };
    let mut most_waiting = MostWaiting::default();

    let report = scan_with_modules(
        &image,
        &Held(&container),
        &settings,
        FormatModules::new(MODULES),
        &mut most_waiting,
    );

    assert_eq!(
        u64::try_from(most_waiting.0).unwrap(),
        MOST_EXTRA_FILES,
        "objects waiting at once"
    );
    assert!(
        report
            .limits
            .iter()
            .any(|reached| reached.limit == Limit::ExtraFiles),
        "{:?}",
        report.limits
    );
}
