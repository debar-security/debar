#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    Completion, FinishedObject, FormatModules, LayerId, Limit, ObjectBytes, ObjectObserver,
    ScanReport, ScanSettings, scan_with_modules,
};
use test_container::{ContainerWriter, TEST_CONTAINER_MODULE, test_container_image_builder};

const MODULES: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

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
struct Cacheability {
    finished: Vec<(LayerId, Option<LayerId>, bool)>,
}

impl ObjectObserver for Cacheability {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.finished
            .push((object.layer, object.parent, object.cacheable));
    }
}

fn scanned(container: &[u8]) -> (ScanReport, Cacheability) {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let mut cacheability = Cacheability::default();
    let report = scan_with_modules(
        &image,
        &Held(container),
        &ScanSettings {
            alert_on_limits: true,
            ..ScanSettings::default()
        },
        FormatModules::new(MODULES),
        &mut cacheability,
    );
    (report, cacheability)
}

#[test]
fn a_limit_reached_without_an_alert_is_recorded_and_keeps_the_layers_above_it_out_of_the_cache() {
    let clean_part = b"\x00\x00\x00\x00a clean part".to_vec();
    let inner = ContainerWriter::new().quiet_limit().end().finish();
    let outer = ContainerWriter::new()
        .stored(&clean_part)
        .stored(&inner)
        .end()
        .finish();

    let (report, cacheability) = scanned(&outer);

    assert_eq!(report.reported, Vec::new());
    assert!(
        matches!(report.completion, Completion::LimitReached),
        "{:?}",
        report.completion
    );
    assert_eq!(
        report
            .limits
            .iter()
            .map(|event| event.limit)
            .collect::<Vec<_>>(),
        [Limit::LargestVbaModule]
    );
    let reached_in = report.limits[0].layer;
    let mut above = vec![reached_in];
    while let Some(parent) = cacheability
        .finished
        .iter()
        .find(|(layer, _, _)| *layer == *above.last().unwrap())
        .and_then(|(_, parent, _)| *parent)
    {
        above.push(parent);
    }
    for (layer, _, cacheable) in &cacheability.finished {
        assert_eq!(
            *cacheable,
            !above.contains(layer),
            "layer {layer:?}: the limit was reached in {reached_in:?}, under {above:?}"
        );
    }
    assert!(above.len() >= 2, "{above:?}");
}

#[test]
fn a_scan_that_reaches_no_limit_is_complete() {
    let clean_part = b"\x00\x00\x00\x00a clean part".to_vec();
    let container = ContainerWriter::new().stored(&clean_part).end().finish();

    let (report, _) = scanned(&container);

    assert_eq!(report.limits, Vec::new());
    assert!(
        matches!(report.completion, Completion::Complete),
        "{:?}",
        report.completion
    );
}
