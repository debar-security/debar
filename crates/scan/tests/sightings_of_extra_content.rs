#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_formats::FormatModule;
use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    FinishedObject, FormatModules, LayerId, Matching, ObjectBytes, ObjectObserver, ScanSettings,
    Sighting, scan_with_modules,
};
use test_container::{ContainerWriter, TEST_CONTAINER, TEST_CONTAINER_MODULE};

const FOUND_ONLY_BY_DEBAR_INSIDE_A_MEMBER: &[u8] = b"an object only Debar finds, inside a member";

struct Held<'b>(&'b [u8]);

impl ObjectBytes for Held<'_> {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.read_at(offset, into)
    }
}

struct Finished {
    layer: LayerId,
    parent: Option<LayerId>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct BothPaths {
    sightings: Vec<Sighting>,
    finished: Vec<Finished>,
}

impl BothPaths {
    fn finished_holding(&self, bytes: &[u8]) -> &Finished {
        self.finished
            .iter()
            .find(|finished| finished.bytes == bytes)
            .unwrap()
    }
}

impl ObjectObserver for BothPaths {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        let mut bytes = vec![0; usize::try_from(object.bytes.length()).unwrap()];
        object.bytes.read_at(0, &mut bytes).unwrap();
        self.finished.push(Finished {
            layer: object.layer,
            parent: object.parent,
            bytes,
        });
    }

    fn records_sightings(&self) -> bool {
        true
    }

    fn sighted(&mut self, sighting: Sighting) {
        self.sightings.push(sighting);
    }
}

#[test]
fn extra_content_found_inside_a_member_is_seen_and_finished_under_that_member() {
    let member = ContainerWriter::new()
        .beyond_the_reference(FOUND_ONLY_BY_DEBAR_INSIDE_A_MEMBER)
        .end()
        .finish();
    let container = ContainerWriter::new().stored(&member).end().finish();
    let image = test_container::test_container_image_builder()
        .unwrap()
        .finish()
        .unwrap();
    let image = Image::open(&image).unwrap();
    let modules: &[&dyn FormatModule] = &[&TEST_CONTAINER_MODULE];

    for matching in [Matching::FirstMatch, Matching::EveryMatch] {
        let settings = ScanSettings {
            matching,
            ..ScanSettings::default()
        };
        let mut observed = BothPaths::default();

        scan_with_modules(
            &image,
            &Held(&container),
            &settings,
            FormatModules::new(modules),
            &mut observed,
        );

        let member = observed.finished_holding(&member);
        let extra = observed.finished_holding(FOUND_ONLY_BY_DEBAR_INSIDE_A_MEMBER);
        assert_eq!(extra.parent, Some(member.layer), "{matching:?}");
        let seen: Vec<&Sighting> = observed
            .sightings
            .iter()
            .filter(|sighting| sighting.object == extra.layer)
            .collect();
        assert!(!seen.is_empty(), "{matching:?}");
        for sighting in seen {
            assert_eq!(sighting.parent, Some(member.layer), "{matching:?}");
            assert_eq!(sighting.depth, 2, "{matching:?}");
            assert_eq!(
                sighting.ancestors,
                [TEST_CONTAINER, TEST_CONTAINER],
                "{matching:?}"
            );
        }
    }
}
