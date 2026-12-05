#![forbid(unsafe_code)]

#[path = "modules/test_container.rs"]
#[allow(dead_code)]
mod test_container;

use debar_image::Image;
use debar_platform::input::InputError;
use debar_scan::{
    FormatModules, Matching, ObjectBytes, ScanEnding, ScanSettings, Sight, matched_content,
    scan_with_modules,
};
use test_container::test_container_image_builder;

const OBJECT_LENGTH: usize = 1 << 20;
const READABLE_UP_TO: u64 = 1 << 19;

struct UnreadableAfterItsFirstHalf(Vec<u8>);

impl ObjectBytes for UnreadableAfterItsFirstHalf {
    fn length(&self) -> u64 {
        ObjectBytes::length(self.0.as_slice())
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let wanted = u64::try_from(into.len()).unwrap_or(u64::MAX);
        if offset.saturating_add(wanted) > READABLE_UP_TO {
            return Err(InputError::BeyondTheEnd {
                offset,
                wanted,
                length: READABLE_UP_TO,
            });
        }
        self.0.as_slice().read_at(offset, into)
    }
}

#[test]
fn a_pass_that_fails_on_a_read_still_reports_the_reads_it_made_before() {
    let image = test_container_image_builder().unwrap().finish().unwrap();
    let image = Image::open(&image).unwrap();
    let object = UnreadableAfterItsFirstHalf(b"plain text ".repeat(OBJECT_LENGTH / 11));

    let seen = matched_content(|observer| {
        scan_with_modules(
            &image,
            &object,
            &ScanSettings {
                matching: Matching::EveryMatch,
                ..ScanSettings::default()
            },
            FormatModules::new(&[]),
            observer,
        )
    });

    assert!(
        matches!(seen.ending, ScanEnding::Incomplete(_)),
        "{:?}",
        seen.ending
    );
    assert!(
        seen.seen.iter().any(|sighting| matches!(
            &sighting.sight,
            Sight::Matched { reads, .. } if !reads.is_empty()
        )),
        "{:#?}",
        seen.seen
    );
}
