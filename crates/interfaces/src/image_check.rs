use std::path::Path;

use debar_platform::mapped_file::{MappedFile, MappingRules};
use debar_scan::{Completion, ScanSettings, Unobserved, Verdict, scan};
use debar_updater::CheckedImage;

use crate::comparison_report::ready_image;

pub fn check_image_as_a_scanner_would(
    image_path: &Path,
    test_object: &[u8],
    mapping_rules: &MappingRules<'_>,
) -> Result<CheckedImage, String> {
    let mapped = MappedFile::open(image_path, mapping_rules).map_err(|error| error.to_string())?;
    let image = ready_image(&mapped).map_err(|error| error.to_string())?;
    image
        .verify_sections()
        .map_err(|error| format!("a section's checksum does not hold: {error:?}"))?;
    let report = scan(
        &image,
        &test_object,
        &ScanSettings::default(),
        &mut Unobserved,
    );
    if !matches!(report.completion, Completion::Complete) {
        return Err("the scan of the test object did not complete".to_owned());
    }
    match report.verdict {
        Verdict::StrongIndicator | Verdict::PotentiallyUnwanted => Ok(CheckedImage {
            signatures_left_out: image
                .signatures_left_out()
                .map_err(|error| error.to_string())?,
            switched_off: image.switched_off().map_err(|error| error.to_string())?,
        }),
        Verdict::NothingFound | Verdict::NotWhollyScanned | Verdict::Trusted => {
            Err("the format's test object is not detected".to_owned())
        }
    }
}
