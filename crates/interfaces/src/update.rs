use std::path::Path;

use debar_updater::ImageChecks;
pub use debar_updater::{
    CompileConfinement, DatabaseRecord, Publication, SignedTime, UnaccountedImage, UpdateError,
    UpdateOutcome,
};

use crate::effective_settings::EffectiveSettings;
use crate::image_check::{check_image_as_a_scanner_would, check_image_opens_as_a_scanner_would};

pub fn update_from_folder(
    settings: &EffectiveSettings,
    from: &Path,
    unaccounted: UnaccountedImage,
) -> Result<UpdateOutcome, UpdateError> {
    let command_settings = settings.command_settings();
    let mapping_rules = command_settings.mapping_rules();
    debar_updater::update_from_folder(
        &settings.update_settings(),
        from,
        unaccounted,
        ImageChecks {
            as_a_scanner_would: &|image: &Path, test_object: &[u8]| {
                check_image_as_a_scanner_would(image, test_object, &mapping_rules)
            },
            opened_as_a_scanner_would: &|image: &Path| {
                check_image_opens_as_a_scanner_would(image, &mapping_rules)
            },
        },
    )
}
