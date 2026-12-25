use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "install_shield",
    kinds: &[ObjectKind::InstallShieldMsi],
    found_inside: &[],
    opened_by: &[],
};
