use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "nullsoft_installer",
    kinds: &[ObjectKind::NullsoftInstaller],
    found_inside: &[],
    opened_by: &[],
};
