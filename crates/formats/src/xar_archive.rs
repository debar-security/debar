use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "xar_archive",
    kinds: &[ObjectKind::Xar],
    found_inside: &[],
    opened_by: &[],
};
