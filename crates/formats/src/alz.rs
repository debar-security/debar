use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "alz",
    kinds: &[ObjectKind::Alz],
    found_inside: &[],
    opened_by: &[],
};
