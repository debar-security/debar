use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "onenote",
    kinds: &[ObjectKind::OneNote],
    found_inside: &[],
    opened_by: &[],
};
