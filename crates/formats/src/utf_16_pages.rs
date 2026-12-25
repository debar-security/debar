use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "utf_16_pages",
    kinds: &[ObjectKind::HtmlUtf16],
    found_inside: &[],
    opened_by: &[],
};
