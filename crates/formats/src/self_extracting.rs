use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "self_extracting",
    kinds: &[ObjectKind::SelfExtracting],
    found_inside: &[],
    opened_by: &[],
};
