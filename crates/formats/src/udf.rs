use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "udf",
    kinds: &[ObjectKind::Udf],
    found_inside: &[],
    opened_by: &[],
};
