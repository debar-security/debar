use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "binhex",
    kinds: &[ObjectKind::BinHex],
    found_inside: &[ObjectKind::BinHexDataInAText],
    opened_by: &[],
};
