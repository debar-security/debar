use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "cryptff",
    kinds: &[ObjectKind::CryptFf],
    found_inside: &[],
    opened_by: &[],
};
