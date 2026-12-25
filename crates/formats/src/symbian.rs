use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "symbian",
    kinds: &[ObjectKind::SymbianInstaller],
    found_inside: &[],
    opened_by: &[],
};
