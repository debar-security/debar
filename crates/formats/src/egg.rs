use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "egg",
    kinds: &[ObjectKind::Egg],
    found_inside: &[ObjectKind::EggSelfExtracting],
    opened_by: &[],
};
