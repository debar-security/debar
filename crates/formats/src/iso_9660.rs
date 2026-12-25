use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "iso_9660",
    kinds: &[ObjectKind::Iso9660],
    found_inside: &[],
    opened_by: &[],
};
