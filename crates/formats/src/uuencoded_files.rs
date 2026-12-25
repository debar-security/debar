use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "uuencoded_files",
    kinds: &[ObjectKind::Uuencoded],
    found_inside: &[ObjectKind::UuencodedDataInAText],
    opened_by: &[],
};
