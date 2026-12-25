use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "hfs_plus",
    kinds: &[ObjectKind::HfsPlusPartition],
    found_inside: &[],
    opened_by: &[],
};
