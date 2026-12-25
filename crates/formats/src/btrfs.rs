use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "btrfs",
    kinds: &[ObjectKind::BtrfsVolume],
    found_inside: &[],
    opened_by: &[],
};
