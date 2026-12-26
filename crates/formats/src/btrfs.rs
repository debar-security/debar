use debar_image::ObjectKind;

use crate::formats::Format;
use crate::where_it_ends::WhereItEnds;

pub const FORMAT: Format = Format {
    name: "btrfs",
    kinds: &[ObjectKind::BtrfsVolume],
    found_inside: &[],
    opened_by: &[],
    ends: WhereItEnds::NotTold {
        because: "a volume or partition is as long as the bytes that hold it",
    },
    marked_away_from_its_first_byte: None,
};
