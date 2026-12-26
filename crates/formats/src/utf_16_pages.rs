use debar_image::ObjectKind;

use crate::formats::Format;
use crate::where_it_ends::WhereItEnds;

pub const FORMAT: Format = Format {
    name: "utf_16_pages",
    kinds: &[ObjectKind::HtmlUtf16],
    found_inside: &[],
    opened_by: &[],
    ends: WhereItEnds::NotTold {
        because: "an object of this format is named whole",
    },
    marked_away_from_its_first_byte: None,
};
