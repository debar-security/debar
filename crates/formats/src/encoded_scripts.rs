use debar_image::ObjectKind;

use crate::formats::Format;
use crate::where_it_ends::WhereItEnds;

pub const FORMAT: Format = Format {
    name: "encoded_scripts",
    kinds: &[ObjectKind::ScriptEncoded],
    found_inside: &[ObjectKind::EncodedScriptInAText],
    opened_by: &[],
    ends: WhereItEnds::NotTold {
        because: "an object of this format is named whole",
    },
    marked_away_from_its_first_byte: None,
};
