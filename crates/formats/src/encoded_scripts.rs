use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "encoded_scripts",
    kinds: &[ObjectKind::ScriptEncoded],
    found_inside: &[ObjectKind::EncodedScriptInAText],
    opened_by: &[],
};
