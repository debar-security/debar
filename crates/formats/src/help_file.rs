use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "help_file",
    kinds: &[ObjectKind::MicrosoftHelp],
    found_inside: &[],
    opened_by: &[],
};
