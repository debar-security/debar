use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "xml_documents",
    kinds: &[
        ObjectKind::XmlWord,
        ObjectKind::XmlSpreadsheet,
        ObjectKind::XmlHangul,
        ObjectKind::XmlDataPackage,
    ],
    found_inside: &[],
    opened_by: &[],
};
