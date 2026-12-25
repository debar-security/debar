use debar_image::ObjectKind;

use crate::formats::Format;

pub const FORMAT: Format = Format {
    name: "partition_tables",
    kinds: &[
        ObjectKind::GuidPartitionTable,
        ObjectKind::ApplePartitionMap,
        ObjectKind::MasterBootRecord,
    ],
    found_inside: &[],
    opened_by: &[],
};
