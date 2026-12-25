use debar_image::{MagicTable, ObjectKind};
use debar_platform::input::ObjectBytes;

use crate::context::ModuleContext;
use crate::module::ModuleError;

const BYTES_SHOWING_A_PARTITION: usize = 2048;

pub fn partition_kind(
    partition: &dyn ObjectBytes,
    context: &ModuleContext,
) -> Result<ObjectKind, ModuleError> {
    let mut first = [0u8; BYTES_SHOWING_A_PARTITION];
    let present = usize::try_from(partition.length())
        .unwrap_or(usize::MAX)
        .min(first.len());
    let first = first.get_mut(..present).unwrap_or_default();
    partition.read_at(0, first)?;
    Ok(context
        .type_magic()
        .and_then(|magic| {
            magic
                .first_match(MagicTable::Partitions, first)
                .ok()
                .flatten()
        })
        .unwrap_or(ObjectKind::AnyPartition))
}
