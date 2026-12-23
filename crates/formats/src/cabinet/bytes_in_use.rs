use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::cabinet::catalogue::{Damage, catalogue};
use crate::cabinet::data_blocks::DataBlocks;
use crate::module::ObjectWindow;
use crate::object::Object;

pub fn bytes_in_use(
    cabinet: &Object<'_>,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let Some(mut catalogue) = catalogue(cabinet, Damage::Salvaged)? else {
        return Ok(BytesInUse::Stated);
    };
    catalogue
        .folders
        .sort_unstable_by_key(|folder| folder.data_at);
    let mut each = |from: u64, to: u64| {
        let to = to.min(cabinet.length());
        each(ObjectWindow {
            offset: from,
            length: to.saturating_sub(from),
        })
    };
    let mut told_up_to = catalogue.tables_end;
    for folder in &catalogue.folders {
        if each(told_up_to, folder.data_at) == AfterTheWindow::Stop {
            return Ok(BytesInUse::Stated);
        }
        let mut stopped = false;
        let layout = folder.layout(catalogue.data_reserve);
        let extent = DataBlocks::each_block_whatever_it_decodes_to(cabinet, layout, |block| {
            let end = block.packed.offset.saturating_add(block.packed.length);
            stopped = stopped || each(block.packed.offset, end) == AfterTheWindow::Stop;
        })?;
        if stopped {
            return Ok(BytesInUse::Stated);
        }
        told_up_to = told_up_to.max(extent.ends_at);
    }
    each(told_up_to, cabinet.length());
    Ok(BytesInUse::Stated)
}
