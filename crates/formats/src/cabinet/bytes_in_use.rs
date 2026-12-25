use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AfterTheWindow, BytesInUse};
use crate::cabinet::catalogue::{Record, Tables};
use crate::cabinet::data_blocks::{BlockLayout, DataBlocks};
use crate::charged_list::ChargedList;
use crate::module::ObjectWindow;
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DataOfAFolder {
    starts_at: u32,
    blocks: u16,
}

pub fn bytes_in_use(
    cabinet: &Object<'_>,
    accounts: &Accounts,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let Some(mut tables) = Tables::of(cabinet)? else {
        return Ok(BytesInUse::Stated);
    };
    let mut folders = ChargedList::within(accounts.memory());
    loop {
        match tables.next_folder()? {
            Record::Read(folder) => {
                let BlockLayout {
                    data_at, blocks, ..
                } = folder.layout(tables.data_reserve());
                if !folders.pushed(DataOfAFolder {
                    starts_at: u32::try_from(data_at).unwrap_or(u32::MAX),
                    blocks,
                }) {
                    return Ok(BytesInUse::NotLearnedForWantOfRoom);
                }
            }
            Record::Unreadable => return Ok(BytesInUse::Stated),
            Record::NoneLeft => break,
        }
    }
    let mut files = 0u16;
    loop {
        match tables.next_file()? {
            Record::Read(record) => {
                files = files.saturating_add(u16::from(record.file.is_some()));
            }
            Record::Unreadable => return Ok(BytesInUse::Stated),
            Record::NoneLeft => break,
        }
    }
    if files == 0 {
        return Ok(BytesInUse::Stated);
    }
    folders.sort_unstable();
    let mut each = |from: u64, to: u64| {
        let to = to.min(cabinet.length());
        each(ObjectWindow {
            offset: from,
            length: to.saturating_sub(from),
        })
    };
    let mut told_up_to = tables.end();
    for folder in folders.as_slice() {
        let layout = BlockLayout {
            data_at: u64::from(folder.starts_at),
            blocks: folder.blocks,
            reserve: tables.data_reserve(),
        };
        if each(told_up_to, layout.data_at) == AfterTheWindow::Stop {
            return Ok(BytesInUse::Stated);
        }
        let mut stopped = false;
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
