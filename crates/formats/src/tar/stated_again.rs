use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::extended_records::{StatedSize, stated_in_the_blocks_of};
use crate::tar::header::{
    BLOCK_LENGTH, Block, holds_a_sparse_file, holds_extended_records, is_for_every_file_after_it,
    is_of_the_entry_after_it, may_be_read_in_another_way, size_of_the_data_after,
    size_the_format_declares,
};

#[derive(Debug, Default)]
pub struct StatedAgain {
    size_before: Option<(u64, StatedSize)>,
    read_in_another_way_from: Option<u64>,
}

impl StatedAgain {
    pub fn header(
        &mut self,
        archive: &Object<'_>,
        at: u64,
        block: &Block,
    ) -> Result<OfASparseFile, InputError> {
        let mut of_a_sparse_file = holds_a_sparse_file(block);
        let mut from = may_be_read_in_another_way(block).then_some(at);
        if is_of_the_entry_after_it(block) {
            from = self.size_before.map(|(before, _)| before).or(from);
        } else if let Some((before, stated)) = self.size_before.take()
            && size_the_format_declares(block).map(StatedSize::Of) != Some(stated)
        {
            from = Some(before);
        }
        if holds_extended_records(block) {
            let offset = at.saturating_add(BLOCK_LENGTH);
            let present = archive.length().saturating_sub(offset);
            let data = ObjectWindow {
                offset,
                length: size_of_the_data_after(block).min(present),
            };
            let stated = stated_in_the_blocks_of(archive, data)?;
            of_a_sparse_file |= stated.of_a_sparse_file;
            if stated.size != StatedSize::None {
                if is_for_every_file_after_it(block) {
                    from.get_or_insert(at);
                }
                self.size_before.get_or_insert((at, stated.size));
            }
        }
        self.read_in_another_way_from = self.read_in_another_way_from.or(from);
        Ok(OfASparseFile(of_a_sparse_file))
    }

    pub fn read_in_another_way_from(&self) -> Option<u64> {
        self.read_in_another_way_from
    }

    pub fn read_in_another_way_past_the_end_from(&self) -> Option<u64> {
        self.read_in_another_way_from
            .or(self.size_before.map(|(before, _)| before))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfASparseFile(pub bool);
