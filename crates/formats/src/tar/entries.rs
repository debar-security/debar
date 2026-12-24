use std::collections::VecDeque;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::after_an_archives_end::HandedOn;
use crate::context::{ModuleContext, PartOutcome};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::tar::after_the_end::after_the_end;
use crate::tar::cut_short::EndedWithZeros;
use crate::tar::extended_records::{StatedSize, stated_in_the_blocks_of};
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, EntryType, blocks_for, checksum_holds, declared_size,
    entry_type, has_posix_magic, holds_a_sparse_file, holds_extended_records,
    is_for_every_file_after_it, is_of_the_entry_after_it, name, size_of_the_data_after,
    size_the_format_declares, skipped_for,
};
use crate::tar::headers_passed_over::{HeadersPassedOver, may_be_read_in_another_way};

pub struct Entries<'o> {
    object: Object<'o>,
    posix: bool,
    at: u64,
    carried_size: u64,
    position: u64,
    member: Option<PartBytes<'o>>,
    after_the_end: HandedOn,
    size_stated_before: Option<(u64, StatedSize)>,
    passed_over: Option<HeadersPassedOver>,
    of_headers_passed_over: VecDeque<ObjectWindow>,
    awaiting_the_member: bool,
    finished: bool,
}

enum Header {
    Ended,
    EndedByAZero,
    Damaged {
        at: u64,
    },
    Skipped,
    Member {
        entry: ContainerEntry,
        room: Option<u64>,
    },
}

impl<'o> Entries<'o> {
    pub fn new(object: Object<'o>, posix: bool) -> Self {
        Self {
            object,
            posix,
            at: 0,
            carried_size: 0,
            position: 0,
            member: None,
            after_the_end: HandedOn::default(),
            size_stated_before: None,
            passed_over: None,
            of_headers_passed_over: VecDeque::new(),
            awaiting_the_member: false,
            finished: false,
        }
    }
}

impl<'o> PartSource<'o> for Entries<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(bytes) = self.member.take() {
            self.awaiting_the_member = true;
            return Ok(Some(child_found_by(FoundBy::TheReference, bytes)));
        }
        if std::mem::take(&mut self.awaiting_the_member)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.finished = true;
            self.passed_over = None;
        }
        while !self.finished {
            match self.header(context)? {
                Header::Skipped => {}
                Header::Ended | Header::EndedByAZero => self.finished = true,
                Header::Damaged { at } => {
                    self.finished = true;
                    return Err(ModuleError::Damaged { at });
                }
                Header::Member { entry, room } => {
                    self.member = self.member_bytes(entry.real_size, room, context);
                    return Ok(Some(ModuleOutput::Entry(entry)));
                }
            }
        }
        while self.of_headers_passed_over.is_empty() && self.passed_over.is_some() {
            self.read_the_next_header_passed_over(context)?;
        }
        Ok(self
            .of_headers_passed_over
            .pop_front()
            .or_else(|| self.after_the_end.next())
            .map(|ObjectWindow { offset, length }| {
                child_found_by(FoundBy::DebarAlone, PartBytes::Window { offset, length })
            }))
    }
}

impl<'o> Entries<'o> {
    fn header(&mut self, context: &mut ModuleContext) -> Result<Header, ModuleError> {
        let header_at = self.at;
        let left = self.object.length().saturating_sub(header_at);
        let read = left.min(BLOCK_LENGTH);
        if read == 0 {
            return Ok(Header::Ended);
        }
        let mut block: Block = [0u8; BLOCK_BYTES];
        let held = block
            .get_mut(..usize::try_from(read).unwrap_or(0))
            .unwrap_or_default();
        self.object.read_at(header_at, held)?;
        self.at = header_at.saturating_add(read);
        if block.first() == Some(&0) {
            return self.ended_by_a_zero(header_at, &block, context);
        }
        if context.admit(0).is_err() {
            return Ok(Header::Ended);
        }
        if read < BLOCK_LENGTH {
            if context.records_wanted() {
                context.reached_silently(Limit::DamagedStructure);
            }
            return self.ended_by_a_zero(header_at, &block, context);
        }
        if !checksum_holds(&block) {
            context.reached_silently(Limit::DamagedStructure);
            return Ok(Header::Skipped);
        }
        if self.posix && !has_posix_magic(&block) {
            return Ok(Header::Damaged { at: header_at });
        }
        self.note_what_is_stated_again(header_at, &block, context)?;
        let entry_type = entry_type(&block);
        if entry_type == EntryType::NotFollowed {
            return Ok(Header::Skipped);
        }
        let mut skipped = entry_type == EntryType::DataSkipped;
        if entry_type == EntryType::Member {
            self.position = self.position.saturating_add(1);
        }
        let size = declared_size(&block);
        if context.records_wanted() && (size.is_none() || size != size_the_format_declares(&block))
        {
            context.reached_silently(Limit::DamagedStructure);
        }
        match size {
            None => skipped = true,
            Some(size) => {
                self.carried_size = size;
                if context.admit(size) == Err(Limit::MostFiles) {
                    skipped = true;
                }
            }
        }
        if skipped {
            return Ok(self.data_skipped());
        }
        Ok(Header::Member {
            entry: ContainerEntry {
                name: Some(name(&block)),
                compressed_size: self.carried_size,
                real_size: self.carried_size,
                encrypted: false,
                position: self.position,
            },
            room: room_for_the_member(context),
        })
    }

    fn ended_by_a_zero(
        &mut self,
        header_at: u64,
        block: &Block,
        context: &ModuleContext,
    ) -> Result<Header, ModuleError> {
        let Some(accounts) = context.accounts() else {
            return Ok(Header::EndedByAZero);
        };
        if let Some((from, _)) = self.size_stated_before.take() {
            self.passed_over
                .get_or_insert_with(|| HeadersPassedOver::from_the_header_at(from));
        }
        let mut end = header_at;
        if checksum_holds(block) && block.iter().any(|byte| *byte != 0) {
            let data_at = header_at.saturating_add(BLOCK_LENGTH);
            let size = size_of_the_data_after(block);
            end = data_at.saturating_add(blocks_for(size));
            if entry_type(block) == EntryType::Member {
                self.after_the_end.add(ObjectWindow {
                    offset: data_at,
                    length: size.min(self.object.length().saturating_sub(data_at)),
                });
            }
        }
        self.after_the_end
            .add_all(after_the_end(&self.object, end, accounts)?);
        Ok(Header::EndedByAZero)
    }

    fn note_what_is_stated_again(
        &mut self,
        header_at: u64,
        block: &Block,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let Some(accounts) = context.accounts() else {
            return Ok(());
        };
        let mut of_a_sparse_file = holds_a_sparse_file(block);
        let mut read_in_another_way_from = may_be_read_in_another_way(block).then_some(header_at);
        if is_of_the_entry_after_it(block) {
            read_in_another_way_from = self
                .size_stated_before
                .map(|(from, _)| from)
                .or(read_in_another_way_from);
        } else if let Some((from, stated)) = self.size_stated_before.take()
            && size_the_format_declares(block).map(StatedSize::Of) != Some(stated)
        {
            read_in_another_way_from = Some(from);
        }
        if holds_extended_records(block) {
            let offset = header_at.saturating_add(BLOCK_LENGTH);
            let present = self.object.length().saturating_sub(offset);
            let data = ObjectWindow {
                offset,
                length: size_of_the_data_after(block).min(present),
            };
            match stated_in_the_blocks_of(&accounts.read_apart(&self.object), data) {
                Ok(stated) => {
                    of_a_sparse_file |= stated.of_a_sparse_file;
                    if stated.size != StatedSize::None {
                        if is_for_every_file_after_it(block) {
                            read_in_another_way_from.get_or_insert(header_at);
                        }
                        self.size_stated_before
                            .get_or_insert((header_at, stated.size));
                    }
                }
                Err(InputError::WorkSpent) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if let Some(from) = read_in_another_way_from {
            self.passed_over
                .get_or_insert_with(|| HeadersPassedOver::from_the_header_at(from));
        }
        if of_a_sparse_file {
            let _named = context.left_out_where_found(FoundBy::DebarAlone, Limit::NotBuilt);
        }
        Ok(())
    }

    fn read_the_next_header_passed_over(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let (Some(accounts), Some(passed_over)) = (context.accounts(), &mut self.passed_over)
        else {
            return Ok(());
        };
        let found = match passed_over.next_header(&accounts.read_apart(&self.object)) {
            Err(InputError::WorkSpent) => None,
            found => found?,
        };
        let Some(found) = found else {
            self.passed_over = None;
            return Ok(());
        };
        self.of_headers_passed_over.extend(found.files());
        for (is_named, limit) in [
            (found.sizes_contradict, Limit::DamagedStructure),
            (found.a_sparse_file, Limit::NotBuilt),
        ] {
            if is_named {
                let _named = context.left_out_where_found(FoundBy::DebarAlone, limit);
            }
        }
        Ok(())
    }

    fn data_skipped(&mut self) -> Header {
        let Some(skipped) = skipped_for(self.carried_size) else {
            return Header::Ended;
        };
        self.at = self.at.saturating_add(skipped);
        Header::Skipped
    }

    fn member_bytes(
        &mut self,
        size: u64,
        room: Option<u64>,
        context: &mut ModuleContext,
    ) -> Option<PartBytes<'o>> {
        let data_at = self.at;
        let available = self.object.length().saturating_sub(data_at);
        let stored = size.min(available);
        if stored < size && context.records_wanted() {
            context.reached_silently(Limit::DamagedStructure);
        }
        let zeros = size.saturating_sub(available).min(BLOCK_LENGTH);
        let blocks_spanned = size.div_ceil(BLOCK_LENGTH).saturating_mul(BLOCK_LENGTH);
        self.at = data_at
            .saturating_add(blocks_spanned)
            .min(self.object.length());
        self.carried_size = 0;
        let whole = stored.saturating_add(zeros);
        let written = match room {
            Some(room) if whole > room => {
                if stored <= room {
                    stored
                } else {
                    room.checked_div(BLOCK_LENGTH)
                        .unwrap_or(0)
                        .saturating_mul(BLOCK_LENGTH)
                }
            }
            Some(_) | None => whole,
        };
        if written == 0 {
            return None;
        }
        if written <= stored {
            return Some(PartBytes::Window {
                offset: data_at,
                length: written,
            });
        }
        let held = self.object.window(data_at, stored)?;
        Some(PartBytes::Regenerable(Box::new(EndedWithZeros::new(
            held,
            data_at,
            written.saturating_sub(stored),
            context.accounts().cloned(),
        ))))
    }
}

const fn child_found_by(found_by: FoundBy, bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    })
}

fn room_for_the_member(context: &ModuleContext) -> Option<u64> {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    }
}
