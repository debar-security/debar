use std::collections::VecDeque;

use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::after_an_archives_end::what_follows_the_end;
use crate::context::{ModuleContext, PartOutcome};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::tar::cut_short::EndedWithZeros;
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, EntryType, as_signed_word, checksum_holds, declared_size,
    entry_type, has_posix_magic, name, size_the_format_declares,
};

const BLOCKS_READ_AT_ONCE: u64 = 128 * BLOCK_LENGTH;

pub struct Entries<'o> {
    object: Object<'o>,
    posix: bool,
    at: u64,
    carried_size: u64,
    position: u64,
    member: Option<PartBytes<'o>>,
    after_the_end: VecDeque<ObjectWindow>,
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
    pub const fn new(object: Object<'o>, posix: bool) -> Self {
        Self {
            object,
            posix,
            at: 0,
            carried_size: 0,
            position: 0,
            member: None,
            after_the_end: VecDeque::new(),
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
        Ok(self
            .after_the_end
            .pop_front()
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
        let mut end = header_at;
        if checksum_holds(block) && block.iter().any(|byte| *byte != 0) {
            let data_at = header_at.saturating_add(BLOCK_LENGTH);
            let (data, blocks) = self.data_the_format_declares(data_at, block);
            end = data_at.saturating_add(blocks);
            if entry_type(block) == EntryType::Member && data.length > 0 {
                self.after_the_end.push_back(data);
            }
        }
        if let Some(rest) = what_follows_the_end(&self.object, end, BLOCK_LENGTH, accounts)? {
            self.after_the_end.push_back(rest);
            let archive = accounts.read_apart(&self.object);
            let later = first_header_from(&archive, rest.offset)
                .or_else(|error| match error {
                    InputError::WorkSpent => Ok(None),
                    error => Err(error),
                })?
                .filter(|later| *later != rest.offset);
            self.after_the_end.extend(later.map(|offset| ObjectWindow {
                offset,
                length: rest.end().saturating_sub(offset),
            }));
        }
        Ok(Header::EndedByAZero)
    }

    fn data_the_format_declares(&self, at: u64, header: &Block) -> (ObjectWindow, u64) {
        let size = match entry_type(header) {
            EntryType::NotFollowed => 0,
            EntryType::Member | EntryType::DataSkipped => {
                size_the_format_declares(header).unwrap_or(0)
            }
        };
        let present = self.object.length().saturating_sub(at);
        let data = ObjectWindow {
            offset: at,
            length: size.min(present),
        };
        let blocks = size.div_ceil(BLOCK_LENGTH).saturating_mul(BLOCK_LENGTH);
        (data, blocks)
    }

    fn data_skipped(&mut self) -> Header {
        let size = self.carried_size;
        let into_the_block = size.checked_rem(BLOCK_LENGTH).unwrap_or(0);
        let past_the_block = BLOCK_LENGTH.saturating_sub(into_the_block);
        let skipped = if into_the_block != 0 || size == 0 {
            size.saturating_add(past_the_block)
        } else {
            size
        };
        if as_signed_word(skipped) < 0 {
            return Header::Ended;
        }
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

fn first_header_from(archive: &Object<'_>, from: u64) -> Result<Option<u64>, InputError> {
    let mut at = from;
    let mut blocks = Vec::new();
    while at < archive.length() {
        let taken = archive.length().saturating_sub(at).min(BLOCKS_READ_AT_ONCE);
        blocks.resize(usize::try_from(taken).unwrap_or(0), 0);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, taken)?;
        archive.read_at(at, &mut blocks)?;
        let (whole, _) = blocks.as_chunks::<BLOCK_BYTES>();
        if let Some(found) = whole.iter().position(checksum_holds) {
            let found = u64::try_from(found).unwrap_or(u64::MAX);
            return Ok(Some(at.saturating_add(found.saturating_mul(BLOCK_LENGTH))));
        }
        at = at.saturating_add(taken);
    }
    Ok(None)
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
