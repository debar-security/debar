use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::context::{ModuleContext, PartOutcome};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::tar::cut_short::EndedWithZeros;
use crate::tar::header::{
    BLOCK_BYTES, Block, EntryType, as_signed_word, checksum_holds, declared_size, entry_type,
    has_posix_magic, name,
};

const BLOCK_LENGTH: u64 = 512;

pub struct Entries<'o> {
    object: Object<'o>,
    posix: bool,
    at: u64,
    carried_size: u64,
    position: u64,
    member: Option<PartBytes<'o>>,
    awaiting_the_member: bool,
    finished: bool,
}

enum Header {
    Ended,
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
            return Ok(Some(ModuleOutput::Part(Part {
                bytes,
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                },
            })));
        }
        if std::mem::take(&mut self.awaiting_the_member)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.finished = true;
        }
        while !self.finished {
            match self.header(context)? {
                Header::Skipped => {}
                Header::Ended => self.finished = true,
                Header::Damaged { at } => {
                    self.finished = true;
                    return Err(ModuleError::Damaged { at });
                }
                Header::Member { entry, room } => {
                    self.member = self.member_bytes(entry.real_size, room);
                    return Ok(Some(ModuleOutput::Entry(entry)));
                }
            }
        }
        Ok(None)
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
            return Ok(Header::Ended);
        }
        if context.admit(0).is_err() || read < BLOCK_LENGTH {
            return Ok(Header::Ended);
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
        match declared_size(&block) {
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

    fn member_bytes(&mut self, size: u64, room: Option<u64>) -> Option<PartBytes<'o>> {
        let data_at = self.at;
        let available = self.object.length().saturating_sub(data_at);
        let stored = size.min(available);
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
            written.saturating_sub(stored),
        ))))
    }
}

fn room_for_the_member(context: &ModuleContext) -> Option<u64> {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) => Some(largest.min(left)),
        (largest, left) => largest.or(left),
    }
}
