use std::collections::VecDeque;

use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::after_an_archives_end::what_follows_the_end;
use crate::context::{ModuleContext, PartOutcome};
use crate::cpio::header::{LARGEST_HEADER_BYTES, Layout};
use crate::cpio::name::{LONGEST_NAME_READ, cleaned, is_the_trailer};
use crate::facts::Fact;
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const SEARCHED_AT_ONCE: u64 = 64 * 1024;

pub struct Entries<'o> {
    object: Object<'o>,
    layout: Layout,
    at: u64,
    position: u64,
    name: Vec<u8>,
    trailer_seen: bool,
    damage_at: Option<u64>,
    entry_after_the_damage: Option<ContainerEntry>,
    member: Option<(FoundBy, PartBytes<'o>)>,
    after_the_end: VecDeque<ObjectWindow>,
    awaiting_the_member: bool,
    finished: bool,
}

enum Step<'o> {
    Ended,
    EndedByZeros {
        at: u64,
    },
    Skipped,
    Entry {
        entry: ContainerEntry,
        member: Option<(FoundBy, PartBytes<'o>)>,
    },
}

impl<'o> Entries<'o> {
    pub const fn new(object: Object<'o>, layout: Layout) -> Self {
        Self {
            object,
            layout,
            at: 0,
            position: 0,
            name: Vec::new(),
            trailer_seen: false,
            damage_at: None,
            entry_after_the_damage: None,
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
        if let Some(entry) = self.entry_after_the_damage.take() {
            return Ok(Some(ModuleOutput::Entry(entry)));
        }
        if let Some((found_by, bytes)) = self.member.take() {
            self.awaiting_the_member = found_by == FoundBy::TheReference;
            return Ok(Some(child_found_by(found_by, bytes)));
        }
        if std::mem::take(&mut self.awaiting_the_member)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.finished = true;
        }
        while !self.finished {
            match self.step(context) {
                Ok(Step::Skipped) => {}
                Ok(Step::Ended) => self.finished = true,
                Ok(Step::EndedByZeros { at }) => {
                    self.finished = true;
                    self.note_what_follows_the_zeros(at, context)?;
                }
                Ok(Step::Entry { entry, member }) => {
                    self.member = member;
                    if let Some(found) = self.damage_found(context) {
                        self.entry_after_the_damage = Some(entry);
                        return Ok(Some(found));
                    }
                    return Ok(Some(ModuleOutput::Entry(entry)));
                }
                Err(error) => {
                    self.finished = true;
                    if matches!(error, ModuleError::Damaged { .. }) {
                        context.reached_silently(Limit::DamagedStructure);
                    }
                    return Err(error);
                }
            }
        }
        if let Some(found) = self.damage_found(context) {
            return Ok(Some(found));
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
    fn damage_found(&mut self, context: &mut ModuleContext) -> Option<ModuleOutput<'o>> {
        let at = self.damage_at.take()?;
        context.reached_silently(Limit::DamagedStructure);
        Some(ModuleOutput::Fact(Fact::BrokenStructure { at }))
    }

    fn step(&mut self, context: &ModuleContext) -> Result<Step<'o>, ModuleError> {
        let header_at = self.at;
        let header_bytes = self.layout.header_bytes();
        let length = self.object.length();
        let left = length.saturating_sub(header_at);
        if left == 0 {
            return Ok(Step::Ended);
        }
        let mut buffer = [0u8; LARGEST_HEADER_BYTES];
        if left < u64::try_from(header_bytes).unwrap_or(u64::MAX) {
            return self.remainder_shorter_than_a_header(header_at, left, &mut buffer);
        }
        let held = buffer.get_mut(..header_bytes).unwrap_or_default();
        self.object.read_at(header_at, held)?;
        self.at = header_at.saturating_add(u64::try_from(header_bytes).unwrap_or(0));
        if self.trailer_seen && self.layout.magic_is_zero(held) {
            return Ok(Step::EndedByZeros { at: header_at });
        }
        let header = self
            .layout
            .parse(held)
            .map_err(|_| ModuleError::Damaged { at: header_at })?;
        self.position = self.position.saturating_add(1);
        if header.name_size != 0 {
            self.read_name(header_at, header.name_size)?;
        }
        if header.file_size == 0 {
            return Ok(Step::Skipped);
        }
        let data_end = self.at.saturating_add(u64::from(header.file_size));
        if data_end > length {
            self.damage_at = Some(length);
        }
        let found_by = if header.data_is_scanned {
            FoundBy::TheReference
        } else {
            FoundBy::DebarAlone
        };
        let member = self
            .member_bytes(header.file_size)
            .filter(|_| header.data_is_scanned || context.accounts().is_some())
            .map(|bytes| (found_by, bytes));
        self.at = self
            .at
            .saturating_add(u64::from(self.layout.data_with_padding(header.file_size)));
        Ok(Step::Entry {
            entry: ContainerEntry {
                name: Some(self.name.clone()),
                compressed_size: u64::from(header.file_size),
                real_size: u64::from(header.file_size),
                encrypted: false,
                position: self.position,
            },
            member,
        })
    }

    fn note_what_follows_the_zeros(
        &mut self,
        at: u64,
        context: &ModuleContext,
    ) -> Result<(), ModuleError> {
        let Some(accounts) = context.accounts() else {
            return Ok(());
        };
        let Some(rest) = what_follows_the_end(&self.object, at, 1, accounts)? else {
            return Ok(());
        };
        self.after_the_end.push_back(rest);
        let archive = accounts.read_apart(&self.object);
        let later = match first_header_from(&archive, self.layout, rest.offset) {
            Err(InputError::WorkSpent) => None,
            later => later?,
        };
        if let Some(offset) = later.filter(|later| *later != rest.offset) {
            self.after_the_end.push_back(ObjectWindow {
                offset,
                length: rest.end().saturating_sub(offset),
            });
        }
        Ok(())
    }

    fn remainder_shorter_than_a_header(
        &self,
        header_at: u64,
        left: u64,
        buffer: &mut [u8; LARGEST_HEADER_BYTES],
    ) -> Result<Step<'o>, ModuleError> {
        let remainder = usize::try_from(left)
            .ok()
            .and_then(|length| buffer.get_mut(..length))
            .unwrap_or_default();
        self.object.read_at(header_at, remainder)?;
        if self.trailer_seen && remainder.iter().all(|byte| *byte == 0) {
            Ok(Step::Ended)
        } else {
            Err(ModuleError::Damaged { at: header_at })
        }
    }

    fn read_name(&mut self, header_at: u64, declared: u32) -> Result<(), ModuleError> {
        let read = u64::from(declared).min(LONGEST_NAME_READ);
        let left = self.object.length().saturating_sub(self.at);
        if u64::from(declared) > left {
            self.damage_at = Some(self.object.length());
        }
        let length = usize::try_from(read).map_err(|_| ModuleError::Damaged { at: header_at })?;
        if read > left {
            return Err(ModuleError::Damaged { at: header_at });
        }
        let mut bytes = vec![0u8; length];
        self.object.read_at(self.at, &mut bytes)?;
        self.name = cleaned(&bytes);
        self.trailer_seen |= is_the_trailer(&self.name);
        let read_bytes = u32::try_from(read).unwrap_or(u32::MAX);
        let after = self.layout.bytes_after_the_name(declared, read_bytes);
        self.at = self
            .at
            .saturating_add(read)
            .saturating_add(u64::from(after));
        Ok(())
    }

    fn member_bytes(&self, declared: u32) -> Option<PartBytes<'o>> {
        let available = self.object.length().saturating_sub(self.at);
        if available == 0 {
            return None;
        }
        Some(PartBytes::Window {
            offset: self.at,
            length: u64::from(declared).min(available),
        })
    }
}

fn first_header_from(
    archive: &Object<'_>,
    layout: Layout,
    from: u64,
) -> Result<Option<u64>, InputError> {
    let mut at = from;
    let mut piece = Vec::new();
    while at < archive.length() {
        let taken = archive.length().saturating_sub(at).min(SEARCHED_AT_ONCE);
        piece.resize(usize::try_from(taken).unwrap_or(0), 0);
        archive
            .work()
            .charge_bytes_within_the_budget(ByteWork::Digested, taken)?;
        archive.read_at(at, &mut piece)?;
        let left = archive.length().saturating_sub(at);
        if let Some(found) = layout.first_header_in(&piece, left) {
            return Ok(Some(
                at.saturating_add(u64::try_from(found).unwrap_or(u64::MAX)),
            ));
        }
        if taken == left {
            break;
        }
        at = at.saturating_add(taken.saturating_sub(LARGEST_HEADER_BYTES.try_into().unwrap_or(0)));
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
