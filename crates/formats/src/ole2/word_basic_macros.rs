use std::rc::Rc;

use debar_matching::DecodingWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::little_endian::Fields;
use crate::module::{ModuleError, ModuleOutput};
use crate::ole2::fields_in_order::{ByteOrder, FieldsInOrder};
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, StreamChain};
use crate::ole2::stream_decoding::{matched_as_a_macro, what_fits_of};
use crate::ole2::streams_read_again::{NotOpened, StreamsReadAgain};
use crate::pulled::SOURCE_READ_BYTES;

const FORMAT_VERSION_AT: u64 = 2;
const FIRST_VERSION_OF_WORD_97: u16 = 0xc0;
const COMMANDS_PLACE_AT: u64 = 0x118;
const COMMANDS_MARK_BYTES: u32 = 1;
const MACRO_TABLE: u8 = 0x01;
const MACRO_BYTES: usize = 24;
const MACRO_TABLE_ENTRY_BYTES: u64 = 24;
const MACRO_KEY_AT: usize = 1;
const MACRO_LENGTH_AT: usize = 12;
const MACRO_OFFSET_AT: usize = 20;
const KEY_ASSIGNMENTS: u8 = 0x03;
const MENU_ITEMS: u8 = 0x05;
const MACRO_TITLES: u8 = 0x10;
const MACRO_NAMES: u8 = 0x11;
const TOOLBARS: u8 = 0x12;
const END_OF_THE_COMMANDS: u8 = 0x40;
const TITLES_IN_UNICODE: u16 = 0xffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct MacroAt {
    offset: u32,
    length: u32,
    key: u8,
}

impl MacroAt {
    fn listed_as(listed: &[u8; MACRO_BYTES]) -> Self {
        let numbers = Fields::of(listed);
        Self {
            offset: numbers.u32_at(MACRO_OFFSET_AT),
            length: numbers.u32_at(MACRO_LENGTH_AT),
            key: listed.get(MACRO_KEY_AT).copied().unwrap_or(0),
        }
    }

    fn end(self) -> u64 {
        u64::from(self.offset).saturating_add(u64::from(self.length))
    }
}

enum MacroTable {
    Lists(ChargedList<MacroAt>),
    IsAbsent,
    Unreadable,
    WithoutMemory,
}

enum Commands {
    MacroTableFollows,
    GoOn,
    HoldNoMacroTable,
    ToolbarsFollow,
    Unreadable,
}

pub struct WordBasicMacros<'o> {
    document: ChainedStream<'o>,
    chain: StreamChain,
    macros: ChargedList<MacroAt>,
    is_of_a_version_with_such_macros: bool,
}

impl<'o> WordBasicMacros<'o> {
    pub fn of(
        sectors: &Rc<Sectors<'o>>,
        chain: StreamChain,
        read_again: &mut StreamsReadAgain,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        let document = match read_again.opened(sectors, chain)? {
            Ok(document) => document,
            Err(NotOpened::ReadTooOften) => {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(None);
            }
            Err(NotOpened::WithoutMemory) => return Ok(None),
        };
        let Some(along) = document.read_apart() else {
            return Ok(None);
        };
        let mut fields = FieldsInOrder::of(along, context.work());
        let is_of_a_version_with_such_macros = is_older_than_word_97(&mut fields)?;
        let table = macro_table_in(&mut fields, context.regenerated_reading())?;
        read_again.has_read(sectors, chain, fields.bytes_read());
        let left_out_under = match table {
            MacroTable::Lists(macros) => {
                return Ok(Some(Self {
                    document,
                    chain,
                    macros,
                    is_of_a_version_with_such_macros,
                }));
            }
            MacroTable::WithoutMemory => Limit::RegeneratedReadingMemory,
            MacroTable::Unreadable if is_of_a_version_with_such_macros => Limit::DamagedStructure,
            MacroTable::IsAbsent | MacroTable::Unreadable => {
                context
                    .content_owed()
                    .was_never_of_this_format("a Word document without a table of macros");
                return Ok(None);
            }
        };
        context
            .left_out_under(left_out_under)
            .settles(context.content_owed());
        Ok(None)
    }

    pub fn may_be_in(
        document: ChainedStream<'_>,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        let mut fields = FieldsInOrder::of(document, context.work());
        Ok(is_older_than_word_97(&mut fields)?
            && match macro_table_in(&mut fields, context.regenerated_reading())? {
                MacroTable::IsAbsent => false,
                MacroTable::Lists(macros) => !macros.is_empty(),
                MacroTable::Unreadable | MacroTable::WithoutMemory => true,
            })
    }

    pub fn next(
        &mut self,
        sectors: &Sectors<'o>,
        read_again: &mut StreamsReadAgain,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        while let Some(macro_at) = self.macros.pop() {
            if macro_at.length == 0 {
                continue;
            }
            if macro_at.end() > self.document.length() {
                if self.is_of_a_version_with_such_macros {
                    context.reached_silently(Limit::DamagedStructure);
                }
                continue;
            }
            if !read_again.may_read_more_of(sectors, self.chain) {
                context.reached_silently(Limit::DamagedStructure);
                return Ok(None);
            }
            let owed = context.content_owed();
            let length = match what_fits_of(u64::from(macro_at.length), context) {
                Ok(length) => length,
                Err(limit) => {
                    context.left_out_under(limit).settles(owed);
                    return Ok(None);
                }
            };
            read_again.has_read(sectors, self.chain, length);
            return Ok(Some(owed.handed_on_as(matched_as_a_macro(
                self.deciphered(macro_at, length, context)?,
            ))));
        }
        Ok(None)
    }

    fn deciphered(
        &self,
        macro_at: MacroAt,
        length: u64,
        context: &ModuleContext,
    ) -> Result<Rc<dyn ObjectBytes>, ModuleError> {
        let mut production = context.produce()?;
        let mut at = u64::from(macro_at.offset);
        let end = at.saturating_add(length);
        let mut piece = Vec::new();
        while at < end {
            let wanted = end.saturating_sub(at).min(SOURCE_READ_BYTES);
            context
                .work()
                .charge_decoding_within_the_budget(DecodingWork::Kept { bytes: wanted })?;
            piece.resize(usize::try_from(wanted).unwrap_or(0), 0);
            self.document.read_at(at, &mut piece)?;
            for byte in &mut piece {
                *byte ^= macro_at.key;
            }
            production.write(&piece)?;
            at = at.saturating_add(wanted);
        }
        Ok(production.finished())
    }
}

fn is_older_than_word_97<S: ObjectBytes>(
    fields: &mut FieldsInOrder<S>,
) -> Result<bool, InputError> {
    fields.at = FORMAT_VERSION_AT;
    Ok(fields
        .u16(ByteOrder::LittleEndian)?
        .is_some_and(|version| version < FIRST_VERSION_OF_WORD_97))
}

fn macro_table_in<S: ObjectBytes>(
    fields: &mut FieldsInOrder<S>,
    memory: &BoundedMemory,
) -> Result<MacroTable, InputError> {
    fields.at = COMMANDS_PLACE_AT;
    let (Some(offset), Some(length)) = (
        fields.u32(ByteOrder::LittleEndian)?,
        fields.u32(ByteOrder::LittleEndian)?,
    ) else {
        return Ok(MacroTable::IsAbsent);
    };
    if length == 0 {
        return Ok(MacroTable::IsAbsent);
    }
    let end = u64::from(offset.wrapping_add(length));
    fields.at = u64::from(offset.wrapping_add(COMMANDS_MARK_BYTES));
    if fields.at > end {
        return Ok(MacroTable::Unreadable);
    }
    while fields.at < end {
        match next_commands(fields)? {
            Commands::MacroTableFollows => return macros_listed(fields, memory),
            Commands::GoOn => {}
            Commands::HoldNoMacroTable => return Ok(MacroTable::IsAbsent),
            Commands::ToolbarsFollow => {
                return Ok(if a_macro_is_listed_before(end, fields)? {
                    MacroTable::Unreadable
                } else {
                    MacroTable::IsAbsent
                });
            }
            Commands::Unreadable => return Ok(MacroTable::Unreadable),
        }
    }
    Ok(MacroTable::IsAbsent)
}

fn next_commands<S: ObjectBytes>(fields: &mut FieldsInOrder<S>) -> Result<Commands, InputError> {
    let passed_over = match fields.u8()? {
        Some(MACRO_TABLE) => return Ok(Commands::MacroTableFollows),
        Some(END_OF_THE_COMMANDS) => return Ok(Commands::HoldNoMacroTable),
        Some(TOOLBARS) => return Ok(Commands::ToolbarsFollow),
        Some(KEY_ASSIGNMENTS) => key_assignments_passed_over(fields)?,
        Some(MENU_ITEMS) => menu_items_passed_over(fields)?,
        Some(MACRO_TITLES) => macro_titles_passed_over(fields)?,
        Some(MACRO_NAMES) => macro_names_passed_over(fields)?,
        Some(_) | None => None,
    };
    Ok(match passed_over {
        Some(()) => Commands::GoOn,
        None => Commands::Unreadable,
    })
}

fn a_macro_is_listed_before<S: ObjectBytes>(
    end: u64,
    fields: &mut FieldsInOrder<S>,
) -> Result<bool, InputError> {
    let mut a_table_reaches = [0u64; MACRO_BYTES];
    let mut last_read = [0u8; MACRO_BYTES];
    while fields.at < end {
        let Some(byte) = fields.u8()? else {
            return Ok(false);
        };
        last_read.rotate_left(1);
        if let Some(last) = last_read.last_mut() {
            *last = byte;
        }
        let read_up_to = fields.at;
        let in_step = read_up_to
            .checked_rem(MACRO_TABLE_ENTRY_BYTES)
            .and_then(|step| usize::try_from(step).ok())
            .unwrap_or(0);
        let ends_an_entry = a_table_reaches
            .get(in_step)
            .is_some_and(|reaches| *reaches >= read_up_to);
        let listed = MacroAt::listed_as(&last_read);
        if ends_an_entry && listed.length > 0 && listed.end() <= fields.length() {
            return Ok(true);
        }
        if let [.., MACRO_TABLE, low, high] = last_read {
            let entries = u64::from(u16::from_le_bytes([low, high]));
            let reaches =
                read_up_to.saturating_add(entries.saturating_mul(MACRO_TABLE_ENTRY_BYTES));
            if reaches <= end
                && let Some(farthest) = a_table_reaches.get_mut(in_step)
            {
                *farthest = reaches.max(*farthest);
            }
        }
    }
    Ok(false)
}

fn macros_listed<S: ObjectBytes>(
    fields: &mut FieldsInOrder<S>,
    memory: &BoundedMemory,
) -> Result<MacroTable, InputError> {
    let mut macros = ChargedList::within(memory);
    let Some(count) = fields.u16(ByteOrder::LittleEndian)? else {
        return Ok(MacroTable::Unreadable);
    };
    for _ in 0..count {
        let Some(listed) = fields.bytes::<MACRO_BYTES>()? else {
            return Ok(MacroTable::Unreadable);
        };
        if !macros.pushed(MacroAt::listed_as(&listed)) {
            return Ok(MacroTable::WithoutMemory);
        }
    }
    macros.sort_unstable();
    macros.join_neighbours(|before, next| before == next);
    Ok(MacroTable::Lists(macros))
}

fn key_assignments_passed_over<S: ObjectBytes>(
    fields: &mut FieldsInOrder<S>,
) -> Result<Option<()>, InputError> {
    let Some(assignments) = fields.u8()? else {
        return Ok(None);
    };
    fields.skip(u64::from(assignments).saturating_mul(14));
    let Some(mut more) = fields.u8()? else {
        return Ok(None);
    };
    if more == 0 {
        let after_the_count = fields.at;
        match fields.bytes()? {
            Some([2, counted_again]) => more = counted_again,
            Some(_) => fields.at = after_the_count,
            None => return Ok(None),
        }
    }
    if more > 0 {
        fields.skip(u64::from(more).saturating_mul(4).saturating_add(1));
    }
    Ok(Some(()))
}

fn menu_items_passed_over<S: ObjectBytes>(
    fields: &mut FieldsInOrder<S>,
) -> Result<Option<()>, InputError> {
    let Some(items) = fields.u16(ByteOrder::LittleEndian)? else {
        return Ok(None);
    };
    fields.skip(u64::from(items).saturating_mul(12));
    Ok(Some(()))
}

fn macro_titles_passed_over<S: ObjectBytes>(
    fields: &mut FieldsInOrder<S>,
) -> Result<Option<()>, InputError> {
    let Some(mut bytes) = fields.u16(ByteOrder::LittleEndian)? else {
        return Ok(None);
    };
    let in_unicode = bytes == TITLES_IN_UNICODE;
    if in_unicode {
        let Some(counted_again) = fields.u16(ByteOrder::LittleEndian)? else {
            return Ok(None);
        };
        bytes = counted_again;
    }
    if i16::from_ne_bytes(bytes.to_ne_bytes()) <= 0 {
        return Ok(Some(()));
    }
    let Some(characters) = fields.u8()?.map(u64::from) else {
        return Ok(None);
    };
    fields.skip(if in_unicode {
        characters.saturating_mul(2).saturating_add(3)
    } else {
        characters.saturating_add(2)
    });
    Ok(Some(()))
}

fn macro_names_passed_over<S: ObjectBytes>(
    fields: &mut FieldsInOrder<S>,
) -> Result<Option<()>, InputError> {
    let Some(names) = fields.u16(ByteOrder::LittleEndian)? else {
        return Ok(None);
    };
    for _ in 0..names {
        fields.skip(2);
        let Some(characters) = fields.u8()? else {
            return Ok(None);
        };
        fields.skip(u64::from(characters).saturating_add(1));
    }
    Ok(Some(()))
}
