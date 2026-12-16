use debar_platform::input::ObjectBytes;

use crate::context::ModuleContext;
use crate::executable_layout::{PackingLayout, PackingSection};
use crate::fsg_packed_executables::section_addresses::SectionAddresses;
use crate::little_endian::read_within;
use crate::module::ModuleError;
use crate::object::Object;

const EXCHANGES_THE_STACK: [u8; 2] = [0x87, 0x25];
const MOVES_TO_THE_SOURCE: u8 = 0xbe;
const MOVES_TO_THE_BASE: u8 = 0xbb;
const MOVES_TO_THE_DESTINATION: u8 = 0xbf;
const CALLS: u8 = 0xe8;
const DESTINATION_MOVE_AT: usize = 5;
const SOURCE_MOVE_AT: usize = 10;
const CALL_AT: usize = 16;
const SMALLEST_SECOND_SECTION: u32 = 0x19;
const STACK_BYTES: u32 = 32;
const STACK_SOURCE_AT: u32 = 4;
const STACK_FUNCTIONS_AT: u32 = 16;
const FUNCTIONS_BYTES: u32 = 16;
const ORIGINAL_ENTRY_IN_THE_FUNCTIONS: u32 = 12;
const JUMP_DISPLACEMENT_AT: usize = 163;
const PAST_THE_JUMP: u32 = 167;
const JUMP_FROM: u32 = 0xda;
const JUMP_FROM_AFTER_A_CALL: u32 = 0xe0;
const JUMP_DISPLACEMENT_PAST_ITS_START: u32 = 2;
const JUMP_LENGTH: u32 = 6;
const ENTRY_POINT_PAST_THE_SECOND_SECTION: u32 = 0xe0;
const SUPPORT_FIRST_ENTRY_AT: u32 = 12;
const SUPPORT_DESTINATION_AT: u32 = 4;
const SUPPORT_SOURCE_AT: u32 = 8;
const LIST_END: u32 = 0;
const WORD_LIST_ENDS: [u32; 2] = [1, 2];
const WORD_LIST_CLOSING: u32 = 2;
const WORD_LIST_CLOSING_PAST_THE_END: u32 = 6;
const WORD_LIST_ROOM_LEFT: u32 = 10;
const WORD_LIST_BIAS: u32 = 2;
const PAGE_SHIFT: u32 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    ExchangesTheStack,
    LoadsItsDataFromTheHeaders,
    LoadsThreeRegisters,
}

pub struct Recognised {
    pub form: Form,
    pub empty: PackingSection,
    pub full: PackingSection,
}

pub enum Planned {
    Plan(Plan),
    Next,
    Ended(Ending),
}

pub enum Ending {
    Refused,
    Damaged,
}

pub struct Plan {
    pub room: u32,
    pub second_section: Vec<u8>,
    pub input_at: u32,
    pub addresses: SectionAddresses,
    pub entry_point: u32,
    pub whole_room: bool,
}

pub fn recognised(layout: &PackingLayout, entry_code: &[u8], searched: bool) -> Option<Recognised> {
    let (empty, full) = searched
        .then(|| empty_before_full(&layout.sections))
        .flatten()?;
    let lowest_address = layout
        .sections
        .iter()
        .map(|section| section.virtual_address)
        .min()?;
    let immediate = word_in(entry_code, 1)?;
    let in_the_headers = immediate.wrapping_sub(layout.image_base) < lowest_address;
    let form = match entry_code {
        [first, second, ..] if [*first, *second] == EXCHANGES_THE_STACK => Form::ExchangesTheStack,
        [MOVES_TO_THE_SOURCE, ..] if in_the_headers => Form::LoadsItsDataFromTheHeaders,
        [MOVES_TO_THE_BASE, ..]
            if in_the_headers
                && entry_code.get(DESTINATION_MOVE_AT) == Some(&MOVES_TO_THE_DESTINATION)
                && entry_code.get(SOURCE_MOVE_AT) == Some(&MOVES_TO_THE_SOURCE)
                && entry_past_the_second_section(layout.entry_point_address, &full) =>
        {
            Form::LoadsThreeRegisters
        }
        _ => return None,
    };
    Some(Recognised { form, empty, full })
}

fn empty_before_full(sections: &[PackingSection]) -> Option<(PackingSection, PackingSection)> {
    sections.windows(2).find_map(|pair| match pair {
        [empty, full]
            if empty.length == 0
                && empty.virtual_size != 0
                && full.length != 0
                && full.virtual_size != 0 =>
        {
            Some((*empty, *full))
        }
        _ => None,
    })
}

fn entry_past_the_second_section(entry_point: u32, full: &PackingSection) -> bool {
    let second = full.virtual_address;
    entry_point >= second
        && entry_point.wrapping_sub(second)
            > second.wrapping_sub(ENTRY_POINT_PAST_THE_SECOND_SECTION)
}

pub fn planned(
    object: &Object<'_>,
    layout: &PackingLayout,
    entry_code: &[u8],
    recognised: &Recognised,
    context: &mut ModuleContext,
) -> Result<Planned, ModuleError> {
    let checks = Checks {
        object,
        layout,
        entry_code,
        empty: &recognised.empty,
        full: &recognised.full,
    };
    match recognised.form {
        Form::ExchangesTheStack => checks.exchanging_the_stack(context),
        Form::LoadsItsDataFromTheHeaders => checks.loading_from_the_headers(context),
        Form::LoadsThreeRegisters => checks.loading_three_registers(context),
    }
}

struct Checks<'c, 'o> {
    object: &'c Object<'o>,
    layout: &'c PackingLayout,
    entry_code: &'c [u8],
    empty: &'c PackingSection,
    full: &'c PackingSection,
}

impl Checks<'_, '_> {
    fn exchanging_the_stack(&self, context: &mut ModuleContext) -> Result<Planned, ModuleError> {
        if let Some(ended) = self.sizes_refused(context) {
            return Ok(Planned::Ended(ended));
        }
        let second = self.full.virtual_address;
        let base = self.layout.image_base;
        let Some(exchanged) = word_in(self.entry_code, 2).map(|word| word.wrapping_sub(base))
        else {
            return Ok(Planned::Next);
        };
        if !self.in_the_second_section(exchanged, 4) {
            return Ok(Planned::Next);
        }
        let Some(section) = self.second_section()? else {
            return Ok(Planned::Next);
        };
        let at = |address: u32, past: u32| {
            word_in(
                &section,
                usize::try_from(address.wrapping_sub(second).checked_add(past)?).ok()?,
            )
            .map(|word| word.wrapping_sub(base))
        };
        let Some(stack) = at(exchanged, 0) else {
            return Ok(Planned::Next);
        };
        if !self.in_the_second_section(stack, 4) || !self.in_the_second_section(stack, STACK_BYTES)
        {
            return Ok(Planned::Next);
        }
        let (Some(destination), Some(source), Some(functions)) = (
            at(stack, 0),
            at(stack, STACK_SOURCE_AT),
            at(stack, STACK_FUNCTIONS_AT),
        ) else {
            return Ok(Planned::Next);
        };
        if destination != self.empty.virtual_address
            || !self.source_in(source, self.full.length)
            || !self.in_the_second_section(functions, FUNCTIONS_BYTES)
        {
            return Ok(Planned::Next);
        }
        let Some(original_entry) = at(functions, ORIGINAL_ENTRY_IN_THE_FUNCTIONS) else {
            return Ok(Planned::Next);
        };
        Ok(Planned::Plan(Plan {
            room: self.empty.virtual_size,
            second_section: section,
            input_at: source.wrapping_sub(second),
            addresses: SectionAddresses::starting_at(self.empty.virtual_address),
            entry_point: original_entry,
            whole_room: true,
        }))
    }

    fn loading_from_the_headers(
        &self,
        context: &mut ModuleContext,
    ) -> Result<Planned, ModuleError> {
        if let Some(ended) = self.sizes_refused(context) {
            return Ok(Planned::Ended(ended));
        }
        let Some(support) = self.support_at() else {
            return Ok(Planned::Next);
        };
        let support_bytes = self.full.start.wrapping_sub(support);
        if let Some(ended) = self.support_refused(support, support_bytes, context) {
            return Ok(Planned::Ended(ended));
        }
        let base = self.layout.image_base;
        let file_word = |past: u32| self.file_word(u64::from(support).checked_add(u64::from(past)));
        let (Some(destination), Some(source)) = (
            file_word(SUPPORT_DESTINATION_AT)?,
            file_word(SUPPORT_SOURCE_AT)?,
        ) else {
            return Ok(Planned::Next);
        };
        let (destination, source) = (destination.wrapping_sub(base), source.wrapping_sub(base));
        if !self.source_in(source, self.full.length) || destination != self.empty.virtual_address {
            return Ok(Planned::Next);
        }
        let Some(addresses) = self.address_list(support, support_bytes, destination)? else {
            return Ok(Planned::Next);
        };
        let Some(section) = self.second_section()? else {
            return Ok(Planned::Next);
        };
        let Some(displacement) = word_in(self.entry_code, JUMP_DISPLACEMENT_AT) else {
            return Ok(Planned::Next);
        };
        Ok(Planned::Plan(Plan {
            room: self.empty.virtual_size,
            second_section: section,
            input_at: source.wrapping_sub(self.full.virtual_address),
            addresses,
            entry_point: self
                .layout
                .entry_point_address
                .wrapping_add(PAST_THE_JUMP)
                .wrapping_add(displacement),
            whole_room: false,
        }))
    }

    fn loading_three_registers(&self, context: &mut ModuleContext) -> Result<Planned, ModuleError> {
        let base = self.layout.image_base;
        let Some(support) = self.support_at() else {
            return Ok(Planned::Next);
        };
        let (Some(source), Some(destination)) = (
            word_in(self.entry_code, SOURCE_MOVE_AT.wrapping_add(1)),
            word_in(self.entry_code, DESTINATION_MOVE_AT.wrapping_add(1)),
        ) else {
            return Ok(Planned::Next);
        };
        let (source, destination) = (source.wrapping_sub(base), destination.wrapping_sub(base));
        if !self.source_in(source, self.full.start) || destination != self.empty.virtual_address {
            return Ok(Planned::Next);
        }
        if let Some(ended) = self.sizes_refused(context) {
            return Ok(Planned::Ended(ended));
        }
        let support_bytes = self.full.start.wrapping_sub(support);
        if let Some(ended) = self.support_refused(support, support_bytes, context) {
            return Ok(Planned::Ended(ended));
        }
        let Some(addresses) = self.word_list(support, support_bytes, destination)? else {
            return Ok(Planned::Next);
        };
        let Some(section) = self.second_section()? else {
            return Ok(Planned::Next);
        };
        let jump_from = if self.entry_code.get(CALL_AT) == Some(&CALLS) {
            JUMP_FROM_AFTER_A_CALL
        } else {
            JUMP_FROM
        };
        let entry_point = self.layout.entry_point_address;
        let displacement_at = u64::from(self.full.start)
            .checked_add(u64::from(
                entry_point.wrapping_sub(self.full.virtual_address),
            ))
            .and_then(|at| at.checked_add(u64::from(jump_from)))
            .and_then(|at| at.checked_add(u64::from(JUMP_DISPLACEMENT_PAST_ITS_START)));
        let Some(displacement) = self.file_word(displacement_at)? else {
            return Ok(Planned::Next);
        };
        Ok(Planned::Plan(Plan {
            room: self.empty.virtual_size,
            second_section: section,
            input_at: source.wrapping_sub(self.full.virtual_address),
            addresses,
            entry_point: entry_point
                .wrapping_add(jump_from)
                .wrapping_add(JUMP_LENGTH)
                .wrapping_add(displacement),
            whole_room: false,
        }))
    }

    fn sizes_refused(&self, context: &mut ModuleContext) -> Option<Ending> {
        let room = self.empty.virtual_size;
        let packed = self.full.length;
        if context.admit(u64::from(room.max(packed))).is_err() {
            return Some(Ending::Refused);
        }
        (packed <= SMALLEST_SECOND_SECTION || room <= packed).then_some(Ending::Damaged)
    }

    fn support_at(&self) -> Option<u32> {
        let support = word_in(self.entry_code, 1)?.wrapping_sub(self.layout.image_base);
        (support < self.layout.aligned_header_bytes && u64::from(support) < self.object.length())
            .then_some(support)
    }

    fn support_refused(
        &self,
        support: u32,
        support_bytes: u32,
        context: &mut ModuleContext,
    ) -> Option<Ending> {
        if context.admit(u64::from(support_bytes)).is_err() {
            return Some(Ending::Refused);
        }
        let fetched_end = u64::from(support).checked_add(u64::from(support_bytes));
        (support_bytes == 0 || fetched_end.is_none_or(|end| end > self.object.length()))
            .then_some(Ending::Damaged)
    }

    fn address_list(
        &self,
        support: u32,
        support_bytes: u32,
        destination: u32,
    ) -> Result<Option<SectionAddresses>, ModuleError> {
        let bound = support_bytes.wrapping_sub(4);
        let mut addresses = SectionAddresses::starting_at(destination);
        let mut at = SUPPORT_FIRST_ENTRY_AT;
        while at < bound {
            let Some(entry) = self.file_word(u64::from(support).checked_add(u64::from(at)))? else {
                return Ok(None);
            };
            if entry == LIST_END {
                return Ok(Some(addresses));
            }
            let address = entry.wrapping_sub(self.layout.image_base.wrapping_add(1));
            if !self.in_the_first_section(address) {
                return Ok(None);
            }
            addresses.push(address);
            let Some(next) = at.checked_add(4) else {
                return Ok(None);
            };
            at = next;
        }
        Ok(None)
    }

    fn word_list(
        &self,
        support: u32,
        support_bytes: u32,
        destination: u32,
    ) -> Result<Option<SectionAddresses>, ModuleError> {
        let bound = support_bytes.wrapping_sub(2);
        let mut addresses = SectionAddresses::starting_at(destination);
        let mut at = 0u32;
        while at < bound {
            let Some(bytes) = read_within(
                self.object,
                u64::from(support).saturating_add(u64::from(at)),
                2,
            )?
            else {
                return Ok(None);
            };
            let [low, high] = <[u8; 2]>::try_from(bytes).unwrap_or_default();
            let word = signed_char_word(low, high);
            if WORD_LIST_ENDS.contains(&word) {
                break;
            }
            let address = word
                .wrapping_sub(WORD_LIST_BIAS)
                .wrapping_shl(PAGE_SHIFT)
                .wrapping_sub(self.layout.image_base);
            addresses.push(address);
            if !self.in_the_first_section(address) {
                break;
            }
            let Some(next) = at.checked_add(2) else {
                return Ok(None);
            };
            at = next;
        }
        let closing = self.file_word(
            u64::from(support)
                .checked_add(u64::from(at))
                .and_then(|end| end.checked_add(u64::from(WORD_LIST_CLOSING_PAST_THE_END))),
        )?;
        Ok((at < support_bytes.wrapping_sub(WORD_LIST_ROOM_LEFT)
            && closing == Some(WORD_LIST_CLOSING))
        .then_some(addresses))
    }

    fn in_the_second_section(&self, address: u32, length: u32) -> bool {
        let second = u64::from(self.full.virtual_address);
        let address = u64::from(address);
        second <= address
            && address.saturating_add(u64::from(length))
                <= second.saturating_add(u64::from(self.full.length))
    }

    fn in_the_first_section(&self, address: u32) -> bool {
        address >= self.empty.virtual_address
            && address.wrapping_sub(self.empty.virtual_address) < self.empty.virtual_size
    }

    fn source_in(&self, source: u32, bound: u32) -> bool {
        source >= self.full.virtual_address
            && source.wrapping_sub(self.full.virtual_address) < bound
    }

    fn second_section(&self) -> Result<Option<Vec<u8>>, ModuleError> {
        Ok(read_within(
            self.object,
            u64::from(self.full.start),
            u64::from(self.full.length),
        )?)
    }

    fn file_word(&self, at: Option<u64>) -> Result<Option<u32>, ModuleError> {
        let Some(at) = at else {
            return Ok(None);
        };
        Ok(read_within(self.object, at, 4)?.and_then(|bytes| word_in(&bytes, 0)))
    }
}

fn signed_char_word(low: u8, high: u8) -> u32 {
    let widened = |byte: u8| i32::from(byte.cast_signed());
    (widened(low) | widened(high).wrapping_shl(8)).cast_unsigned()
}

pub fn word_in(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at.checked_add(4)?)?
        .try_into()
        .ok()
        .map(u32::from_le_bytes)
}
