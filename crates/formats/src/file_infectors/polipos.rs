use debar_platform::input::{InputError, ObjectBytes as _};
use memchr::memchr2_iter;

use super::{Suspect, lies_in};
use crate::charged_instructions::charge_instructions;
use crate::executable_layout::{AddressIndex, AddressMap as _, MappedSection};
use crate::little_endian::Fields;
use crate::signature_program::ExecutableSectionFacts;

const SECTIONS_OF_A_CARRIER: std::ops::RangeInclusive<usize> = 3..=12;
const LAST_PLACE_OF_THE_NEW_HEADER: u32 = 0x800;
const MACHINE_AT: usize = 4;
const INTEL_386: u16 = 0x14c;
const SUBSYSTEM_AT: usize = 68;
const WITH_WINDOWS: u16 = 2;
const WITH_A_CONSOLE: u16 = 3;
const STACK_RESERVED_AT: usize = 72;
const LEAST_STACK: u32 = 0x8_0000;
const BODY_FLAGS: u32 = 0xe000_0060;
const BODY_IN_MEMORY: std::ops::RangeInclusive<u32> = 40_001..=69_999;
const LARGEST_SEARCHED_SECTION: u32 = 1 << 30;
const MOST_TARGETS: usize = 1280;
const CALL: u8 = 0xe8;
const JUMP: u8 = 0xe9;
const BRANCH_BYTES: u32 = 5;
const BRANCHES_STARTING_IN_A_PIECE: u32 = 16 * 1024;
const PROLOGUE_BYTES: usize = 9;
const PROLOGUE_BYTES_IN_THE_SECTION: u32 = 9;
const INSTRUCTIONS_FOR_EACH_BRANCH: u64 = 105;
const INSTRUCTIONS_FOR_EACH_BRANCH_TO_THE_BODY: u64 = 105;
const INSTRUCTIONS_FOR_EACH_TARGET: u64 = 350;
const BYTES_SEARCHED_IN_AN_INSTRUCTION: u32 = 4;

pub fn marks(suspect: &Suspect<'_, '_>) -> Result<bool, InputError> {
    let Some(body) = body_of(suspect) else {
        return Ok(false);
    };
    let Some(code) = suspect.executable.sections.first() else {
        return Ok(false);
    };
    if !(BRANCH_BYTES..=LARGEST_SEARCHED_SECTION).contains(&code.length) {
        return Ok(false);
    }
    let mut targets = Targets {
        suspect,
        body,
        addresses: addresses_of(suspect),
        seen: Vec::new(),
    };
    let mut piece = Vec::new();
    let branches_start_before = code.length.saturating_sub(BRANCH_BYTES);
    let mut at = 0;
    while at < branches_start_before {
        let starting = branches_start_before
            .saturating_sub(at)
            .min(BRANCHES_STARTING_IN_A_PIECE);
        let length = starting.saturating_add(BRANCH_BYTES).saturating_sub(1);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        suspect.object.read_at(
            u64::from(code.start).saturating_add(u64::from(at)),
            &mut piece,
        )?;
        charge_instructions(
            &suspect.work,
            u64::from(length.div_ceil(BYTES_SEARCHED_IN_AN_INSTRUCTION)),
        )?;
        let first_address = code.virtual_address.wrapping_add(at);
        match targets.led_to_by(&piece, first_address)? {
            Search::Found => return Ok(true),
            Search::Ends => return Ok(false),
            Search::GoesOn => {}
        }
        at = at.saturating_add(starting);
    }
    Ok(false)
}

fn body_of<'s>(suspect: &Suspect<'s, '_>) -> Option<&'s ExecutableSectionFacts> {
    let file_header = Fields::of(&suspect.headers.file_header);
    let optional_header = Fields::of(&suspect.headers.optional_header);
    let may_carry_it = SECTIONS_OF_A_CARRIER.contains(&suspect.executable.sections.len())
        && suspect.headers.new_header_at <= LAST_PLACE_OF_THE_NEW_HEADER
        && file_header.u16_at(MACHINE_AT) == INTEL_386
        && [WITH_WINDOWS, WITH_A_CONSOLE].contains(&optional_header.u16_at(SUBSYSTEM_AT))
        && optional_header.u32_at(STACK_RESERVED_AT) >= LEAST_STACK;
    let (_, behind_the_first) = suspect.executable.sections.split_first()?;
    behind_the_first.iter().rev().find(|section| {
        may_carry_it
            && section.length > 0
            && BODY_IN_MEMORY.contains(&section.virtual_size)
            && section.characteristics == BODY_FLAGS
    })
}

fn addresses_of(suspect: &Suspect<'_, '_>) -> AddressIndex {
    let mapped: Vec<MappedSection> = suspect
        .executable
        .sections
        .iter()
        .map(|section| MappedSection {
            virtual_address: section.virtual_address,
            start: section.start,
            length: section.length,
        })
        .collect();
    AddressIndex::of(
        suspect.executable.header_bytes,
        &mapped,
        suspect.object.length(),
    )
}

enum Search {
    Found,
    Ends,
    GoesOn,
}

struct Targets<'t, 's, 'o> {
    suspect: &'t Suspect<'s, 'o>,
    body: &'t ExecutableSectionFacts,
    addresses: AddressIndex,
    seen: Vec<u32>,
}

impl Targets<'_, '_, '_> {
    fn led_to_by(&mut self, piece: &[u8], first_address: u32) -> Result<Search, InputError> {
        let fields = Fields::of(piece);
        let last_operand = piece.len().saturating_sub(4);
        for at in memchr2_iter(CALL, JUMP, piece.get(..last_operand).unwrap_or_default()) {
            let work = &self.suspect.work;
            charge_instructions(work, INSTRUCTIONS_FOR_EACH_BRANCH)?;
            let distance = fields.u32_at(at.saturating_add(1));
            let target = first_address
                .wrapping_add(u32::try_from(at).unwrap_or(u32::MAX))
                .wrapping_add(BRANCH_BYTES)
                .wrapping_add(distance);
            let Some(target) = self
                .addresses
                .file_offset(target)
                .filter(|target| lies_in(self.body, *target, PROLOGUE_BYTES_IN_THE_SECTION))
            else {
                continue;
            };
            charge_instructions(work, INSTRUCTIONS_FOR_EACH_BRANCH_TO_THE_BODY)?;
            let Err(place) = self.seen.binary_search(&target) else {
                continue;
            };
            charge_instructions(work, INSTRUCTIONS_FOR_EACH_TARGET)?;
            self.seen.insert(place, target);
            if self.a_prologue_stands_at(target)? {
                return Ok(Search::Found);
            }
            if self.seen.len() >= MOST_TARGETS {
                return Ok(Search::Ends);
            }
        }
        Ok(Search::GoesOn)
    }

    fn a_prologue_stands_at(&self, target: u32) -> Result<bool, InputError> {
        let mut code = [0; PROLOGUE_BYTES];
        self.suspect.object.read_at(u64::from(target), &mut code)?;
        Ok(matches!(
            code,
            [0x55, 0x8b, 0xec, 0x60, ..]
                | [0x55, 0x8b, 0xec, 0x83, 0xec, _, 0x60, ..]
                | [0x55, 0x8b, 0xec, 0x81, 0xec, _, _, 0, 0]
        ))
    }
}
