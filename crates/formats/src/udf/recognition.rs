use debar_platform::input::{InputError, ObjectBytes};

use crate::iso_9660::structures_used::{StructureRead, StructuresUsed};
use crate::iso_9660::volume::{SECTOR_DATA_BYTES, Volume};
use crate::object::Object;

pub const FIRST_MARK_AT: u64 = 32_768;
const STRUCTURE_BYTES: usize = 2048;
const DISTANCES_BETWEEN_STRUCTURES: [u64; 5] = [2048, 4096, 8192, 16_384, 32_768];
const STRUCTURES_AFTER_THE_FIRST: u64 = 8;
const MARK_LENGTH: usize = 7;
const SECTORS_THAT_MAY_HOLD_MARKS: u64 = 64;
const SHORTEST_STRUCTURE: u64 = 7;
const UNITS_FOR_A_STRUCTURE: u64 = 16;
const BYTES_THAT_MAY_HOLD_STRUCTURES: u64 = 8 * 1024 * 1024;
const STANDARD_IDENTIFIER: std::ops::Range<usize> = 1..6;
const NAMES_OF_THE_STANDARD: [&[u8]; 2] = [b"NSR02", b"NSR03"];
const NAMES_AROUND_IT: [&[u8]; 2] = [b"BEA01", b"TEA01"];
const NAMES_BESIDE_IT: [&[u8]; 5] = [b"BEA01", b"TEA01", b"BOOT2", b"CD001", b"CDW02"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarksOfTheStandard {
    Stand,
    MayHaveBeenCutOff,
    Lack,
}

impl MarksOfTheStandard {
    pub fn in_the_first_structures_of(object: &Object<'_>) -> Result<Self, InputError> {
        let mut found = Self::Lack;
        for distance in DISTANCES_BETWEEN_STRUCTURES {
            match Self::in_structures_apart(distance, object)? {
                Self::Stand => return Ok(Self::Stand),
                Self::MayHaveBeenCutOff => found = Self::MayHaveBeenCutOff,
                Self::Lack => {}
            }
        }
        Ok(
            if found == Self::MayHaveBeenCutOff && !holds_a_mark_alone(object)? {
                Self::Lack
            } else {
                found
            },
        )
    }

    fn in_structures_apart(distance: u64, object: &Object<'_>) -> Result<Self, InputError> {
        let mut only_structures_so_far = true;
        for nth in 1..=BYTES_THAT_MAY_HOLD_STRUCTURES
            .checked_div(distance)
            .unwrap_or(0)
        {
            if nth > STRUCTURES_AFTER_THE_FIRST && !only_structures_so_far {
                return Ok(Self::Lack);
            }
            object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_STRUCTURE)?;
            let at = FIRST_MARK_AT.saturating_add(nth.saturating_mul(distance));
            let mut structure = [0u8; MARK_LENGTH];
            if object.length().saturating_sub(at) < SHORTEST_STRUCTURE {
                return Ok(if only_structures_so_far {
                    Self::MayHaveBeenCutOff
                } else {
                    Self::Lack
                });
            }
            object.read_at(at, &mut structure)?;
            let name = structure.get(STANDARD_IDENTIFIER).unwrap_or_default();
            if NAMES_OF_THE_STANDARD.contains(&name) {
                return Ok(Self::Stand);
            }
            only_structures_so_far &= NAMES_BESIDE_IT.contains(&name);
        }
        Ok(Self::Lack)
    }
}

pub fn mark_read(structure: &[u8]) -> StructureRead<'_> {
    StructureRead::of(structure.get(..MARK_LENGTH).unwrap_or_default()).using(0..MARK_LENGTH)
}

pub fn note_each_mark_from(
    first_sector: u64,
    volume: &Volume,
    used: &StructuresUsed,
    object: &Object<'_>,
) -> Result<(), InputError> {
    for nth in 0..SECTORS_THAT_MAY_HOLD_MARKS {
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_STRUCTURE)?;
        let address = first_sector
            .saturating_add(nth)
            .saturating_mul(SECTOR_DATA_BYTES);
        let mut structure = [0u8; MARK_LENGTH];
        if !volume.read_at_the_address(address, &mut structure, object)? {
            return Ok(());
        }
        let name = structure.get(STANDARD_IDENTIFIER).unwrap_or_default();
        if NAMES_OF_THE_STANDARD.contains(&name) || NAMES_AROUND_IT.contains(&name) {
            used.read(mark_read(&structure), address, volume, object)?;
        }
    }
    Ok(())
}

fn holds_a_mark_alone(object: &Object<'_>) -> Result<bool, InputError> {
    let mut structure = [0u8; STRUCTURE_BYTES];
    let there = usize::try_from(object.length().saturating_sub(FIRST_MARK_AT))
        .unwrap_or(STRUCTURE_BYTES)
        .min(STRUCTURE_BYTES);
    object.read_at(
        FIRST_MARK_AT,
        structure.get_mut(..there).unwrap_or_default(),
    )?;
    Ok(structure.iter().skip(MARK_LENGTH).all(|byte| *byte == 0))
}
