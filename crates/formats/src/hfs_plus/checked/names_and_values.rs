use std::cmp::Ordering;

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::checked::catalog::CatalogChecked;
use crate::hfs_plus::checked::pieces::{Followed, Pieces};
use crate::hfs_plus::checked::tree_in_order::{Record, RecordsOfATree, each_record_in_order};
use crate::hfs_plus::checked::{Checked, Stopped, agreed};
use crate::hfs_plus::folded_names::compared_by_units;
use crate::hfs_plus::volume::{Fork, extents_at};
use crate::object::Object;

const LONGEST_KEY: u16 = 266;
const LIST_OF_ACCESS: &[u8] =
    b"\0c\0o\0m\0.\0a\0p\0p\0l\0e\0.\0s\0y\0s\0t\0e\0m\0.\0S\0e\0c\0u\0r\0i\0t\0y";
const NUMBER_AT: usize = 2;
const FIRST_BLOCK_AT: usize = 6;
const UNITS_AT: usize = 10;
const NAME_AT: usize = 12;
const UNITS_OF_A_NAME: std::ops::RangeInclusive<usize> = 1..=127;
const HELD_IN_THE_RECORD: u32 = 0x10;
const HELD_IN_A_FORK: u32 = 0x20;
const FURTHER_EXTENTS: u32 = 0x30;
const SIZE_AT: usize = 12;
const VALUE_AT: usize = 16;
const FORK_AT: usize = 8;
const FORK_RECORD_BYTES: usize = 88;
const EXTENTS_RECORD_BYTES: usize = 72;

struct ForkBegun {
    number: u32,
    name: Vec<u8>,
    blocks: u32,
    followed: Followed,
}

struct Reading<'r, 'v, 'o> {
    catalog: &'r mut CatalogChecked,
    pieces: &'r mut Pieces<'v, 'o>,
    begun: Option<ForkBegun>,
}

pub fn attributes_checked(
    file: &Object<'_>,
    catalog: &mut CatalogChecked,
    pieces: &mut Pieces<'_, '_>,
    memory: &BoundedMemory,
) -> Checked<()> {
    let mut reading = Reading {
        catalog,
        pieces,
        begun: None,
    };
    each_record_in_order(file, memory, &mut reading)?;
    agreed(reading.begun.is_none())
}

fn name_in(key: &[u8]) -> &[u8] {
    key.get(NAME_AT..).unwrap_or_default()
}

impl RecordsOfATree for Reading<'_, '_, '_> {
    fn takes_keys_up_to(&mut self, longest: u16, _compared_as: u8) -> bool {
        longest == LONGEST_KEY
    }

    fn has_keys_of_any_length_in_every_index(&self) -> bool {
        true
    }

    fn is_a_key(&self, key: &[u8]) -> bool {
        let units = usize::from(big_endian_u16(key, UNITS_AT));
        UNITS_OF_A_NAME.contains(&units)
            && key.len() == NAME_AT.saturating_add(units.saturating_mul(2))
    }

    fn compared(&self, one: &[u8], other: &[u8]) -> Ordering {
        big_endian_u32(one, NUMBER_AT)
            .cmp(&big_endian_u32(other, NUMBER_AT))
            .then_with(|| compared_by_units(name_in(one), name_in(other)))
            .then_with(|| {
                big_endian_u32(one, FIRST_BLOCK_AT).cmp(&big_endian_u32(other, FIRST_BLOCK_AT))
            })
    }

    fn next(&mut self, record: Record<'_>) -> Checked<()> {
        let number = big_endian_u32(record.key, NUMBER_AT);
        let first_block = big_endian_u32(record.key, FIRST_BLOCK_AT);
        let length = record.body.len();
        self.catalog
            .has_an_attribute(number, name_in(record.key) == LIST_OF_ACCESS)?;
        match (big_endian_u32(record.body, 0), self.begun.take()) {
            (HELD_IN_THE_RECORD, None) => {
                let size = usize::try_from(big_endian_u32(record.body, SIZE_AT))
                    .unwrap_or(usize::MAX)
                    .saturating_add(VALUE_AT);
                agreed(first_block == 0 && size.next_multiple_of(2) == length)
            }
            (HELD_IN_A_FORK, None) => {
                agreed(first_block == 0 && length == FORK_RECORD_BYTES)?;
                let fork = Fork::at(record.body, FORK_AT);
                agreed(self.pieces.fits(&fork))?;
                let followed = self.pieces.record_followed(&fork.extents, 0)?;
                self.goes_on(ForkBegun {
                    number,
                    name: name_in(record.key).to_vec(),
                    blocks: fork.blocks,
                    followed,
                })
            }
            (FURTHER_EXTENTS, Some(begun)) => {
                agreed(
                    begun.number == number
                        && begun.name == name_in(record.key)
                        && begun.followed.blocks == first_block
                        && length == EXTENTS_RECORD_BYTES,
                )?;
                let extents = extents_at(record.body, FORK_AT);
                let followed = self.pieces.record_followed(&extents, first_block)?;
                agreed(followed.blocks > first_block)?;
                self.goes_on(ForkBegun { followed, ..begun })
            }
            _ => Err(Stopped::Contradicted),
        }
    }
}

impl Reading<'_, '_, '_> {
    fn goes_on(&mut self, fork: ForkBegun) -> Checked<()> {
        match fork.followed.blocks.cmp(&fork.blocks) {
            Ordering::Equal => Ok(()),
            Ordering::Less => {
                agreed(fork.followed.goes_on)?;
                self.begun = Some(fork);
                Ok(())
            }
            Ordering::Greater => Err(Stopped::Contradicted),
        }
    }
}
