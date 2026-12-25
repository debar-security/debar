use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::byte_store::{Production, StoreError, released_unfinished};
use crate::context::ModuleContext;
use crate::decoding::{Decoding, Filled};
use crate::hfs_plus::as_the_reference_reads::forks::{ForkRead, fork_as_the_reference_reads_it};
use crate::hfs_plus::compression_header::{CompressionHeader, HEADER_BYTES};
use crate::hfs_plus::set_aside::holds_more_than_one_byte_value;
use crate::hfs_plus::volume::{Fork, Volume};
use crate::little_endian::Fields;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::zlib_stream::ZlibStream;

const ZLIB_IN_THE_ATTRIBUTE: u32 = 3;
const ZLIB_IN_THE_RESOURCE_FORK: u32 = 4;
const LARGEST_IN_THE_ATTRIBUTE: u64 = 65536;
const SMALLEST_RESOURCE_FORK: u64 = 4096;
const LARGEST_TABLE: u64 = 1 << 30;
const BLOCK_BYTES: u64 = 65536;
const STORED: u8 = 0x0f;
const PIECE_BYTES: usize = 4096;
const TYPES_AT: u64 = 28;
const TYPE_BYTES: u64 = 8;
const REFERENCE_BYTES: u64 = 12;
const TABLE_ENTRY_BYTES: u64 = 8;
const RESOURCE_HEADER_BYTES: u64 = 16;
const UNITS_FOR_A_TYPE: u64 = 4;
const UNITS_FOR_A_BLOCK: u64 = 8;

pub enum Decompressed {
    Content {
        kept: Rc<dyn ObjectBytes>,
        is_as_declared: bool,
    },
    Nothing,
    EndsTheWalk,
}

pub struct Decompression<'v, 'o> {
    pub object: &'v Object<'o>,
    pub volume: &'v Volume,
    pub a_file_was_decompressed: &'v mut bool,
}

impl Decompression<'_, '_> {
    pub fn of(
        &mut self,
        value: &[u8],
        resource: &Fork,
        context: &mut ModuleContext,
    ) -> Result<Decompressed, ModuleError> {
        let Some(header) = CompressionHeader::of(value) else {
            return Ok(Decompressed::EndsTheWalk);
        };
        let packed = value.get(HEADER_BYTES..).unwrap_or_default();
        let read = match header.method {
            ZLIB_IN_THE_ATTRIBUTE => self.held_in_the_attribute(packed, header.size, context),
            ZLIB_IN_THE_RESOURCE_FORK => self.in_the_resource_fork(resource, header.size, context),
            _ => Ok(Decompressed::Nothing),
        };
        match read {
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached(limit);
                Ok(Decompressed::EndsTheWalk)
            }
            read => read,
        }
    }

    fn held_in_the_attribute(
        &mut self,
        packed: &[u8],
        size: u64,
        context: &ModuleContext,
    ) -> Result<Decompressed, ModuleError> {
        let Some((first, behind_it)) = packed.split_first() else {
            return Ok(Decompressed::EndsTheWalk);
        };
        if first & STORED == STORED {
            if behind_it.length() != size {
                return Ok(Decompressed::EndsTheWalk);
            }
            if !*self.a_file_was_decompressed {
                return Ok(Decompressed::Nothing);
            }
            let mut production = context.produce()?;
            written_to(production.as_mut(), behind_it)?;
            return Ok(Decompressed::Content {
                kept: production.finished(),
                is_as_declared: true,
            });
        }
        if size > LARGEST_IN_THE_ATTRIBUTE {
            return Ok(Decompressed::EndsTheWalk);
        }
        let work = self.object.work();
        let packed = Object::held(packed.to_vec(), work);
        let mut stream = ZlibStream::new(packed.clone());
        let mut unpacked = vec![0u8; usize::try_from(size).unwrap_or(0)];
        let filled = stream.fill(&mut unpacked)?;
        packed.charge_decoded(filled.written)?;
        let behind_it = if filled.decoding == Decoding::Going {
            stream.fill(&mut [0u8; 1])?
        } else {
            Filled {
                written: 0,
                ..filled
            }
        };
        if filled.decoding == Decoding::Failed {
            return Ok(Decompressed::EndsTheWalk);
        }
        *self.a_file_was_decompressed = true;
        let taken = stream.bytes_taken();
        let goes_on = holds_more_than_one_byte_value(
            &packed,
            ObjectWindow {
                offset: taken,
                length: packed.length().saturating_sub(taken),
            },
        )?;
        let mut production = context.produce()?;
        written_to(production.as_mut(), &unpacked)?;
        Ok(Decompressed::Content {
            kept: production.finished(),
            is_as_declared: !goes_on
                && behind_it.decoding == Decoding::Ended
                && behind_it.written == 0
                && filled.written == unpacked.len(),
        })
    }

    fn in_the_resource_fork(
        &mut self,
        resource: &Fork,
        size: u64,
        context: &mut ModuleContext,
    ) -> Result<Decompressed, ModuleError> {
        if resource.length < SMALLEST_RESOURCE_FORK
            || resource.blocks == 0
            || context
                .admit_a_declared_size(Some(resource.length))
                .is_err()
        {
            return Ok(Decompressed::EndsTheWalk);
        }
        let memory = context.regenerated_reading().clone();
        let ForkRead::Fork(fork) =
            fork_as_the_reference_reads_it(self.object, self.volume, resource, &memory)?
        else {
            return Ok(Decompressed::EndsTheWalk);
        };
        let fork = fork.into_an_object();
        let Some(table) = BlockTable::found_in(&fork)? else {
            return Ok(Decompressed::Nothing);
        };
        let mut production = context.produce()?;
        match self.blocks_unpacked(&fork, &table, production.as_mut()) {
            Ok(BlocksUnpacked::Whole {
                every_block_is_full,
            }) => Ok(Decompressed::Content {
                is_as_declared: every_block_is_full && production.length() == size,
                kept: production.finished(),
            }),
            Ok(BlocksUnpacked::EndsTheWalk) => {
                released_unfinished(production);
                Ok(Decompressed::EndsTheWalk)
            }
            Err(error) => {
                released_unfinished(production);
                Err(error)
            }
        }
    }

    fn blocks_unpacked(
        &mut self,
        fork: &Object<'_>,
        table: &BlockTable,
        production: &mut dyn Production,
    ) -> Result<BlocksUnpacked, ModuleError> {
        let mut every_block_is_full = true;
        let mut piece = vec![0u8; PIECE_BYTES];
        for index in 0..table.blocks {
            fork.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
            let mut entry = [0u8; 8];
            let entry_at = table
                .starts_at
                .saturating_add(4)
                .saturating_add(u64::from(index).saturating_mul(TABLE_ENTRY_BYTES));
            fork.read_at(entry_at, &mut entry)?;
            let entry = Fields::of(&entry);
            let at = table.starts_at.saturating_add(u64::from(entry.u32_at(0))) & 0xffff_ffff;
            let length = u64::from(entry.u32_at(4));
            let mut first = [0u8; 1];
            let block = if length == 0 {
                None
            } else {
                fork.window(at, length)
            };
            let Some(block) = block else {
                return Ok(BlocksUnpacked::EndsTheWalk);
            };
            block.read_at(0, &mut first)?;
            if first.iter().any(|first| first & STORED == STORED) {
                return Ok(BlocksUnpacked::EndsTheWalk);
            }
            let started_at = production.length();
            let mut stream = ZlibStream::new(block.clone());
            let ended = loop {
                let filled = stream.fill(&mut piece)?;
                block.charge_decoded(filled.written)?;
                if filled.decoding == Decoding::Failed {
                    return Ok(BlocksUnpacked::EndsTheWalk);
                }
                production.write(piece.get(..filled.written).unwrap_or_default())?;
                if filled.decoding != Decoding::Going {
                    break filled.decoding;
                }
            };
            *self.a_file_was_decompressed = true;
            let taken = stream.bytes_taken();
            let goes_on = holds_more_than_one_byte_value(
                &block,
                ObjectWindow {
                    offset: taken,
                    length: block.length().saturating_sub(taken),
                },
            )?;
            let from_this_block = production.length().saturating_sub(started_at);
            let is_the_last = index.saturating_add(1) == table.blocks;
            every_block_is_full &= !goes_on
                && ended == Decoding::Ended
                && (from_this_block == BLOCK_BYTES || is_the_last && from_this_block < BLOCK_BYTES);
        }
        Ok(BlocksUnpacked::Whole {
            every_block_is_full,
        })
    }
}

enum BlocksUnpacked {
    Whole { every_block_is_full: bool },
    EndsTheWalk,
}

struct BlockTable {
    starts_at: u64,
    blocks: u32,
}

impl BlockTable {
    fn found_in(fork: &Object<'_>) -> Result<Option<Self>, InputError> {
        let Some(place) = Self::place_in(fork)? else {
            return Ok(None);
        };
        let Some(count) = bytes_at::<4>(fork, place)? else {
            return Ok(None);
        };
        let blocks = u32::from_le_bytes(count);
        let table = u64::from(blocks).saturating_mul(TABLE_ENTRY_BYTES);
        let is_whole = blocks > 0
            && table <= LARGEST_TABLE
            && place.saturating_add(4).saturating_add(table) <= fork.length();
        Ok(is_whole.then_some(Self {
            starts_at: place,
            blocks,
        }))
    }

    fn place_in(fork: &Object<'_>) -> Result<Option<u64>, InputError> {
        if fork.length() < RESOURCE_HEADER_BYTES {
            return Ok(None);
        }
        let Some(header) = bytes_at::<8>(fork, 0)? else {
            return Ok(None);
        };
        let data_at = u64::from(big_endian_u32(&header, 0));
        let types_at = u64::from(big_endian_u32(&header, 4)).saturating_add(TYPES_AT);
        let Some(last_type) = bytes_at::<2>(fork, types_at)? else {
            return Ok(None);
        };
        let types = i32::from(i16::from_be_bytes(last_type)).saturating_add(1);
        let mut at = types_at.saturating_add(2);
        let mut references_before = 0u64;
        let mut reference = None;
        for _ in 0..types {
            fork.work().charge_within_the_budget(UNITS_FOR_A_TYPE)?;
            let Some(entry) = bytes_at::<8>(fork, at)? else {
                return Ok(None);
            };
            if entry.starts_with(b"cmpf") {
                if reference.is_some() {
                    return Ok(None);
                }
                reference = Some(references_before);
            }
            let instances = u64::from(big_endian_u16(&entry, 4)).saturating_add(1);
            references_before = references_before.saturating_add(instances);
            at = at.saturating_add(TYPE_BYTES);
        }
        let Some(before) = reference else {
            return Ok(None);
        };
        let at = at.saturating_add(before.saturating_mul(REFERENCE_BYTES));
        let Some(found) = bytes_at::<12>(fork, at)? else {
            return Ok(None);
        };
        let within = u64::from(big_endian_u32(&found, 4) & 0x00ff_ffff);
        let place = (data_at.saturating_add(within) & 0xffff_ffff).saturating_add(4);
        Ok((place <= fork.length()).then_some(place))
    }
}

fn bytes_at<const BYTES: usize>(
    object: &Object<'_>,
    at: u64,
) -> Result<Option<[u8; BYTES]>, InputError> {
    let mut bytes = [0u8; BYTES];
    if at
        .checked_add(bytes.length())
        .is_none_or(|end| end > object.length())
    {
        return Ok(None);
    }
    object.read_at(at, &mut bytes)?;
    Ok(Some(bytes))
}

fn written_to(production: &mut dyn Production, bytes: &[u8]) -> Result<(), StoreError> {
    production.write(bytes)
}
