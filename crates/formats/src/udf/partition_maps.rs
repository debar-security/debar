use debar_platform::input::InputError;
use sha2::{Digest as _, Sha256};

use crate::held_bytes::BoundedMemory;
use crate::iso_9660::volume::Volume;
use crate::iso_9660::volume_listing::LeftUnread;
use crate::little_endian::Fields;
use crate::object::Object;
use crate::udf::descriptor_tags::{TAG_BYTES, Tag, units_to_check};
use crate::udf::entry_contents::{ContentOf, contents_of_an_entry};
use crate::udf::extents::{Extents, ReadHere};
use crate::udf::file_entries::{FileEntry, Place, VIRTUAL_TABLE};
use crate::udf::partitions::{
    Mapping, Partition, Partitions, SparedPacket, SparedPackets, VirtualTable,
};
use crate::udf::volume_descriptors::{Sequence, VolumeDescribed};

const BY_NUMBER: u8 = 1;
const BY_NUMBER_BYTES: usize = 6;
const NUMBER_AT: usize = 4;
const BY_NAME: u8 = 2;
const BY_NAME_BYTES: usize = 64;
const NAME: std::ops::Range<usize> = 5..28;
const NUMBER_IN_A_NAMED_MAP_AT: usize = 38;
const VIRTUAL: &[u8] = b"*UDF Virtual Partition";
const SPARABLE: &[u8] = b"*UDF Sparable Partition";
const METADATA: &[u8] = b"*UDF Metadata Partition";
const PACKET_BLOCKS_AT: usize = 40;
const TABLES_AT: usize = 42;
const TABLE_ADDRESSES_AT: usize = 48;
const MOST_TABLES: usize = 4;
const METADATA_FILES_AT: [usize; 2] = [40, 44];
const SPARING_TABLE: &[u8] = b"*UDF Sparing Table";
const TABLE_NAME_AT: usize = 17;
const SPARED_COUNT_AT: usize = 48;
const FIRST_SPARED_AT: usize = 56;
const FIRST_SPARED_FROM_THE_TABLE: u64 = 56;
const SPARED_BYTES: u64 = 8;
const NOT_SPARED: u32 = 0xffff_fff0;
const FIRST_REVISION_NAME: &[u8] = b"*UDF Virtual Alloc Tbl";
const FIRST_REVISION_TRAILER_BYTES: u64 = 36;
const BEFORE_IN_THE_TRAILER: usize = 32;
const BEFORE_IN_THE_HEADER: usize = 132;
const HEADER_BYTES_READ: usize = 136;
const ENTRY_BYTES: u64 = 4;
const NO_TABLE_BEFORE: u32 = u32::MAX;
const BLOCKS_FROM_THE_END_A_TABLE_MAY_LIE_AT: [u64; 6] = [0, 1, 2, 150, 151, 152];
const UNITS_FOR_A_SPARED_PACKET: u64 = 8;
const MAP_BYTES_READ: usize = 4096;

pub type VolumeDigest = [u8; 32];

pub struct PartitionsMapped {
    pub partitions: Partitions,
    pub table_before: Option<u32>,
    pub told_apart: VolumeDigest,
}

#[derive(Debug, Clone, Copy)]
pub enum TableWanted {
    TheLastOne,
    At(u32),
}

pub struct MapsRead<'r, 'o> {
    pub sequence: &'r Sequence,
    pub described: &'r VolumeDescribed,
    pub volume: &'r Volume,
    pub object: &'r Object<'o>,
    pub memory: &'r BoundedMemory,
    pub left: &'r mut LeftUnread,
}

struct TableFound {
    table: VirtualTable,
    before: u32,
}

#[derive(Clone, Copy)]
struct TablePlace {
    lies_at: u32,
    before: u32,
}

impl MapsRead<'_, '_> {
    pub fn mapped(&mut self, wanted: TableWanted) -> Result<Option<PartitionsMapped>, InputError> {
        let mut stored = [0u8; MAP_BYTES_READ];
        let maps = stored
            .get_mut(..self.described.maps_length)
            .unwrap_or_default();
        let is_there =
            self.volume
                .read_at_the_address(self.described.maps_at(), maps, self.object)?;
        self.left.something_was_damaged |= !is_there;
        let mut partitions = Partitions::within(self.memory, self.described.block_bytes);
        let mut table = None;
        let mut told_apart = Sha256::new();
        told_apart.update(self.sequence.sector_bytes.to_le_bytes());
        told_apart.update(self.described.block_bytes.to_le_bytes());
        told_apart.update(self.described.file_sets.place.key().to_le_bytes());
        told_apart.update(&*maps);
        let mut left: &[u8] = maps;
        while let Some(kind) = left.first() {
            let length = match *kind {
                BY_NUMBER => BY_NUMBER_BYTES,
                BY_NAME => BY_NAME_BYTES,
                _ => {
                    self.left.something_is_not_built = true;
                    break;
                }
            };
            let Some((map, rest)) = left.split_at_checked(length) else {
                self.left.something_was_damaged = true;
                break;
            };
            left = rest;
            let Some(partition) = self.partition_of(map, wanted, &mut table)? else {
                return Ok(None);
            };
            told_apart.update(partition.starts_at.to_le_bytes());
            if !partitions.pushed(partition) {
                self.left.for_want_of_room = true;
                break;
            }
        }
        told_apart.update(table.map_or(0, |table| table.lies_at).to_le_bytes());
        Ok(Some(PartitionsMapped {
            partitions,
            table_before: table
                .map(|table: TablePlace| table.before)
                .filter(|before| *before != NO_TABLE_BEFORE),
            told_apart: told_apart.finalize().into(),
        }))
    }

    fn partition_of(
        &mut self,
        map: &[u8],
        wanted: TableWanted,
        table: &mut Option<TablePlace>,
    ) -> Result<Option<Partition>, InputError> {
        let fields = Fields::of(map);
        let is_named = map.first() == Some(&BY_NAME);
        let number = fields.u16_at(if is_named {
            NUMBER_IN_A_NAMED_MAP_AT
        } else {
            NUMBER_AT
        });
        let Some(described) = self
            .sequence
            .partitions
            .as_slice()
            .iter()
            .find(|partition| partition.number == number)
        else {
            self.left.something_was_damaged = true;
            return Ok(Some(Partition {
                starts_at: 0,
                mapping: Mapping::Unreadable,
            }));
        };
        let starts_at =
            u64::from(described.starts_at_sector).saturating_mul(self.sequence.sector_bytes);
        let name = map.get(NAME).unwrap_or_default();
        let mapping = if !is_named {
            Mapping::InOrder
        } else if name.starts_with(SPARABLE) {
            Mapping::WithSparedPackets(self.spared_packets(map)?)
        } else if name.starts_with(VIRTUAL) {
            match (self.virtual_table(starts_at, wanted)?, wanted) {
                (Some((lies_at, found)), TableWanted::TheLastOne | TableWanted::At(_)) => {
                    *table = Some(TablePlace {
                        lies_at,
                        before: found.before,
                    });
                    Mapping::ByAVirtualTable(found.table)
                }
                (None, TableWanted::At(_)) => {
                    self.left.something_was_damaged = true;
                    return Ok(None);
                }
                (None, TableWanted::TheLastOne) => {
                    self.left.something_was_damaged = true;
                    Mapping::Unreadable
                }
            }
        } else if name.starts_with(METADATA) {
            self.metadata_file(map, starts_at)?
                .map_or(Mapping::Unreadable, Mapping::InAMetadataFile)
        } else {
            self.left.something_is_not_built = true;
            Mapping::Unreadable
        };
        Ok(Some(Partition { starts_at, mapping }))
    }

    fn spared_packets(&mut self, map: &[u8]) -> Result<SparedPackets, InputError> {
        let fields = Fields::of(map);
        let tables = usize::from(map.get(TABLES_AT).copied().unwrap_or(0)).min(MOST_TABLES);
        let mut spared = SparedPackets::none(self.memory);
        spared.packet_blocks = u64::from(fields.u16_at(PACKET_BLOCKS_AT));
        for nth in 0..tables {
            let sector = fields.u32_at(TABLE_ADDRESSES_AT.saturating_add(nth.saturating_mul(4)));
            let address = u64::from(sector).saturating_mul(self.sequence.sector_bytes);
            let Some(table) = self.sparing_table_at(address)? else {
                self.left.something_was_damaged = true;
                continue;
            };
            self.read_a_sparing_table(address, &table, &mut spared)?;
            return Ok(spared);
        }
        Ok(spared)
    }

    fn sparing_table_at(&self, address: u64) -> Result<Option<Vec<u8>>, InputError> {
        let mut head = [0u8; TAG_BYTES];
        if !self
            .volume
            .read_at_the_address(address, &mut head, self.object)?
        {
            return Ok(None);
        }
        let length = TAG_BYTES
            .saturating_add(Tag::checked_length_in(&head))
            .max(FIRST_SPARED_AT);
        self.object
            .work()
            .charge_within_the_budget(units_to_check(length))?;
        let mut table = vec![0u8; length];
        let is_there = self
            .volume
            .read_at_the_address(address, &mut table, self.object)?;
        let is_one = is_there
            && Tag::of(&table).is_sound()
            && table
                .get(TABLE_NAME_AT..)
                .is_some_and(|name| name.starts_with(SPARING_TABLE));
        Ok(is_one.then_some(table))
    }

    fn read_a_sparing_table(
        &mut self,
        address: u64,
        head: &[u8],
        spared: &mut SparedPackets,
    ) -> Result<(), InputError> {
        let count = u64::from(Fields::of(head).u16_at(SPARED_COUNT_AT));
        for nth in 0..count {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_SPARED_PACKET)?;
            let at = address
                .saturating_add(FIRST_SPARED_FROM_THE_TABLE)
                .saturating_add(nth.saturating_mul(SPARED_BYTES));
            let mut entry = [0u8; 8];
            if !self
                .volume
                .read_at_the_address(at, &mut entry, self.object)?
            {
                self.left.something_was_damaged = true;
                break;
            }
            let fields = Fields::of(&entry);
            let first_block = fields.u32_at(0);
            if first_block >= NOT_SPARED {
                continue;
            }
            if !spared.in_order.pushed(SparedPacket {
                first_block: u64::from(first_block),
                lies_at: u64::from(fields.u32_at(4)).saturating_mul(self.sequence.sector_bytes),
            }) {
                self.left.for_want_of_room = true;
                break;
            }
        }
        spared.in_order.sort_by_key(|packet| packet.first_block);
        Ok(())
    }

    fn metadata_file(&mut self, map: &[u8], starts_at: u64) -> Result<Option<Extents>, InputError> {
        for at in METADATA_FILES_AT {
            let block = Fields::of(map).u32_at(at);
            if let Some((_, file)) = self.file_at(block, starts_at)? {
                return Ok(Some(file));
            }
            self.left.something_was_damaged = true;
        }
        Ok(None)
    }

    fn file_at(
        &mut self,
        block: u32,
        partition_starts_at: u64,
    ) -> Result<Option<(FileEntry, Extents)>, InputError> {
        let block_bytes = self.described.block_bytes;
        let mut stored = vec![0u8; usize::try_from(block_bytes).unwrap_or(0)];
        let address =
            partition_starts_at.saturating_add(u64::from(block).saturating_mul(block_bytes));
        if !self
            .volume
            .read_at_the_address(address, &mut stored, self.object)?
        {
            return Ok(None);
        }
        self.object
            .work()
            .charge_within_the_budget(units_to_check(stored.len()))?;
        let tag = Tag::of(&stored);
        let Some(entry) = FileEntry::of(tag.identifier, &stored).filter(|_| tag.is_sound()) else {
            return Ok(None);
        };
        let mut only = Partitions::within(self.memory, block_bytes);
        let whole = only.pushed(Partition {
            starts_at: partition_starts_at,
            mapping: Mapping::InOrder,
        });
        self.left.for_want_of_room |= !whole;
        let contents = contents_of_an_entry(
            &ContentOf {
                entry: &entry,
                stored: &stored,
                lies_in: Place {
                    block,
                    partition: 0,
                },
                every_partition_is: Some(0),
            },
            &only,
            self.volume,
            self.object,
            self.memory,
            self.left,
        )?;
        Ok(contents.map(|contents| (entry, contents)))
    }

    fn virtual_table(
        &mut self,
        starts_at: u64,
        wanted: TableWanted,
    ) -> Result<Option<(u32, TableFound)>, InputError> {
        let block_bytes = self.described.block_bytes;
        let candidates = match wanted {
            TableWanted::At(block) => [Some(block), None, None, None, None, None],
            TableWanted::TheLastOne => {
                let blocks = self
                    .volume
                    .addresses_in_the_object()
                    .saturating_sub(starts_at)
                    .div_ceil(block_bytes);
                BLOCKS_FROM_THE_END_A_TABLE_MAY_LIE_AT.map(|from_the_end| {
                    blocks
                        .checked_sub(from_the_end.saturating_add(1))
                        .and_then(|block| u32::try_from(block).ok())
                })
            }
        };
        for block in candidates.into_iter().flatten() {
            let Some((entry, table)) = self.file_at(block, starts_at)? else {
                continue;
            };
            if let Some(found) = self.table_in(&entry, table)? {
                return Ok(Some((block, found)));
            }
        }
        Ok(None)
    }

    fn table_in(
        &self,
        entry: &FileEntry,
        table: Extents,
    ) -> Result<Option<TableFound>, InputError> {
        let length = table.length();
        if entry.kind == VIRTUAL_TABLE {
            let mut header = [0u8; HEADER_BYTES_READ];
            if table.read_at(0, &mut header, self.volume, self.object)? != ReadHere::Whole {
                return Ok(None);
            }
            let fields = Fields::of(&header);
            let first_entry_at = u64::from(fields.u16_at(0));
            return Ok(Some(TableFound {
                before: fields.u32_at(BEFORE_IN_THE_HEADER),
                table: VirtualTable {
                    entries: length.saturating_sub(first_entry_at) / ENTRY_BYTES,
                    first_entry_at,
                    table,
                },
            }));
        }
        let Some(trailer_at) = length.checked_sub(FIRST_REVISION_TRAILER_BYTES) else {
            return Ok(None);
        };
        let mut trailer = [0u8; 36];
        let read = table.read_at(trailer_at, &mut trailer, self.volume, self.object)?;
        let is_one = trailer
            .get(1..)
            .is_some_and(|name| name.starts_with(FIRST_REVISION_NAME));
        Ok((read == ReadHere::Whole && is_one).then(|| TableFound {
            before: Fields::of(&trailer).u32_at(BEFORE_IN_THE_TRAILER),
            table: VirtualTable {
                entries: trailer_at / ENTRY_BYTES,
                first_entry_at: 0,
                table,
            },
        }))
    }
}
